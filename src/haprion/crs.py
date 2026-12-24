"""The OWASP Core Rule Set the manager publishes with a release (Fas 21 del B, B229).

Installed by its own package (`haprion-crs`) on the manager only. A
publish that has an object using the WAF engine copies it into the release's
`waf/crs/`, so the nodes run the rule set the manager validated, and which
rule set a cluster runs is in its release history like everything else.
"""

from __future__ import annotations

import re
import stat
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path

from haprion import file_state
from haprion.config import ConfigError
from haprion.digits import is_digits

ROOT = Path("/usr/share/haprion/crs")
#
# What the package holds, and what a release may carry (`release_layout`).
# Bounded so a damaged or substituted tree is refused rather than published.
#
RULE_FILE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\.(conf|data)$")
#
# The rule set's exclusion plugins for an application (B569): its
# configuration, what it runs before the rule set and, for some, after it.
#
PLUGIN_FILE = re.compile(r"^([a-z0-9]{1,32})-rule-exclusions-(config|before|after)\.conf$")
VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
MAX_FILES = 128
MAX_BYTES = 3 * 1024 * 1024


class RuleSetError(ConfigError):
    """A rule set that cannot be read; a refusal like any other configuration error."""


@dataclass(frozen=True, slots=True)
class RuleSet:
    version: str
    files: dict[str, bytes]
    """Paths relative to `waf/crs/`: `crs-setup.conf`, `VERSION`, `rules/<file>`, `plugins/<file>`."""


@dataclass(frozen=True, slots=True)
class Plugin:
    """An application's exclusion plugin, as paths relative to `waf/crs/`.

    `ahead` is its configuration and what it runs before the rule set, in that
    order; `after` what it runs after the rule set, where it has any.
    """

    ahead: tuple[str, ...]
    after: tuple[str, ...]


def plugin(rule_set: RuleSet, application: str) -> Plugin | None:
    """The application's plugin in the rule set, or None where it carries none.

    One without its configuration or its rules is none: half a plugin is not
    run (an older package's tree, or a damaged one).
    """

    def path(part: str) -> str:
        return f"plugins/{application}-rule-exclusions-{part}.conf"

    if path("config") not in rule_set.files or path("before") not in rule_set.files:
        return None
    return Plugin(
        ahead=(path("config"), path("before")),
        after=(path("after"),) if path("after") in rule_set.files else (),
    )


def installed(root: Path = ROOT) -> RuleSet | None:
    """The installed rule set, or None when the package is not installed.

    A tree that cannot be read - a directory missing or in a file's place, a
    file nobody may read - is `RuleSetError`, whatever the system said (O3-P3-1):
    every caller holds to that one error.
    """

    try:
        return _installed(root)
    except OSError as exc:
        raise RuleSetError(f"cannot read {root}: {exc}") from exc


def _installed(root: Path) -> RuleSet | None:
    if not file_state.exists(root):
        return None
    version = _read(root / "VERSION").decode("ascii", "replace").strip()
    if not VERSION.fullmatch(version):
        raise RuleSetError(f"{root}/VERSION does not name a version")
    files = {
        "VERSION": f"{version}\n".encode(),
        #
        # The package keeps upstream's name; the release names it for what it
        # is there. `coraza.yaml` includes it by this name.
        #
        "crs-setup.conf": _read(root / "crs-setup.conf.example"),
    }
    rules = root / "rules"
    names = sorted(path.name for path in rules.iterdir())
    if len(names) > MAX_FILES:
        raise RuleSetError(f"{rules} holds more files than a rule set does")
    for name in names:
        #
        # Upstream ships its exclusion templates beside the rules as
        # `.conf.example`; they are examples for a person, not rules.
        #
        if name.endswith(".example"):
            continue
        if not RULE_FILE.fullmatch(name):
            raise RuleSetError(f"{rules}/{name} is not a rule file")
        files[f"rules/{name}"] = _read(rules / name)
    if not any(name.endswith(".conf") for name in names):
        raise RuleSetError(f"{rules} holds no rules")
    #
    # The plugins beside the rules, where the package has any (an older one
    # has none). Counted with the rules: one bound for what a release carries.
    #
    plugins = root / "plugins"
    found = sorted(path.name for path in plugins.iterdir()) if file_state.exists(plugins) else []
    if len(names) + len(found) > MAX_FILES:
        raise RuleSetError(f"{root} holds more files than a rule set does")
    for name in found:
        if not PLUGIN_FILE.fullmatch(name):
            raise RuleSetError(f"{plugins}/{name} is not a plugin's rule file")
        files[f"plugins/{name}"] = _read(plugins / name)
    if sum(len(content) for content in files.values()) > MAX_BYTES:
        raise RuleSetError(f"{root} is larger than a rule set is")
    return RuleSet(version=version, files=files)


def from_tree(files: Mapping[str, bytes], prefix: str = "managed/waf/crs/") -> RuleSet | None:
    """The rule set a version carries, or None when it carries none.

    A revert gives back the rule set the version ran, not the one installed
    today (B366): which rule set a cluster runs is in its release history.
    """

    carried = {
        path[len(prefix) :]: content for path, content in files.items() if path.startswith(prefix)
    }
    if "VERSION" not in carried:
        return None
    version = carried["VERSION"].decode("ascii", "replace").strip()
    if not VERSION.fullmatch(version):
        raise RuleSetError(f"{prefix}VERSION does not name a version")
    return RuleSet(version=version, files=carried)


def _read(path: Path) -> bytes:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise RuleSetError(f"cannot read {path}: {exc}") from exc
    if not stat.S_ISREG(metadata.st_mode):
        raise RuleSetError(f"{path} is not a regular file")
    try:
        return path.read_bytes()
    except OSError as exc:
        raise RuleSetError(f"cannot read {path}: {exc}") from exc


#
# What a rule means, for a person reading what it found (Fas 21 steg 4b, B234):
# the rule set's own message and severity, and the file it is in - the file
# number is the kind of attack (942 SQL injection, 930 path traversal ...),
# which the interface names in words. Read from the installed package, the
# same files a publish copies, so the description is of the rules the nodes
# run once published.
#
@dataclass(frozen=True, slots=True)
class Rule:
    id: int
    message: str
    severity: str
    """`critical`, `error`, `warning` or `notice`; empty where the rule names none."""
    file: int
    """The rule file's number, `942` for `REQUEST-942-APPLICATION-ATTACK-SQLI.conf`."""
    paranoia: int
    """The paranoia level the rule belongs to, 1-4; 0 where it is not tagged."""


RULE_FILE_NUMBER = re.compile(r"^rules/(?:REQUEST|RESPONSE)-([0-9]{3})-")
_DIRECTIVE = re.compile(r"^\s*Sec(?:Rule|Action)\b")
_ID = re.compile(r"[\"',\s]id:([0-9]{1,7})[\"',\s]")
_MESSAGE = re.compile(r"\bmsg:'((?:[^'\\]|\\.)*)'")
_SEVERITY = re.compile(r"\bseverity:'(CRITICAL|ERROR|WARNING|NOTICE)'")
_PARANOIA = re.compile(r"\btag:'paranoia-level/([1-4])'")
#
# A message may quote what the request held (`%{MATCHED_VAR}`); the catalog
# describes the rule, not a request, so a macro in parentheses goes and any
# other is shown as an ellipsis.
#
_MACRO_IN_PARENTHESES = re.compile(r"\s*\(%\{[^}]*\}\)")
_MACRO = re.compile(r"%\{[^}]*\}")


@dataclass(frozen=True, slots=True)
class EngineRule:
    """One of the installation's own rules ahead of the rule set (security review S04).

    Coraza's recommended refusals of a request it could not read to the end:
    a body it could not parse, a malformed upload, arguments past its limit, a
    URI it could not parse. Without them the rule set inspects nothing of what
    was not read, and the request passes as clean. Numbered in 1900xx, the
    range the engine connector reports back to HAProxy besides the rule set's
    own (coraza-spoa `isAttackRule`), keeping Coraza's last digits.
    """

    id: int
    phase: int
    condition: str
    message: str


#
# In the order they are asked: since Coraza 3.9 arguments past the limit are a
# body error too, and the refusal is named by what it was. The last two are
# names of files the rule set would not see: one in a character set the engine
# hands on undecoded, and one written inside the field's name, which some
# upload libraries read as the file's.
#
ENGINE_RULES = (
    EngineRule(190009, 1, 'URI_PARSE_ERROR "@eq 1"', "The address could not be parsed"),
    EngineRule(190004, 1, 'ARGUMENTS_LIMIT_REACHED "@eq 1"', "More arguments than are inspected"),
    EngineRule(190005, 2, 'ARGUMENTS_LIMIT_REACHED "@eq 1"', "More arguments than are inspected"),
    EngineRule(190002, 2, 'REQBODY_ERROR "!@eq 0"', "The request body could not be parsed"),
    EngineRule(
        190003, 2, 'MULTIPART_STRICT_ERROR "!@eq 0"', "The upload is not well-formed multipart"
    ),
    EngineRule(
        190007,
        2,
        'MULTIPART_FILENAME_CHARSET "!@rx (?i)^(?:utf-8|iso-8859-1|us-ascii)$"',
        "A file's name is in a character set that is not inspected",
    ),
    EngineRule(
        190016,
        2,
        r'MULTIPART_PART_HEADERS "@rx (?i)\bname\s*=\s*\x22(?:[^\x22\x5c]|\x5c.)*?\x5c?'
        r'\bfilename\*?\s*="',
        "A file's name is written inside the name of its field",
    ),
)
ENGINE_RULE_FILE = 190
#
# The arguments the engine keeps from each source (query, path, body); past
# it they are dropped uninspected, which 190004 and 190005 refuse.
#
ENGINE_ARGUMENTS_LIMIT = 1000


def engine_catalog() -> dict[int, Rule]:
    """The installation's own rules, as the catalog describes a rule set's."""

    return {
        rule.id: Rule(
            id=rule.id, message=rule.message, severity="critical", file=ENGINE_RULE_FILE, paranoia=0
        )
        for rule in ENGINE_RULES
    }


#
# A rule that judges what another one collected (CRS 4.25.3): 942130 reads the
# request, keeps both sides of every comparison it finds in variables and says
# nothing; 942133 reads those variables and is the finding. To an exception and
# its counter the two are one rule: the field is the collecting rule's to leave
# out, and what the exception let through is a comparison the judge would have
# found. The judge and its collector, and how one collected pair is judged.
# `tests/test_crs_catalog.py` holds the list to the installed rule set.
#
COLLECTED = {942133: (942130, "@streq %{TX.2}"), 942134: (942131, "!@streq %{TX.2}")}


def collected_by(rule: int) -> int:
    """The rule that reads the request for `rule`: another for one that judges, else itself."""

    return COLLECTED[rule][0] if rule in COLLECTED else rule


def catalog(rule_set: RuleSet) -> dict[int, Rule]:
    """Every rule with an ID in the rule set's `.conf` files."""

    rules: dict[int, Rule] = {}
    for name, content in sorted(rule_set.files.items()):
        number = RULE_FILE_NUMBER.match(name)
        if number is None or not name.endswith(".conf"):
            continue
        #
        # A directive continues over lines ending in a backslash; joined, each
        # is one line. A chained rule's continuation carries no ID and is
        # passed over: its message is the chain's first rule's.
        #
        text = content.decode("utf-8", "replace").replace("\\\n", " ")
        for line in text.splitlines():
            if not _DIRECTIVE.match(line):
                continue
            found = _ID.search(line)
            if found is None:
                continue
            message = _MESSAGE.search(line)
            severity = _SEVERITY.search(line)
            paranoia = _PARANOIA.search(line)
            text_message = message.group(1).replace("\\'", "'") if message else ""
            text_message = _MACRO.sub("…", _MACRO_IN_PARENTHESES.sub("", text_message))
            rule = Rule(
                id=int(found.group(1)),
                message=text_message,
                severity=severity.group(1).lower() if severity else "",
                file=int(number.group(1)),
                paranoia=int(paranoia.group(1)) if paranoia else 0,
            )
            rules.setdefault(rule.id, rule)
    #
    # A collecting rule says nothing of itself; an exception on it is one on
    # what its judge finds.
    #
    for judge, (collector, _) in COLLECTED.items():
        if judge in rules and collector in rules and not rules[collector].message:
            rules[collector] = replace(rules[judge], id=collector)
    return rules


@dataclass(frozen=True, slots=True)
class Link:
    """One `SecRule` of a rule: the first, or one its `chain` continues with.

    `operator` is the text between the quotes as written, escapes and all;
    `actions` are the comma-separated actions, each as written.
    """

    variables: str
    operator: str
    actions: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Definition:
    """A rule as the rule set writes it: its links in order (B273)."""

    id: int
    links: tuple[Link, ...]

    @property
    def phase(self) -> int:
        for action in self.links[0].actions:
            name, _, value = action.partition(":")
            if name == "phase" and is_digits(value.strip()):
                return int(value.strip())
        return 2

    @property
    def paranoia(self) -> int:
        for action in self.links[0].actions:
            found = re.fullmatch(r"tag:'paranoia-level/([1-4])'", action)
            if found:
                return int(found.group(1))
        return 1


def _quoted(text: str, start: int) -> tuple[str, int]:
    """The double-quoted string at `start`, without its quotes, and the index after it."""

    if start >= len(text) or text[start] != '"':
        raise RuleSetError("a directive's argument is not quoted")
    index = start + 1
    while index < len(text):
        if text[index] == "\\" and index + 1 < len(text):
            index += 2
            continue
        if text[index] == '"':
            return text[start + 1 : index], index + 1
        index += 1
    raise RuleSetError("a directive's argument does not end")


def _actions(text: str) -> tuple[str, ...]:
    """Actions split on the commas outside single quotes, each stripped."""

    parts: list[str] = []
    current: list[str] = []
    quoted = False
    index = 0
    while index < len(text):
        character = text[index]
        if character == "\\" and index + 1 < len(text):
            current.append(text[index : index + 2])
            index += 2
            continue
        if character == "'":
            quoted = not quoted
        if character == "," and not quoted:
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(character)
        index += 1
    parts.append("".join(current).strip())
    return tuple(part for part in parts if part)


def _link(line: str) -> Link:
    """One joined `SecRule` line as its three arguments."""

    rest = line.strip()[len("SecRule") :].lstrip()
    if rest.startswith('"'):
        variables, after = _quoted(rest, 0)
    else:
        end = rest.find(" ")
        if end < 0:
            raise RuleSetError("a rule has no operator")
        variables, after = rest[:end], end
    rest = rest[after:].lstrip()
    operator, after = _quoted(rest, 0)
    rest = rest[after:].lstrip()
    actions, _ = _quoted(rest, 0) if rest else ("", 0)
    return Link(variables=variables, operator=operator, actions=_actions(actions))


def definitions(rule_set: RuleSet) -> dict[int, Definition]:
    """Every rule with an ID in the rule set's request `.conf` files, with its chain.

    What a WAF exception's counter copies (B273). Lines ending in a backslash
    continue the directive; a rule whose actions say `chain` continues with
    the next `SecRule`.
    """

    found: dict[int, Definition] = {}
    for name, content in sorted(rule_set.files.items()):
        if not name.startswith("rules/REQUEST-") or not name.endswith(".conf"):
            continue
        text = content.decode("utf-8", "replace").replace("\\\n", " ")
        links: list[Link] = []
        for line in text.splitlines():
            if not line.lstrip().startswith("SecRule "):
                continue
            link = _link(line)
            links.append(link)
            if "chain" in link.actions:
                continue
            first = next((a for a in links[0].actions if a.startswith("id:")), "").removeprefix(
                "id:"
            )
            if is_digits(first):
                found.setdefault(int(first), Definition(id=int(first), links=tuple(links)))
            links = []
    for judge, (collector, operator) in COLLECTED.items():
        if judge in found and collector in found:
            links = list(_one_rule(found[collector], found[judge], operator))
            found[collector] = Definition(id=collector, links=tuple(links))
            found[judge] = Definition(id=judge, links=tuple(links))
    return found


def _one_rule(collector: Definition, judge: Definition, operator: str) -> tuple[Link, Link]:
    """A collecting rule and its judge as the chain they replaced: each match, then its two sides."""

    first = collector.links[0]
    kept = [a for a in first.actions if a.startswith(("phase:", "t:", "capture", "multiMatch"))]
    level = f"tag:'paranoia-level/{judge.paranoia}'"
    return (
        Link(first.variables, first.operator, (*kept, level, "chain")),
        Link("TX:1", operator, ("t:none",)),
    )


_TARGET = re.compile(
    r"(?P<denied>!)?(?P<counted>&)?(?P<collection>[A-Za-z_]+)"
    r"(?::(?P<key>/(?:\\.|[^/\\])*/|[^|]*))?"
)

Reads = Mapping[str, frozenset[str] | None]
"""A rule's reads: per collection, None for every key or else the keys as the rule set writes them."""


def first_link_reads(definition: Definition) -> Reads:
    """What the rule's first link reads: `{"ARGS": None, "REQUEST_HEADERS": {"User-Agent"}}`.

    An exception removes a target from what the rule reads, so one on a field
    works only where the rule's first link reads the field's collection - and,
    for a keyed field, that key (B605, B608). A collection read whole, through
    a regular expression or through a key the text cannot settle (a macro, a
    quote) is read in every key, so the check refuses only where it knows. A
    counted target (`&ARGS`) reads nothing, and one the link excludes
    (`!ARGS:z`) adds nothing; the same collection named twice gives the keys of
    both, or every key if either is whole.
    """

    reads: dict[str, frozenset[str] | None] = {}
    for found in _TARGET.finditer(definition.links[0].variables):
        if found["denied"] or found["counted"]:
            continue
        collection, key = found["collection"], found["key"]
        if (
            key is None
            or (key.startswith("/") and key.endswith("/"))
            or "%{" in key
            or "'" in key[:1]
        ):
            reads[collection] = None
        elif collection not in reads:
            reads[collection] = frozenset({key})
        elif (known := reads[collection]) is not None:
            reads[collection] = known | {key}
    return reads


_reads: dict[tuple[Path, str], dict[int, Reads]] = {}


def installed_reads(root: Path = ROOT) -> dict[int, Reads] | None:
    """For each rule of the installed rule set, what its first link reads (B605, B608).

    Read once per version, as `installed_catalog` is. None where the rule set
    cannot be read: a check that depends on it is then not made.
    """

    try:
        version = _read(root / "VERSION").decode("ascii", "replace").strip()
        known = _reads.get((root, version))
        if known is not None:
            return known
        rule_set = installed(root)
        if rule_set is None:
            return None
        reads = {
            rule: first_link_reads(definition) for rule, definition in definitions(rule_set).items()
        }
    except RuleSetError:
        return None
    _reads[(root, version)] = reads
    return reads


_catalogs: dict[tuple[Path, str], dict[int, Rule]] = {}


def installed_catalog(root: Path = ROOT) -> dict[int, Rule]:
    """The installation's own rules and the installed rule set's, read once per version.

    For the interface, which asks on every page: the version file is read each
    time, the rules only when it changes - a package upgrade is a new version.
    A rule set that cannot be read gives the installation's own rules alone,
    and the page shows a rule set's ID without its meaning rather than no page.
    """

    try:
        version = _read(root / "VERSION").decode("ascii", "replace").strip()
    except RuleSetError:
        return engine_catalog()
    known = _catalogs.get((root, version))
    if known is not None:
        return known
    try:
        rule_set = installed(root)
    except RuleSetError:
        return engine_catalog()
    rules = engine_catalog() | (catalog(rule_set) if rule_set is not None else {})
    _catalogs[(root, version)] = rules
    return rules


ENGINE_PACKAGE = "haprion-coraza-spoa"
DPKG_QUERY = "/usr/bin/dpkg-query"


def manager_versions(root: Path = ROOT, dpkg_query: str = DPKG_QUERY) -> dict[str, str | None]:
    """The engine and the rule set on the manager, for the interface (B231).

    The engine is the package's version, as each node reports its own in its
    status, so the two read alike; the rule set is the version the package
    installed. None for what is not installed: publishing an object with WAF
    needs both here, as it needs the engine on every node.
    """

    engine = None
    try:
        answer = subprocess.run(  # noqa: S603 - fixed program and arguments
            [dpkg_query, "-W", "-f=${Status}\t${Version}", ENGINE_PACKAGE],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        status, _, version = answer.stdout.partition("\t")
        if answer.returncode == 0 and status.strip() == "install ok installed":
            engine = version.strip()[:64] or None
    except (OSError, subprocess.SubprocessError):
        engine = None
    rules = None
    try:
        found = _read(root / "VERSION").decode("ascii", "replace").strip()
        rules = found if VERSION.fullmatch(found) else None
    except RuleSetError:
        rules = None
    return {"engine": engine, "crs": rules}
