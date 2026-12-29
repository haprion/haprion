"""The WAF engine in the interface (Fas 21 del B, B231, B234).

Where the engine is installed, what each kind of attack means in words, what
it found per object and rule, and the exceptions objects carry. The page is a
place to work: a finding is read as what matched and where, and let through
with an exception that becomes a draft of the object.
"""

from __future__ import annotations

import functools
import json
import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlencode

from haprion import crs, waf_scope
from haprion.digits import is_digits
from haprion.generate import waf_counter_ids
from haprion.proxy_model import (
    MAX_WAF_EXCEPTION_PATHS,
    WAF_APPLICATIONS,
    WAF_PATH,
    WAF_PATH_ANY,
    ModelError,
    WafException,
    dump_document,
    load_proxy,
    read_document,
    waf_field,
    waf_field_key,
    waf_path_covers,
    waf_rule_refusal,
    waf_scope_key,
)

from haprion_ui import objects, sorting
from haprion_ui.db import WAF_KEPT_CLIENTS, CounterScope, VpatchRule, WafCounted, WafCountedPart
from haprion_ui.preview import (
    canonical_patch_exception,
    canonical_waf,
    canonical_waf_exception,
)

#
# The rule set's files by number, as a person would name what each detects
# (B234, round 4). Ours, not the rule set's: its own names (`APPLICATION-ATTACK-
# LFI`) say nothing to somebody deciding whether a finding is a false alarm.
#
KINDS: Mapping[int, tuple[str, str]] = {
    crs.ENGINE_RULE_FILE: (
        "Unreadable",
        "The engine could not read the request to its end - a broken body, a malformed "
        "upload or more arguments than it inspects - so the rest went uninspected. "
        "Usually a client to correct; it cannot be allowed, only the object put in log.",
    ),
    911: (
        "Method",
        "The request used an HTTP method the site is not expected to accept.",
    ),
    913: (
        "Scanner",
        "The request came from a tool that searches sites for weaknesses.",
    ),
    920: (
        "Protocol",
        "The request breaks the rules of HTTP itself - a missing or odd header, "
        "an address where a name belongs. Often a client or a monitor, not an attack.",
    ),
    921: (
        "Protocol attack",
        "The request is shaped to make HTTP mean two things at once, such as "
        "smuggling a second request inside the first.",
    ),
    922: (
        "Multipart",
        "An uploaded form is put together in a way meant to confuse whoever reads it.",
    ),
    930: (
        "Path traversal",
        "The request tries to reach files outside the site, with ../ or a known system file.",
    ),
    931: (
        "Remote file inclusion",
        "The request hands the site an address of a file elsewhere, hoping it will load it.",
    ),
    932: (
        "Command injection",
        "The request carries operating system commands, hoping the site will run them.",
    ),
    933: (
        "PHP injection",
        "The request carries PHP code or names, hoping a PHP site will run them.",
    ),
    934: (
        "Generic attack",
        "The request carries code for other platforms - Node.js, Python, template "
        "engines - or points the site at its own internal addresses.",
    ),
    941: (
        "XSS",
        "The request carries script meant to run in another visitor's browser.",
    ),
    942: (
        "SQL injection",
        "The request carries database commands, hoping the site will pass them on.",
    ),
    943: (
        "Session fixation",
        "The request tries to give a visitor a session identifier chosen by somebody else.",
    ),
    944: (
        "Java attack",
        "The request carries Java code or class names, hoping a Java site will run them.",
    ),
}


def kind(file: int) -> tuple[str, str]:
    """A rule file's kind and its explanation; the number itself when it is none of ours."""

    return KINDS.get(file, (f"Rule set {file}", ""))


@dataclass(frozen=True, slots=True)
class Engine:
    """Where the engine is installed, from the manager's listing and the nodes' status."""

    engine: str | None
    rules: str | None
    missing: Mapping[str, tuple[str, ...]]
    """Per cluster, the nodes whose status says no engine."""
    read: bool = True
    """Whether the manager's reading of the engine is there at all (B231)."""

    def unavailable(self, cluster: str) -> str:
        """Why an object on this cluster cannot be given the engine; empty when it can."""

        places = list(self.missing.get(cluster, ()))
        if self.read and (self.engine is None or self.rules is None):
            places.append("the manager")
        unread = (
            ""
            if self.read
            else "The installed WAF engine has not been read yet; try again in a minute."
        )
        if not places:
            return unread
        return " ".join(
            part
            for part in (f"The WAF engine is not installed on {_joined(places)}.", unread)
            if part
        )

    def summary(self) -> str:
        """The Features row: the versions, or where the engine is missing."""

        places = sorted({node for nodes in self.missing.values() for node in nodes})
        if self.read and (self.engine is None or self.rules is None):
            places.append("the manager")
        if places:
            return f"Not installed on {_joined(places)}"
        if not self.read:
            return "Not read yet"
        return f"Engine {self.engine} · CRS {self.rules}"


def _without(status_rows: Iterable[Any], field: str) -> dict[str, tuple[str, ...]]:
    """Per cluster, the nodes whose status does not say this engine is installed."""

    missing: dict[str, tuple[str, ...]] = {}
    for row in status_rows:
        result = row.result if isinstance(row.result, Mapping) else {}
        absent = []
        for entry in result.get("nodes") or ():
            if not isinstance(entry, Mapping):
                continue
            status = entry.get("status")
            found = status.get(field) if isinstance(status, Mapping) else None
            #
            # A node from before the field, or one that did not answer, is a
            # node the engine cannot be counted on: the schema says so (B231).
            #
            if not isinstance(found, Mapping) or not isinstance(found.get("version"), str):
                absent.append(str(entry.get("name", "")))
        missing[row.cluster] = tuple(sorted(absent))
    return missing


def _joined(places: Sequence[str]) -> str:
    return places[0] if len(places) == 1 else f"{', '.join(places[:-1])} and {places[-1]}"


def patching_missing(status_rows: Iterable[Any]) -> str:
    """The Features row of virtual patching: the nodes without its engine; empty when none is (B628).

    The manager has it whenever it has the command line: the package depends on it.
    """

    places = sorted(
        {node for nodes in _without(status_rows, "vpatch_engine").values() for node in nodes}
    )
    return f"Not installed on {_joined(places)}" if places else ""


def patching_unavailable(cluster: str, status_rows: Iterable[Any]) -> str:
    """Why an object on this cluster cannot start virtual patching; empty when it can."""

    places = _without(status_rows, "vpatch_engine").get(cluster, ())
    return f"The virtual patching engine is not installed on {_joined(places)}." if places else ""


def engine(object_rows: Iterable[Any], status_rows: Iterable[Any]) -> Engine:
    versions: Mapping[str, Any] = {}
    read = False
    for row in object_rows:
        result = row.result if isinstance(row.result, Mapping) else {}
        found = result.get("waf")
        if isinstance(found, Mapping):
            versions = found
            read = True
            break
    missing = _without(status_rows, "waf_engine")
    engine_version = versions.get("engine")
    rules_version = versions.get("crs")
    return Engine(
        engine=engine_version if isinstance(engine_version, str) else None,
        rules=rules_version if isinstance(rules_version, str) else None,
        missing=missing,
        read=read,
    )


def inspects(name: str, text: str | None) -> bool:
    """Whether this document has the engine inspect its traffic."""

    return "crs" in _protections(name, text)


def _protections(name: str, text: str | None) -> frozenset[str]:
    """Which of the two protections look at this document's traffic: `crs`, `patching`."""

    if text is None:
        return frozenset()
    try:
        proxy = load_proxy(name, text.encode())
    except (ModelError, UnicodeError):
        return frozenset()
    found = (("crs", proxy.inspected), ("patching", proxy.patched))
    return frozenset(name for name, waf in found if waf is not None)


def _protections_as_written(text: str | None) -> frozenset[str]:
    """The same, read under the name the document carries itself."""

    if text is None:
        return frozenset()
    try:
        written = read_document("object", text.encode()).get("name")
    except (ModelError, UnicodeError):
        return frozenset()
    return _protections(written, text) if isinstance(written, str) else frozenset()


@dataclass(frozen=True, slots=True)
class Offered:
    """What an object on one cluster may start: each protection's reason not to, or empty."""

    crs: str
    patching: str


def offered(
    cluster: str,
    object_rows: Iterable[Any],
    status_rows: Iterable[Any],
    *,
    engine_on: bool,
    patching_on: bool,
) -> Offered:
    """Read once for the form, its save and the API, so the three say the same (B231, B628)."""

    status_rows = list(status_rows)
    return Offered(
        crs=engine(object_rows, status_rows).unavailable(cluster)
        if engine_on
        else "The WAF engine is switched off on this installation, so an object cannot start "
        "using it.",
        patching=patching_unavailable(cluster, status_rows)
        if patching_on
        else "Virtual patching is switched off on this installation, so an object cannot start "
        "using it.",
    )


def start_refusal(name: str, document: str, stands: Iterable[str | None], where: Offered) -> str:
    """Why this document may not start using a protection; empty when it may (B231, B628).

    One rule for the page's save and the API: an object that does not use the
    engine, or virtual patching, cannot be given it while its switch is off or
    it is missing from the manager or a node of the cluster. One that already
    uses it keeps, changes or turns off its settings. `stands` are the
    documents the object has - its draft, its saved change, its published one:
    if any of them uses it, the object is not starting. Each is read under its
    own name, as a rename makes the old one differ from `name`.
    """

    starts = _protections(name, document)
    if starts:
        starts = starts.difference(*(_protections_as_written(text) for text in stands))
    return " ".join(
        why
        for protection, why in (("crs", where.crs), ("patching", where.patching))
        if protection in starts and why
    )


def objects_using(object_rows: Iterable[Any], drafts: Iterable[Any] = ()) -> list[str]:
    """`cluster/object` for every object the engine inspects, or will when its changes are published.

    An object in `off` is not one: its settings are kept, and nothing the
    engine would filter is hidden by turning the switch off. A draft or a saved
    change counts (B231): published after the switch went off, it would start a
    WAF the interface no longer shows.
    """

    using = set()
    for row in object_rows:
        for view in objects.cluster_object_views(row):
            if view.readable and inspects(view.name, view.document):
                using.add(f"{row.cluster}/{view.name}")
    for draft in drafts:
        if inspects(draft.object_id, draft.yaml):
            using.add(f"{draft.cluster}/{draft.object_id}")
    return sorted(using)


#
# - Findings -----------------------------------------------------------------
#


@dataclass(frozen=True, slots=True)
class ObjectException(WafException):
    """A virtual patch keeps its name across rule renumbering (B628)."""

    patch: str = ""

    def covers(self, rule: int, field: str, paths: Iterable[str], patch: str = "") -> bool:
        """Whether this lets the rule through wherever it was found (the engine's rule, `waf_scope`)."""

        return self.patch == patch and waf_scope.covers(self, rule, field, paths)

    def covers_exception(self, other: ObjectException) -> bool:
        return self.patch == other.patch and waf_scope.covers_exception(self, other)


# Kept by the text: every finding of an object asks for the same document's.
@functools.lru_cache(maxsize=64)
def object_exceptions(document: str) -> tuple[ObjectException, ...] | None:
    """The exceptions in a stored or drafted object; None when it has no WAF settings."""

    try:
        data = read_document("object", document.encode())
    except (ModelError, UnicodeError):
        return None
    block = canonical_waf(data.get("waf"))
    if not isinstance(block, Mapping):
        return None
    return _exceptions_from(block)


def _exceptions_from(block: Mapping[str, Any]) -> tuple[ObjectException, ...]:
    """The exceptions in an object's `waf` block, as one reader reads them everywhere."""

    found = []
    for key, identity, expected in (
        ("exceptions", "rule", int),
        ("patch_exceptions", "patch", str),
    ):
        for item in block.get(key, []) or []:
            if not isinstance(item, Mapping) or not isinstance(item.get(identity), expected):
                continue
            paths = item.get("paths", [])
            found.append(
                ObjectException(
                    rule=item.get("rule", 0),
                    patch=item.get("patch", ""),
                    field=str(item.get("field", "") or ""),
                    paths=tuple(str(p) for p in paths) if isinstance(paths, list) else (),
                    by=str(item.get("by", "") or ""),
                    at=str(item.get("at", "") or ""),
                    reason=str(item.get("reason", "") or ""),
                    counter=item.get("counter") if isinstance(item.get("counter"), int) else None,
                )
            )
    return tuple(found)


def object_observe(document: str) -> int | None:
    """The level the object observes above its strictness (B557), None for none."""

    try:
        data = read_document("object", document.encode())
    except (ModelError, UnicodeError):
        return None
    block = canonical_waf(data.get("waf"))
    level = block.get("observe") if isinstance(block, Mapping) else None
    return level if isinstance(level, int) and not isinstance(level, bool) else None


def object_paranoia(document: str) -> int:
    """The strictness the object blocks at; 1 where it says none."""

    try:
        data = read_document("object", document.encode())
    except (ModelError, UnicodeError):
        return 1
    block = canonical_waf(data.get("waf"))
    level = block.get("paranoia") if isinstance(block, Mapping) else None
    return level if isinstance(level, int) and not isinstance(level, bool) else 1


def object_application(document: str) -> str | None:
    """The application whose rule set exceptions the object runs (B569), None for none."""

    try:
        data = read_document("object", document.encode())
    except (ModelError, UnicodeError):
        return None
    block = canonical_waf(data.get("waf"))
    name = block.get("application") if isinstance(block, Mapping) else None
    return name if isinstance(name, str) and name in WAF_APPLICATIONS else None


def object_modes(document: str) -> tuple[str, str]:
    """CRS's and virtual patching's: `log`, `block` or `off`; `off` without WAF settings."""

    try:
        data = read_document("object", document.encode())
    except (ModelError, UnicodeError):
        return "off", "off"
    block = canonical_waf(data.get("waf"))
    if not isinstance(block, Mapping):
        return "off", "off"
    return str(block["mode"]), str(block.get("virtual_patching") or "off")


def object_spares(document: str) -> bool:
    """Whether the object's WAF blocks and only logs what somebody sends (`log_only_from`)."""

    if "log_only_from" not in document:
        return False
    try:
        block = canonical_waf(read_document("object", document.encode()).get("waf"))
    except (ModelError, UnicodeError):
        return False
    return (
        isinstance(block, Mapping)
        and bool(block.get("log_only_from"))
        and ("block" in (block["mode"], block.get("virtual_patching")))
    )


def describe(
    rule_id: int, rule: Any, patch: str, patches: Mapping[str, VpatchRule] | None
) -> tuple[str, str, str, str, tuple[str, ...]]:
    """Use the stable patch name even after a catalog update (B628)."""

    if patch:
        entry = (patches or {}).get(patch)
        message = entry.label.replace(" - ", ": ", 1) if entry else patch
        cves = entry.cves if entry else re.findall(r"CVE-\d{4}-\d{4,}", patch)
        return (
            "Known exploit",
            "The request matches a known vulnerability in one named product.",
            message,
            "critical",
            tuple(cves),
        )
    message = rule.message if rule and rule.message else f"Rule {rule_id}"
    return *kind(rule_id // 1000), message, rule.severity if rule else "", ()


@dataclass(frozen=True, slots=True)
class Finding:
    rule: int
    kind: str
    explanation: str
    message: str
    severity: str
    field: str
    shown_field: str
    matched: str
    paths: tuple[str, ...]
    more_paths: int
    requests: int
    clients: int
    last_seen: Any
    in_draft: bool
    allow_href: str
    patch: str = ""
    cves: tuple[str, ...] = ()
    ineffective: bool = False
    """Covered by a published exception, and still matched after it reached the nodes."""
    observed: bool = False
    """Above the object's blocking level when it matched: found, not counted (B557)."""
    level: int = 0
    """The paranoia level the rule set gives the rule; 0 where it says none."""


@dataclass(frozen=True, slots=True)
class ObjectFindings:
    cluster: str
    name: str
    mode: str
    judged: int
    clients: int
    findings: tuple[Finding, ...]
    edit_href: str
    observe: int | None = None
    """The level the object observes above its strictness (B557); None for none."""
    observed: int = 0
    """Requests let through that only the observed level found something in, and their clients."""
    observed_clients: int = 0
    virtual_patching: str = "off"
    application: str | None = None
    """The application whose rule set exceptions the object runs (B569); None for none."""
    excepted: int = 0
    """Findings counted in `judged` that a published exception covers now, so they are not listed."""
    spares: bool = False
    """Whether it blocks and only logs what somebody sends, so `judged` holds requests of both."""

    @property
    def verdict(self) -> str:
        """What became of the requests in `judged`."""

        if "block" not in (self.mode, self.virtual_patching):
            return "Would have blocked"
        return "Blocked or only logged" if self.spares else "Blocked"

    @property
    def application_name(self) -> str:
        """The application as a person reads it; empty for none."""
        return WAF_APPLICATIONS.get(self.application or "", "")


#
# What the WAF page's Findings and Requests show (B557): every finding, the virtual
# patches' (offered only while that feature is on), the rule set's that count
# towards a refusal, or the ones an observed level found. No finding is under two
# of the last three: *Blocking* held the patches' too, so on an object where only
# they had matched it and *Virtual patches* showed the same (26-12-22).
#
SHOW = ("all", "patches", "blocking", "observed")

# What each *Show* reads of the traffic record (`traffic_logs.waf_condition`).
SHOW_REQUESTS = {
    "all": "hits",
    "blocking": "crs",
    "observed": "observed",
    "patches": "patches",
}


def shown_findings(cards: Sequence[ObjectFindings], show: str) -> list[ObjectFindings]:
    """The cards with the findings `show` asks for; a card left with none is left out."""

    if show not in ("blocking", "observed", "patches"):
        return list(cards)
    kept = []
    for card in cards:
        findings = tuple(
            f
            for f in card.findings
            if show == ("patches" if f.patch else "observed" if f.observed else "blocking")
        )
        if findings:
            kept.append(replace(card, findings=findings))
    return kept


def shown_field(field: str) -> str:
    """The part of the request as a person names it: `q` for `ARGS:q`, a header by its name."""

    return waf_scope.shown_field(field)


def field_words(field: str) -> tuple[str, str]:
    """The kind of part a field is and its name, as *Allow…* says them (the engine's words)."""

    return waf_scope.field_words(field)


#
# A path segment that names one thing among many (26-12-08): a UUID, a hex
# digest or a number. Immich's thumbnails are /api/assets/<uuid>/thumbnail, and
# an exception on the paths seen covered those pictures and no other.
#
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_HEX = re.compile(r"(?=[0-9a-fA-F]*[0-9])[0-9a-fA-F]{8,}")
_NUMBER = re.compile(r"[0-9]+")


def _plainly_an_id(segment: str) -> bool:
    """An ID wherever it stands: a UUID, or hex long enough to be a digest."""

    return _UUID.fullmatch(segment) is not None or (
        len(segment) >= 16 and _HEX.fullmatch(segment) is not None
    )


def _an_id(segment: str) -> bool:
    return (
        _plainly_an_id(segment)
        or _HEX.fullmatch(segment) is not None
        or _NUMBER.fullmatch(segment) is not None
    )


def path_patterns(paths: Iterable[str]) -> tuple[str, ...]:
    """The paths *Allow…* offers: each ID segment as `*`, when that is what was seen.

    A segment becomes `*` when it is plainly an ID, or an ID that varies among
    the paths seen with the rest the same. Anything else stays as it was seen,
    so a path without IDs is offered exactly. Sorted, each once.
    """

    seen = sorted(set(paths))
    split = [path.split("/") for path in seen]
    shown: set[str] = set()
    for segments in split:
        pattern = list(segments)
        for index, segment in enumerate(segments):
            if not segment or not _an_id(segment):
                continue
            if _plainly_an_id(segment) or any(
                len(other) == len(segments)
                and other[index] != segment
                and _an_id(other[index])
                and all(
                    o == s
                    for i, (o, s) in enumerate(zip(other, segments, strict=True))
                    if i != index
                )
                for other in split
            ):
                pattern[index] = WAF_PATH_ANY
        shown.add("/".join(pattern))
    return tuple(sorted(shown))


def _allow_href(cluster: str, name: str, row: Any) -> str:
    """Where the finding's exception is made; empty for a rule no exception takes."""

    if row.rule_id // 1000 == crs.ENGINE_RULE_FILE:
        return ""
    query = [
        ("cluster", cluster),
        ("object", name),
        ("patch", row.patch) if row.patch else ("rule", str(row.rule_id)),
    ]
    if row.field and not row.patch:
        query.append(("field", row.field))
    query += [("path", path) for path in row.paths]
    return "/waf/allow?" + urlencode(query)


#
# How long after the deploy that carried an exception a match still counts as
# the time before it. The match's time is the node's clock and the deploy's the
# manager's; an exception that does not work keeps matching, so a minute costs
# nothing in what is found.
#
IN_FORCE_MARGIN = timedelta(minutes=1)


def exception_moment(exception: ObjectException) -> datetime | None:
    """When the exception was made, from its `at`; None where it carries none."""

    try:
        moment = datetime.fromisoformat(exception.at)
    except ValueError:
        return None
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)


def patch_changed(exception: ObjectException, patches: Mapping[str, VpatchRule]) -> datetime | None:
    """When the patch this lets through was changed after it was let through; None where it was not.

    None too where the exception has no date, as a document written by hand may
    have: nothing says which came first.
    """

    rule = patches.get(exception.patch) if exception.patch else None
    made = exception_moment(exception)
    if rule is None or rule.changed_at is None or made is None or rule.changed_at <= made:
        return None
    return rule.changed_at


def changed_patches(
    stored: Mapping[tuple[str, str], str], patches: Mapping[str, VpatchRule]
) -> dict[tuple[str, str, str], datetime]:
    """Every patch changed since a published object let it through, by cluster, object and patch.

    Only where the object is asked about patches at all: one with virtual
    patching off keeps its exceptions, and they decide nothing.
    """

    found: dict[tuple[str, str, str], datetime] = {}
    for (cluster, name), document in stored.items():
        if "patch_exceptions" not in document or object_modes(document)[1] == "off":
            continue
        for exception in object_exceptions(document) or ():
            changed = patch_changed(exception, patches)
            if changed is not None:
                found[(cluster, name, exception.patch)] = changed
    return found


def _covering(row: Any, published: Iterable[ObjectException]) -> list[ObjectException]:
    """The published exceptions that let this finding through wherever it was found.

    Only where every path it was found on is known: the reading names the first
    few, and an exception on those may not be one on the rest.
    """

    complete = row.path_count <= len(row.paths)
    return [
        e
        for e in published
        if e.covers(row.rule_id, row.field, row.paths, row.patch) and (complete or not e.paths)
    ]


def exception_moments(
    rows: Iterable[Any], stored: Mapping[tuple[str, str], str]
) -> dict[str, set[datetime]]:
    """Per cluster, when each published exception covering a finding was made.

    What the page asks the jobs about: whether a deploy carried each exception,
    and when the latest finished deploy reached the nodes.
    """

    moments: dict[str, set[datetime]] = {}
    for row in rows:
        published = object_exceptions(stored.get((row.cluster, row.object), "")) or ()
        for exception in _covering(row, published):
            moment = exception_moment(exception)
            if moment is not None:
                moments.setdefault(row.cluster, set()).add(moment)
    return moments


def _ineffective(
    row: Any,
    covering: Iterable[ObjectException],
    reached: Mapping[tuple[str, datetime], datetime],
) -> list[ObjectException]:
    """The covering exceptions the rule still matched after the latest known deploy.

    Found when an exception on `/` let nothing through: the page hid every
    match it covered, so the one that did not work was the one nobody could see.
    """

    late = []
    for exception in covering:
        moment = exception_moment(exception)
        arrived = reached.get((row.cluster, moment)) if moment is not None else None
        if arrived is not None and row.last_seen > arrived + IN_FORCE_MARGIN:
            late.append(exception)
    return late


def ineffective_exceptions(
    rows: Iterable[Any],
    stored: Mapping[tuple[str, str], str],
    reached: Mapping[tuple[str, datetime], datetime],
) -> set[tuple[str, str, ObjectException]]:
    """Each object's published exceptions a finding shows are not taking effect."""

    found = set()
    for row in rows:
        published = object_exceptions(stored.get((row.cluster, row.object), "")) or ()
        for exception in _ineffective(row, _covering(row, published), reached):
            found.add((row.cluster, row.object, exception))
    return found


def build_findings(
    rows: Iterable[Any],
    verdicts: Mapping[tuple[str, str], tuple[int, int]],
    stored: Mapping[tuple[str, str], str],
    drafted: Mapping[tuple[str, str], str],
    rules: Mapping[int, Any],
    reached: Mapping[tuple[str, datetime], datetime] | None = None,
    observed: Mapping[tuple[str, str], tuple[int, int]] | None = None,
    patches: Mapping[str, VpatchRule] | None = None,
) -> list[ObjectFindings]:
    """The Findings view: per object, its rules, without what a published exception covers.

    A finding the published object already lets through is left out - what
    remains is what still needs a decision - unless it matched after that
    exception reached the nodes (`reached`: per cluster and moment the
    exception was made, the latest finished deploy once one carried it): then the
    exception is not working, and the finding stays, saying so. One the draft
    lets through but the nodes do not yet stays, saying so, until the draft is
    published. An object whose engine is off, or that has no WAF any more, is
    left out: an exception would change nothing there. Its counts are kept,
    and come back with the engine.
    """

    grouped: dict[tuple[str, str], list[Finding]] = {}
    excepted: Counter[tuple[str, str]] = Counter()
    for row in rows:
        key = (row.cluster, row.object)
        published = object_exceptions(stored.get(key, "")) or ()
        covering = _covering(row, published)
        ineffective = bool(_ineffective(row, covering, reached or {}))
        if covering and not ineffective:
            if not getattr(row, "observed", False):
                excepted[key] += 1
            continue
        draft = drafted.get(key)
        pending = object_exceptions(draft) or () if draft is not None else ()
        rule = rules.get(row.rule_id)
        name, explanation, message, severity, cves = describe(row.rule_id, rule, row.patch, patches)
        grouped.setdefault(key, []).append(
            Finding(
                rule=row.rule_id,
                kind=name,
                explanation=explanation,
                message=message,
                severity=severity,
                patch=row.patch,
                cves=cves,
                field=row.field,
                shown_field=shown_field(row.field) if row.field else "",
                matched=row.matched,
                paths=tuple(row.paths),
                more_paths=max(0, row.path_count - len(row.paths)),
                requests=row.requests,
                clients=row.clients,
                last_seen=row.last_seen,
                in_draft=any(
                    e.covers(row.rule_id, row.field, row.paths, row.patch) for e in pending
                ),
                allow_href=_allow_href(row.cluster, row.object, row),
                ineffective=ineffective,
                observed=not row.patch and bool(getattr(row, "observed", False)),
                level=int(getattr(rule, "paranoia", 0) or 0),
            )
        )
    cards = []
    for (cluster, name), findings in sorted(grouped.items()):
        document = drafted.get((cluster, name)) or stored.get((cluster, name), "")
        mode, patching = object_modes(document)
        #
        # The installation's own rules, a body that cannot be read, are in both
        # engines, so such a match is shown while either is on (review
        # 2026-12-22, V06).
        #
        running = {True: patching != "off", False: mode != "off"}
        findings = [
            f
            for f in findings
            if running[bool(f.patch)]
            or (f.rule // 1000 == crs.ENGINE_RULE_FILE and any(running.values()))
        ]
        if not findings:
            continue
        judged, clients = verdicts.get((cluster, name), (0, 0))
        seen, seen_clients = (observed or {}).get((cluster, name), (0, 0))
        cards.append(
            ObjectFindings(
                cluster=cluster,
                name=name,
                mode=mode,
                virtual_patching=patching,
                judged=judged,
                clients=clients,
                findings=tuple(findings),
                edit_href=f"/proxies/{cluster}/{name}/edit",
                observe=object_observe(document) if mode != "off" else None,
                observed=seen,
                observed_clients=seen_clients,
                application=object_application(document) if mode != "off" else None,
                excepted=excepted[(cluster, name)],
                spares=object_spares(document),
            )
        )
    return cards


#
# - Exceptions ---------------------------------------------------------------
#


@dataclass(frozen=True, slots=True)
class ExceptionRow:
    cluster: str
    name: str
    exception: ObjectException
    kind: str
    explanation: str
    message: str
    severity: str
    in_draft: bool
    """Made in the draft and not yet published."""
    index: int = -1
    """Its place in the form's own list, which the editor's Remove names; -1 elsewhere."""
    cves: tuple[str, ...] = ()
    ineffective: bool = False
    """Its rule still matched what it covers after it reached the nodes."""
    counted: bool = False
    """Whether the engine counts what it lets through (B273): published, a rule the
    installed rule set defines, and within the counters an object has per rule."""
    requests: int = 0
    clients: int = 0
    last_seen: datetime | None = None
    counted_from: datetime | None = None
    """Where the counts begin, for one older than they are (0147); None where they are whole."""
    covered_by: str = ""
    """Where another exception on the object lets through all this one does; empty for none."""
    unread: str = ""
    """Why this one lets nothing through: its rule does not read the part of the request it names (B605); empty otherwise."""
    observed: int = 0
    """The rule's level where the proxy only observes it (above what it blocks at, up to what it observes); 0 otherwise."""
    not_run: int = 0
    """The rule's level where the proxy does not run it at all (above both levels); 0 otherwise."""
    runs_to: int = 0
    """The highest level the proxy runs rules at, where `not_run` is set."""
    edit_href: str = ""
    """Where *Edit* goes; empty where it has nothing to narrow it to."""
    editable: bool = True
    """Whether *Edit* has anything to narrow it to: its own paths, or what its counter saw."""
    removed: bool = False
    """Still published, but removed in the draft."""
    patch_changed: datetime | None = None
    """When the virtual patch was changed, where that was after it was let through."""

    @property
    def clients_shown(self) -> str:
        """The clients, with a plus where the counting of them stopped."""

        return f"{self.clients}+" if self.clients >= WAF_KEPT_CLIENTS else str(self.clients)

    @property
    def added(self) -> datetime | None:
        """When it was made; the document keeps it in UTC, and the page shows it in the reader's clock."""

        return exception_moment(self.exception)


def _counters(published: Sequence[ObjectException]) -> dict[ObjectException, int]:
    """Each published exception's counter, numbered as the generator numbers them."""

    published = [e for e in published if not e.patch]
    ids = waf_counter_ids(published)
    return {e: counter for e, counter in zip(published, ids, strict=True) if counter is not None}


def counter_scopes(
    stored: Mapping[tuple[str, str], str], rules: Mapping[int, Any] | None = None
) -> list[CounterScope]:
    """What each published exception with a counter covers, for `db.waf_counted`.

    A counter exists where the installed rule set defines the rule and the
    object has a slot left for it on that rule (B273). Without `rules` every
    slot is one: the poller keeps what was counted (0147), and a rule set it
    cannot read for a moment is no reason to let a count go.
    """

    scopes = []
    for key in sorted(stored):
        published = object_exceptions(stored[key]) or ()
        for exception, counter in _counters(published).items():
            if rules is None or exception.rule in rules:
                scopes.append(_counter_scope(key, exception, counter))
    return scopes


def counter_scope_for(
    key: tuple[str, str],
    published: str,
    rules: Mapping[int, Any],
    *,
    rule: int,
    field: str,
    paths: Iterable[str],
    reads: Mapping[int, crs.Reads] | None = None,
) -> CounterScope | None:
    """What the counter of one published exception covers; None where it has no counter.

    A draft's exception has none until it is published, and neither has the
    seventh on one rule or one on a rule the installed rule set lacks. One that
    lets nothing through (`reads`, B605) has a counter in the engine but none
    that is shown: it counts what the rule would have matched, blocked or not.
    """

    if waf_scope.unread_field(rule, field, reads):
        return None
    wanted = scope_of(rule, field, paths)
    for exception, counter in _counters(object_exceptions(published) or ()).items():
        if scope_of(exception.rule, exception.field, exception.paths) == wanted:
            return _counter_scope(key, exception, counter) if rule in rules else None
    return None


def _counter_scope(key: tuple[str, str], exception: ObjectException, counter: int) -> CounterScope:
    return CounterScope(
        cluster=key[0],
        object=key[1],
        counter=counter,
        field=exception.field,
        paths=exception.paths,
        at=exception_moment(exception),
    )


def build_exceptions(
    stored: Mapping[tuple[str, str], str],
    drafted: Mapping[tuple[str, str], str],
    rules: Mapping[int, Any],
    ineffective: Iterable[tuple[str, str, ObjectException]] = (),
    counted: Mapping[CounterScope, WafCounted] | None = None,
    reads: Mapping[int, crs.Reads] | None = None,
    *,
    include_removed: bool = True,
    patches: Mapping[str, VpatchRule] | None = None,
) -> list[ExceptionRow]:
    """The draft's exceptions and those removed from the published document, in place.

    Marked too where its rule still matched after it reached the nodes
    (`ineffective_exceptions`): the row the person removes or changes it from.
    And with what its counter counted within what it covers (`db.waf_counted`,
    B273): the requests the rule would have matched and the exception let
    through, since it was made.
    """

    failing = set(ineffective)
    tallies = counted or {}
    rows = []
    for key in sorted(set(stored) | set(drafted)):
        published = object_exceptions(stored.get(key, "")) or ()
        current = object_exceptions(drafted[key]) or () if key in drafted else published
        counters = _counters(published)
        document = drafted.get(key) or stored.get(key, "")
        blocking, observe = object_paranoia(document), object_observe(document)
        covered = covered_by(key[1], current)
        displayed = [(item, False) for item in current]
        if include_removed:
            # Keep published places stable even when the draft has new exceptions.
            by_scope = {
                scope_of(item.patch or item.rule, item.field, item.paths): item for item in current
            }
            displayed = []
            for item in published:
                present = by_scope.pop(
                    scope_of(item.patch or item.rule, item.field, item.paths), None
                )
                displayed.append((present or item, present is None))
            displayed.extend((item, False) for item in by_scope.values())
        for exception, removed in displayed:
            rule = rules.get(exception.rule)
            name, explanation, message, severity, cves = describe(
                exception.rule, rule, exception.patch, patches
            )
            # One that lets nothing through has no counter worth showing: the engine's counts
            # what the rule would have matched, which a blocked request is (B605).
            unread = _said_unread(exception, reads)
            counter = counters.get(exception) if rule is not None and not unread else None
            level = int(getattr(rule, "paranoia", 0) or 0)
            tally = (
                tallies.get(_counter_scope(key, exception, counter))
                if counter is not None
                else None
            )
            rows.append(
                ExceptionRow(
                    cluster=key[0],
                    name=key[1],
                    exception=exception,
                    kind=name,
                    explanation=explanation,
                    message=message,
                    severity=severity,
                    cves=cves,
                    in_draft=exception not in published,
                    ineffective=(key[0], key[1], exception) in failing,
                    counted=counter is not None,
                    requests=tally.requests if tally is not None else 0,
                    clients=tally.clients if tally is not None else 0,
                    last_seen=tally.last_seen if tally is not None else None,
                    counted_from=tally.counted_from if tally is not None else None,
                    covered_by=covered.get(exception, ""),
                    unread=unread,
                    observed=level if blocking < level <= (observe or 0) else 0,
                    not_run=level if level > max(blocking, observe or 0) else 0,
                    runs_to=max(blocking, observe or 0),
                    edit_href="" if removed or exception.patch else _edit_href(key, exception),
                    removed=removed,
                    patch_changed=patch_changed(exception, patches or {}),
                    editable=not removed
                    and not exception.patch
                    and not unread
                    and (bool(exception.paths) or (tally is not None and tally.recent > 0)),
                )
            )
    return rows


def _said_unread(exception: ObjectException, reads: Mapping[int, crs.Reads] | None) -> str:
    """`waf_scope.unread_field` as a sentence for the page: why it lets nothing through, or empty."""

    why = waf_scope.unread_field(exception.rule, exception.field, reads)
    return why[:1].upper() + why[1:]


def _edit_href(key: tuple[str, str], exception: ObjectException) -> str:
    """The link to *Edit* for one exception, naming it as *Remove* does."""

    query = [
        ("cluster", key[0]),
        ("object", key[1]),
        ("rule", str(exception.rule)),
        ("field", exception.field),
        *(("path", path) for path in exception.paths),
    ]
    return "/waf/exceptions/edit?" + urlencode(query)


def covered_by(name: str, exceptions: Sequence[ObjectException]) -> dict[ObjectException, str]:
    """For each exception another on the object covers, where the first that does lets it through."""

    # Patch exceptions have no rule number. Compare only within each patch (B628).
    groups: dict[str, list[ObjectException]] = {}
    for item in exceptions:
        groups.setdefault(item.patch, []).append(item)
    return {
        listed[place]: waf_scope.where(listed[other].field, listed[other].paths, name)
        for listed in groups.values()
        for place, other in waf_scope.covering_exceptions(listed).items()
    }


def by_object(
    rows: Iterable[ExceptionRow],
) -> list[tuple[tuple[str, str], list[ExceptionRow]]]:
    """The rows per object, in the order they came: the Exceptions tab's cards (26-10-11)."""

    grouped: dict[tuple[str, str], list[ExceptionRow]] = {}
    for row in rows:
        grouped.setdefault((row.cluster, row.name), []).append(row)
    return list(grouped.items())


def _finding_shown(row: ExceptionRow) -> tuple[str, int, int, str]:
    """The Finding column as it reads: a virtual patch's first CVE stands in place of its kind.

    A CVE by its year and number: as text 10000 came before 9999.
    """

    message = row.message.casefold()
    if not row.cves:
        return row.kind.casefold(), 0, 0, message
    word, _, number = row.cves[0].partition("-")
    year, _, serial = number.partition("-")
    if is_digits(year) and is_digits(serial):
        return word.casefold(), int(year), int(serial), message
    return row.cves[0].casefold(), 0, 0, message


def _let_through(row: ExceptionRow) -> tuple[int, int] | None:
    """What Let through says: the marks that need somebody before every count, None for its dash."""

    if row.ineffective:
        return 2, row.requests
    if row.patch_changed:
        return 1, row.requests
    return (0, row.requests) if row.counted else None


#
# The Exceptions tab's cards sort alike (THEME.md, Sortable tables), with a
# cookie apart from the Requests tab's, which is on the same path. A removed
# exception keeps its values until the publish, and so its place.
#
EXCEPTION_TABLE = sorting.Table(
    columns=(
        sorting.Column("finding", lambda row, _: _finding_shown(row)),
        sorting.Column("where", lambda row, _: sorting.text(where(row.exception, row.name))),
        sorting.Column("reason", lambda row, _: sorting.text(row.exception.reason)),
        sorting.Column("through", lambda row, _: _let_through(row), descending_first=True),
        sorting.Column(
            "clients", lambda row, _: row.clients if row.counted else None, descending_first=True
        ),
        sorting.Column("seen", lambda row, _: row.last_seen, descending_first=True),
        sorting.Column("added", lambda row, _: row.added, descending_first=True),
    ),
    cookie="haprion_ui_waf_exceptions_sort",
    path="/waf",
)


def sorted_exceptions(rows: Iterable[ExceptionRow], sort: str) -> list[ExceptionRow]:
    """The rows in the chosen order within each object; the cards stay where they are."""

    return [row for _, card in by_object(rows) for row in EXCEPTION_TABLE.ordered(card, sort)]


def _carried(text: str) -> list[Any]:
    try:
        listed = json.loads(text or "[]")
    except ValueError:
        return []
    return listed if isinstance(listed, list) else []


def form_exceptions(
    cluster: str,
    name: str,
    carried: str,
    published_document: str,
    rules: Mapping[int, Any],
    reads: Mapping[int, crs.Reads] | None = None,
    *,
    carried_patches: str = "",
    patches: Mapping[str, VpatchRule] | None = None,
) -> list[ExceptionRow]:
    """The exceptions the editor is about to publish, as the WAF page shows them.

    `carried` is the form's own field (JSON, as `preview` writes it), so the
    list is what Save and publish would send - not what is stored. An exception
    the published object lacks is marked, so the person sees what is new before
    they publish it (26-10-03). One that lets nothing through is marked as the
    page marks it (`reads`, B605). `carried_patches` is virtual patching's own
    field, listed after CRS's (B628); a row's `index` is its place in its list.
    """

    published = object_exceptions(published_document) or ()
    rows = []
    for key, text in (("exceptions", carried), ("patch_exceptions", carried_patches)):
        for index, item in enumerate(_carried(text)):
            parsed = _exceptions_from({key: [item]})
            if not parsed:
                continue
            exception = parsed[0]
            kind_name, explanation, message, severity, cves = describe(
                exception.rule, rules.get(exception.rule), exception.patch, patches
            )
            rows.append(
                ExceptionRow(
                    cluster=cluster,
                    name=name,
                    exception=exception,
                    kind=kind_name,
                    explanation=explanation,
                    message=message,
                    severity=severity,
                    cves=cves,
                    in_draft=exception not in published,
                    index=index,
                    unread=_said_unread(exception, reads),
                )
            )
    return rows


def without_form_exception(carried: str, index: int) -> str:
    """The form's exceptions without the one at that place; unchanged when there is none."""

    try:
        listed = json.loads(carried or "[]")
    except ValueError:
        return carried
    if not isinstance(listed, list) or not 0 <= index < len(listed):
        return carried
    del listed[index]
    return json.dumps(listed, separators=(",", ":")) if listed else ""


def where(exception: ObjectException, name: str) -> str:
    """Where an exception applies, in words."""

    return waf_scope.where(exception.field, exception.paths, name)


#
# - Changing the object ------------------------------------------------------
#

SCOPES = ("field_paths", "field", "paths", "object")


def exception_for(
    scope: str,
    *,
    rule: int,
    field: str,
    paths: Iterable[str],
    by: str,
    at: str,
    reason: str = "",
    patch: str = "",
) -> dict[str, Any]:
    """The exception a choice in the Allow dialog makes, with why where somebody said."""

    refusal = "" if patch else waf_rule_refusal(rule)
    if refusal:
        raise ValueError(f"Rule {refusal}")
    if scope not in SCOPES or (scope.startswith("field") and not field):
        raise ValueError("choose where to let it through")
    chosen = sorted(set(paths))
    if scope in ("field_paths", "paths") and not chosen:
        raise ValueError("choose at least one path")
    exception: dict[str, Any] = {"patch": patch} if patch else {"rule": rule}
    if scope.startswith("field"):
        exception["field"] = field
    if scope in ("field_paths", "paths"):
        exception["paths"] = chosen
    if reason:
        exception["reason"] = reason
    exception["by"] = by
    exception["at"] = at
    return exception


@dataclass(frozen=True, slots=True)
class AllowChoice:
    """One choice of the Allow dialog: whether it can be made, what it does to the
    exceptions there are, and the paths it offers (each with whether one already lets it through)."""

    enabled: bool
    note: str
    paths: tuple[tuple[str, bool], ...] = ()


def plan_note(plan: ExceptionPlan) -> str:
    """The one line under a choice: what it does to the exceptions the object has."""

    if plan.kind == "covered":
        return f"Already let through by the exception on {plan.others[0]}."
    if plan.kind == "merged":
        return f"Added to the exception on {plan.others[0]}" + _also_replaces(plan, "; replaces ")
    if plan.kind == "replaced":
        return f"Replaces {_exceptions_on(plan.others)}."
    if plan.kind == "separate":
        return (
            f"Becomes an exception of its own: the one on {plan.others[0]} "
            f"lists {MAX_WAF_EXCEPTION_PATHS} paths already."
        )
    return ""


def _exceptions_on(said: Sequence[str]) -> str:
    """Where exceptions are, in a phrase: the one, or the number of them."""

    return f"the exception on {said[0]}" if len(said) == 1 else f"{len(said)} exceptions"


def _also_replaces(plan: ExceptionPlan, lead: str) -> str:
    """What else a change takes away, after `lead`: each exception it removes."""

    return f"{lead}{_exceptions_on(plan.removed)}." if plan.removed else "."


def let_through_by(listed: Sequence[Any], rule: int, field: str, path: str, patch: str = "") -> Any:
    """The exception of the list that already lets the rule through on that path, in that field."""

    for item in listed:
        seen = _as_exception(item)
        if seen is not None and seen.covers(rule, field, [path], patch):
            return item
    return None


def let_through(listed: Sequence[Any], rule: int, field: str, path: str, patch: str = "") -> bool:
    """Whether an exception of the list already lets the rule through on that path, in that field."""

    return let_through_by(listed, rule, field, path, patch) is not None


def said_of(name: str, item: Any) -> str:
    """Where an exception of the list lets things through, in words."""

    return _said(name, item)


def allow_choices(
    name: str,
    listed: Sequence[Any],
    *,
    rule: int,
    field: str,
    paths: Sequence[str],
    patch: str = "",
) -> dict[str, AllowChoice]:
    """What each choice of *Allow…* does to the exceptions the object has, by the rule `planned_exception` uses.

    A path an exception already lets through is offered greyed and left out of
    what is made; a choice with none left, or that another exception covers
    whole, cannot be made.
    """

    def choice(scope: str) -> AllowChoice:
        wide = scope in ("field", "object")
        scope_field = field if scope.startswith("field") else ""
        offered = tuple(
            (path, let_through(listed, rule, scope_field, path, patch))
            for path in ([] if wide else paths)
        )
        left = [path for path, already in offered if not already]
        exception: dict[str, Any] = {"patch": patch} if patch else {"rule": rule}
        if scope_field:
            exception["field"] = scope_field
        if not wide:
            exception["paths"] = left
        if not wide and not left:
            return AllowChoice(False, "", offered)
        plan = plan_exception(name, listed, exception)
        return AllowChoice(plan.kind != "covered", plan_note(plan), offered)

    found = {}
    if field and paths:
        found["field_paths"] = choice("field_paths")
    if field:
        found["field"] = choice("field")
    if paths:
        found["paths"] = choice("paths")
    found["object"] = choice("object")
    return found


@dataclass(frozen=True, slots=True)
class EditChoice:
    """One choice of *Edit*: where the exception could be let through now, and what it let through there."""

    key: str
    scope: str
    field: str
    paths: tuple[str, ...]
    note: str = ""
    checked: bool = False


EDIT_FIELDS = 8
"""The most parts of the request *Edit* offers to narrow an exception to: the busiest."""

NOTHING_SEEN = "Nothing let through in the last 7 days."

NOTHING_COUNTED = "Nothing is counted for this exception."


def _seen_paths(parts: Iterable[WafCountedPart]) -> tuple[str, ...]:
    """The paths a counter saw, as *Allow…* would offer them: IDs as `*`, at most a list's worth.

    The patterns with the most requests are the ones kept when there are more
    than a list holds, not the first in the alphabet.
    """

    usable: dict[str, int] = {}
    for part in parts:
        if WAF_PATH.fullmatch(part.path):
            usable[part.path] = usable.get(part.path, 0) + part.requests
    traffic = {
        pattern: sum(n for path, n in usable.items() if waf_path_covers(pattern, path))
        for pattern in path_patterns(usable)
    }
    busiest = sorted(traffic, key=lambda pattern: (-traffic[pattern], pattern))
    return tuple(sorted(busiest[:MAX_WAF_EXCEPTION_PATHS]))


def _kept(parts: Iterable[WafCountedPart], field: str, paths: Iterable[str]) -> int:
    """What a choice lets through of what was counted: the requests in its field, on a path it names."""

    wanted = tuple(paths)
    return sum(
        part.requests
        for part in parts
        if (not field or same_field(part.field, field))
        and (not wanted or any(waf_path_covers(pattern, part.path) for pattern in wanted))
    )


def edit_choices(
    current: ObjectException,
    parts: Sequence[WafCountedPart],
    *,
    others: Sequence[Any] = (),
    name: str = "",
    counted: bool = True,
) -> list[EditChoice]:
    """The choices *Edit* offers for an exception, from what its counter let through (B597).

    Never wider than the exception is: the part of the request and the paths it
    names are kept, and what its counter saw inside them is what it can be
    narrowed to - one part of the request on the paths seen, each saying how
    much of what was let through it keeps: the requests on the paths the
    choice names, of all that was seen. With nothing seen there is only
    the exception's own scope, its paths to take some out of. The current
    scope is the one chosen. `others` are the object's other exceptions, which
    a choice that covers one says it replaces.
    """

    own = tuple(sorted(current.paths))
    unlisted = getattr(parts, "unlisted", 0)
    total = sum(part.requests for part in parts) + unlisted
    unseen = "" if parts else NOTHING_SEEN if counted else NOTHING_COUNTED
    choices: list[EditChoice] = []

    def add(scope: str, field: str, paths: tuple[str, ...], note: str, checked: bool) -> None:
        if not checked:
            made = WafException(rule=current.rule, field=field, paths=paths)
            gone = [
                _said(name, item, made)
                for item in others
                if (seen := _as_exception(item)) is not None
                and waf_scope.covers_exception(made, seen)
            ]
            if gone:
                note = f"{note} Replaces {_exceptions_on(gone)}.".strip()
        choices.append(EditChoice(f"c{len(choices)}", scope, field, paths, note, checked))

    def of_all(field: str, paths: tuple[str, ...]) -> str:
        kept = _kept(parts, field, paths)
        return (
            f"At least {kept} of {total} let through."
            if unlisted
            else f"{kept} of {total} let through."
        )

    if current.field:
        if parts and not own:
            seen_paths = _seen_paths(parts)
            add("field_paths", current.field, seen_paths, of_all(current.field, seen_paths), False)
        add("field_paths" if own else "field", current.field, own, unseen, True)
        return choices
    #
    # A field is one however it is spelt (`waf_field_key`); the spelling shown is the one
    # with the most requests, the first in order on a tie.
    #
    spelt: dict[str, dict[str, int]] = {}
    for part in parts:
        if part.field and waf_field(part.field):
            by_spelling = spelt.setdefault(waf_field_key(part.field), {})
            by_spelling[part.field] = by_spelling.get(part.field, 0) + part.requests
    fields = {
        sorted(spellings.items(), key=lambda it: (-it[1], it[0]))[0][0]: sum(spellings.values())
        for spellings in spelt.values()
    }
    for field, _requests in sorted(fields.items(), key=lambda it: (-it[1], it[0]))[:EDIT_FIELDS]:
        paths = own or _seen_paths(part for part in parts if same_field(part.field, field))
        if paths:
            add("field_paths", field, paths, of_all(field, paths), False)
    if own:
        add("paths", "", own, unseen, True)
        return choices
    seen_paths = _seen_paths(parts)
    if parts and seen_paths:
        add("paths", "", seen_paths, of_all("", seen_paths), False)
    add("object", "", (), unseen, True)
    return choices


def scope_of(rule: Any, field: str, paths: Iterable[str]) -> tuple[Any, str, tuple[str, ...]]:
    """What names an exception on a proxy (`proxy_model.waf_scope_key`, which the model's own check uses)."""

    return waf_scope_key(rule, field, paths)


def same_field(one: str, other: str) -> bool:
    return waf_field_key(one) == waf_field_key(other)


def item_scope(item: Any) -> tuple[Any, str, tuple[str, ...]]:
    if not isinstance(item, Mapping):
        return (None, "", ())
    paths = item.get("paths", [])
    return scope_of(
        item.get("patch") or item.get("rule"),
        str(item.get("field", "") or ""),
        (str(p) for p in paths) if isinstance(paths, list) else (),
    )


@dataclass(frozen=True, slots=True)
class ExceptionPlan:
    """What adding or editing one exception does to the ones the object has (B597).

    `kind`: `added` (one more), `merged` (its paths go into one that has the
    same rule and field), `replaced` (it covers some, which go), `separate`
    (it would have merged, but that one lists the most paths a list may),
    `covered` (another already lets through all of it), `edited` (an
    exception narrowed in place), `reason` (only its reason changed) or
    `unchanged`. `others` is where each of the exceptions it merged into,
    replaced or was covered by lets through, in words; `removed` where each
    of the further ones that go because the result covers them did.
    """

    kind: str
    exceptions: list[Any]
    others: tuple[str, ...] = ()
    removed: tuple[str, ...] = ()
    covering: tuple[Any, ...] = ()
    """For `covered`: the exceptions of the list that cover it, as the document writes them."""


def _as_exception(item: Any) -> ObjectException | None:
    """The exception an item of the document's list is, for asking what covers what."""

    if not isinstance(item, Mapping) or not (
        isinstance(item.get("rule"), int) or isinstance(item.get("patch"), str)
    ):
        return None
    paths = item.get("paths", [])
    return ObjectException(
        rule=item.get("rule", 0),
        patch=item.get("patch", ""),
        field=str(item.get("field", "") or ""),
        paths=tuple(str(p) for p in paths) if isinstance(paths, list) else (),
    )


def exception_of(item: Any) -> WafException | None:
    """The exception an item of the document's list is; None where it is not one."""

    return _as_exception(item)


def _said(name: str, item: Any, beside: WafException | None = None) -> str:
    """Where an exception lets through, in words; beside the one being made, only what differs.

    The choice's own label already names the field (the mock, 26-12-18): one on
    the same field is told by its paths alone.
    """

    seen = _as_exception(item)
    if seen is None:
        return ""
    if beside is not None and seen.field and same_field(seen.field, beside.field):
        return ", ".join(seen.paths) if seen.paths else "every path"
    return waf_scope.where(seen.field, seen.paths, name)


def _canonical_item(item: dict[str, Any]) -> dict[str, Any]:
    written = canonical_patch_exception if "patch" in item else canonical_waf_exception
    return dict(written(item))


def plan_exception(name: str, listed: Sequence[Any], exception: Mapping[str, Any]) -> ExceptionPlan:
    """The object's exceptions with one more, such that none covers another (B597).

    One an existing exception covers changes nothing. One with the rule and
    the field of an existing one, both on paths, goes into that one's list
    (its `at` and `by` made new: *Not working* is measured from `at`), unless
    the list is full. One that covers existing ones takes the first's place and
    the others go.
    """

    new = _as_exception(exception)
    items = [dict(item) if isinstance(item, Mapping) else item for item in listed]
    if new is None:
        return ExceptionPlan("added", [*items, _canonical_item(dict(exception))])
    if new.paths:
        new = replace(new, paths=tuple(_irredundant(new.paths)))
        exception = {**exception, "paths": list(new.paths)}
    for item in items:
        seen = _as_exception(item)
        if seen is not None and seen.covers_exception(new):
            return ExceptionPlan("covered", items, (_said(name, item, new),), covering=(item,))
    full = ""
    if new.paths:
        for place, item in enumerate(items):
            seen = _as_exception(item)
            if (
                seen is None
                or not seen.paths
                or seen.patch != new.patch
                or (seen.rule, waf_field_key(seen.field)) != (new.rule, waf_field_key(new.field))
            ):
                continue
            paths = _irredundant({*seen.paths, *new.paths})
            said = _said(name, item, new)
            if len(paths) > MAX_WAF_EXCEPTION_PATHS:
                full = full or said
                continue
            merged = dict(item)
            merged["paths"] = paths
            for key in ("by", "at"):
                merged[key] = exception.get(key, "")
            merged["reason"] = exception.get("reason") or item.get("reason", "")
            items[place] = _canonical_item(merged)
            kept, gone = _without_covered(items, place)
            return ExceptionPlan(
                "merged", kept, (said,), tuple(_said(name, item, new) for item in gone)
            )
    covered = [
        place
        for place, item in enumerate(items)
        if (seen := _as_exception(item)) is not None and new.covers_exception(seen)
    ]
    added = _canonical_item(dict(exception))
    if not covered:
        return ExceptionPlan(
            "separate" if full else "added", [*items, added], (full,) if full else ()
        )
    replaced_said = tuple(_said(name, items[place], new) for place in covered)
    items[covered[0]] = added
    kept = [item for place, item in enumerate(items) if place not in covered[1:]]
    return ExceptionPlan("replaced", kept, replaced_said)


def _irredundant(paths: Iterable[str]) -> list[str]:
    """The paths sorted, each one that another of them covers left out (`/a/*` covers `/a/1`)."""

    unique = sorted(set(paths))
    return [
        path
        for path in unique
        if not any(other != path and waf_path_covers(other, path) for other in unique)
    ]


def _without_covered(items: list[Any], place: int) -> tuple[list[Any], list[Any]]:
    """The list without the exceptions the one at `place` covers, and those it left out."""

    keeper = _as_exception(items[place])
    if keeper is None:
        return items, []
    kept, gone = [], []
    for other, item in enumerate(items):
        seen = _as_exception(item)
        if other != place and seen is not None and keeper.covers_exception(seen):
            gone.append(item)
        else:
            kept.append(item)
    return kept, gone


def _list_key(patch: str) -> str:
    return "patch_exceptions" if patch else "exceptions"


def exceptions_in(document: str, patch: str = "") -> list[Any]:
    """The exceptions an object's document lists, as it writes them; none where it has no WAF."""

    try:
        data = read_document("object", document.encode())
    except (ModelError, UnicodeError):
        return []
    block = canonical_waf(data.get("waf"))
    return list(block.get(_list_key(patch), []) or []) if isinstance(block, Mapping) else []


def _written(name: str, document: str, listed: list[Any], patch: str = "") -> str:
    data: dict[str, Any] = dict(read_document(name, document.encode()))
    block = canonical_waf(data.get("waf"))
    if not isinstance(block, dict):
        raise ValueError(f"{name} no longer uses the WAF engine")
    if listed:
        block[_list_key(patch)] = listed
    else:
        block.pop(_list_key(patch), None)
    #
    # Again, so that one new to the list has a counter of its own.
    #
    rewritten = canonical_waf(block)
    if rewritten is None:
        data.pop("waf", None)
    else:
        data["waf"] = rewritten
    return dump_document(data)


def planned_exception(
    name: str, document: str, exception: Mapping[str, Any]
) -> tuple[str, ExceptionPlan]:
    """The object's document with one exception more, and what `plan_exception` said; unchanged if covered."""

    data: dict[str, Any] = dict(read_document(name, document.encode()))
    block = canonical_waf(data.get("waf"))
    if not isinstance(block, dict):
        raise ValueError(f"{name} no longer uses the WAF engine")
    patch = exception.get("patch", "")
    plan = plan_exception(name, list(block.get(_list_key(patch), [])), exception)
    if plan.kind == "covered":
        return document, plan
    return _written(name, document, plan.exceptions, patch), plan


def edited_exception(
    name: str,
    document: str,
    *,
    rule: int,
    field: str,
    paths: Iterable[str],
    narrowed: Mapping[str, Any],
) -> tuple[str, ExceptionPlan]:
    """The document with the exception of that scope narrowed to `narrowed`, in its place (B597).

    Never wider than it is. The same scope changes only the reason. Another
    exception that covers the narrowed one takes its place: the edited one is
    removed, and the plan says by which.
    """

    data: dict[str, Any] = dict(read_document(name, document.encode()))
    block = canonical_waf(data.get("waf"))
    if not isinstance(block, dict):
        raise ValueError(f"{name} has no WAF exceptions")
    listed = list(block.get("exceptions", []))
    wanted = scope_of(rule, field, paths)
    place = next((n for n, item in enumerate(listed) if item_scope(item) == wanted), None)
    if place is None:
        raise ValueError("that exception is no longer on the proxy")
    current = listed[place]
    new = _as_exception(narrowed)
    if new is not None and new.paths:
        narrowed = {**narrowed, "paths": _irredundant(new.paths)}
        new = _as_exception(narrowed)
    before = _as_exception(current)
    if new is None or before is None or not waf_scope.covers_exception(before, new):
        raise ValueError("choose where it is let through now, or narrower")
    if item_scope(narrowed) == wanted:
        if (narrowed.get("reason") or "") == (current.get("reason") or ""):
            return document, ExceptionPlan("unchanged", listed)
        kept = dict(current)
        kept.pop("reason", None)
        if narrowed.get("reason"):
            kept["reason"] = narrowed["reason"]
        listed[place] = _canonical_item(kept)
        return _written(name, document, listed), ExceptionPlan("reason", listed)
    others = [item for n, item in enumerate(listed) if n != place]
    for item in others:
        seen = _as_exception(item)
        if seen is not None and seen.covers_exception(new):
            return _written(name, document, others), ExceptionPlan(
                "covered", others, (_said(name, item),), covering=(item,)
            )
    listed[place] = _canonical_item(dict(narrowed))
    listed, gone = _without_covered(listed, place)
    return _written(name, document, listed), ExceptionPlan(
        "edited", listed, (), tuple(_said(name, item, new) for item in gone)
    )


def without_exception(
    name: str, document: str, *, rule: int, field: str, paths: Iterable[str], patch: str = ""
) -> str:
    """The object's document without the exception of that scope."""

    data: dict[str, Any] = dict(read_document(name, document.encode()))
    block = canonical_waf(data.get("waf"))
    if not isinstance(block, dict):
        raise ValueError(f"{name} has no WAF exceptions")
    wanted = scope_of(patch or rule, field, paths)
    listed = list(block.get(_list_key(patch), []))
    kept = [item for item in listed if item_scope(item) != wanted]
    if len(kept) == len(listed):
        raise ValueError("that exception is no longer on the proxy")
    if kept:
        block[_list_key(patch)] = kept
    else:
        block.pop(_list_key(patch), None)
    rewritten = canonical_waf(block)
    if rewritten is None:
        data.pop("waf", None)
    else:
        data["waf"] = rewritten
    return dump_document(data)


def restore_exception(
    name: str,
    document: str,
    published: str,
    *,
    rule: int,
    field: str,
    paths: Iterable[str],
    patch: str = "",
) -> str:
    """Put back the published exception, with its original metadata and position."""

    wanted = scope_of(patch or rule, field, paths)
    listed = exceptions_in(document, patch)
    original = exceptions_in(published, patch)
    if any(item_scope(item) == wanted for item in listed):
        raise ValueError("that exception is already on the proxy")
    place = next((i for i, item in enumerate(original) if item_scope(item) == wanted), None)
    if place is None:
        raise ValueError("that exception is no longer published")
    # Other removals may still be saved; count the surviving published predecessors.
    preceding = {item_scope(item) for item in original[:place]}
    position = max(
        (i + 1 for i, item in enumerate(listed) if item_scope(item) in preceding), default=0
    )
    listed.insert(position, original[place])
    data = read_document(name, document.encode())
    block = canonical_waf(data.get("waf"))
    if block is None:
        block = {"mode": "off"}
    if not isinstance(block, dict):
        raise ValueError(f"{name} has invalid WAF settings")
    block[_list_key(patch)] = listed
    data["waf"] = canonical_waf(block)
    # Removing the last exception can have removed an otherwise empty off block.
    # Compare in the same canonical form before deciding whether work remains.
    stored = read_document(name, published.encode())
    stored["waf"] = canonical_waf(stored.get("waf"))
    return published if data == stored else dump_document(data)
