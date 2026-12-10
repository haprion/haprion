"""The WAF engine in the interface (Fas 21 del B, B231, B234).

Where the engine is installed, what each kind of attack means in words, what
it found per object and rule, and the exceptions objects carry. The page is a
place to work: a finding is read as what matched and where, and let through
with an exception that becomes a draft of the object.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlencode

from haprion import crs
from haprion.generate import waf_counter_ids
from haprion.proxy_model import (
    WAF_APPLICATIONS,
    WAF_PATH_ANY,
    ModelError,
    WafException,
    dump_document,
    load_proxy,
    read_document,
    waf_path_covers,
    waf_rule_refusal,
)

from haprion_ui import objects
from haprion_ui.db import CounterScope, WafCounted
from haprion_ui.preview import canonical_waf, canonical_waf_exception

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
        joined = places[0] if len(places) == 1 else f"{', '.join(places[:-1])} and {places[-1]}"
        return " ".join(
            part for part in (f"The WAF engine is not installed on {joined}.", unread) if part
        )

    def summary(self) -> str:
        """The Features row: the versions, or where the engine is missing."""

        places = sorted({node for nodes in self.missing.values() for node in nodes})
        if self.read and (self.engine is None or self.rules is None):
            places.append("the manager")
        if places:
            joined = places[0] if len(places) == 1 else f"{', '.join(places[:-1])} and {places[-1]}"
            return f"Not installed on {joined}"
        if not self.read:
            return "Not read yet"
        return f"Engine {self.engine} · CRS {self.rules}"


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
    missing: dict[str, tuple[str, ...]] = {}
    for row in status_rows:
        result = row.result if isinstance(row.result, Mapping) else {}
        absent = []
        for entry in result.get("nodes") or ():
            if not isinstance(entry, Mapping):
                continue
            status = entry.get("status")
            waf = status.get("waf_engine") if isinstance(status, Mapping) else None
            #
            # A node from before the field, or one that did not answer, is a
            # node the engine cannot be counted on: the schema says so (B231).
            #
            if not isinstance(waf, Mapping) or not isinstance(waf.get("version"), str):
                absent.append(str(entry.get("name", "")))
        missing[row.cluster] = tuple(sorted(absent))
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

    if text is None:
        return False
    try:
        return load_proxy(name, text.encode()).inspected is not None
    except (ModelError, UnicodeError):
        return False


def inspects_as_written(text: str | None) -> bool:
    """Whether this document inspects, read under the name it carries itself."""

    if text is None:
        return False
    try:
        written = read_document("object", text.encode()).get("name")
    except (ModelError, UnicodeError):
        return False
    return isinstance(written, str) and inspects(written, text)


def start_refusal(
    name: str,
    document: str,
    stands: Iterable[str | None],
    *,
    cluster: str,
    offered: bool,
    where: Engine,
) -> str:
    """Why this document may not start using the engine; empty when it may (B231).

    One rule for the page's save and the API: an object that does not inspect
    cannot be given the engine while its switch is off or the engine is missing
    from the manager or a node of the cluster. One that already inspects keeps,
    changes or turns off its settings. `stands` are the documents the object
    has - its draft, its saved change, its published one: if any of them
    inspects, the object is not starting. Each is read under its own name, as
    a rename makes the old one differ from `name`.
    """

    if not inspects(name, document) or any(inspects_as_written(text) for text in stands):
        return ""
    if not offered:
        return (
            "The WAF engine is switched off on this installation, so an object cannot start "
            "using it."
        )
    return where.unavailable(cluster)


def objects_using(object_rows: Iterable[Any]) -> list[str]:
    """`cluster/object` for every stored object the engine inspects (B231).

    An object in `off` is not one: its settings are kept, and nothing the
    engine would filter is hidden by turning the switch off.
    """

    using = []
    for row in object_rows:
        for view in objects.cluster_object_views(row):
            if not view.readable:
                continue
            try:
                proxy = load_proxy(view.name, view.document.encode())
            except (ModelError, UnicodeError):
                continue
            if proxy.inspected is not None:
                using.append(f"{row.cluster}/{view.name}")
    return sorted(using)


#
# - Findings -----------------------------------------------------------------
#


@dataclass(frozen=True, slots=True)
class ObjectException:
    """One exception as an object carries it: a rule, and as narrow as it was made."""

    rule: int
    field: str
    paths: tuple[str, ...]
    by: str
    at: str
    reason: str = ""

    def covers(self, rule: int, field: str, paths: Iterable[str]) -> bool:
        """Whether this lets the rule through wherever it was found."""

        if rule != self.rule or (self.field and self.field != field):
            return False
        return not self.paths or all(
            any(waf_path_covers(pattern, path) for pattern in self.paths) for path in paths
        )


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
    for item in block.get("exceptions", []) or []:
        if not isinstance(item, Mapping) or not isinstance(item.get("rule"), int):
            continue
        paths = item.get("paths", [])
        found.append(
            ObjectException(
                rule=item["rule"],
                field=str(item.get("field", "") or ""),
                paths=tuple(str(p) for p in paths) if isinstance(paths, list) else (),
                by=str(item.get("by", "") or ""),
                at=str(item.get("at", "") or ""),
                reason=str(item.get("reason", "") or ""),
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


def object_application(document: str) -> str | None:
    """The application whose rule set exceptions the object runs (B569), None for none."""

    try:
        data = read_document("object", document.encode())
    except (ModelError, UnicodeError):
        return None
    block = canonical_waf(data.get("waf"))
    name = block.get("application") if isinstance(block, Mapping) else None
    return name if isinstance(name, str) and name in WAF_APPLICATIONS else None


def object_mode(document: str) -> str:
    """`log`, `block` or `off`, as the object says; `off` without WAF settings."""

    try:
        data = read_document("object", document.encode())
    except (ModelError, UnicodeError):
        return "off"
    block = canonical_waf(data.get("waf"))
    return str(block.get("mode", "log")) if isinstance(block, Mapping) else "off"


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
    application: str | None = None
    """The application whose rule set exceptions the object runs (B569); None for none."""

    @property
    def application_name(self) -> str:
        """The application as a person reads it; empty for none."""
        return WAF_APPLICATIONS.get(self.application or "", "")


#
# What the WAF page's Findings and Requests show (B557): every finding, the ones
# that count towards a refusal, or the ones an observed level found.
#
SHOW = ("all", "blocking", "observed")

# What each *Show* reads of the traffic record (`traffic_logs.waf_condition`).
SHOW_REQUESTS = {"all": "hits", "blocking": "blocking", "observed": "observed"}


def shown_findings(cards: Sequence[ObjectFindings], show: str) -> list[ObjectFindings]:
    """The cards with the findings `show` asks for; a card left with none is left out."""

    if show not in ("blocking", "observed"):
        return list(cards)
    kept = []
    for card in cards:
        findings = tuple(f for f in card.findings if f.observed == (show == "observed"))
        if findings:
            kept.append(replace(card, findings=findings))
    return kept


def shown_field(field: str) -> str:
    """The part of the request as a person names it: `q` for `ARGS:q`, a header by its name."""

    collection, separator, key = field.partition(":")
    if not separator:
        return {
            "REQUEST_FILENAME": "path",
            "REQUEST_BASENAME": "file name",
            "REQUEST_URI": "address",
            "REQUEST_URI_RAW": "address",
            "REQUEST_LINE": "request line",
            "REQUEST_BODY": "body",
            "QUERY_STRING": "query",
        }.get(collection, field.lower())
    if collection in ("ARGS", "ARGS_GET", "ARGS_POST"):
        return key.removeprefix("json.")
    if collection in ("REQUEST_COOKIES", "REQUEST_COOKIES_NAMES"):
        return f"cookie {key}"
    if collection in ("ARGS_NAMES",):
        return f"field name {key}"
    return key


def field_words(field: str) -> tuple[str, str]:
    """The kind of part a field is and its name, as *Allow…* says them (26-12-08).

    `("parameter", "c")` for `ARGS:c`, `("cookie", "session")`, `("header",
    "User-Agent")`; a part without a name of its own is all name: `("", "path")`.
    "The field c" said nothing about where c was.
    """

    collection, separator, key = field.partition(":")
    if not separator:
        return "", shown_field(field)
    kind = {
        "ARGS": "parameter",
        "ARGS_GET": "parameter",
        "ARGS_POST": "parameter",
        "ARGS_NAMES": "parameter name",
        "REQUEST_COOKIES": "cookie",
        "REQUEST_COOKIES_NAMES": "cookie name",
        "REQUEST_HEADERS": "header",
        "REQUEST_HEADERS_NAMES": "header name",
    }.get(collection, "field")
    return kind, key.removeprefix("json.") if kind == "parameter" else key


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
    query = [("cluster", cluster), ("object", name), ("rule", str(row.rule_id))]
    if row.field:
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


def _covering(row: Any, published: Iterable[ObjectException]) -> list[ObjectException]:
    """The published exceptions that let this finding through wherever it was found.

    Only where every path it was found on is known: the reading names the first
    few, and an exception on those may not be one on the rest.
    """

    complete = row.path_count <= len(row.paths)
    return [
        e
        for e in published
        if e.covers(row.rule_id, row.field, row.paths) and (complete or not e.paths)
    ]


def exception_moments(
    rows: Iterable[Any], stored: Mapping[tuple[str, str], str]
) -> dict[str, set[datetime]]:
    """Per cluster, when each published exception covering a finding was made.

    What the page asks the jobs about: the first deploy after each moment is
    when that exception reached the nodes.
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
    """The covering exceptions the nodes had, yet the rule matched after them (26-10-11).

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
) -> list[ObjectFindings]:
    """The Findings view: per object, its rules, without what a published exception covers.

    A finding the published object already lets through is left out - what
    remains is what still needs a decision - unless it matched after that
    exception reached the nodes (`reached`: per cluster and moment the
    exception was made, when the first deploy after it finished): then the
    exception is not working, and the finding stays, saying so. One the draft
    lets through but the nodes do not yet stays, saying so, until the draft is
    published. An object whose engine is off, or that has no WAF any more, is
    left out: an exception would change nothing there. Its counts are kept,
    and come back with the engine.
    """

    grouped: dict[tuple[str, str], list[Finding]] = {}
    for row in rows:
        key = (row.cluster, row.object)
        published = object_exceptions(stored.get(key, "")) or ()
        covering = _covering(row, published)
        ineffective = bool(_ineffective(row, covering, reached or {}))
        if covering and not ineffective:
            continue
        draft = drafted.get(key)
        pending = object_exceptions(draft) or () if draft is not None else ()
        rule = rules.get(row.rule_id)
        name, explanation = kind(row.rule_id // 1000)
        grouped.setdefault(key, []).append(
            Finding(
                rule=row.rule_id,
                kind=name,
                explanation=explanation,
                message=(
                    rule.message if rule is not None and rule.message else f"Rule {row.rule_id}"
                ),
                severity=rule.severity if rule is not None else "",
                field=row.field,
                shown_field=shown_field(row.field) if row.field else "",
                matched=row.matched,
                paths=tuple(row.paths),
                more_paths=max(0, row.path_count - len(row.paths)),
                requests=row.requests,
                clients=row.clients,
                last_seen=row.last_seen,
                in_draft=any(e.covers(row.rule_id, row.field, row.paths) for e in pending),
                allow_href=_allow_href(row.cluster, row.object, row),
                ineffective=ineffective,
                observed=bool(getattr(row, "observed", False)),
                level=int(getattr(rule, "paranoia", 0) or 0),
            )
        )
    cards = []
    for (cluster, name), findings in sorted(grouped.items()):
        document = drafted.get((cluster, name)) or stored.get((cluster, name), "")
        mode = object_mode(document)
        if mode == "off":
            continue
        judged, clients = verdicts.get((cluster, name), (0, 0))
        seen, seen_clients = (observed or {}).get((cluster, name), (0, 0))
        cards.append(
            ObjectFindings(
                cluster=cluster,
                name=name,
                mode=mode,
                judged=judged,
                clients=clients,
                findings=tuple(findings),
                edit_href=f"/proxies/{cluster}/{name}/edit",
                observe=object_observe(document),
                observed=seen,
                observed_clients=seen_clients,
                application=object_application(document),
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
    ineffective: bool = False
    """Its rule still matched what it covers after it reached the nodes."""
    counted: bool = False
    """Whether the engine counts what it lets through (B273): published, a rule the
    installed rule set defines, and within the counters an object has per rule."""
    requests: int = 0
    clients: int = 0
    last_seen: datetime | None = None


def _counters(published: Sequence[ObjectException]) -> dict[ObjectException, int]:
    """Each published exception's counter, numbered as the generator numbers them."""

    ids = waf_counter_ids(
        [WafException(rule=e.rule, field=e.field, paths=e.paths) for e in published]
    )
    return {e: counter for e, counter in zip(published, ids, strict=True) if counter is not None}


def counter_scopes(
    stored: Mapping[tuple[str, str], str], rules: Mapping[int, Any]
) -> list[CounterScope]:
    """What each published exception with a counter covers, for `db.waf_counted`.

    A counter exists where the installed rule set defines the rule and the
    object has a slot left for it on that rule (B273).
    """

    scopes = []
    for key in sorted(stored):
        published = object_exceptions(stored[key]) or ()
        for exception, counter in _counters(published).items():
            if exception.rule in rules:
                scopes.append(_counter_scope(key, exception, counter))
    return scopes


def _counter_scope(key: tuple[str, str], exception: ObjectException, counter: int) -> CounterScope:
    return CounterScope(
        cluster=key[0],
        object=key[1],
        counter=counter,
        field=exception.field,
        paths=exception.paths,
    )


def build_exceptions(
    stored: Mapping[tuple[str, str], str],
    drafted: Mapping[tuple[str, str], str],
    rules: Mapping[int, Any],
    ineffective: Iterable[tuple[str, str, ObjectException]] = (),
    counted: Mapping[CounterScope, WafCounted] | None = None,
) -> list[ExceptionRow]:
    """Every exception the objects carry: the draft's where there is one, marked when unpublished.

    Marked too where its rule still matched after it reached the nodes
    (`ineffective_exceptions`): the row the person removes or changes it from.
    And with what its counter counted within what it covers (`db.waf_counted`,
    B273): the requests the rule would have matched and the exception let
    through.
    """

    failing = set(ineffective)
    tallies = counted or {}
    rows = []
    for key in sorted(set(stored) | set(drafted)):
        published = object_exceptions(stored.get(key, "")) or ()
        current = object_exceptions(drafted[key]) or () if key in drafted else published
        counters = _counters(published)
        for exception in current:
            rule = rules.get(exception.rule)
            name, explanation = kind(exception.rule // 1000)
            counter = counters.get(exception) if rule is not None else None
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
                    message=rule.message
                    if rule is not None and rule.message
                    else f"Rule {exception.rule}",
                    severity=rule.severity if rule is not None else "",
                    in_draft=exception not in published,
                    ineffective=(key[0], key[1], exception) in failing,
                    counted=counter is not None,
                    requests=tally.requests if tally is not None else 0,
                    clients=tally.clients if tally is not None else 0,
                    last_seen=tally.last_seen if tally is not None else None,
                )
            )
    return rows


def by_object(
    rows: Iterable[ExceptionRow],
) -> list[tuple[tuple[str, str], list[ExceptionRow]]]:
    """The rows per object, in the order they came: the Exceptions tab's cards (26-10-11)."""

    grouped: dict[tuple[str, str], list[ExceptionRow]] = {}
    for row in rows:
        grouped.setdefault((row.cluster, row.name), []).append(row)
    return list(grouped.items())


def form_exceptions(
    cluster: str,
    name: str,
    carried: str,
    published_document: str,
    rules: Mapping[int, Any],
) -> list[ExceptionRow]:
    """The exceptions the editor is about to publish, as the WAF page shows them.

    `carried` is the form's own field (JSON, as `preview` writes it), so the
    list is what Save and publish would send - not what is stored. An exception
    the published object lacks is marked, so the person sees what is new before
    they publish it (26-10-03).
    """

    try:
        listed = json.loads(carried or "[]")
    except ValueError:
        return []
    if not isinstance(listed, list):
        return []
    published = object_exceptions(published_document) or ()
    rows = []
    for index, item in enumerate(listed):
        parsed = _exceptions_from({"exceptions": [item]})
        if not parsed:
            continue
        exception = parsed[0]
        rule = rules.get(exception.rule)
        kind_name, explanation = kind(exception.rule // 1000)
        rows.append(
            ExceptionRow(
                cluster=cluster,
                name=name,
                exception=exception,
                kind=kind_name,
                explanation=explanation,
                message=rule.message
                if rule is not None and rule.message
                else f"Rule {exception.rule}",
                severity=rule.severity if rule is not None else "",
                in_draft=exception not in published,
                index=index,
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

    field = " ".join(filter(None, field_words(exception.field))) if exception.field else ""
    paths = ", ".join(exception.paths)
    if field and paths:
        return f"{field} on {paths}"
    if field:
        return f"{field}, every path"
    if paths:
        return paths
    return f"Everywhere on {name}"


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
) -> dict[str, Any]:
    """The exception a choice in the Allow dialog makes, with why where somebody said."""

    refusal = waf_rule_refusal(rule)
    if refusal:
        raise ValueError(f"Rule {refusal}")
    if scope not in SCOPES or (scope.startswith("field") and not field):
        raise ValueError("choose where to let it through")
    chosen = sorted(set(paths))
    if scope in ("field_paths", "paths") and not chosen:
        raise ValueError("choose at least one path")
    exception: dict[str, Any] = {"rule": rule}
    if scope.startswith("field"):
        exception["field"] = field
    if scope in ("field_paths", "paths"):
        exception["paths"] = chosen
    if reason:
        exception["reason"] = reason
    exception["by"] = by
    exception["at"] = at
    return exception


def _scope(item: Any) -> tuple[Any, str, tuple[str, ...]]:
    if not isinstance(item, Mapping):
        return (None, "", ())
    paths = item.get("paths", [])
    return (
        item.get("rule"),
        str(item.get("field", "") or ""),
        tuple(sorted(str(p) for p in paths)) if isinstance(paths, list) else (),
    )


def with_exception(name: str, document: str, exception: Mapping[str, Any]) -> str:
    """The object's document with one exception more; unchanged if it already has that scope."""

    data: dict[str, Any] = dict(read_document(name, document.encode()))
    block = canonical_waf(data.get("waf"))
    if not isinstance(block, dict):
        raise ValueError(f"{name} no longer uses the WAF engine")
    listed = list(block.get("exceptions", []))
    if any(_scope(item) == _scope(exception) for item in listed):
        return document
    block["exceptions"] = [*listed, canonical_waf_exception(dict(exception))]
    data["waf"] = block
    return dump_document(data)


def without_exception(
    name: str, document: str, *, rule: int, field: str, paths: Iterable[str]
) -> str:
    """The object's document without the exception of that scope."""

    data: dict[str, Any] = dict(read_document(name, document.encode()))
    block = canonical_waf(data.get("waf"))
    if not isinstance(block, dict):
        raise ValueError(f"{name} has no WAF exceptions")
    wanted = (rule, field, tuple(sorted(paths)))
    listed = list(block.get("exceptions", []))
    kept = [item for item in listed if _scope(item) != wanted]
    if len(kept) == len(listed):
        raise ValueError("that exception is no longer on the proxy")
    if kept:
        block["exceptions"] = kept
    else:
        block.pop("exceptions", None)
    rewritten = canonical_waf(block)
    if rewritten is None:
        data.pop("waf", None)
    else:
        data["waf"] = rewritten
    return dump_document(data)
