"""One proxy as the panel shows it: a cable from its name, through its protection, to its servers.

Everything said here is read elsewhere and only said shorter: the settings are
the form's own (`preview`, `form_groups`), what differs between two versions is
`setting_changes`, a server's state is `server_card`'s. Nothing is judged here,
so the panel and the classic pages cannot come to disagree.

Every setting has a place in a row (`PLACES`), and a test holds the list to the
form's: a setting added to the form and forgotten here would change without the
panel showing it.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from hashlib import blake2b
from typing import Any

from haprion.cluster_status import ServerHealth
from haprion.config import DEFAULT_ABUSE_WINDOW
from haprion.dnsdist_config import is_address
from haprion.generate import backend_name
from haprion.guid import server_guid
from haprion.proxy_model import ModelError, load_proxy, server_name

from haprion_ui import health, moments, preview, protection_review, server_card, setting_changes
from haprion_ui.form_groups import BLOCKS, GROUPS, POOL_BLOCKS
from haprion_ui.objects import ObjectView
from haprion_ui.setting_changes import Setting

#
# The protection a cable goes through, left to right, by the form's own groups.
#
MODULES = ("tls", "access", "waf", "blocking", "limits")

NAME, SERVICE, BACKEND, CABLE, ADVANCED = "name", "service", "backend", "cable", "advanced"
#
# Where in a row each field of the form belongs, by its block: the name to the
# left, one of the modules, the band across them, or the backend to the right.
# Headers have no module of their own on the row; the cable says they changed.
#
_BLOCK_PLACES: Mapping[str, str] = {
    "frontend": NAME,
    **{module: module for module in MODULES},
    "maintenance": SERVICE,
    "headers": CABLE,
    "routes": BACKEND,
    **dict.fromkeys(POOL_BLOCKS, BACKEND),
}
PLACES: Mapping[str, str] = {
    **{key: place for block, place in _BLOCK_PLACES.items() for key in BLOCKS[block]},
    "waf_exceptions": "waf",
    "waf_patch_exceptions": "waf",
    "advanced": ADVANCED,
    "handwritten_pool": ADVANCED,
}
#
# Which accepted weakness of *Protection review* an empty module stands for.
#
ACCEPTABLE: Mapping[str, frozenset[str]] = {
    "waf": frozenset({"waf-off", "patching-off"}),
    "limits": frozenset({"no-rate-limit"}),
}


# - What a document says ------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Server:
    pool: str
    backend: str
    #
    # The name the generator gives its position (`s1`), which is what a node reports.
    #
    position: str
    address: str
    guid: str
    named: bool


@dataclass(frozen=True, slots=True)
class Facts:
    """What is read of a document without the form: by the engine's own model."""

    protocol: str
    everyone: bool
    #
    # A site no engine blocks for: neither the rule set nor virtual patching.
    #
    unshielded: bool
    certificate: str
    pools: tuple[str, ...]
    servers: tuple[Server, ...]
    advanced: bool
    #
    # What the filter finds, each with what to say when the row does not show it.
    #
    terms: tuple[tuple[str, str], ...]
    weaknesses: frozenset[str]


@lru_cache(maxsize=32768)
def facts(name: str, document: str, waf_offered: bool, patching_offered: bool) -> Facts | None:
    """None for a document the engine cannot read. Kept by the document: every refresh asks again."""

    try:
        proxy = load_proxy(name, document.encode())
    except ModelError:
        return None
    protocol = proxy.listen.protocol
    site = protocol in protection_review.SITES
    waf = proxy.waf
    servers = tuple(
        Server(
            pool=pool,
            backend=backend_name(proxy, pool),
            position=server_name(index),
            address=f"{server.host}:{server.port}",
            guid=server_guid(proxy.name, pool, server),
            named=not is_address(server.host),
        )
        for pool, backend in proxy.backends.items()
        for index, server in enumerate(backend.servers)
    )
    first = next(
        (
            route.backend
            for route in proxy.routes
            if route.path == "/" and route.match == "prefix" and route.backend is not None
        ),
        next(iter(proxy.backends), ""),
    )
    pools = tuple(dict.fromkeys((first, *proxy.backends))) if first else ()
    certificate = proxy.listen.certificate or ""
    return Facts(
        protocol=protocol,
        everyone=not proxy.allow_from,
        unshielded=site and (waf is None or "block" not in (waf.mode, waf.virtual_patching)),
        certificate=certificate if protocol == "https" else "",
        pools=pools,
        servers=servers,
        advanced=proxy.advanced is not None,
        terms=(
            (name, name),
            *((server.address, server.address) for server in servers),
            *((pool, "" if pool == first else f"backend {pool}") for pool in pools),
            (proxy.description, proxy.description),
            (certificate, certificate),
            *((route.path, f"route {route.path}") for route in proxy.routes if route.path != "/"),
        ),
        weaknesses=frozenset(
            protection_review.weaknesses(
                proxy, waf_offered=waf_offered, patching_offered=patching_offered
            )
        ),
    )


@lru_cache(maxsize=4096)
def _form(document: str, groups: frozenset[str]) -> tuple[dict[str, Any] | None, str]:
    """The form's fields, and why it cannot say everything the document does; no fields at all is None."""

    try:
        return preview.form_from_document(document, networks=groups), ""
    except preview.Unexpressible as exc:
        reason = str(exc)
    except (ModelError, ValueError) as exc:
        return None, str(exc)
    try:
        return preview.fields_and_rest(document)[0], reason
    except (ModelError, ValueError):
        return None, reason


@lru_cache(maxsize=4096)
def changes(before: str, after: str) -> tuple[Setting, ...]:
    return () if before == after else setting_changes.changed(before, after)


# - The faces -----------------------------------------------------------------

TLS_VERSIONS = {"tls12only": "1.2", "intermediate": "1.2+", "modern": "1.3"}


def _text(form: Mapping[str, Any], key: str) -> str:
    return str(form.get(key) or "").strip()


def _lines(form: Mapping[str, Any], key: str) -> list[str]:
    return [line.strip() for line in _text(form, key).splitlines() if line.strip()]


def _joined(*parts: str) -> str:
    return " · ".join(part for part in parts if part)


def _tls(form: Mapping[str, Any], vip_tls: str) -> tuple[str, str]:
    #
    # The VIP's own choice where the proxy makes none; the VIP may make none either.
    #
    version = TLS_VERSIONS.get(_text(form, "listen_tls_policy") or vip_tls, "")
    hsts = "HSTS" if form.get("hsts") else ""
    return _joined(version or "TLS", hsts), _joined(f"TLS {version}".strip(), hsts)


def _who(form: Mapping[str, Any]) -> str:
    return ", ".join((*map(str, form.get("allow_from") or ()), *_lines(form, "allow_ranges")))


def _access(form: Mapping[str, Any]) -> tuple[str, str]:
    badges = GROUPS["access"].badges(form)
    refusing = sum(int(one.text.split()[0]) for one in badges if one.kind != "warning")
    looking = next((one.text for one in badges if one.kind == "warning"), "")
    near = f"{refusing} denying" if refusing else looking
    return _joined(_who(form), near), _joined(_who(form), *(one.text for one in badges))


def _limits(form: Mapping[str, Any]) -> tuple[str, str]:
    rate, body = _text(form, "rate_limit"), _text(form, "max_request_body")
    said = f"{rate} / {_text(form, 'rate_window') or DEFAULT_ABUSE_WINDOW}" if rate else ""
    paths = len([path for path in form.get("limit_path") or () if str(path).strip()])
    more = f"{paths} path limit{'s' if paths != 1 else ''}" if paths else ""
    if said:
        near = f"{said} +{paths}" if paths else said
    else:
        lengths = [name for name in ("path", "query") if _text(form, f"max_{name}_length")]
        near = (
            more or (f"body {body}" if body else "") or (f"{lengths[0]} length" if lengths else "")
        )
    return near, _joined(said, more, f"body ≤ {body}" if body else "") or near


def _waf(form: Mapping[str, Any]) -> tuple[str, str]:
    does = {"block": "blocks", "log": "logs"}
    crs, patching = does.get(_text(form, "waf_mode")), does.get(_text(form, "waf_patching"))
    if crs is None and patching is None:
        return "", ""
    near = "WAF" if "blocks" in (crs, patching) else "WAF log"
    return near, _joined(f"CRS {crs}" if crs else "", f"Patching {patching}" if patching else "")


def _blocking(form: Mapping[str, Any]) -> tuple[str, str]:
    if _text(form, "protocol") == "tcp":
        connections = _text(form, "block_connections")
        said = [f"{connections} conn."] if connections else []
    else:
        errors, requests = _text(form, "block_errors"), _text(form, "block_requests")
        said = [f"{errors} errors"] if errors else []
        said += [f"{requests} req."] if requests else []
    return (said[0], " · ".join(said)) if said else ("", "")


FACES = {"access": _access, "waf": _waf, "blocking": _blocking, "limits": _limits}


@dataclass(frozen=True, slots=True)
class Mark:
    """What *Needs attention* says of this proxy, where in the row it belongs."""

    place: str
    severity: str
    text: str


@dataclass(frozen=True, slots=True)
class Module:
    key: str
    title: str
    #
    # Whether the protocol has it at all; without it the cable goes straight past.
    #
    applies: bool
    near: str = ""
    #
    # The same where the window is wide.
    #
    far: str = ""
    #
    # The group's own closed line, as the editor has it.
    #
    summary: str = ""
    #
    # `set`, `half` for one that only logs, `none`, or `accepted` for a gap
    # somebody accepted in *Protection review*.
    #
    look: str = "none"
    change: str = ""
    changed: str = ""
    mark: Mark | None = None
    href: str = ""

    @property
    def said(self) -> str:
        return _joined(self.summary, self.changed, self.mark.text if self.mark else "")


@dataclass(frozen=True, slots=True)
class Lamp:
    #
    # `up`, `down`, `part` (down on one node), `held`, `unknown` or `new`.
    #
    state: str
    title: str


@dataclass(frozen=True, slots=True)
class Row:
    name: str
    tape: str
    extra: str
    href: str
    backend: str
    more: int
    #
    # `open`, `some` or `none`: what colours the cable.
    #
    reach: str
    level: int
    modules: tuple[Module, ...]
    lamps: tuple[Lamp, ...]
    #
    # What stands across the modules instead of them, and why: out of service,
    # removed, written by hand, or not readable.
    #
    band: str = ""
    band_said: str = ""
    band_title: str = ""
    band_change: str = ""
    band_href: str = ""
    name_change: str = ""
    backend_change: str = ""
    backend_href: str = ""
    #
    # `changed`, `draft` or empty for the row as a whole, and what in words.
    #
    change: str = ""
    changed: str = ""
    by: str = ""
    advanced: str = ""
    differs: tuple[str, ...] = ()
    marks: tuple[Mark, ...] = ()
    #
    # Where the filter found it, when the row does not show it.
    #
    why: str = ""
    #
    # Of the settings the row shows and nothing else: two alike show the same
    # settings, whatever has happened to the nodes meanwhile.
    #
    settings: str = ""

    @property
    def dead(self) -> bool:
        """Whether no server of it takes traffic, by the nodes' own checks."""

        known = [lamp for lamp in self.lamps if lamp.state not in ("new", "unknown")]
        return bool(known) and all(lamp.state == "down" for lamp in known)

    @property
    def crowded(self) -> bool:
        return len(self.lamps) > MOST_LAMPS

    @property
    def _running(self) -> tuple[Lamp, ...]:
        return tuple(lamp for lamp in self.lamps if lamp.state != "new")

    @property
    def counted(self) -> str:
        """`6/7` where there are too many servers for a lamp each."""

        running = self._running
        if not self.crowded or not running:
            return ""
        #
        # None up of those nobody has said anything about would be a claim.
        #
        silent = all(lamp.state == "unknown" for lamp in running)
        up = "?" if silent else sum(lamp.state == "up" for lamp in running)
        return f"{up}/{len(running)}"

    @property
    def lamps_shown(self) -> tuple[Lamp, ...]:
        if not self.crowded:
            return self.lamps
        running = self._running
        if not running:
            return ()
        states = {lamp.state for lamp in running}
        worst = next((state for state in WORST_FIRST if state in states), "up")
        if worst == "down" and states != {"down"}:
            worst = "part"
        words = "\n".join(lamp.title for lamp in running if lamp.state != "up")
        return (Lamp(worst, words or "Every server is up"),)

    @property
    def coming(self) -> int:
        """Servers not running yet, as a number where the lamps are not drawn."""

        return sum(lamp.state == "new" for lamp in self.lamps) if self.crowded else 0

    def mark(self, place: str) -> Mark | None:
        return next((mark for mark in self.marks if mark.place == place), None)


MOST_LAMPS = 6
WORST_FIRST = ("down", "part", "held", "unknown", "up")


# - The lamps -----------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class NodeReport:
    """One node that runs the version shown, and what it says of its servers."""

    node: str
    holds_vip: bool | None
    members: Mapping[tuple[str, str], ServerHealth]
    #
    # Drains and maintenance it keeps but HAProxy does not hold, by GUID.
    #
    unapplied: Mapping[str, Any]


def node_report(entry: Mapping[str, Any]) -> NodeReport:
    status = entry.get("status")
    _said, rows = health.node_members(status)
    members = [health.member_health(row) for row in rows if health.is_member(row)]
    kept = status.get("server_state_unapplied") if isinstance(status, Mapping) else None
    return NodeReport(
        node=str(entry.get("name", "")),
        holds_vip=health.vip_owner(status),
        members={(member.backend, member.server): member for member in members},
        unapplied=kept if isinstance(kept, Mapping) else {},
    )


_TONES = {"healthy": "up", "critical": "down"}


def _lamp(server: Server, reports: Sequence[NodeReport], *, sourced: bool, silent: str) -> Lamp:
    """One server by every node that runs the version, in `server_card`'s own words."""

    states: list[str] = []
    said: list[str] = []
    for report in reports:
        kept = report.unapplied.get(server.guid)
        found = (
            server_card.lost(str(kept))
            if kept in ("drain", "maint")
            else server_card.cell(
                report.members.get((server.backend, server.position)),
                standby=not health.answers_for(sourced, report.holds_vip),
                named=server.named,
            )
        )
        state = "held" if found.label in ("DRAIN", "MAINT") else _TONES.get(found.tone, "unknown")
        if state != "unknown":
            states.append(state)
        said.append(f"{report.node} {found.label}" + (f" ({found.title})" if found.title else ""))
    title = f"{server.pool}/{server.address}: {', '.join(said) or silent}"
    if not states:
        return Lamp("unknown", title)
    if "held" in states:
        return Lamp("held", title)
    if "down" in states:
        return Lamp("down" if "up" not in states else "part", title)
    return Lamp("up", title)


# - The row -------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Surroundings:
    """What a cluster's rows have in common."""

    cluster: str
    #
    # Whether the panel shows *Next*; only there does a row say what changes.
    #
    next: bool
    editable: bool
    waf_offered: bool
    patching_offered: bool
    #
    # None when the version the visitors are served could not be read: what
    # differs from it is then not known, and nothing is marked as if it were.
    #
    running_read: bool = True
    groups: frozenset[str] = frozenset()
    reports: tuple[NodeReport, ...] = ()
    silent: str = "no node that runs this version has answered"
    levels: Mapping[str, int] = field(default_factory=dict)

    def facts(self, view: ObjectView) -> Facts | None:
        return facts(view.name, view.document, self.waf_offered, self.patching_offered)

    def page(self, name: str) -> str:
        return f"/proxies/{self.cluster}/{name}"


def digest(*parts: object) -> str:
    return blake2b("\0".join(map(str, parts)).encode(), digest_size=8).hexdigest()


def tape_of(view: ObjectView) -> tuple[str, str]:
    """The name visitors use, and what stands muted beside it."""

    if view.protocol in protection_review.SITES and view.hostnames:
        more = len(view.hostnames) - 1
        return view.hostnames[0], f"+{more}" if more else ""
    port = view.ports[0] if view.ports else ""
    return view.name, f"{view.protocol or ''} {port}".strip()


def _sentence(rows: Iterable[Setting], intro: str) -> str:
    """What differs, in the words of a version's *Changes*."""

    said = [
        f"{row.setting}: {row.before} → {row.after}"
        if row.before
        else f"{row.setting}: {row.after}"
        for row in rows
    ]
    if not said:
        return ""
    rest = f"; {len(said) - MOST_CHANGES} more" if len(said) > MOST_CHANGES else ""
    return f"{intro}: {'; '.join(said[:MOST_CHANGES])}{rest}"


MOST_CHANGES = 6
SAVED, DRAFT = "Not running yet", "Draft, does not go out until it is saved"


def build(
    around: Surroundings,
    *,
    shown: ObjectView,
    running: ObjectView | None,
    coming: ObjectView | None,
    draft: ObjectView | None = None,
    draft_removes: bool = False,
    linked: bool = True,
    renamed_to: str = "",
    accepted: Any = None,
    marks: Sequence[Mark] = (),
    differs: Sequence[str] = (),
    by: str = "",
    why: str = "",
) -> Row:
    """One proxy's row. `shown` is what is drawn; `running` and `coming` what it is held against.

    In *Next* a proxy that has a draft is drawn as the draft, marked as one:
    the dashes say that it does not go out.
    """

    view = shown
    vip_tls = view.addresses.vip_tls if view.addresses else ""
    known = around.facts(view)
    form, unsaid = _form(view.document, around.groups) if view.readable else (None, "")
    tape, extra = tape_of(view)
    gone = around.next and coming is None and draft is None
    saved: tuple[Setting, ...] = ()
    drafted: tuple[Setting, ...] = ()
    places: dict[str, str] = {}
    if around.next:
        if running is not None and coming is not None:
            saved = changes(running.document, coming.document)
        base = coming or running
        if draft is not None and base is not None:
            drafted = changes(base.document, draft.document)
        for rows, change in ((saved, "changed"), (drafted, "draft")):
            for row in rows:
                places[PLACES.get(row.key, CABLE)] = change
        if around.running_read and running is None:
            places[NAME] = "changed" if coming is not None else "draft"
        if draft_removes:
            places[NAME] = "draft"
    new = around.next and around.running_read and running is None

    def words(place: str) -> str:
        parts = (
            _sentence((row for row in saved if PLACES.get(row.key, CABLE) == place), SAVED),
            _sentence((row for row in drafted if PLACES.get(row.key, CABLE) == place), DRAFT),
        )
        return _joined(*parts)

    page = around.page(view.name) if linked else ""
    editing = around.next and around.editable and linked and not gone
    pool = known.pools[0] if known and known.pools else ""
    band = _band(view, form, gone=gone, renamed_to=renamed_to)
    changed = _joined(
        f"{SAVED}: a new proxy" if new and coming is not None else "",
        f"{DRAFT}: a new proxy" if new and coming is None else "",
        f"{DRAFT}: removal" if draft_removes else "",
        _sentence(saved, SAVED),
        _sentence(drafted, DRAFT),
    )
    return Row(
        name=view.name,
        tape=tape,
        extra=extra,
        href=f"{page}/edit" if editing else page,
        backend=pool
        or ("redirect" if known and known.protocol in protection_review.SITES else "—"),
        more=max(len(known.pools) - 1, 0) if known else 0,
        reach="none" if gone or known is None else "open" if known.everyone else "some",
        level=max((around.levels.get(name, 0) for name in view.runtime_backends or ()), default=0),
        modules=()
        if band
        else tuple(
            _module(
                key,
                form or {},
                vip_tls,
                known,
                change=places.get(key, ""),
                changed=words(key),
                accepted=accepted,
                mark=next((mark for mark in marks if mark.place == key), None),
                href=f"{page}/edit?open={key}" if editing else page,
            )
            for key in MODULES
        ),
        lamps=() if known is None else _lamps(around, known, view, running),
        band=band[0] if band else "",
        band_said=band[1] if band else "",
        band_title=_joined(band[2], words(SERVICE)) if band else "",
        band_change=places.get(SERVICE, "") if band and band[0] == "closed" else "",
        band_href=(f"{page}/edit?open=maintenance" if editing else page) if band else "",
        name_change=places.get(NAME, ""),
        backend_change=places.get(BACKEND, ""),
        backend_href=page,
        change="draft"
        if around.next and (draft is not None or draft_removes)
        else "changed"
        if places or gone
        else "",
        changed=changed,
        by=by,
        advanced=_joined(
            "Advanced config" if known and known.advanced else "",
            f"The form cannot show all of it: {unsaid}" if unsaid else "",
            words(ADVANCED),
        ),
        differs=tuple(differs),
        marks=tuple(marks),
        why=why,
        settings=digest(view.document, vip_tls, gone, draft is not None, draft_removes),
    )


def _band(
    view: ObjectView, form: Mapping[str, Any] | None, *, gone: bool, renamed_to: str
) -> tuple[str, str, str] | None:
    """What stands across the modules: its look, its words and its title."""

    if gone:
        said = f"Renamed to {renamed_to} in Next" if renamed_to else "Removed in Next"
        return "gone", said, "Runs until the next deploy"
    if form is None:
        return "unread", "Cannot be read", view.problem or "The form cannot read this proxy"
    if form.get("maintenance"):
        through = ", ".join(
            (
                *map(str, form.get("maintenance_through_from") or ()),
                *_lines(form, "maintenance_through_ranges"),
            )
        )
        said = _joined("Out of service", f"{through} let through" if through else "")
        return "closed", said, GROUPS["maintenance"].summary(form)
    return None


def _module(
    key: str,
    form: Mapping[str, Any],
    vip_tls: str,
    known: Facts | None,
    *,
    change: str,
    changed: str,
    accepted: Any,
    mark: Mark | None,
    href: str,
) -> Module:
    group = GROUPS[key]
    if _text(form, "protocol") not in group.protocols.split():
        return Module(key=key, title=group.title, applies=False)
    near, far = _tls(form, vip_tls) if key == "tls" else FACES[key](form)
    summary = _joined(group.summary(form), *(badge.text for badge in group.badges(form)))
    look = "half" if near == "WAF log" else "set" if near else "none"
    open_gaps = ACCEPTABLE.get(key, frozenset()) & (known.weaknesses if known else frozenset())
    if look == "none" and accepted is not None and open_gaps and open_gaps <= accepted.weaknesses:
        look = "accepted"
        summary = _joined(
            summary, f"Accepted by {accepted.accepted_by}, {moments.moment(accepted.accepted_at)}"
        )
    return Module(
        key=key,
        title=group.title,
        applies=True,
        near=near,
        far=far,
        summary=summary,
        look=look,
        change=change,
        changed=changed,
        mark=mark,
        href=href,
    )


def _lamps(
    around: Surroundings, known: Facts, view: ObjectView, running: ObjectView | None
) -> tuple[Lamp, ...]:
    """Each server as the nodes that run it see it; one no node runs yet says so.

    A node names a server by its place in the pool, so a state is only the
    right server's in the version the node runs. *Next* finds the server there
    by its pool and address.
    """

    before = around.facts(running) if running is not None else None
    there = {(server.pool, server.address): server for server in before.servers} if before else {}
    lamps = []
    for server in known.servers:
        runs = there.get((server.pool, server.address))
        if runs is None:
            unknown = not around.running_read
            words = "not known, the version that runs could not be read" if unknown else SAVED
            lamps.append(
                Lamp("unknown" if unknown else "new", f"{server.pool}/{server.address}: {words}")
            )
            continue
        lamps.append(
            _lamp(
                runs,
                around.reports,
                sourced=bool(running and running.sourced),
                silent=around.silent,
            )
        )
    return tuple(lamps)


def by_hand(
    name: str,
    *,
    hostnames: Collection[str],
    protocol: str,
    ports: Sequence[int],
    page: str,
    backends: Sequence[str] = (),
    marks: Sequence[Mark] = (),
    why: str = "",
) -> Row:
    """A proxy that is written by hand: that it is there, and that nothing here has judged it."""

    shown = next(iter(hostnames), name)
    more = len(hostnames) - 1
    port = ports[0] if ports else ""
    return Row(
        name=name,
        tape=shown,
        extra=(f"+{more}" if more > 0 else "") if hostnames else f"{protocol} {port}".strip(),
        href=page,
        backend=backends[0] if backends else "—",
        more=max(len(backends) - 1, 0),
        reach="none",
        level=0,
        modules=(),
        lamps=(),
        band="hand",
        band_said=protection_review.BY_KEY["manual"].label,
        band_title="As the newest version has it",
        band_href=page,
        marks=tuple(marks),
        why=why,
        settings=digest(name, *hostnames, protocol, *ports),
    )
