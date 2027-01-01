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

import re
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from hashlib import blake2b
from typing import Any
from urllib.parse import urlencode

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
# The fields of each place. What the form has no field for is the cable's.
#
_KEYS: Mapping[str, frozenset[str]] = {
    place: frozenset(key for key, where in PLACES.items() if where == place)
    | (frozenset({""}) if place == CABLE else frozenset())
    for place in dict.fromkeys(PLACES.values())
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


def inherited(before: ObjectView, after: ObjectView, groups: frozenset[str]) -> tuple[Setting, ...]:
    """What the network changes for a proxy whose own document says nothing of it.

    The address it is reached on, the one its traffic leaves from, and the TLS
    versions where the proxy leaves them to its VIP.
    """

    one, other = before.addresses, after.addresses
    if one is None or other is None or one == other:
        return ()
    found = []
    if one.vip.address != other.vip.address:
        found.append(("VIP address", one.vip.address, other.vip.address, "vip"))
    if one.source and other.source and one.source.address != other.source.address:
        found.append(("Source address", one.source.address, other.source.address, "source"))
    if one.vip_tls != other.vip_tls and after.protocol == "https":
        own = {
            _text(_form(view.document, groups)[0] or {}, "listen_tls_policy")
            for view in (before, after)
        }
        if own == {""}:
            words = setting_changes.WORDS["listen_tls_policy"]
            said = [
                words[tls] if tls else setting_changes.NOT_SET
                for tls in (one.vip_tls, other.vip_tls)
            ]
            found.append(("The VIP's TLS versions", said[0], said[1], "listen_tls_policy"))
    return tuple(
        Setting(
            after.name,
            setting,
            was or setting_changes.NOT_SET,
            now or setting_changes.NOT_SET,
            key=key,
        )
        for setting, was, now, key in found
    )


def differences(
    before: ObjectView, after: ObjectView, groups: frozenset[str]
) -> tuple[Setting, ...]:
    """Everything a visitor would meet otherwise: the proxy's own settings, and the network's."""

    return (*changes(before.document, after.document), *inherited(before, after, groups))


def alike(one: ObjectView, other: ObjectView, groups: frozenset[str]) -> bool:
    return one.document == other.document and not inherited(one, other, groups)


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
    accepted_at: str = ""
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
    pool: str = ""
    address: str = ""

    @property
    def server(self) -> str:
        """Whose it is: between two answers, a lamp is only ever the same server's."""

        return f"{self.pool}/{self.address}"


WORST_FIRST = ("down", "part", "held", "unknown", "up")


@dataclass(frozen=True, slots=True)
class Lights:
    """Some servers' lamps: one each while there is room for `most`, and then a number."""

    every: tuple[Lamp, ...]
    most: int

    @property
    def crowded(self) -> bool:
        return len(self.every) > self.most

    @property
    def servers(self) -> str:
        return digest(*(lamp.server for lamp in self.every))

    @property
    def _running(self) -> tuple[Lamp, ...]:
        return tuple(lamp for lamp in self.every if lamp.state != "new")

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
    def worst(self) -> str:
        """What the servers that run come to; `down` is all of them. Empty where none runs."""

        states = {lamp.state for lamp in self._running}
        if not states:
            return ""
        worst = next((state for state in WORST_FIRST if state in states), "up")
        return "part" if worst == "down" and states != {"down"} else worst

    @property
    def shown(self) -> tuple[Lamp, ...]:
        if not self.crowded:
            return self.every
        running, worst = self._running, self.worst
        if not running:
            return ()
        words = "\n".join(lamp.title for lamp in running if lamp.state != "up")
        return (Lamp(worst, words or "Every server is up"),)

    @property
    def coming(self) -> int:
        """Servers not running yet, as a number where the lamps are not drawn."""

        return sum(lamp.state == "new" for lamp in self.every) if self.crowded else 0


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
    # `changed`, `draft`, `since` or empty for the row as a whole, and what in words.
    #
    change: str = ""
    changed: str = ""
    by: str = ""
    #
    # Whether that was the reader: their own change is no news to them.
    #
    mine: bool = False
    advanced: str = ""
    differs: tuple[str, ...] = ()
    removed_since: bool = False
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
    #
    # The address it is reached at, and the name that has; empty for a proxy
    # written by hand, whose address nothing here reads.
    #
    vip: str = ""
    vip_title: str = ""

    @property
    def dead(self) -> bool:
        """Whether no server of it takes traffic, by the nodes' own checks."""

        known = [lamp for lamp in self.lamps if lamp.state not in ("new", "unknown")]
        return bool(known) and all(lamp.state == "down" for lamp in known)

    @property
    def unplugged(self) -> bool:
        """Whether its cable leads nowhere: no server, or no such proxy in what is shown."""

        return self.dead or self.band in ("gone", "absent")

    @property
    def lights(self) -> Lights:
        tagged = self.differs or self.advanced or self.change == "draft"
        return Lights(self.lamps, MOST_BESIDE_A_TAG if tagged else MOST_LAMPS)

    def mark(self, place: str) -> Mark | None:
        return next((mark for mark in self.marks if mark.place == place), None)


MOST_LAMPS = 6
#
# At 1200 pixels a tag and more lamps than these do not both have room.
#
MOST_BESIDE_A_TAG = 3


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
        state = "unknown"
    elif "held" in states:
        state = "held"
    elif "down" in states:
        state = "down" if "up" not in states else "part"
    else:
        state = "up"
    return Lamp(state, title, server.pool, server.address)


# - The row -------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Surroundings:
    """What a cluster's rows have in common."""

    cluster: str
    #
    # Whether the panel shows *Next*; only there does a row say what changes.
    #
    next: bool
    #
    # The earlier version that is drawn (`v21`), or empty: its rows say what
    # *Now* has otherwise, and nothing of the moment.
    #
    then: str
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
    #
    # The panel's own page of a proxy, and where the editor leads back to when
    # it is opened from here: both keep what the reader has asked for.
    #
    opens: Callable[[str], str] = str
    back: Callable[[str], str] = str
    time: str = ""

    def facts(self, view: ObjectView) -> Facts | None:
        return facts(view.name, view.document, self.waf_offered, self.patching_offered)

    def form(self, view: ObjectView) -> Mapping[str, Any] | None:
        """What the form shows of it."""

        return _form(view.document, self.groups)[0]

    def page(self, name: str) -> str:
        return f"/proxies/{self.cluster}/{name}"

    def edits(self, name: str, **where: str) -> str:
        """The editor, at a group or a field of it, with the way back here."""

        return f"{self.page(name)}/edit?{urlencode({**where, 'back': self.back(name)})}"

    def reads(self, drawn: Drawn, part: str) -> str:
        """The settings of one part, to be read: where there is no editor to lead to.

        With what is drawn, as *Next* stands still under its reader: the page
        that is opened can then say that it has other settings by now.
        """

        asked = {**({"time": self.time} if self.time else {}), "part": part, "of": drawn.said}
        return f"/panel/{self.cluster}/{drawn.versions.shown.name}/settings?{urlencode(asked)}"


def digest(*parts: object) -> str:
    return blake2b("\0".join(map(str, parts)).encode(), digest_size=8).hexdigest()


def tape_of(view: ObjectView) -> tuple[str, str]:
    """The name visitors use, and what stands muted beside it."""

    if view.protocol in protection_review.SITES and view.hostnames:
        more = len(view.hostnames) - 1
        return view.hostnames[0], f"+{more}" if more else ""
    port = view.ports[0] if view.ports else ""
    return view.name, f"{view.protocol or ''} {port}".strip()


def sentence(rows: Iterable[Setting], intro: str, most: int = 6) -> str:
    """What differs, in the words of a version's *Changes*."""

    said = [
        f"{row.setting}: {row.before} → {row.after}"
        if row.before
        else f"{row.setting}: {row.after}"
        for row in rows
    ]
    if not said:
        return ""
    rest = f"; {len(said) - most} more" if len(said) > most else ""
    return f"{intro}: {'; '.join(said[:most])}{rest}"


SAVED, DRAFT = "Not running yet", "Draft, does not go out until it is saved"
SINCE = "Since then"


@dataclass(frozen=True, slots=True)
class Versions:
    """One proxy in the versions a view holds against each other.

    `shown` is what is drawn; `running` and `coming` what it is held against.
    In *Next* a proxy that has a draft is drawn as the draft, marked as one:
    the dashes say that it does not go out. `edited` is what its form opens
    with, in *Now* too: the newest there is of it, or None where it is removed.
    """

    shown: ObjectView
    running: ObjectView | None
    coming: ObjectView | None
    draft: ObjectView | None = None
    draft_removes: bool = False
    edited: ObjectView | None = None
    #
    # Only what runs has it, and the earlier version that is shown does not.
    #
    absent: bool = False


@dataclass(frozen=True, slots=True)
class Drawn:
    """What is read of one proxy before anything is laid out: its row and its own page share it."""

    versions: Versions
    known: Facts | None
    form: Mapping[str, Any] | None
    #
    # Why the form cannot say everything the document does; empty when it can.
    #
    unsaid: str
    vip_tls: str
    #
    # Where it is reached and where its traffic leaves from, by the network.
    #
    reached: tuple[str, str]
    gone: bool
    new: bool
    editing: bool
    saved: tuple[Setting, ...]
    drafted: tuple[Setting, ...]
    #
    # In an earlier version: that what runs is held against it, and what has
    # become of the proxy itself since, `added` or `removed`.
    #
    earlier: bool = False
    fate: str = ""
    #
    # Of what can be read of it, and not of how far it has come.
    #
    said: str = ""

    def change(self, keys: Collection[str]) -> tuple[str, str]:
        """How these fields differ from what runs - `changed`, `draft` or not at all - and in words."""

        saved = [row for row in self.saved if row.key in keys]
        drafted = [row for row in self.drafted if row.key in keys]
        if self.earlier:
            return "since" if saved else "", sentence(saved, SINCE)
        kind = "draft" if drafted else "changed" if saved else ""
        return kind, _joined(sentence(saved, SAVED), sentence(drafted, DRAFT))

    @property
    def changed(self) -> str:
        """Everything that differs, in one line."""

        versions = self.versions
        if self.earlier:
            return f"{SINCE}: {self.fate}" if self.fate else sentence(self.saved, SINCE)
        return _joined(
            f"{SAVED}: a new proxy" if self.new and versions.coming is not None else "",
            f"{DRAFT}: a new proxy" if self.new and versions.coming is None else "",
            f"{DRAFT}: removal" if versions.draft_removes else "",
            sentence(self.saved, SAVED),
            sentence(self.drafted, DRAFT),
        )

    @property
    def settings(self) -> str:
        """Of the settings shown and nothing else: two alike show the same ones."""

        versions = self.versions
        return digest(
            versions.shown.document,
            self.vip_tls,
            *self.reached,
            self.gone,
            versions.absent,
            versions.draft is not None,
            versions.draft_removes,
        )


def reached(view: ObjectView) -> tuple[str, str]:
    at = view.addresses
    if at is None:
        return "", ""
    return at.vip.address, at.source.address if at.source else ""


def read(around: Surroundings, versions: Versions, *, linked: bool = True) -> Drawn:
    view, running, coming, draft = (
        versions.shown,
        versions.running,
        versions.coming,
        versions.draft,
    )
    form, unsaid = _form(view.document, around.groups) if view.readable else (None, "")
    gone = around.next and coming is None and draft is None
    saved: tuple[Setting, ...] = ()
    drafted: tuple[Setting, ...] = ()
    if around.next:
        if running is not None and coming is not None:
            saved = differences(running, coming, around.groups)
        base = coming or running
        if draft is not None and base is not None:
            drafted = changes(base.document, draft.document)
    elif around.then and running is not None:
        saved = differences(view, running, around.groups)
    fate = ""
    if around.then and around.running_read:
        fate = "added" if versions.absent else "removed" if running is None else ""
    vip_tls = view.addresses.vip_tls if view.addresses else ""
    return Drawn(
        versions=versions,
        known=around.facts(view),
        form=form,
        unsaid=unsaid,
        vip_tls=vip_tls,
        reached=reached(view),
        gone=gone,
        new=around.next and around.running_read and running is None,
        editing=around.editable and linked and versions.edited is not None,
        saved=saved,
        drafted=drafted,
        earlier=bool(around.then),
        fate=fate,
        said=digest(view.document, vip_tls, *reached(view)),
    )


def backend_edits(around: Surroundings, drawn: Drawn, pool: str) -> str:
    """The editor, at the servers of one backend, or at the redirect of a proxy that has none.

    Empty when that cannot be changed here.
    """

    if not drawn.editing or drawn.form is None:
        return ""
    #
    # The form holds the newest settings: a backend that only what runs has is
    # not in it, nor the servers of one that is written by hand since.
    #
    newest = drawn.versions.edited
    form = (around.form(newest) if newest is not None and newest.readable else None) or {}
    if form.get("handwritten_pool"):
        return ""
    name = drawn.versions.shown.name
    if not pool:
        return around.edits(name, open="route:/")
    key = next((key for key, name in preview.pool_names(form).items() if name == pool), None)
    where = {} if key is None else {"focus": "servers" if key == "0" else f"pool-{key}-servers"}
    return around.edits(name, **where)


def build(
    around: Surroundings,
    drawn: Drawn,
    *,
    renamed_to: str = "",
    accepted: Any = None,
    marks: Sequence[Mark] = (),
    differs: Sequence[str] = (),
    by: str = "",
    mine: bool = False,
    why: str = "",
) -> Row:
    """One proxy's row."""

    versions, known, form = drawn.versions, drawn.known, drawn.form
    view, draft, draft_removes = versions.shown, versions.draft, versions.draft_removes
    gone = drawn.gone
    tape, extra = tape_of(view)

    def change(place: str) -> tuple[str, str]:
        return drawn.change(_KEYS[place])

    name_change = change(NAME)[0]
    if drawn.new:
        name_change = "changed" if versions.coming is not None else "draft"
    if draft_removes:
        name_change = "draft"
    if drawn.fate:
        name_change = "since"
    page = around.opens(view.name)
    pool = known.pools[0] if known and known.pools else ""

    def reads(part: str) -> str:
        """The part itself, in the drawer; the open proxy where there is nothing of it to read."""

        return page if form is None or versions.absent else around.reads(drawn, part)

    site = bool(known and known.protocol in protection_review.SITES)
    backend_part = f"backend:{pool}" if pool else "route:/" if site else ""
    band = (
        ("absent", f"Not in {around.then}, added later", "")
        if versions.absent
        else _band(view, form, gone=gone, renamed_to=renamed_to)
    )
    changed = drawn.changed
    return Row(
        name=view.name,
        tape=tape,
        extra=extra,
        href=page,
        backend=pool or ("redirect" if site else "—"),
        more=max(len(known.pools) - 1, 0) if known else 0,
        reach="none"
        if gone or versions.absent or known is None
        else "open"
        if known.everyone
        else "some",
        #
        # Traffic is of the moment: an earlier version's cables are all alike.
        #
        level=1
        if around.then
        else max((around.levels.get(name, 0) for name in view.runtime_backends or ()), default=0),
        modules=()
        if band
        else tuple(
            module(
                around,
                drawn,
                key,
                accepted=accepted,
                mark=next((mark for mark in marks if mark.place == key), None),
                otherwise=reads(key),
            )
            for key in MODULES
        ),
        lamps=() if known is None or around.then else _lamps(around, known, view, versions.running),
        band=band[0] if band else "",
        band_said=band[1] if band else "",
        band_title=_joined(band[2], change(SERVICE)[1]) if band else "",
        band_change=change(SERVICE)[0] if band and band[0] == "closed" else "",
        band_href=""
        if not band
        else around.edits(view.name, open="maintenance")
        if drawn.editing and band[0] == "closed"
        else reads("maintenance")
        if band[0] == "closed"
        else page,
        name_change=name_change,
        backend_change=change(BACKEND)[0],
        backend_href=backend_edits(around, drawn, pool)
        or (reads(backend_part) if backend_part else page),
        change="since"
        if drawn.earlier and (drawn.saved or drawn.fate)
        else "draft"
        if around.next and (draft is not None or draft_removes)
        else "changed"
        if drawn.saved or drawn.new or gone
        else "",
        changed=changed,
        by=by,
        mine=mine,
        advanced=_joined(
            "Advanced config" if known and known.advanced else "",
            f"The form cannot show all of it: {drawn.unsaid}" if drawn.unsaid else "",
            change(ADVANCED)[1],
        ),
        differs=tuple(differs),
        removed_since=drawn.fate == "removed",
        marks=tuple(marks),
        why=why,
        settings=drawn.settings,
        vip=view.addresses.vip.shown if view.addresses else "",
        vip_title=view.addresses.vip.label if view.addresses else "",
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


def _face(form: Mapping[str, Any], key: str, vip_tls: str) -> tuple[str, str, str]:
    """What one part of the protection says, short and in full, and its look."""

    near, far = _tls(form, vip_tls) if key == "tls" else FACES[key](form)
    return near, far, "half" if near == "WAF log" else "set" if near else "none"


def module(
    around: Surroundings,
    drawn: Drawn,
    key: str,
    *,
    accepted: Any,
    mark: Mark | None,
    otherwise: str = "",
) -> Module:
    """One part of the protection; `otherwise` is where it leads when it cannot be changed here."""

    form, known, group = drawn.form or {}, drawn.known, GROUPS[key]
    if _text(form, "protocol") not in group.protocols.split():
        return Module(key=key, title=group.title, applies=False)
    near, far, look = _face(form, key, drawn.vip_tls)
    summary = _joined(group.summary(form), *(badge.text for badge in group.badges(form)))
    open_gaps = ACCEPTABLE.get(key, frozenset()) & (known.weaknesses if known else frozenset())
    accepted_at = ""
    if look == "none" and accepted is not None and open_gaps and open_gaps <= accepted.weaknesses:
        look = "accepted"
        accepted_at = moments.moment(accepted.accepted_at)
        summary = _joined(summary, f"Accepted by {accepted.accepted_by}, {accepted_at}")
    change, changed = drawn.change(_KEYS[key])
    return Module(
        key=key,
        title=group.title,
        applies=True,
        near=near,
        far=far,
        summary=summary,
        look=look,
        accepted_at=accepted_at,
        change=change,
        changed=changed,
        mark=mark,
        href=around.edits(drawn.versions.shown.name, open=key) if drawn.editing else otherwise,
    )


#
# What a heading orders the rows by. Read without drawing them: a rack draws one
# page of its rows, and orders all of them. None, which comes last, is a row that
# shows nothing in that place.
#
LOOKS = ("none", "half", "set")


def part_stands(around: Surroundings, view: ObjectView, key: str) -> tuple[Any, ...] | None:
    """One part of the protection, unset first, and those that say the same together."""

    form = around.form(view) if view.readable else None
    if form is None or form.get("maintenance"):
        return None
    if _text(form, "protocol") not in GROUPS[key].protocols.split():
        return None
    near, _far, look = _face(form, key, view.addresses.vip_tls if view.addresses else "")
    #
    # Numbers as numbers, so 20 comes before 100.
    #
    words = tuple(
        int(part) if index % 2 else part.casefold()
        for index, part in enumerate(re.split(r"([0-9]+)", near))
    )
    return LOOKS.index(look), words


def servers_stand(around: Surroundings, view: ObjectView, running: ObjectView | None) -> int | None:
    """How its servers stand, by the lamps the row has, trouble first."""

    known = around.facts(view)
    if known is None or around.then:
        return None
    worst = Lights(_lamps(around, known, view, running), 0).worst
    return WORST_FIRST.index(worst) if worst else None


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
                Lamp(
                    "unknown" if unknown else "new",
                    f"{server.pool}/{server.address}: {words}",
                    server.pool,
                    server.address,
                )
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
