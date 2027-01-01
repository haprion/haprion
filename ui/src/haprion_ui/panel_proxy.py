"""One proxy opened in the panel: its cable at full length, with every route and its servers (B641).

The row on the rack, seen close up. It is drawn from what `panel_rows` reads
of the proxy, so the two cannot differ: the same modules, the same marks for
what does not run yet, the same lamps. What is added is what the row has no
room for - a few lines per module, the maintenance page, the headers, and the
routes, each to its backend.

*Test a path* is the engine's answer (`path_question`), asked of the document
that is drawn. Which branch lights up is that answer's route, not a rule here.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from haprion.config import DEFAULT_ABUSE_WINDOW
from haprion.own_listener import HTTP_PORTS

from haprion_ui import preview
from haprion_ui.editor import PoolFields
from haprion_ui.form_groups import BLOCKS, GROUPS, LISTEN_POLICIES, POOL_BLOCKS, waf_exception_count
from haprion_ui.objects import ObjectView
from haprion_ui.panel_reading import Step
from haprion_ui.panel_rows import (
    MODULES,
    TLS_VERSIONS,
    Drawn,
    Lights,
    Mark,
    Module,
    Row,
    Surroundings,
    backend_edits,
    differences,
    digest,
    module,
    sentence,
)
from haprion_ui.path_question import PathQuestion, path_question
from haprion_ui.protection_review import SITES

#
# A long name takes two lines, and there is room for six.
#
MOST_NAMES = 2
MOST_LAMPS = 4
#
# A route takes this much of the drawing's height, and this many of them are
# drawn around the cable's middle; more go on below it.
#
PITCH, MIDDLE = 36, 6


@dataclass(frozen=True, slots=True)
class Box:
    module: Module
    lines: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Branch:
    """One route: what it matches and where it goes."""

    path: str
    #
    # Said where another route has the same path, which this one takes only as it is written.
    #
    exact: bool
    title: str
    #
    # A backend's name, or where the visitor is sent instead.
    #
    backend: str
    redirect: str
    href: str
    backend_href: str
    lights: Lights
    group: str
    pool: str
    change: str = ""
    backend_change: str = ""
    #
    # Whether the tested path goes here; None when none is tested.
    #
    hit: bool | None = None


@dataclass(frozen=True, slots=True)
class Tool:
    label: str
    href: str
    #
    # A question about what is on the page, asked in the drawer.
    #
    drawer: bool = False


@dataclass(frozen=True, slots=True)
class Opened:
    row: Row
    boxes: tuple[Box, ...]
    branches: tuple[Branch, ...]
    #
    # None where nothing is routed by path.
    #
    path: PathQuestion | None
    #
    # In words, under the cable: what the settings drawn do not say themselves.
    #
    said: tuple[str, ...]
    #
    # Of the proxy in the newest version: whether another one changes it.
    #
    stored: str
    tools: tuple[Tool, ...] = ()
    #
    # What each node on another version has instead, and what a publish moved
    # under the work: as of now, whatever is drawn.
    #
    notes: tuple[str, ...] = ()
    #
    # What is drawn, as the form has it, for the settings to be read from, and
    # what the cluster makes of the fields that are left to it.
    #
    form: Mapping[str, Any] | None = None
    also: Mapping[str, str] = field(default_factory=dict)
    #
    # That there is more to it than the form has, which is among `said` too.
    #
    beyond: tuple[str, ...] = ()
    #
    # The settings it is held against, as the marks on the cable are.
    #
    steps: tuple[Step, ...] = ()
    #
    # Which settings these are, for a page that was opened from older ones.
    #
    of: str = ""

    @property
    def frames(self) -> frozenset[str]:
        """The kinds of frame its cable has: `changed`, `draft` or `since`."""

        drawn = (
            self.row.band_change,
            *(box.module.change for box in self.boxes if box.module.applies),
            *(one for branch in self.branches for one in (branch.change, branch.backend_change)),
        )
        return frozenset(drawn) - {""}

    @property
    def height(self) -> int:
        return PITCH * len(self.branches)

    @property
    def tall(self) -> bool:
        return len(self.branches) > MIDDLE

    @property
    def start(self) -> int:
        """Where the cable comes in among the branches."""

        return PITCH * min(len(self.branches), MIDDLE) // 2

    def branch_at(self, index: int) -> int:
        return PITCH * index + PITCH // 2


# - The boxes -----------------------------------------------------------------


def _text(form: Mapping[str, Any], key: str) -> str:
    return str(form.get(key) or "").strip()


def _lines(form: Mapping[str, Any], key: str) -> list[str]:
    return [line.strip() for line in _text(form, key).splitlines() if line.strip()]


def _names(form: Mapping[str, Any], groups: str, ranges: str) -> str:
    return ", ".join((*map(str, form.get(groups) or ()), *_lines(form, ranges)))


def _number(count: int, one: str) -> str:
    return f"{count} {one}{'' if count == 1 else 's'}" if count else ""


def _access(form: Mapping[str, Any]) -> list[str]:
    who = _names(form, "allow_from", "allow_ranges") or "Everywhere"
    return [who, *(badge.text for badge in GROUPS["access"].badges(form))]


def _waf(form: Mapping[str, Any]) -> list[str]:
    does = {"block": "blocks", "log": "logs"}
    crs, patching = does.get(_text(form, "waf_mode")), does.get(_text(form, "waf_patching"))
    if crs is None and patching is None:
        return []
    observes = _text(form, "waf_observe")
    return [
        f"CRS {crs}" if crs else "",
        f"Patching {patching}" if patching else "",
        _number(waf_exception_count(form), "exception"),
        f"Observing {observes}" if crs and observes else "",
    ]


def _blocking(form: Mapping[str, Any]) -> list[str]:
    counted = (
        (("block_connections", "conn."),)
        if _text(form, "protocol") == "tcp"
        else (("block_requests", "requests"), ("block_errors", "errors"))
    )
    said = [f"{_text(form, key)} {what}" for key, what in counted if _text(form, key)]
    return [*said, f"blocked {_text(form, 'block_for')}"] if said else []


def _limits(form: Mapping[str, Any]) -> list[str]:
    rate = _text(form, "rate_limit")
    paths = len([path for path in form.get("limit_path") or () if str(path).strip()])
    lengths = (
        ("Body", "max_request_body"),
        ("Path", "max_path_length"),
        ("Query", "max_query_length"),
    )
    return [
        f"{rate} per {_text(form, 'rate_window') or DEFAULT_ABUSE_WINDOW}" if rate else "",
        _number(paths, "path limit"),
        *(f"{name} ≤ {_text(form, key)}" for name, key in lengths if _text(form, key)),
    ]


def _maintenance(form: Mapping[str, Any]) -> list[str]:
    if not form.get("maintenance"):
        return []
    through = _names(form, "maintenance_through_from", "maintenance_through_ranges")
    return ["Out of service", f"{through} let through" if through else ""]


def _headers(form: Mapping[str, Any]) -> list[str]:
    pools = [form, *(form.get("pools") or ())]
    counted = (("request_headers", "requests"), ("response_headers", "responses"))
    return [
        f"{count} on {what}"
        for key, what in counted
        if (count := sum(len(_lines(pool, key)) for pool in pools))
    ]


LINES = {
    "access": _access,
    "waf": _waf,
    "maintenance": _maintenance,
    "blocking": _blocking,
    "limits": _limits,
    "headers": _headers,
}
NOTHING = {
    "access": "Everywhere",
    "waf": "Off",
    "maintenance": "Serving",
    "blocking": "Off",
    "limits": "No limits",
    "headers": "None",
}
FRONTEND = "Frontend"


def _frontend(
    around: Surroundings, drawn: Drawn, tls: Module, form: Mapping[str, Any], change: str
) -> Box:
    view = drawn.versions.shown
    protocol = _text(form, "protocol") or str(view.protocol or "")
    if protocol in SITES:
        names = [*view.hostnames]
        if len(names) > MOST_NAMES:
            names = [names[0], f"+{len(names) - 1} more"]
        policy = _text(form, "listen_tls_policy") or drawn.vip_tls
        version = TLS_VERSIONS.get(policy, "")
        spoken = (
            f"TLS {version}".strip() + (" · HSTS" if form.get("hsts") else "")
            if protocol == "https"
            else protocol.upper()
        )
    else:
        port = _text(form, "tcp_port") or HTTP_PORTS.get(protocol)
        port = port or preview.OWN_PORTS.get(protocol) or next(iter(view.ports), "")
        names, spoken = [f"port {port}"] if port else [], protocol.upper()
    vip = view.addresses.vip_name if view.addresses else ""
    keys = {*BLOCKS["frontend"], *BLOCKS["tls"]}
    kind, words = drawn.change(keys)
    return Box(
        Module(
            key="frontend",
            title=FRONTEND,
            applies=True,
            look="tape",
            summary=" · ".join((*view.hostnames, tls.summary)) if tls.applies else "",
            change=change or kind,
            changed=words,
            mark=tls.mark,
            href=around.edits(view.name) if drawn.editing else around.reads(drawn, "frontend"),
        ),
        (*names, spoken, f"VIP {vip}" if vip else ""),
    )


def _boxes(
    around: Surroundings, drawn: Drawn, row: Row, accepted: Any, marks: Sequence[Mark]
) -> tuple[Box, ...]:
    form = drawn.form or {}

    def of(key: str) -> Module:
        mark = next((mark for mark in marks if mark.place == key), None)
        if key in MODULES:
            return module(
                around,
                drawn,
                key,
                accepted=accepted,
                mark=mark,
                otherwise=around.reads(drawn, key),
            )
        group = GROUPS[key]
        applies = _text(form, "protocol") in group.protocols.split()
        change, changed = drawn.change(frozenset(BLOCKS[key]))
        said = any(LINES[key](form))
        return Module(
            key=key,
            title=group.title,
            applies=applies,
            summary=group.summary(form),
            look="closed" if said and key == "maintenance" else "set" if said else "none",
            change=change,
            changed=changed,
            href=around.edits(row.name, open=key) if drawn.editing else around.reads(drawn, key),
        )

    found = [_frontend(around, drawn, of("tls"), form, row.name_change)]
    for key, lines in LINES.items():
        box = of(key)
        said = tuple(line for line in lines(form) if line) if box.applies else ()
        if box.applies and not said:
            said = (NOTHING[key],)
        if box.look == "accepted":
            said = (*said, f"Accepted {box.accepted_at.partition(' ')[0]}")
        found.append(Box(box, said))
    return tuple(found)


# - The branches --------------------------------------------------------------

_POOL = frozenset(PoolFields.model_fields) - {"backend", *BLOCKS["headers"]}
#
# What stands with the backend and is the proxy's own: with its first one.
#
OF_THE_FIRST = frozenset(key for block in POOL_BLOCKS for key in BLOCKS[block]) - frozenset(
    PoolFields.model_fields
)


def _pools(form: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Each pool's own fields, by its name: its place among the others says nothing of it."""

    names = preview.pool_names(form)
    found = {names["0"]: form}
    found.update({names[str(pool["key"])]: pool for pool in form.get("pools") or ()})
    return {name: {key: pool.get(key) for key in _POOL} for name, pool in found.items()}


#
# What matches everything else is written on the form as `/`, whatever it is called.
#
DEFAULT = ("prefix", "/")


def _routes(form: Mapping[str, Any]) -> dict[tuple[str, str], tuple[str, str, str]]:
    """Each route by what it matches: where it goes and what is said of it, in the form's words."""

    names = preview.pool_names(form)
    cards = [
        {**card, "path": _path(card["path"])}
        for card in preview.route_cards(form)
        if str(card["path"]).strip()
    ]
    cards.append(
        {
            "path": "/",
            "match": "prefix",
            "to": form.get("default_to") or preview.FIRST_POOL,
            "server": _text(form, "default_server"),
            "location": _text(form, "default_location"),
            "status": _text(form, "default_status"),
            "keep": form.get("default_keep"),
        }
    )
    found = {}
    for card in cards:
        away = card["to"] == preview.REDIRECT
        found[(str(card["match"]), str(card["path"]))] = (
            "" if away else names.get(str(card["to"]).removeprefix("pool:"), ""),
            str(card["location"]) if away else "",
            preview.route_summary(card, names),
        )
    return found


def _path(path: str) -> str:
    return path.strip().rstrip("/") or "/"


type Said = Mapping[Any, Any]


@dataclass(frozen=True, slots=True)
class Steps:
    """The routes, or the pools, that are drawn, and each step they have come by."""

    own: Said
    steps: tuple[tuple[str, Said, Said], ...]

    def change(self, key: Any) -> str:
        """`changed` where it does not run yet, `draft` where it is not saved, which comes last; `since`."""

        found = [name for name, before, after in self.steps if before.get(key) != after.get(key)]
        return found[-1] if found else ""


def _held(around: Surroundings, drawn: Drawn) -> tuple[tuple[str, ObjectView, ObjectView], ...]:
    """Each step what is drawn has come by, or what has come after it: how it is marked, and its two sides."""

    versions = drawn.versions
    running, coming, draft = versions.running, versions.coming, versions.draft
    found: list[tuple[str, ObjectView | None, ObjectView | None]] = []
    if around.then:
        found.append(("since", versions.shown, running))
    elif around.next:
        found.append(("changed", running, coming))
        if draft is not None:
            found.append(("draft", running if coming is None else coming, versions.shown))
    return tuple(
        (kind, before, after)
        for kind, before, after in found
        if before is not None and after is not None and before.readable and after.readable
    )


def _steps(around: Surroundings, drawn: Drawn, read: Callable[[Mapping[str, Any]], Said]) -> Steps:
    return Steps(
        read(drawn.form or {}),
        tuple(
            (kind, read(before), read(after))
            for kind, one, other in _held(around, drawn)
            if (before := around.form(one)) is not None
            and (after := around.form(other)) is not None
        ),
    )


def _branches(
    around: Surroundings, drawn: Drawn, row: Row, path: PathQuestion | None
) -> tuple[Branch, ...]:
    form, name = drawn.form or {}, row.name
    site = _text(form, "protocol") in SITES
    #
    # The form holds the newest settings: a route that only what runs has is not in it.
    #
    newest = drawn.versions.edited
    edited = (around.form(newest) if newest is not None and newest.readable else None) or {}
    keys = {pool: key for key, pool in preview.pool_names(edited).items()}
    there = _routes(edited)
    routes, pools = _steps(around, drawn, _routes), _steps(around, drawn, _pools)
    first, firsts = preview.pool_names(form)["0"], drawn.change(OF_THE_FIRST)[0]
    changes = {
        pool: "draft" if "draft" in kinds else next(filter(None, kinds), "")
        for pool in pools.own
        for kinds in ((pools.change(pool), firsts if pool == first else ""),)
    }
    order = [*(route for route in routes.own if route != DEFAULT), DEFAULT]
    route = path.route if path else None
    hit = (route.match, _path(route.path)) if route else None
    found = []
    for match, where in order:
        key = (match, where)
        pool, location, summary = routes.own[key]
        group = "route:/" if key == DEFAULT else f"route:{match}:{where}"
        said = where if site else "everything"
        if site and key == DEFAULT and len(order) > 1:
            said = "everything else"
        found.append(
            Branch(
                group=group if site else "",
                pool=keys.get(pool, ""),
                path=said,
                exact=match == "exact" and ("prefix", where) in routes.own,
                title=f"{where} · {summary}"
                if key != DEFAULT
                else "Everything else"
                if len(order) > 1
                else "Everything",
                backend=pool,
                redirect=location.partition("://")[2] or location,
                href=around.edits(name, **({"open": group} if key in there else {}))
                if drawn.editing and site
                else around.reads(drawn, group)
                if site
                else "",
                backend_href=backend_edits(around, drawn, pool)
                or around.reads(drawn, f"backend:{pool}")
                if pool
                else "",
                lights=Lights(tuple(lamp for lamp in row.lamps if lamp.pool == pool), MOST_LAMPS),
                change=routes.change(key),
                backend_change=changes.get(pool, ""),
                hit=None if hit is None else hit == key,
            )
        )
    return tuple(found)


# - The page ------------------------------------------------------------------


def _about(view: ObjectView) -> tuple[str, str]:
    """What it is for, and the address its servers are asked from, in the classic page's words."""

    source = view.addresses.source if view.addresses else None
    return (
        f"Description: {view.description}" if view.description else "",
        f"{source.label}: {source.address}" if source and source.address else "",
    )


def _also(view: ObjectView, form: Mapping[str, Any]) -> dict[str, str]:
    """The addresses behind the names, and the TLS a proxy that says nothing takes from its VIP."""

    found = {}
    if view.addresses:
        vip, source = view.addresses.vip, view.addresses.source
        named = "" if _text(form, "vip") else view.addresses.vip_name
        found["vip"] = ", ".join(filter(None, (named, vip.address)))
        found["source"] = source.address if source else ""
        if not _text(form, "listen_tls_policy"):
            found["listen_tls_policy"] = LISTEN_POLICIES.get(view.addresses.vip_tls, "")
    return {key: said for key, said in found.items() if said}


def opened(
    around: Surroundings,
    drawn: Drawn,
    row: Row,
    *,
    accepted: Any = None,
    marks: Sequence[Mark] = (),
    others: Sequence[tuple[str, ObjectView | None]] = (),
    stored: ObjectView | None = None,
    moved: str = "",
    path: str = "",
    tools: Sequence[Tool] = (),
) -> Opened:
    """`others` is each node that runs another version, with what that has under this name."""

    view = drawn.versions.shown
    site = view.protocol in SITES and view.readable
    question = path_question(row.name, view.document if site else None, path)
    apart = [
        f"{node} differs: it does not have this proxy"
        if other is None
        else sentence(differences(view, other, around.groups), f"{node} differs", most=3)
        for node, other in others
    ]
    advanced = drawn.known is not None and drawn.known.advanced
    form = drawn.form is not None
    beyond = tuple(
        said
        for said in (
            f"The form cannot show all of it: {drawn.unsaid}" if drawn.unsaid else "",
            "Advanced config also applies here. The cable does not show what it does."
            if advanced
            else "",
        )
        if said
    )
    return Opened(
        row=row,
        boxes=_boxes(around, drawn, row, accepted, marks) if form else (),
        branches=_branches(around, drawn, row, question) if form else (),
        path=question,
        said=tuple(
            said
            for said in (
                *_about(view),
                f"{row.band_said}. Runs until the next deploy." if row.band == "gone" else "",
                f"{row.band_said}: {row.band_title}" if row.band == "unread" else "",
                "" if row.band == "gone" else row.changed,
                "The same as in Now."
                if around.then and around.running_read and not row.changed
                else "",
                *beyond,
            )
            if said
        ),
        stored=digest(stored.document) if stored is not None else "",
        tools=tuple(tools),
        notes=tuple(note for note in (moved, *apart, *(mark.text for mark in marks)) if note),
        form=drawn.form,
        also=_also(view, drawn.form or {}),
        steps=tuple(
            Step(kind, before, _also(one, before), after, _also(other, after))
            for kind, one, other in _held(around, drawn)
            if (before := around.form(one)) is not None
            and (after := around.form(other)) is not None
        ),
        beyond=beyond,
        of=drawn.said,
    )
