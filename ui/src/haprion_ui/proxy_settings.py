"""What a stored proxy is set to, line by line, for its own page (26-12-27).

The form's closed lines, read from the stored document through the form's own
reader and `form_groups`, under the form's headings and in its order. So the
page and the form cannot say different things about one setting, and each line
opens the form where the setting is.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping
from dataclasses import dataclass
from typing import Any

from haprion.blocklists import NAME as LIST_NAME
from haprion.own_listener import HTTP_PORTS

from haprion_ui import preview
from haprion_ui.form_groups import Badge, GroupState, form_groups, pool_groups

FRONTEND_GROUPS = ("tls", "access", "limits", "blocking", "waf", "maintenance")


@dataclass(frozen=True, slots=True)
class Row:
    name: str
    said: str
    #
    # The form's query for where it is set; empty for the form as it opens, and
    # None for a line that is set somewhere else.
    #
    opens: Mapping[str, str] | None
    untouched: bool = False
    badges: tuple[Badge, ...] = ()


@dataclass(frozen=True, slots=True)
class Part:
    title: str
    rows: tuple[Row, ...]
    name: str = ""


@dataclass(frozen=True, slots=True)
class Settings:
    columns: tuple[tuple[Part, ...], tuple[Part, ...]]
    advanced_lines: int


def of(
    document: str,
    *,
    vip: str,
    groups: Collection[str] | None,
    opened: str | None,
    waf_offered: bool = True,
) -> Settings | None:
    """The settings of a stored document, or None for one the form cannot say in full.

    `groups` are the cluster's network groups, None where they are not read.
    `opened` is the draft the form opens instead of the stored document: its
    further pools are numbered on their own, so a pool is looked up there by
    name. `waf_offered` is whether either of the WAF's switches is on: without
    one, the form has the group only where the proxy already uses it.
    """

    form = _read(document, groups)
    if form is None:
        return None
    editing = form if opened is None else _read(opened, groups)
    pools = {name: key for key, name in preview.pool_names(editing or {}).items() if key != "0"}
    site = form["protocol"] in ("http", "https")
    listed = [] if groups is None else [n for n in form["deny_from"] if n not in groups]
    states = form_groups(form, blocklists=listed)
    shown = [key for key in FRONTEND_GROUPS if key != "waf" or waf_offered or _uses_waf(form)]
    names = preview.pool_names(form)
    rest: list[Part] = []
    if site:
        rest.append(Part("Routes & rewrites", tuple(_routes(form, names))))
    if form["servers"] or form["handwritten_pool"]:
        rest += _pool(form, form, names["0"], states, "")
    for pool in form["pools"]:
        name = names[pool["key"]]
        key = pools.get(name)
        rest += _pool(
            form, pool, name, pool_groups(form, pool), None if key is None else f"pool-{key}-"
        )
    lines = [line for line in str(form["advanced"]).splitlines() if line.strip()]
    return Settings(
        columns=(
            (Part("Frontend", tuple(_frontend(form, [states[key] for key in shown], vip))),),
            tuple(rest),
        ),
        advanced_lines=len(lines),
    )


def _read(document: str, groups: Collection[str] | None) -> dict[str, Any] | None:
    """The form's fields, a name among the addresses read as the group or the list it is."""

    try:
        form = preview.form_from_document(document, networks=groups or ())
        named = [
            line
            for key in (
                "allow_ranges",
                "deny_ranges",
                "maintenance_through_ranges",
                "waf_log_only_ranges",
            )
            for line in str(form[key]).splitlines()
            if LIST_NAME.fullmatch(line)
        ]
        if named:
            form = preview.form_from_document(document, networks=[*(groups or ()), *named])
    except preview.Unexpressible:
        return None
    return form


def _uses_waf(form: Mapping[str, Any]) -> bool:
    """Whether the form draws the *WAF* group with both switches off (`_object-form.html`)."""

    modes = (form["waf_mode"], form["waf_patching"])
    return any(mode != "off" for mode in modes) or bool(
        form["waf_exceptions"] or form["waf_patch_exceptions"]
    )


def _frontend(form: Mapping[str, Any], states: Collection[GroupState], vip: str) -> list[Row]:
    protocol = str(form["protocol"])
    port = form["tcp_port"] or HTTP_PORTS.get(protocol) or preview.OWN_PORTS.get(protocol)
    said = " · ".join(
        part for part in (protocol.upper(), f"port {port}" if port else "", vip) if part
    )
    rows = [Row("Listens on", said, {"focus": "protocol"})]
    if protocol in ("http", "https"):
        rows.append(Row("Hostnames", form["hostnames"], {"focus": "hostnames"}))
    if protocol == "https":
        rows.append(Row("Certificate", form["certificate"], {"focus": "certificate"}))
    return rows + [
        _group(state, state.key) for state in states if protocol in state.protocols.split()
    ]


def _group(state: GroupState, key: str | None) -> Row:
    return Row(
        state.title,
        state.summary,
        {} if key is None else {"open": key},
        untouched=state.untouched,
        badges=state.badges,
    )


def _routes(form: Mapping[str, Any], names: Mapping[str, str]) -> list[Row]:
    cards = preview.route_cards(form)
    everything = "everything else" if cards else "everything"
    if form["default_to"] == preview.REDIRECT:
        said = preview.redirect_summary(
            form["default_status"], form["default_location"], form["default_keep"]
        )
        said = f"{everything} · {said}"
    else:
        rewritten = f" · as {form['default_server']}" if form["default_server"] else ""
        said = f"{everything} → {names['0']}{rewritten}"
    return [
        Row("/", said, {"open": "route:/"}),
        *(
            Row(card["path"], card["summary"], {"open": f"route:{card['match']}:{card['path']}"})
            for card in cards
        ),
    ]


def _pool(
    form: Mapping[str, Any],
    pool: Mapping[str, Any],
    name: str,
    states: Mapping[str, GroupState],
    prefix: str | None,
) -> list[Part]:
    """One pool's two parts; `prefix` is its fields' in the form, None where it has none there."""

    protocol = str(form["protocol"])

    def focus(field: str) -> Mapping[str, str]:
        return {} if prefix is None else {"focus": prefix + field}

    def group(key: str) -> Row:
        return _group(states[key], None if prefix is None else prefix + key)

    written = pool is form and bool(form["handwritten_pool"])
    key = f" on {pool['balance_key']}" if pool["balance_key"] else ""
    rows = [] if written else [Row("Balancing", f"{pool['balance']}{key}", focus("balance"))]
    rows += [
        group(key)
        for key in ("connections", "headers")
        if key in states and protocol in states[key].protocols.split()
    ]
    parts = [Part("Backend", tuple(rows), name)]
    if written:
        return parts
    kind = str(pool["health_type"])
    checks = [Row("Check", _check(pool), focus("health_type"), untouched=kind == "disabled")]
    checks += [group(key) for key in ("check", "timing") if kind in states[key].checks.split()]
    return [*parts, Part("Health check", tuple(checks), name)]


def _check(pool: Mapping[str, Any]) -> str:
    """The kind of check and what it asks, from the fields the form always shows."""

    kind = str(pool["health_type"])
    if kind == "disabled":
        return "Off"
    said = [dict(preview.CHECK_TYPES).get(kind, kind)]
    if kind in ("http", "https"):
        said.append(pool["health_path"])
        said.append(
            f"expects {pool['health_expect_status']}" if pool["health_expect_status"] else ""
        )
    elif kind in ("tcp", "tcp-tls"):
        said.append(f"sends {pool['health_send']}" if pool["health_send"] else "")
        said.append(f"expects {pool['health_expect']}" if pool["health_expect"] else "")
    elif kind == "dns":
        said.append(" ".join(filter(None, (pool["health_query_name"], pool["health_query_type"]))))
        said.append("fails on NXDOMAIN and REFUSED" if pool["health_must_resolve"] else "")
        said.append("over TCP too" if pool["health_over_tcp"] else "")
    elif kind in ("smtp", "smtp-tls"):
        said.append(f"HELO {pool['health_helo']}" if pool["health_helo"] else "")
    return " · ".join(part for part in said if part)
