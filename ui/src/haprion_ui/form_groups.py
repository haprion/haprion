"""The object form's folded groups: which fields each holds, and what it says when closed.

The form shows what an object cannot do without - its name, where it listens,
its servers, what kind of check it has - and folds the rest into groups, all
closed when the page opens (2026-09-30). A folded group is only honest if it
says in one line what it holds, so the object can be read without opening
anything; that line is decided here rather than in the template.

A group is a title, the fields it carries and a function from the form to that
line. The fields themselves are drawn by a template per block,
`_form-<block>.html`, which every page that shows them includes; `BLOCKS` is
the list of them, a group's or one that is always shown. Adding a feature to
the form is adding its fields to a block here and in its template. Tests hold
every field of the form to exactly one block, and each block's template to the
fields it is said to draw, so a field cannot be added and forgotten in either.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, replace
from typing import Any

from haprion.config import DEFAULT_ABUSE_WINDOW
from haprion.digits import is_digits
from haprion.proxy_model import WAF_APPLICATIONS


@dataclass(frozen=True, slots=True)
class FormGroup:
    title: str
    fields: tuple[str, ...]
    summary: Callable[[Mapping[str, Any]], str]
    badges: Callable[[Mapping[str, Any]], tuple[Badge, ...]] = lambda _form: ()
    protocols: str = "http https tcp dns syslog"
    """The proxy's protocols the group means something for; the form hides it for the rest."""
    checks: str = ""
    """The kinds of health check it means something for, or empty where that does not matter."""


@dataclass(frozen=True, slots=True)
class Badge:
    """A count beside a closed group's line, coloured by what it means.

    With `icon` it is drawn as that icon alone, and `text` is its accessible name.
    """

    text: str
    kind: str
    icon: str = ""


@dataclass(frozen=True, slots=True)
class GroupState:
    title: str
    summary: str
    badges: tuple[Badge, ...] = ()
    key: str = ""
    """The group's name in `GROUPS`, which `?open=` names it by."""
    protocols: str = ""
    checks: str = ""
    untouched: bool = False
    """Whether nothing in it is set, so the line says what holds anyway."""


def _text(form: Mapping[str, Any], key: str) -> str:
    value = form.get(key, "")
    return value.strip() if isinstance(value, str) else ""


def _lines(form: Mapping[str, Any], key: str) -> int:
    return len([line for line in _text(form, key).splitlines() if line.strip()])


def _joined(parts: list[str], empty: str) -> str:
    return " · ".join(part for part in parts if part) or empty


LISTEN_POLICIES = {
    "tls12only": "TLS 1.2 only",
    "intermediate": "TLS 1.2 and 1.3",
    "modern": "TLS 1.3 only",
}
BACKEND_POLICIES = {"modern": "TLS 1.3 only", "legacy": "TLS 1.1 and up"}


def _tls(form: Mapping[str, Any]) -> str:
    parts = ["Redirects HTTP" if form.get("redirect_http") else "No HTTP redirect"]
    if form.get("hsts"):
        age = _text(form, "hsts_max_age")
        days = f" {int(age) // 86400} days" if is_digits(age) else ""
        parts.append(f"HSTS{days}{' with subdomains' if form.get('hsts_subdomains') else ''}")
    else:
        parts.append("no HSTS")
    policy = LISTEN_POLICIES.get(_text(form, "listen_tls_policy"))
    parts.append(policy or "the VIP's TLS")
    return _joined(parts, "")


def _who(form: Mapping[str, Any], groups_key: str, ranges_key: str) -> str:
    groups = [str(name) for name in form.get(groups_key, ()) or () if str(name).strip()]
    ranges = _lines(form, ranges_key)
    who = ", ".join(groups)
    if ranges:
        who = _joined([who, f"{ranges} address{'es' if ranges != 1 else ''}"], "")
    return who


def _access(form: Mapping[str, Any]) -> str:
    who = _who(form, "allow_from", "allow_ranges")
    return f"From {who}" if who else "From everywhere"


def _limits(form: Mapping[str, Any]) -> str:
    limit = _text(form, "rate_limit")
    window = _text(form, "rate_window") or DEFAULT_ABUSE_WINDOW
    body = _text(form, "max_request_body")
    path_length = _text(form, "max_path_length")
    query_length = _text(form, "max_query_length")
    paths = sum(1 for path in form.get("limit_path", ()) or () if str(path).strip())
    site = _text(form, "protocol") in ("http", "https")
    return _joined(
        [
            f"at most {limit} per {window}" if limit else "no rate limit",
            f"{paths} path limit{'s' if paths != 1 else ''}" if paths and site else "",
            f"body ≤ {body}" if body else "",
            f"path ≤ {path_length}" if site and path_length else "",
            f"query ≤ {query_length}" if site and query_length else "",
        ],
        "",
    )


def _access_badges(form: Mapping[str, Any]) -> tuple[Badge, ...]:
    """What the access rules do, in the colours the logs use (Fas 21).

    Yellow counts what only looks - a rule or the deny list in `log` - and grey
    what refuses: a refusal somebody chose is not an alarm (26-11-02), but a
    closed group still says whether anything on the object is turning visitors
    away.
    """

    modes = [str(mode) for mode in form.get("rule_mode", ()) or ()]
    denied = any(str(name).strip() for name in form.get("deny_from", ()) or ())
    if denied or _lines(form, "deny_ranges"):
        modes.append(_text(form, "deny_mode") or "log")
    paths = any(str(name).strip() for name in form.get("deny_path_lists", ()) or ())
    if paths or _lines(form, "deny_paths"):
        modes.append(_text(form, "deny_paths_mode") or "log")
    logging = sum(mode == "log" for mode in modes)
    #
    # A blocking rule refuses its match and then the address; counted apart.
    #
    denying = sum(mode == "deny" for mode in modes)
    blocking = sum(mode == "block" for mode in modes)
    return tuple(
        Badge(text, kind)
        for text, kind, count in (
            (f"{logging} logging", "warning", logging),
            (f"{denying} denying", "unknown", denying),
            (f"{blocking} blocking", "unknown", blocking),
        )
        if count
    )


def blocks_on_match(form: Mapping[str, Any]) -> bool:
    """Whether a match of a rule or of the denied paths blocks the address (review 26-11-24, PW05).

    The form's side of `Proxy.blocks_on_match`: *Denied paths* count only where
    a list or a path is written, as `_access_badges` counts them.
    """

    if any(str(mode) == "block" for mode in form.get("rule_mode", ()) or ()):
        return True
    paths = any(str(name).strip() for name in form.get("deny_path_lists", ()) or ())
    return (paths or bool(_lines(form, "deny_paths"))) and _text(form, "deny_paths_mode") == "block"


def _blocking(form: Mapping[str, Any]) -> str:
    """What starts a block and for how long (B271); *Off* while no trigger is written."""

    tcp = _text(form, "protocol") == "tcp"
    if tcp:
        connections = _text(form, "block_connections")
        triggers = [f"{connections} new connections"] if connections else []
    else:
        requests, errors = _text(form, "block_requests"), _text(form, "block_errors")
        triggers = [
            f"{requests} requests" if requests else "",
            f"{errors} errors" if errors else "",
        ]
        triggers = [part for part in triggers if part]
    if not triggers:
        return "Off"
    window = _text(form, "block_window") or DEFAULT_ABUSE_WINDOW
    answer = "" if tcp else f", {_text(form, 'block_status') or '404'}"
    return f"{' or '.join(triggers)} / {window} → blocked {_text(form, 'block_for')}{answer}"


def waf_exception_count(form: Mapping[str, Any]) -> int:
    """How many exceptions the object carries, from the two fields that carry them."""

    count = 0
    for field in ("waf_exceptions", "waf_patch_exceptions"):
        try:
            listed = json.loads(_text(form, field) or "[]")
        except ValueError:
            continue
        count += len(listed) if isinstance(listed, list) else 0
    return count


WAF_MODES = {"log": "Logging", "block": "Blocking"}
WAF_DOES = {"log": "logs", "block": "blocks"}


def _waf(form: Mapping[str, Any]) -> str:
    count = waf_exception_count(form)
    exceptions = f"{count} exception{'s' if count != 1 else ''}" if count else ""
    crs = WAF_DOES.get(_text(form, "waf_mode"))
    patching = WAF_DOES.get(_text(form, "waf_patching"))
    if crs is None and patching is None:
        return _joined(["Off", exceptions], "Off")
    said = [f"Virtual patching {patching}"] if patching else []
    spared = ""
    if "block" in (_text(form, "waf_mode"), _text(form, "waf_patching")):
        who = _who(form, "waf_log_only_from", "waf_log_only_ranges")
        spared = f"{who} only logged" if who else ""
    if crs is None:
        return _joined([*said, "CRS off", exceptions, spared], "")
    observe = _text(form, "waf_observe")
    return _joined(
        [
            *said,
            f"CRS {crs}, strictness {_text(form, 'waf_paranoia') or '1'}",
            f"observing {observe}" if observe else "",
            WAF_APPLICATIONS.get(_text(form, "waf_application"), ""),
            exceptions,
            spared,
        ],
        "",
    )


def _waf_badges(form: Mapping[str, Any]) -> tuple[Badge, ...]:
    """A shield beside the line, in the colours the WAF page uses (26-10-04).

    The line already names the mode; the shield is there so that whether the
    engine is refusing visitors is seen at a glance rather than read.
    """

    modes = {_text(form, "waf_mode"), _text(form, "waf_patching")}
    for mode, kind in (("block", "critical"), ("log", "warning")):
        if mode in modes:
            return (Badge(WAF_MODES[mode], kind, icon="shield"),)
    return ()


def _maintenance(form: Mapping[str, Any]) -> str:
    out = bool(form.get("maintenance"))
    through = _who(form, "maintenance_through_from", "maintenance_through_ranges") if out else ""
    return _joined(
        [
            "Out of service" if out else "Serving",
            f"{through} let through" if through else "",
            "own text when no server answers" if _text(form, "unavailable_message") else "",
        ],
        "",
    )


def _connections(form: Mapping[str, Any]) -> str:
    if _text(form, "protocol") == "dns":
        #
        # The source address is the one thing here dnsdist takes (Fas 19a B5).
        #
        source = _text(form, "source")
        return f"from {source}" if source else "From the VIP's own address"
    tls = {"system": "TLS, verified", "none": "TLS, not verified"}.get(
        _text(form, "backend_tls"), "No TLS to the servers"
    )
    if _text(form, "backend_tls") == "ca":
        tls = f"TLS, verified against {_text(form, 'backend_tls_ca') or 'a CA'}"
    if form.get("handwritten_pool"):
        #
        # The advanced config writes the pool, so what it speaks is not known here.
        #
        tls = "Written in the advanced config"
    policy = BACKEND_POLICIES.get(_text(form, "backend_tls_policy"), "")
    source = _text(form, "source")
    cookie = _text(form, "cookie")
    limit = _text(form, "max_connections")
    ramp = _text(form, "slow_start")
    timeout = _text(form, "server_timeout")
    return _joined(
        [
            tls,
            "HTTP/2" if _text(form, "backend_http_version") == "2" else "",
            policy,
            f"from {source}" if source else "",
            f"cookie {cookie}" if cookie else "",
            f"{limit} per server" if limit else "",
            f"slow start {ramp}" if ramp else "",
            f"server timeout {timeout}" if timeout else "",
            "client address by PROXY v2"
            if form.get("proxy_protocol") and _text(form, "protocol") == "tcp"
            else "",
        ],
        "",
    )


def _headers(form: Mapping[str, Any]) -> str:
    request, response = _lines(form, "request_headers"), _lines(form, "response_headers")
    return _joined(
        [
            f"{request} on requests" if request else "",
            f"{response} on responses" if response else "",
        ],
        "None",
    )


def _check(form: Mapping[str, Any]) -> str:
    method, port, host, body = (
        _text(form, "health_method"),
        _text(form, "health_port"),
        _text(form, "health_host"),
        _text(form, "health_expect_body"),
    )
    return _joined(
        [
            method,
            f"port {port}" if port else "",
            f"Host {host}" if host else "",
            f"body contains {body}" if body else "",
        ],
        "The server's own port",
    )


def _timing(form: Mapping[str, Any]) -> str:
    interval = _text(form, "health_interval")
    rise, fall = _text(form, "health_rise"), _text(form, "health_fall")
    fast, down = _text(form, "health_fast_interval"), _text(form, "health_down_interval")
    return _joined(
        [
            f"every {interval}" if interval else "",
            f"rise {rise}" if rise else "",
            f"fall {fall}" if fall else "",
            f"fast {fast}" if fast else "",
            f"down {down}" if down else "",
        ],
        "Defaults",
    )


#
# In the order they appear on the page. The key is what the template names.
#
GROUPS: Mapping[str, FormGroup] = {
    "tls": FormGroup(
        "TLS and HSTS",
        ("listen_tls_policy", "redirect_http", "hsts", "hsts_subdomains", "hsts_max_age"),
        _tls,
        protocols="https",
    ),
    "access": FormGroup(
        "Access",
        (
            "allow_from",
            "allow_ranges",
            "deny_from",
            "deny_ranges",
            "deny_mode",
            "deny_path_lists",
            "deny_paths",
            "deny_paths_mode",
            "deny_paths_block_for",
            "block_exempt_from",
            "block_exempt_ranges",
            "rule_index",
            "rule_name",
            "rule_mode",
            "rule_block_for",
            "rule_path",
            "rule_match",
            "rule_methods",
            "rule_query",
            "rule_header",
            "rule_header_match",
            "rule_header_value",
            "rule_source",
            "rule_negate",
        ),
        _access,
        _access_badges,
        protocols="http https tcp dns",
    ),
    "limits": FormGroup(
        "Limits",
        (
            "rate_limit",
            "rate_window",
            "max_request_body",
            "max_path_length",
            "max_query_length",
            "limit_path",
            "limit_match",
            "limit_requests",
            "limit_window",
        ),
        _limits,
        protocols="http https tcp",
    ),
    "blocking": FormGroup(
        "Dynamic blocking",
        (
            "block_requests",
            "block_errors",
            "block_connections",
            "block_window",
            "block_for",
            "block_status",
        ),
        _blocking,
        protocols="http https tcp",
    ),
    "waf": FormGroup(
        "WAF",
        (
            "waf_patching",
            "waf_mode",
            "waf_paranoia",
            "waf_observe",
            "waf_application",
            "waf_engine_error",
            "waf_large_bodies",
            "waf_log_only_from",
            "waf_log_only_ranges",
        ),
        _waf,
        _waf_badges,
        protocols="http https",
    ),
    "maintenance": FormGroup(
        #
        # The page the object serves, not a server's Maintenance button (review 2026-10-22, 7-1).
        #
        "Maintenance page",
        (
            "maintenance",
            "maintenance_message",
            "maintenance_through_from",
            "maintenance_through_ranges",
            "unavailable_message",
        ),
        _maintenance,
        protocols="http https",
    ),
    "connections": FormGroup(
        "Connections",
        (
            "source",
            "backend_tls",
            "backend_tls_policy",
            "backend_tls_ca",
            "backend_http_version",
            "proxy_protocol",
            "cookie",
            "max_connections",
            "server_timeout",
            "slow_start",
        ),
        _connections,
        protocols="http https tcp dns",
    ),
    "headers": FormGroup(
        "Headers", ("request_headers", "response_headers"), _headers, protocols="http https"
    ),
    "check": FormGroup(
        "Check details",
        ("health_method", "health_port", "health_host", "health_expect_body"),
        _check,
        checks="http https tcp tcp-tls ldap ldap-tls smtp smtp-tls",
    ),
    "timing": FormGroup(
        "Timing",
        (
            "health_interval",
            "health_rise",
            "health_fall",
            "health_fast_interval",
            "health_down_interval",
        ),
        _timing,
        checks="http https tcp tcp-tls ldap ldap-tls smtp smtp-tls dns udp",
    ),
}

#
# What is never folded: the fields an object cannot be written without, the
# ones whose meaning changes what the rest of the form asks, and what the
# object is for (26-10-10), which is read first.
#
FRONTEND = ("name", "description", "hostnames", "protocol", "tcp_port", "vip", "certificate")
BACKEND = ("backend", "servers", "balance", "balance_key")
HEALTH = (
    "health_type",
    "health_path",
    "health_expect_status",
    "health_send",
    "health_expect",
    "health_helo",
    "health_query_name",
    "health_query_type",
    "health_must_resolve",
    "health_over_tcp",
)

#
# The Routes card's (B578): a card per route, each folded with its own line
# (`preview.route_summary`), and the pools after the first, each drawn as the
# first pool's cards are.
#
ROUTES = (
    "route_path",
    "route_match",
    "route_to",
    "default_server",
    "default_to",
    "default_location",
    "default_status",
    "route_server",
    "route_location",
    "route_status",
    "route_keep",
    "default_keep",
    "pools",
)

#
# The groups a further pool has (B578): the first pool's, drawn again in its own
# cards. Not the source address, which is the object's and stays on the first.
#
POOL_GROUPS = ("connections", "check", "timing")

#
# Never drawn as fields: handed back unchanged in hidden inputs (Fas 17). The
# advanced config is edited in the object's own dialog, and a pool it writes
# has no fields on this form.
#
CARRIED = ("advanced", "handwritten_pool", "waf_exceptions", "waf_patch_exceptions")

#
# Every block of the form and its fields. A block is `_form-<key>.html`, which
# draws the fields and nothing around them: no card, no fold, no title. A
# page that includes some of them posts the rest too, hidden or not, since a
# field the form does not send is read as its default.
#
BLOCKS: Mapping[str, tuple[str, ...]] = {
    "carried": CARRIED,
    "frontend": FRONTEND,
    **{key: group.fields for key, group in GROUPS.items()},
    "routes": ROUTES,
    "backend": BACKEND,
    "health": HEALTH,
}
#
# Drawn once per pool; the others are the object's own.
#
POOL_BLOCKS = ("backend", "connections", "health", "check", "timing")


def uses_waf(form: Mapping[str, Any]) -> bool:
    """Whether the proxy uses the WAF, so that its group is drawn with both switches off."""

    modes = (form["waf_mode"], form["waf_patching"])
    return any(mode != "off" for mode in modes) or bool(
        form["waf_exceptions"] or form["waf_patch_exceptions"]
    )


def _state(name: str, form: Mapping[str, Any], key: str) -> GroupState:
    """One group as the form has it, its closed line and whether anything in it is set."""

    group = GROUPS[name]
    summary, badges = group.summary(form), group.badges(form)
    nothing = {"protocol": form.get("protocol", "")}
    return GroupState(
        title=group.title,
        summary=summary,
        badges=badges,
        key=key,
        protocols=group.protocols,
        checks=group.checks,
        untouched=not badges and summary == group.summary(nothing),
    )


def pool_groups(form: Mapping[str, Any], pool: Mapping[str, Any]) -> dict[str, GroupState]:
    """A further pool's groups and their closed lines (B578).

    Read as the first pool's are, from the pool's fields over the object's -
    the protocol says which fields mean anything - without the source address,
    which is the object's and is said on the first pool's line.
    """

    merged = {**form, **pool, "source": ""}
    return {key: _state(key, merged, f"pool-{pool.get('key', '')}-{key}") for key in POOL_GROUPS}


def form_groups(
    form: Mapping[str, Any], blocked: int = 0, blocklists: Collection[str] = ()
) -> dict[str, GroupState]:
    """Each group's title and the line it shows while closed.

    `blocked` is how many addresses the object blocks on the nodes now
    (B271), said at the end of the line of the group the blocks come from:
    Dynamic blocking, or Access where only a rule blocks. `blocklists` are
    the names that are blocklists rather than network groups: those chosen
    under Denied are named on Access's line (26-11-14), where somebody looking
    for a list finds it closed - one or two by name, more as a count.
    """

    states = {key: _state(key, form, key) for key in GROUPS}
    chosen = [str(name) for name in form.get("deny_from", ()) or () if str(name) in blocklists]
    if chosen:
        said = (
            f"blocklist{'s' if len(chosen) > 1 else ''} {', '.join(chosen)}"
            if len(chosen) <= 2
            else f"{len(chosen)} blocklists"
        )
        state = states["access"]
        states["access"] = replace(
            state, summary=_joined([state.summary, said], said), untouched=False
        )
    if blocked:
        #
        # The count goes where the blocks come from: Dynamic blocking when it
        # is on, else Access when a rule blocks (that group must not say "Off ·
        # 3 blocked"). Blocks left from something since removed stay with
        # Dynamic blocking, as before.
        #
        key = "access" if blocks_on_match(form) and _blocking(form) == "Off" else "blocking"
        state = states[key]
        states[key] = replace(
            state, summary=f"{state.summary} · {blocked} blocked", untouched=False
        )
    return states
