"""What a version changed, setting by setting, in the form's own words.

*Changes* on the Versions page. The engine sends every changed proxy's document
as it was and as it became (`haprion.version_settings`); both are read as the
form reads them, and what differs is named as the form names it. So a setting
has one name and one reading, whether somebody is changing it or looking back.

Advanced config and handwritten files are not translated. The page names them
and points to the raw config below.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any

from haprion import version_compare
from haprion.proxy_model import WAF_APPLICATIONS, ModelError, duration_ms, read_document

from haprion_ui import moments
from haprion_ui.editor import FIELD_LABELS, LIMITS, POOLS, ROUTES, RULES, PoolFields
from haprion_ui.form_groups import BLOCKS, GROUPS, POOL_GROUPS
from haprion_ui.preview import (
    CHECK_TYPES,
    HEALTH_METHOD_CHOICES,
    QUERY_TYPES,
    REDIRECT,
    ROUTE_FIELDS,
    RULE_FIELDS,
    fields_and_rest,
    pool_names,
)

type Form = Mapping[str, Any]

ADDED, REMOVED, CHANGED = "Added", "Removed", "Changed"
IN_RAW = "See Raw config"
NOT_SHOWN = "Settings the form does not show"
CLUSTER = "Cluster"
NOT_SET = "Not set"
#
# A list of addresses may be thousands long; the raw config below has them all.
#
MOST_NAMED = 12


@dataclass(frozen=True, slots=True)
class Setting:
    """One row: a setting as it was and as it became. `before` is empty where only `after` says it."""

    proxy: str
    setting: str
    before: str
    after: str
    weaker: bool = False
    #
    # The form's field it is, or the first field of its card, for a view that
    # marks where something changed. Empty for what the form does not show.
    #
    key: str = field(default="", compare=False)


@dataclass(frozen=True, slots=True)
class SettingsView:
    rows: tuple[Setting, ...]
    #
    # False for a diff kept without the documents: nothing is known, which is
    # not the same as nothing changed.
    #
    read: bool


# - The form's words ---------------------------------------------------------
#
# Each choice as its box says it, by the value the form holds. A test holds
# them to the boxes themselves. A value that is its own word is not listed.
#
MODES = {"log": "log only", "deny": "deny", "block": "deny and block the address"}
WORDS: dict[str, Mapping[str, str]] = {
    "protocol": {
        "https": "HTTPS",
        "http": "HTTP",
        "tcp": "TCP",
        "dns": "DNS",
        "syslog": "Syslog (UDP)",
    },
    "vip": {"": "Default"},
    "source": {"": "The VIP's own"},
    "listen_tls_policy": {
        "": "Use VIP settings",
        "tls12only": "TLS 1.2 only",
        "intermediate": "TLS 1.2 and 1.3",
        "modern": "TLS 1.3 only",
    },
    "deny_mode": MODES,
    "deny_paths_mode": MODES,
    "rule_mode": MODES,
    "rule_header_match": {"present": "is present"},
    "waf_observe": {"": "no"},
    "waf_application": {"": "none", **WAF_APPLICATIONS},
    "waf_engine_error": {"allow": "let through", "deny": "refuse (503)"},
    "health_type": dict(CHECK_TYPES),
    "health_method": dict(HEALTH_METHOD_CHOICES),
    "health_query_type": dict(QUERY_TYPES),
    "health_port": {"": "the server's own"},
    "backend_tls": {
        "": "No TLS",
        "system": "TLS, verify the certificate",
        "ca": "TLS, verify against a CA",
        "none": "TLS, do not verify",
    },
    "backend_tls_policy": {
        "": "TLS 1.2 and 1.3",
        "modern": "TLS 1.3 only",
        "legacy": "TLS 1.1 and up",
    },
    "backend_http_version": {"": "HTTP/1.1", "2": "HTTP/2"},
}
#
# Two boxes, one list: groups and addresses, or lists and paths. By the first
# box's field: the second's, the name of both, and what none at all means.
#
PAIRS: dict[str, tuple[str, str, str]] = {
    "allow_from": ("allow_ranges", "Reachable from", "Everywhere"),
    "deny_from": ("deny_ranges", "Denied", "Nobody"),
    "deny_path_lists": ("deny_paths", "Denied paths", "None"),
    "block_exempt_from": ("block_exempt_ranges", "Never blocked", "Nobody"),
    "maintenance_through_from": ("maintenance_through_ranges", "Let through", "Nobody"),
    "waf_log_only_from": ("waf_log_only_ranges", "WAF logs only from", "Nobody"),
}
SECOND_OF_A_PAIR = {second for second, _label, _none in PAIRS.values()}
#
# One entry a line, or separated by commas.
#
LINES = {
    "hostnames": ",",
    "servers": "\n",
    "request_headers": "\n",
    "response_headers": "\n",
    "waf_large_bodies": "\n",
}
EXCEPTIONS = {"waf_exceptions": "rule", "waf_patch_exceptions": "patch"}
NOT_TRANSLATED = frozenset({"advanced"})
#
# The lists of cards, each compared card by card.
#
CARDS = frozenset({RULES, LIMITS, ROUTES, POOLS})
#
# The object's own name is what the row is under.
#
NAMED_BY_THE_ROW = frozenset({"name"})


def _https(form: Form) -> bool:
    return bool(form["protocol"] == "https")


def _denied(form: Form) -> list[str]:
    return _pair(form, "deny_from")


def _denied_paths(form: Form) -> list[str]:
    return _pair(form, "deny_path_lists")


TRIGGERS = ("block_requests", "block_errors", "block_connections")


def _triggers(form: Form) -> bool:
    return any(form[key] for key in TRIGGERS)


def _crs(form: Form) -> bool:
    return bool(form["waf_mode"] != "off")


def _engines(form: Form) -> bool:
    return _crs(form) or bool(form["waf_patching"] != "off")


def _engines_block(form: Form) -> bool:
    return "block" in (form["waf_mode"], form["waf_patching"])


def _checked(*kinds: str) -> Callable[[Form], bool]:
    def on(pool: Form) -> bool:
        kind = str(pool["health_type"])
        return kind in kinds if kinds else kind != "disabled"

    return on


_HTTP_CHECK = _checked("http", "https")
_TCP_CHECK = _checked("tcp", "tcp-tls")
_SMTP_CHECK = _checked("smtp", "smtp-tls")
_DNS_CHECK = _checked("dns")
#
# A field that says something only while another does: the form greys it out,
# and here it is not named. A pool's is asked of the pool.
#
WHILE: dict[str, Callable[[Form], bool]] = {
    "certificate": _https,
    "redirect_http": _https,
    "listen_tls_policy": _https,
    "hsts": _https,
    "hsts_max_age": lambda form: _https(form) and bool(form["hsts"]),
    "hsts_subdomains": lambda form: _https(form) and bool(form["hsts"]),
    "deny_mode": lambda form: bool(_denied(form)),
    "deny_paths_mode": lambda form: bool(_denied_paths(form)),
    "deny_paths_block_for": lambda form: (
        bool(_denied_paths(form)) and form["deny_paths_mode"] == "block"
    ),
    "rate_window": lambda form: bool(form["rate_limit"]),
    "block_window": _triggers,
    "block_for": _triggers,
    "block_status": lambda form: _triggers(form) and form["protocol"] != "tcp",
    "maintenance_message": lambda form: bool(form["maintenance"]),
    "maintenance_through_from": lambda form: bool(form["maintenance"]),
    "waf_paranoia": _crs,
    "waf_observe": _crs,
    "waf_application": _crs,
    "waf_engine_error": _engines_block,
    "waf_large_bodies": _engines,
    "waf_log_only_from": _engines_block,
    "backend_tls_policy": lambda pool: bool(pool["backend_tls"]),
    "backend_tls_ca": lambda pool: pool["backend_tls"] == "ca",
    "health_path": _HTTP_CHECK,
    "health_host": _HTTP_CHECK,
    "health_method": _HTTP_CHECK,
    "health_expect_status": _HTTP_CHECK,
    "health_expect_body": _HTTP_CHECK,
    "health_send": _TCP_CHECK,
    "health_expect": _TCP_CHECK,
    "health_helo": _SMTP_CHECK,
    "health_query_name": _DNS_CHECK,
    "health_query_type": _DNS_CHECK,
    "health_must_resolve": _DNS_CHECK,
    "health_over_tcp": _DNS_CHECK,
    **dict.fromkeys(
        (
            "health_port",
            "health_interval",
            "health_fast_interval",
            "health_down_interval",
            "health_rise",
            "health_fall",
        ),
        _checked(),
    ),
}


def _always(_form: Form) -> bool:
    return True


# - Less protected -----------------------------------------------------------
#
# Only where the change can be read one way. A list with one entry exchanged
# for another, or a limit with a higher number over a shorter time, is a change
# and nothing more is said of it.
#
ENFORCED = ("off", "log", "deny", "block")
WAF_MODES = ("off", "log", "block")
#
# The oldest TLS each choice takes; one that follows the VIP is not known here.
#
OLDEST_TLS = {"tls12only": 12, "intermediate": 12, "modern": 13}
OLDEST_SERVER_TLS = {"legacy": 11, "": 12, "modern": 13}


def _network(entry: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(entry, strict=False)
    except ValueError:
        return None


def _covered(entry: str, by: Iterable[str]) -> bool:
    """Whether every address of `entry` is in `by`; a group is known by its name only."""

    own = _network(entry)
    for other in by:
        if entry == other:
            return True
        wide = _network(other)
        if own is None or wide is None:
            continue
        if own.version == wide.version and own.subnet_of(wide):  # type: ignore[arg-type]
            return True
    return False


def _lost(before: Sequence[str], after: Sequence[str]) -> bool:
    return any(not _covered(entry, after) for entry in before)


def _opened(before: Sequence[str], after: Sequence[str]) -> bool:
    """Reachable from more places: from everywhere, or from all it was and others."""

    if not before:
        return False
    return not after or (not _lost(before, after) and _lost(after, before))


def _looser(before: tuple[str, str], after: tuple[str, str]) -> bool:
    """A number of requests in a time: gone, or more of them in no longer a time."""

    if not before[0]:
        return False
    if not after[0]:
        return True
    try:
        was, now = (
            (int(count), duration_ms(window)) for count, window in (before, after) if window
        )
    except ValueError:
        return before[1] == after[1] and int(after[0]) > int(before[0])
    return was != now and now[0] >= was[0] and now[1] <= was[1]


def _bytes(value: str) -> int:
    unit = {"k": 1024, "m": 1024**2, "g": 1024**3}.get(value[-1:])
    return int(value[:-1]) * unit if unit else int(value)


def _raised(before: str, after: str) -> bool:
    return bool(before) and (not after or _bytes(after) > _bytes(before))


def _fell(before: object, after: object, order: Sequence[object]) -> bool:
    return before in order and after in order and order.index(after) < order.index(before)


def _enforces(mode: object) -> bool:
    return mode in ("deny", "block")


def _server_tls(pool: Form) -> int:
    return {"": 0, "none": 1}.get(pool["backend_tls"], 2)


def _more_exceptions(field: str, mode: str) -> Callable[[Form, Form], bool]:
    def more(old: Form, new: Form) -> bool:
        return new[mode] == "block" and bool(
            set(_exceptions(new, field)) - set(_exceptions(old, field))
        )

    return more


def _rate(form: Form, count: str, window: str) -> tuple[str, str]:
    return str(form[count]), str(form[window])


def _trigger_raised(key: str) -> Callable[[Form, Form], bool]:
    return lambda old, new: _looser(
        _rate(old, key, "block_window"), _rate(new, key, "block_window")
    )


WEAKER: dict[str, Callable[[Form, Form], bool]] = {
    "protocol": lambda old, new: old["protocol"] == "https" and new["protocol"] == "http",
    "redirect_http": lambda old, new: bool(old["redirect_http"]) and not new["redirect_http"],
    "hsts": lambda old, new: bool(old["hsts"]) and not new["hsts"],
    "listen_tls_policy": lambda old, new: _fell(
        OLDEST_TLS.get(old["listen_tls_policy"]), OLDEST_TLS.get(new["listen_tls_policy"]), (12, 13)
    ),
    "allow_from": lambda old, new: _opened(_pair(old, "allow_from"), _pair(new, "allow_from")),
    "deny_from": lambda old, new: _enforces(old["deny_mode"]) and _lost(_denied(old), _denied(new)),
    "deny_mode": lambda old, new: _fell(old["deny_mode"], new["deny_mode"], ENFORCED),
    "deny_path_lists": lambda old, new: (
        _enforces(old["deny_paths_mode"])
        and bool(set(_denied_paths(old)) - set(_denied_paths(new)))
    ),
    "deny_paths_mode": lambda old, new: _fell(
        old["deny_paths_mode"], new["deny_paths_mode"], ENFORCED
    ),
    "rate_limit": lambda old, new: _looser(
        _rate(old, "rate_limit", "rate_window"), _rate(new, "rate_limit", "rate_window")
    ),
    "rate_window": lambda old, new: _looser(
        _rate(old, "rate_limit", "rate_window"), _rate(new, "rate_limit", "rate_window")
    ),
    "block_requests": _trigger_raised("block_requests"),
    "block_errors": _trigger_raised("block_errors"),
    "block_connections": _trigger_raised("block_connections"),
    "block_window": lambda old, new: all(
        _trigger_raised(key)(old, new) for key in TRIGGERS if old[key]
    ),
    "block_exempt_from": lambda old, new: (
        (_triggers(old) or "block" in (old["deny_paths_mode"], *old["rule_mode"]))
        and _lost(_pair(new, "block_exempt_from"), _pair(old, "block_exempt_from"))
    ),
    "max_request_body": lambda old, new: _raised(old["max_request_body"], new["max_request_body"]),
    "max_path_length": lambda old, new: _raised(old["max_path_length"], new["max_path_length"]),
    "max_query_length": lambda old, new: _raised(old["max_query_length"], new["max_query_length"]),
    "waf_mode": lambda old, new: _fell(old["waf_mode"], new["waf_mode"], WAF_MODES),
    "waf_patching": lambda old, new: _fell(old["waf_patching"], new["waf_patching"], WAF_MODES),
    "waf_paranoia": lambda old, new: int(new["waf_paranoia"]) < int(old["waf_paranoia"]),
    "waf_engine_error": lambda old, new: (
        old["waf_engine_error"] == "deny" and new["waf_engine_error"] == "allow"
    ),
    "waf_application": lambda old, new: (
        new["waf_mode"] == "block" and not old["waf_application"] and bool(new["waf_application"])
    ),
    "waf_log_only_from": lambda old, new: (
        _engines_block(old)
        and _engines_block(new)
        and _lost(_pair(new, "waf_log_only_from"), _pair(old, "waf_log_only_from"))
    ),
    "waf_exceptions": _more_exceptions("waf_exceptions", "waf_mode"),
    "waf_patch_exceptions": _more_exceptions("waf_patch_exceptions", "waf_patching"),
    "backend_tls": lambda old, new: _server_tls(new) < _server_tls(old),
    "backend_tls_policy": lambda old, new: _fell(
        OLDEST_SERVER_TLS.get(old["backend_tls_policy"]),
        OLDEST_SERVER_TLS.get(new["backend_tls_policy"]),
        (11, 12, 13),
    ),
}


# - Reading and saying -------------------------------------------------------


def _entries(value: object, separator: str = "\n") -> list[str]:
    if isinstance(value, str):
        return [entry.strip() for entry in value.split(separator) if entry.strip()]
    return [str(entry) for entry in value] if isinstance(value, (list, tuple)) else []


def _pair(form: Form, first: str) -> list[str]:
    return _entries(form[first]) + _entries(form[PAIRS[first][0]])


def _exceptions(form: Form, field: str) -> dict[str, tuple[str, ...]]:
    """Each exception as a person reads it, with who made it, when and why."""

    listed = json.loads(form[field]) if form[field] else []
    found: dict[str, tuple[str, ...]] = {}
    for entry in listed if isinstance(listed, list) else []:
        if isinstance(entry, Mapping):
            paths = [str(path) for path in entry.get("paths") or ()]
            place = ", ".join((str(entry.get("field") or ""), *paths)).strip(", ")
            name = str(entry.get(EXCEPTIONS[field], ""))
            notes = [str(entry.get(note) or "") for note in ("by", "at", "reason")]
            #
            # The first counter goes unsaid where the exception is alone on its
            # rule and is said beside another: the same number, so no change.
            #
            if entry.get("counter") not in (None, 1):
                notes.append(f"counter {entry['counter']}")
            found[f"{name} ({place})" if place else name] = tuple(notes)
    return found


def _said(key: str, value: object) -> str:
    if isinstance(value, bool):
        return "On" if value else "Off"
    text = str(value)
    return WORDS.get(key, {}).get(text) or text or NOT_SET


def _named(entries: Sequence[str]) -> str:
    more = len(entries) - MOST_NAMED
    shown = ", ".join(entries[:MOST_NAMED])
    return f"{shown} and {more} more" if more > 0 else shown


def _lists(before: Sequence[str], after: Sequence[str], none: str) -> tuple[str, str] | None:
    """Both lists where either is empty; what came and what went where neither is."""

    if list(before) == list(after):
        return None
    if not before or not after:
        return _named(before) or none, _named(after) or none
    came = [entry for entry in after if entry not in before]
    went = [entry for entry in before if entry not in after]
    said = [
        f"{_named(entries)} {what}"
        for entries, what in ((came, "added"), (went, "removed"))
        if entries
    ]
    return "", " · ".join(said) or f"In another order: {_named(after)}"


def _difference(key: str, old: Form, new: Form) -> tuple[str, str] | None:
    if key in PAIRS:
        return _lists(_pair(old, key), _pair(new, key), PAIRS[key][2])
    if key in LINES:
        return _lists(
            _entries(old[key], LINES[key]), _entries(new[key], LINES[key]), _said(key, "")
        )
    if key in EXCEPTIONS:
        was, now = _exceptions(old, key), _exceptions(new, key)
        if list(was) != list(now):
            return _lists(list(was), list(now), "None")
        reworded = [name for name in now if was[name] != now[name]]
        return ("", f"Another note: {_named(reworded)}") if reworded else None
    if old[key] == new[key]:
        return None
    if key in NOT_TRANSLATED:
        what = CHANGED if old[key] and new[key] else ADDED if new[key] else REMOVED
        return "", f"{what} · see Raw config"
    return _said(key, old[key]), _said(key, new[key])


def _fields(keys: Iterable[str], old: Form, new: Form, beside: str = "") -> list[Setting]:
    """The fields that differ, in the form's order. `beside` is the pool, where there are several."""

    rows: list[Setting] = []
    for key in keys:
        on = WHILE.get(key, _always)
        if not on(new):
            continue
        found = _difference(key, old, new)
        if not on(old):
            #
            # It said nothing before, so it has no value to come from; and one
            # that says nothing now either is not named.
            #
            value = _pair(new, key) if key in PAIRS else new[key]
            if not value:
                continue
            found = ("", _named(value) if isinstance(value, list) else _said(key, value))
        if found is None:
            continue
        label = PAIRS[key][1] if key in PAIRS else FIELD_LABELS[key]
        weaker = on(old) and key in WEAKER and WEAKER[key](old, new)
        said = f"{label} · {beside}" if beside else label
        rows.append(Setting("", said, *found, weaker=weaker, key=key))
    return rows


# - The cards: rules, path limits, routes and pools ---------------------------

RULE_LABELS = {
    "mode": "Mode",
    "block_for": "Block for",
    "path": "Path",
    "match": "Path match",
    "methods": "Methods",
    "query": "Query contains",
    "header": "Header",
    "header_match": "Header match",
    "header_value": "Header value",
    "source": "Source",
    "negate": "Not from these sources",
}
RULE_WHILE: dict[str, Callable[[Form], bool]] = {
    "block_for": lambda rule: rule["mode"] == "block",
    "match": lambda rule: bool(rule["path"]),
    "header_match": lambda rule: bool(rule["header"]),
    "header_value": lambda rule: bool(rule["header"]) and rule["header_match"] != "present",
    "negate": lambda rule: bool(rule["source"]),
}
ROUTE_LABELS = {
    "to": "Goes to",
    "server": "Rewrite to",
    "location": "Redirect to",
    "status": "Status",
    "keep": "Keep the path",
}
ROUTE_WHILE: dict[str, Callable[[Form], bool]] = {
    "server": lambda route: route["to"] != REDIRECT_SAID,
    **dict.fromkeys(
        ("location", "status", "keep"), lambda route: bool(route["to"] == REDIRECT_SAID)
    ),
}
REDIRECT_SAID = "Redirect"


def _rules(form: Form) -> dict[str, dict[str, Any]]:
    rules: dict[str, dict[str, Any]] = {}
    for place, index in enumerate(form["rule_index"]):
        rule = {name: form[f"rule_{name}"][place] for name in RULE_FIELDS}
        rule["methods"] = ", ".join(
            method.partition(":")[2]
            for method in form["rule_methods"]
            if method.partition(":")[0] == index
        )
        rule["negate"] = index in form["rule_negate"]
        rules[rule.pop("name") or f"{place + 1}"] = rule
    return rules


def _card(
    name: str,
    old: Form,
    new: Form,
    labels: Mapping[str, str],
    on: Mapping[str, Callable[[Form], bool]],
    words: str,
) -> list[Setting]:
    """The fields of one card that differ, each as `<card> — <field>`."""

    rows = []
    for key, label in labels.items():
        says, said = on.get(key, _always)(new), on.get(key, _always)(old)
        if not says or (old[key] == new[key] and said) or (not said and not new[key]):
            continue
        before = _said(f"{words}_{key}", old[key]) if said else ""
        rows.append(Setting("", f"{name} — {label}", before, _said(f"{words}_{key}", new[key])))
    return rows


def _changed_rules(old: Form, new: Form) -> list[Setting]:
    before, after = _rules(old), _rules(new)
    rows: list[Setting] = []
    for name, rule in before.items():
        if name not in after:
            rows.append(Setting("", f"Rule {name}", "", REMOVED, weaker=_enforces(rule["mode"])))
            continue
        for row in _card(f"Rule {name}", rule, after[name], RULE_LABELS, RULE_WHILE, "rule"):
            fell = row.setting.endswith(f" — {RULE_LABELS['mode']}") and _fell(
                rule["mode"], after[name]["mode"], ENFORCED
            )
            rows.append(replace(row, weaker=fell))
    rows += [
        Setting("", f"Rule {name}", "", f"{ADDED} · {MODES[rule['mode']]}")
        for name, rule in after.items()
        if name not in before
    ]
    kept = [name for name in after if name in before]
    if kept != [name for name in before if name in after]:
        rows.append(Setting("", RULES, "", f"In another order: {_named(list(after))}"))
    return rows


def _limits(form: Form) -> dict[str, tuple[str, str]]:
    return {
        path if match == "prefix" else f"{path} (exact)": (requests, window)
        for path, match, requests, window in zip(
            form["limit_path"],
            form["limit_match"],
            form["limit_requests"],
            form["limit_window"],
            strict=True,
        )
    }


def _count(count: str, window: str) -> str:
    return f"{count} requests in {window}" if window else f"{count} requests" if count else ""


def _changed_limits(old: Form, new: Form) -> list[Setting]:
    before, after = _limits(old), _limits(new)
    rows = []
    for path in dict.fromkeys((*before, *after)):
        was, now = before.get(path, ("", "")), after.get(path, ("", ""))
        if was != now:
            said = [_count(*limit) for limit in (was, now)]
            rows.append(
                Setting(
                    "",
                    f"Path limit {path}",
                    said[0],
                    said[1] or REMOVED,
                    weaker=_looser(was, now),
                )
            )
    return rows


def _routes(form: Form) -> dict[str, dict[str, Any]]:
    """Every route by its path, `/` for everything else, with the pool it goes to by name."""

    names = pool_names(form)

    def card(values: Form) -> dict[str, Any]:
        to = str(values["to"])
        goes = REDIRECT_SAID if to == REDIRECT else names.get(to.removeprefix("pool:"), to)
        return {**values, "to": goes, "keep": values["keep"] in ("yes", True)}

    routes = {}
    if form["protocol"] in ("http", "https"):
        said = {key: form.get(f"default_{key}", "") for key in ROUTE_LABELS}
        routes["/"] = card({**said, "status": said["status"] or "301"})
    for place, path in enumerate(form["route_path"]):
        values = {key: form[f"route_{key}"][place] for key in ROUTE_FIELDS}
        name = path if values["match"] == "prefix" else f"{path} (exact)"
        routes[name] = card(values)
    return routes


def _changed_routes(old: Form, new: Form, renamed: Mapping[str, str]) -> list[Setting]:
    before, after = _routes(old), _routes(new)
    rows: list[Setting] = []
    for path, route in after.items():
        if path in before:
            #
            # A pool under a new name is the same pool, and is said once.
            #
            was = {**before[path], "to": renamed.get(before[path]["to"], before[path]["to"])}
            rows += _card(f"Route {path}", was, route, ROUTE_LABELS, ROUTE_WHILE, "route")
        elif path != "/":
            goes = f"to {route['location']}" if route["to"] == REDIRECT_SAID else route["to"]
            rows.append(Setting("", f"Route {path}", "", f"{ADDED} · {goes}"))
    rows += [
        Setting("", f"Route {path}", "", REMOVED)
        for path in before
        if path not in after and path != "/"
    ]
    return rows


POOL_KEYS = tuple(key for key in FIELD_LABELS if key in PoolFields.model_fields)


def _pools(form: Form) -> dict[str, Form]:
    """Every pool by its name, first pool first; none where everything redirects and there is none."""

    names = pool_names(form)
    pools: dict[str, Form] = {}
    if form["backend"]:
        pools[names["0"]] = {key: form[key] for key in POOL_KEYS}
    for pool in form["pools"]:
        pools[names[str(pool["key"])]] = pool
    return pools


def _same_pool(old: Mapping[str, Form], new: Mapping[str, Form]) -> dict[str, str]:
    """The pools that only changed name: one left without its own and one new, alike or alone."""

    gone = [name for name in old if name not in new]
    came = [name for name in new if name not in old]
    if len(old) == len(new) == 1 and gone:
        return {gone[0]: came[0]}
    renamed: dict[str, str] = {}
    for name in gone:
        said = {**old[name], "backend": "", "key": ""}
        like = [other for other in came if {**new[other], "backend": "", "key": ""} == said]
        if len(like) == 1 and like[0] not in renamed.values():
            renamed[name] = like[0]
    return renamed


def _changed_pools(old: Form, new: Form, *, all_read: bool) -> tuple[list[Setting], dict[str, str]]:
    before, after = _pools(old), _pools(new)
    renamed = _same_pool(before, after)
    several = max(len(before), len(after)) > 1
    keys = [key for key in POOL_KEYS if key != "backend"]
    rows: list[Setting] = []
    for name, pool in before.items():
        now = renamed.get(name, name)
        if now != name:
            rows.append(Setting("", FIELD_LABELS["backend"], name, now))
        if now in after:
            rows += _fields(keys, pool, after[now], beside=now if several else "")
        elif all_read:
            rows.append(Setting("", f"Backend {name}", "", REMOVED))
    if all_read:
        rows += [
            Setting("", f"Backend {name}", "", f"{ADDED} · {_named(_entries(pool['servers']))}")
            for name, pool in after.items()
            if name not in before and name not in renamed.values()
        ]
    return rows, renamed


# - As it stands -------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Card:
    """Some of a proxy's settings, to be read: each by the form's name for it, with its entries."""

    title: str
    rows: tuple[tuple[str, tuple[str, ...]], ...] = ()
    #
    # What holds while nothing of it is set.
    #
    otherwise: str = ""
    #
    # A rule, a route or a backend: there is one, or there is not.
    #
    thing: bool = False


#
# A box that is there whatever it holds, by the protocols the form has it for.
# Every other one says by its value that it does not belong.
#
SPOKEN_BY = {
    "proxy_protocol": "tcp",
    "backend_http_version": "http https",
    "backend_tls": "http https tcp",
}
WRITTEN_BY_HAND = "Written in the advanced config"


def _moment(at: str) -> str:
    """When, as every page says it; a time this release cannot read stays as it is written."""

    try:
        return moments.moment(datetime.fromisoformat(at))
    except ValueError:
        return at


def _entries_of(form: Form, key: str) -> list[str]:
    """What a field holds, an entry each; none where it is not set and has no word for that."""

    if key in PAIRS:
        return _pair(form, key) or (["Everywhere"] if key == "allow_from" else [])
    if key in LINES:
        return _entries(form[key], LINES[key])
    if key in EXCEPTIONS:
        return [
            " · ".join(filter(None, (name, by, _moment(at), *notes)))
            for name, (by, at, *notes) in _exceptions(form, key).items()
        ]
    said = _said(key, form[key])
    if said == NOT_SET:
        return []
    return [f"{said} seconds" if key == "hsts_max_age" else said]


def _listed(
    form: Form, keys: Iterable[str], also: Mapping[str, str]
) -> list[tuple[str, tuple[str, ...]]]:
    rows: list[tuple[str, tuple[str, ...]]] = []
    for key in keys:
        if (
            FIELD_LABELS[key] in CARDS
            or key in SECOND_OF_A_PAIR
            or form["protocol"] not in SPOKEN_BY.get(key, str(form["protocol"])).split()
            or not WHILE.get(key, _always)(form)
        ):
            continue
        said = _entries_of(form, key)
        if said:
            label = PAIRS[key][1] if key in PAIRS else FIELD_LABELS[key]
            last = " — ".join(filter(None, (said.pop(), also.get(key))))
            rows.append((label, (*said, last)))
    return rows


def _card_rows(
    card: Form,
    labels: Mapping[str, str],
    on: Mapping[str, Callable[[Form], bool]],
    words: str,
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """The fields of one rule or route; an unticked box goes unsaid, as an empty one does."""

    return tuple(
        (label, (_said(f"{words}_{key}", card[key]),))
        for key, label in labels.items()
        if card[key] and on.get(key, _always)(card)
    )


def _pool_cards(form: Form, name: str, also: Mapping[str, str]) -> tuple[Card, ...]:
    pool = _pools(form).get(name)
    if pool is None:
        return ()
    first = name == pool_names(form)["0"]
    if first and form["handwritten_pool"]:
        return (Card(name, otherwise=WRITTEN_BY_HAND, thing=True),)
    #
    # The address they are asked from is the proxy's own, and stands with its first pool.
    #
    both = {**form, **pool, "backend": name}
    checks = str(pool["health_type"])
    cards = [
        Card(
            name,
            tuple(_listed(both, [key for key in BLOCKS["backend"] if key != "backend"], {})),
            thing=True,
        )
    ]
    for block in ("connections", "health", "check", "timing"):
        group = GROUPS.get(block)
        if group and (
            form["protocol"] not in group.protocols.split()
            or (group.checks and checks not in group.checks.split())
        ):
            continue
        keys = [key for key in BLOCKS[block] if first or block != "connections" or key != "source"]
        rows = _listed(both, keys, also)
        title = group.title if group else FIELD_LABELS["health_type"]
        cards.append(Card(title, tuple(rows), group.summary(both) if group else ""))
    return tuple(cards)


def cards(form: Form, part: str, also: Mapping[str, str] | None = None) -> tuple[Card, ...]:
    """One part of a proxy as the form has it: a group's name, `frontend`, a route or a backend.

    `also` is what the cluster makes of a field, said after it. None at all is a
    part that is not there.
    """

    also, protocol = also or {}, form["protocol"]
    kind, _, which = part.partition(":")
    if kind == "backend":
        return _pool_cards(form, which, also)
    if kind == "route":
        #
        # As the cable names it: without the slash a document may end its path with.
        #
        name, route = next(
            (
                (name, route)
                for name, route in _routes(form).items()
                if which
                == (name if name == "/" else f"{route['match']}:{route['path'].rstrip('/') or '/'}")
            ),
            ("", None),
        )
        if route is None:
            return ()
        title = "Everything else" if name == "/" else name
        return (Card(title, _card_rows(route, ROUTE_LABELS, ROUTE_WHILE, "route"), thing=True),)
    if kind == "frontend":
        keys = [key for key in BLOCKS[kind] if key not in NAMED_BY_THE_ROW]
        first = Card("Frontend", tuple(_listed(form, keys, also)))
        return (first, *cards(form, "tls", also))
    if part not in GROUPS or part in POOL_GROUPS or protocol not in GROUPS[part].protocols.split():
        return ()
    group = GROUPS[part]
    found = _listed(form, group.fields, also)
    if part == "waf":
        if not _engines(form):
            found = []
        found += _listed(form, EXCEPTIONS, also)
    if part == "limits":
        found += [
            (f"Path limit {path}", (_count(*limit),)) for path, limit in _limits(form).items()
        ]
    more: list[Card] = []
    if part == "access":
        more = [
            Card(f"Rule {name}", _card_rows(rule, RULE_LABELS, RULE_WHILE, "rule"), thing=True)
            for name, rule in _rules(form).items()
        ]
    if part == "headers":
        more = [
            Card(f"{group.title} · {name}", tuple(rows))
            for name, pool in list(_pools(form).items())[1:]
            if (rows := _listed({**form, **pool}, group.fields, also))
        ]
    nothing = group.summary(form)
    return (Card(group.title, tuple(found), nothing[:1].upper() + nothing[1:]), *more)


#
# What a label that is not listed would say, where that is not *Not set*.
#
UNLISTED = {
    **{label: none for _second, label, none in PAIRS.values()},
    **{FIELD_LABELS[key]: "None" for key in EXCEPTIONS},
    RULE_LABELS["negate"]: "Off",
    ROUTE_LABELS["keep"]: "Off",
}


def between(label: str, before: Sequence[str], after: Sequence[str]) -> tuple[str, str]:
    """A listed row as it was and as it became; the first is empty where the second says both."""

    none = UNLISTED.get(label, NOT_SET)
    was, now = ([entry for entry in entries if entry != none] for entries in (before, after))
    if was and now and max(len(was), len(now)) > 1:
        return _lists(was, now, none) or (none, none)
    #
    # Every entry, however many: this is where they are read.
    #
    return ", ".join(was) or none, ", ".join(now) or none


def backends(form: Form) -> tuple[str, ...]:
    return tuple(_pools(form))


def named_as(form: Form, like: Form) -> Form:
    """The same settings, a pool that only has another name in `like` under that one."""

    renamed, names = _same_pool(_pools(form), _pools(like)), pool_names(form)
    if not renamed:
        return form
    first = names["0"]
    return {
        **form,
        "backend": renamed.get(first, first) if form["backend"] else "",
        "pools": [
            {**pool, "backend": renamed.get(name, name)}
            for pool in form["pools"]
            for name in (names[str(pool["key"])],)
        ],
    }


# - One proxy, and a version ---------------------------------------------------

#
# Every field of the form that is one row of its own.
#
OWN_KEYS = tuple(
    key
    for key, label in FIELD_LABELS.items()
    if label not in CARDS
    and key not in SECOND_OF_A_PAIR
    and key not in NAMED_BY_THE_ROW
    and key not in POOL_KEYS
)


def changed(before: str, after: str, *, renamed: bool = False) -> tuple[Setting, ...]:
    """What differs between two documents of one proxy, without its name.

    A document an earlier release took and this one reads otherwise costs its
    own rows and no more: the page is a version's, and holds the others too.
    """

    try:
        return _changed(before, after, renamed=renamed)
    except (ModelError, ValueError):
        return (Setting("", NOT_SHOWN, "", IN_RAW),)


def _changed(before: str, after: str, *, renamed: bool) -> tuple[Setting, ...]:
    old, old_rest, old_routed = fields_and_rest(before)
    new, new_rest, new_routed = fields_and_rest(after)
    rows = _addresses(before, after)
    if old is not None and new is not None:
        all_read = old_routed and new_routed
        pools, same = _changed_pools(old, new, all_read=all_read)
        own = _fields(OWN_KEYS, old, new)
        #
        # The form's order: what it is, its backends and routes, then the rest.
        #
        first = [row for row in own if row.setting in FRONTEND]
        rows = [
            *first,
            *_of("backend", pools),
            *_of("servers", rows),
            *(_of("route_path", _changed_routes(old, new, same)) if all_read else ()),
            *(row for row in own if row.setting not in FRONTEND),
            *_of("rule_name", _changed_rules(old, new)),
            *_of("limit_path", _changed_limits(old, new)),
        ]
    if old is None or new is None or old_rest != new_rest or not (rows or renamed):
        rows = [*rows, Setting("", NOT_SHOWN, "", IN_RAW)]
    return tuple(rows)


FRONTEND = frozenset(
    FIELD_LABELS[key]
    for key in (
        "hostnames",
        "description",
        "protocol",
        "tcp_port",
        "vip",
        "source",
        "certificate",
        "redirect_http",
        "hsts",
        "hsts_max_age",
        "hsts_subdomains",
        "listen_tls_policy",
    )
)


def _of(key: str, rows: Iterable[Setting]) -> list[Setting]:
    """The rows with the field they belong to, where they do not say it themselves."""

    return [row if row.key else replace(row, key=key) for row in rows]


def _addresses(before: str, after: str) -> list[Setting]:
    """The address saved for a server that is written by name: looked up, and shown by no field."""

    def saved(document: str) -> dict[str, str]:
        found: dict[str, str] = {}
        pools = read_document("object", document.encode()).get("backends")
        for pool in pools.values() if isinstance(pools, Mapping) else ():
            servers = pool.get("servers") if isinstance(pool, Mapping) else None
            for server in servers if isinstance(servers, list) else ():
                if isinstance(server, Mapping) and server.get("address"):
                    found[str(server.get("host"))] = str(server["address"])
        return found

    was, now = saved(before), saved(after)
    return [
        Setting("", f"Address of {host}", was[host], now[host])
        for host in now
        if host in was and was[host] != now[host]
    ]


def _known_by(document: str) -> object:
    """What a proxy is besides its name: the hostnames it answers, or its whole document."""

    try:
        data = dict(read_document("object", document.encode()))
    except ModelError:
        return document
    data.pop("name", None)
    names = data.get("hostnames")
    return sorted(map(str, names)) if isinstance(names, list) and names else data


def _proxies(objects: Sequence[Mapping[str, Any]]) -> list[Setting]:
    came = {entry["name"]: entry for entry in objects if entry["before"] is None}
    went = any(entry["after"] is None and not entry["left_out"] for entry in objects)
    known_new = {
        name: _known_by(entry["after"])
        for name, entry in came.items()
        if went and not entry["left_out"]
    }
    rows: list[tuple[str, Sequence[Setting]]] = []
    for entry in objects:
        name, before, after = entry["name"], entry["before"], entry["after"]
        if entry["left_out"]:
            rows.append((name, (Setting("", NOT_SHOWN, "", IN_RAW),)))
        elif before is not None and after is not None:
            rows.append((name, changed(before, after)))
        elif before is not None:
            #
            # A proxy that went and one that came with the same hostnames are
            # one that was given another name.
            #
            known = _known_by(before)
            new = next(
                (name for name in came if name in known_new and known_new[name] == known),
                None,
            )
            if new is None:
                rows.append((name, (Setting("", "Proxy", "", REMOVED),)))
                continue
            text = came.pop(new)["after"]
            rows.append(
                (
                    new,
                    (
                        Setting("", FIELD_LABELS["name"], name, new),
                        *changed(before, text, renamed=True),
                    ),
                )
            )
    rows += [
        (name, (Setting("", "Proxy", "", ADDED),))
        for name, entry in came.items()
        if not entry["left_out"]
    ]
    rows.sort(key=lambda found: found[0])
    return [replace(row, proxy=name) for name, found in rows for row in found]


def _parts(parts: Iterable[Mapping[str, Any]]) -> list[Setting]:
    """The rest of the cluster: named, and to be read below."""

    rows = []
    for part in parts:
        was, arrow, now = str(part.get("detail") or "").partition(" → ")
        name = version_compare.named(str(part["kind"]), str(part["name"]))
        said = version_compare.said(str(part["change"]), back=False)
        found = (was, now) if arrow else ("", f"{said} · see Raw config")
        rows.append(Setting(CLUSTER, name, *found))
    return rows


def build(diff: Mapping[str, Any] | None) -> SettingsView | None:
    """The rows for a kept diff; None when the poller has not fetched it yet."""

    if diff is None:
        return None
    if "objects" not in diff:
        return SettingsView((), read=False)
    return SettingsView((*_proxies(diff["objects"]), *_parts(diff["parts"])), read=True)


def of_proxy(view: SettingsView, name: str) -> tuple[SettingsView, frozenset[str]]:
    """The rows of one proxy, and the names it has had: its own, and the one before."""

    rows = tuple(row for row in view.rows if row.proxy == name)
    before = {row.before for row in rows if row.setting == FIELD_LABELS["name"]}
    return replace(view, rows=rows), frozenset({name, *before})
