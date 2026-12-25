"""Deny rules an earlier rule of the same object leaves nothing to (26-12-25).

An object's rules are tried in order, and one that denies ends the request.
A later rule whose every request an earlier one denies never applies - and
where the later one was to block the address, the address is never blocked,
though the request is refused as it should be.

Only what is certain is said: one earlier rule that covers all of the later
one. A partial overlap, or two rules that cover it together, says nothing.
"""

from __future__ import annotations

from haprion.proxy_model import AccessRule, HeaderCondition, Proxy, path_is_every_path


def shadowed(proxy: Proxy) -> dict[str, str]:
    """Per rule that never applies, the first earlier rule that denies all it matches."""

    found: dict[str, str] = {}
    for position, later in enumerate(proxy.deny_rules):
        for earlier in proxy.deny_rules[:position]:
            if earlier.mode != "log" and _covers(earlier, later):
                found[later.name] = earlier.name
                break
    return found


def sentence(rule: str, earlier: str) -> str:
    return f"The rule {rule} never applies: {earlier}, before it, already denies every request it matches"


def warnings(proxy: Proxy) -> list[str]:
    return [sentence(rule, earlier) for rule, earlier in shadowed(proxy).items()]


def _covers(earlier: AccessRule, later: AccessRule) -> bool:
    """Whether every request the later rule matches is one the earlier matches."""

    return (
        _covers_path(earlier, later)
        and (
            not earlier.methods or (bool(later.methods) and _within(later.methods, earlier.methods))
        )
        and (
            earlier.query_contains is None
            or (later.query_contains is not None and earlier.query_contains in later.query_contains)
        )
        and _covers_header(earlier.header, later.header)
        and _covers_sources(earlier, later)
    )


def _within(inner: tuple[str, ...], outer: tuple[str, ...]) -> bool:
    return set(inner) <= set(outer)


def _covers_path(earlier: AccessRule, later: AccessRule) -> bool:
    """As the generator matches them: without regard to case, and a prefix by whole segments."""

    if earlier.path is None or path_is_every_path(earlier.path, earlier.path_match):
        return True
    if later.path is None or path_is_every_path(later.path, later.path_match):
        return False
    wide, narrow = earlier.path.lower(), later.path.lower()
    if earlier.path_match == "contains":
        return wide in narrow
    if later.path_match == "contains":
        return False
    if earlier.path_match == "exact":
        return later.path_match == "exact" and narrow == wide
    return narrow == wide or narrow.startswith(wide.rstrip("/") + "/")


def _covers_header(earlier: HeaderCondition | None, later: HeaderCondition | None) -> bool:
    if earlier is None or earlier == later:
        return True
    return (
        later is not None
        and earlier.match == "present"
        and earlier.name.lower() == later.name.lower()
    )


def _covers_sources(earlier: AccessRule, later: AccessRule) -> bool:
    """By the entries as written: a network that happens to hold another is not looked into."""

    if not earlier.sources:
        return True
    if not later.sources or earlier.source_negate != later.source_negate:
        return False
    if earlier.source_negate:
        return _within(earlier.sources, later.sources)
    return _within(later.sources, earlier.sources)
