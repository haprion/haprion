"""The comment a publish starts from: which proxies the package changes, and which settings.

*Versions* and the dashboard's *Publish & deploy* both ask for one. A round of
WAF exceptions, each published to see what the next page of an app is refused
for, wrote the same few words every time; so the field is filled in and selected
when it is reached, and what somebody types takes its place.

Names only, never a value: the comment is kept in the version for good, and an
address or a path belongs in the change itself. So a rule, a route or a path
limit is said by its card, not by its own name.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING

from haprion_ui import setting_changes
from haprion_ui.editor import FIELD_LABELS, LIMITS, POOLS, ROUTES, RULES

if TYPE_CHECKING:
    from haprion_ui.pending import PendingRow

MOST = 120
MOST_SETTINGS = 3
WAF_EXCEPTIONS = "WAF exceptions"
#
# What a row of *Changes* starts with where it names one entry of a card.
#
_CARDS = {
    "Rule ": RULES,
    "Path limit ": LIMITS,
    "Route ": ROUTES,
    "Backend ": POOLS,
    "Address of ": FIELD_LABELS["servers"],
}
_ONE_NAME = {
    FIELD_LABELS["waf_exceptions"]: WAF_EXCEPTIONS,
    FIELD_LABELS["waf_patch_exceptions"]: WAF_EXCEPTIONS,
}
#
# Two boxes that are one list have a name of their own.
#
_LABELS = frozenset(FIELD_LABELS.values()) | {
    name for _second, name, _none in setting_changes.PAIRS.values()
}


def _setting(row: str) -> str:
    """The setting a row of *Changes* is about, without the entry or the pool it names."""

    if row == setting_changes.NOT_SHOWN:
        return ""
    if row not in _LABELS:
        for start, card in _CARDS.items():
            if row.startswith(start):
                return card
        row = row.partition(" · ")[0]
    return _ONE_NAME.get(row, row) if row in _LABELS else ""


def _settings(before: str, after: str, *, renamed: bool) -> list[str]:
    rows = setting_changes.changed(before, after, renamed=renamed)
    return [name for name in dict.fromkeys(_setting(row.setting) for row in rows) if name]


def _few(names: Sequence[str]) -> str:
    if len(names) <= MOST_SETTINGS:
        return ", ".join(names)
    return f"{names[0]}, {names[1]} and {len(names) - 2} more"


def _entry(row: PendingRow, before: Mapping[str, str], after: Mapping[str, str | None]) -> str:
    if row.kind != "object":
        return row.name
    if row.change == "removed":
        return f"Remove {row.name}"
    if row.change == "new":
        return f"New proxy {row.name}"
    renamed = row.change == "renamed"
    said = f"Rename {row.replaces} to {row.name}" if renamed else row.name
    was, now = before.get(row.replaces or row.name), after.get(row.name)
    settings = _settings(was, now, renamed=renamed) if was is not None and now is not None else []
    return f"{said}: {_few(settings)}" if settings else said


def suggested(
    rows: Sequence[PendingRow], before: Mapping[str, str], after: Mapping[str, str | None]
) -> str:
    """The package in at most `MOST` characters; what has no room is counted, never cut."""

    entries = [_entry(row, before, after) for row in rows]
    said = "; ".join(entries)
    kept = len(entries)
    while len(said) > MOST and kept > 1:
        kept -= 1
        left = len(entries) - kept
        said = f"{'; '.join(entries[:kept])} and {left} more change{'s' if left != 1 else ''}"
    if len(said) > MOST:
        said = f"{len(entries)} change{'s' if len(entries) != 1 else ''}"
    return said
