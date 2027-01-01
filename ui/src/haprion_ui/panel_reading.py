"""One part of an open proxy as it is read in the drawer, with what differs marked on its row (B643).

The cable's frame says that something in a part differs; here it is said where,
with both values, in the order of time: as it was and as it became. The rows
are the ones that are shown (`setting_changes.cards`), read of each side, so
that what is marked is what the reader sees.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from haprion_ui import setting_changes
from haprion_ui.editor import FIELD_LABELS, RULES
from haprion_ui.panel_rows import SAVED, SINCE
from haprion_ui.setting_changes import ADDED, CHANGED, REMOVED, WRITTEN_BY_HAND, Card

type Form = Mapping[str, Any]

#
# What stands before the words that do not themselves say when.
#
WHEN = {"since": SINCE, "changed": SAVED, "draft": "Draft"}


@dataclass(frozen=True, slots=True)
class Step:
    """Two sides of one change: `since` is from what is drawn to *Now*, the others lead up to it."""

    kind: str
    before: Form
    before_also: Mapping[str, str]
    after: Form
    after_also: Mapping[str, str]


@dataclass(frozen=True, slots=True)
class Line:
    label: str
    entries: tuple[str, ...] = ()
    #
    # How it differs, as its frame on the cable says it; empty when it does not.
    # Both values, or in `after` alone what came and went of a list.
    #
    kind: str = ""
    before: str = ""
    after: str = ""


@dataclass(frozen=True, slots=True)
class Reading:
    title: str
    lines: tuple[Line, ...] = ()
    otherwise: str = ""
    #
    # Of the whole of it: that it has come or gone.
    #
    kind: str = ""
    said: str = ""


@dataclass(slots=True)
class _Kept:
    """A card while the steps are read, its lines by their labels."""

    card: Card
    lines: dict[str, Line]
    kind: str = ""
    said: str = ""


def _named(part: str) -> bool:
    """Whether the part has backends by name, which may have another one on the other side."""

    return part == "headers" or part.startswith("backend:")


def _rows(card: Card | None) -> dict[str, tuple[str, ...]]:
    return dict(card.rows) if card else {}


def _mark(kept: _Kept, kind: str, before: Card | None, after: Card | None) -> None:
    """What one step did to one card."""

    if kept.card.thing and (before is None or after is None):
        kept.kind, kept.said = kind, f"{WHEN[kind]}: {ADDED if before is None else REMOVED}"
        return
    by_hand = [card is not None and card.otherwise == WRITTEN_BY_HAND for card in (before, after)]
    if any(by_hand):
        if not all(by_hand):
            kept.kind = kind
            kept.said = f"{WHEN[kind]}: {WRITTEN_BY_HAND if by_hand[1] else CHANGED}"
        return
    was, now = _rows(before), _rows(after)
    lines = dict(kept.lines)
    for label in {**was, **now}:
        if was.get(label) != now.get(label):
            old, new = setting_changes.between(label, was.get(label, ()), now.get(label, ()))
            entries = lines[label].entries if label in lines else ()
            lines[label] = Line(label, entries, kind, old, new if old else f"{WHEN[kind]}: {new}")
    order = _merged(_merged(list(was), list(now)), list(kept.lines))
    kept.lines = {label: lines[label] for label in order if label in lines}


def _merged(first: Sequence[str], second: Sequence[str]) -> list[str]:
    """Every label of both, in the second's order, each of the first's after the one it follows."""

    order = list(second)
    place = 0
    for label in first:
        if label in order:
            place = order.index(label) + 1
        else:
            order.insert(place, label)
            place += 1
    return order


def _by_title(cards: Sequence[Card], only: str) -> dict[str, Card]:
    """`only` is the title a route is drawn under; on the other side its path may end with a slash."""

    return {only or card.title: card for card in cards}


def build(
    part: str, form: Form, also: Mapping[str, str], steps: Sequence[Step]
) -> tuple[Reading, ...]:
    """The part as it is drawn, each row with the last step that changed it; none where it is not there."""

    found = {
        card.title: _Kept(card, {label: Line(label, rows) for label, rows in card.rows})
        for card in setting_changes.cards(form, part, also)
    }
    if not found:
        return ()
    only = next(iter(found)) if part.startswith("route:") else ""
    order, ordered = "", ""
    for step in steps:
        before, after = step.before, step.after
        if _named(part):
            before, after = (setting_changes.named_as(side, form) for side in (before, after))
        was = _by_title(setting_changes.cards(before, part, step.before_also), only)
        now = _by_title(setting_changes.cards(after, part, step.after_also), only)
        titles = list(dict.fromkeys((*was, *now)))
        if part.startswith("backend:") and not (len(was) > 1 and len(now) > 1):
            #
            # Not there, or written by hand, on one side: that is said once, and
            # not of each of its settings.
            #
            titles = titles[:1]
        for title in titles:
            kept = found.get(title) or _Kept(was.get(title) or now[title], {})
            if title not in found and was.get(title) == now.get(title):
                continue
            _mark(kept, step.kind, was.get(title), now.get(title))
            found[title] = kept
        if part.startswith("backend:"):
            _renamed(found, step, part.partition(":")[2], form)
        rules = [[card.title for card in side.values() if card.thing] for side in (was, now)]
        if part == "access" and [title for title in rules[0] if title in now] != [
            title for title in rules[1] if title in was
        ]:
            order, ordered = step.kind, ", ".join(rules[1])
    readings = [
        Reading(
            kept.card.title, tuple(kept.lines.values()), kept.card.otherwise, kept.kind, kept.said
        )
        for kept in found.values()
    ]
    if order:
        readings.append(
            Reading(RULES, kind=order, said=f"{WHEN[order]}: In another order: {ordered}")
        )
    return tuple(readings)


def _renamed(found: dict[str, _Kept], step: Step, name: str, form: Form) -> None:
    """The name of a backend that is the same one on both sides, where it changed."""

    was, now = (
        next(
            (
                own
                for own, other in zip(
                    setting_changes.backends(side),
                    setting_changes.backends(setting_changes.named_as(side, form)),
                    strict=True,
                )
                if other == name
            ),
            "",
        )
        for side in (step.before, step.after)
    )
    if was and now and was != now:
        kept = found[name]
        label = FIELD_LABELS["backend"]
        kept.lines = {
            label: Line(label, (name,), step.kind, was, now),
            **{key: line for key, line in kept.lines.items() if key != label},
        }
