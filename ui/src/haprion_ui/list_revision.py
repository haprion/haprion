"""The revision a list's page was drawn from (review 26-12-01, L2).

Shared by the path lists and the blocklists. Their edit and remove forms carry
the revision they showed, and the routes compare it with the stored row. The
row read when the form is posted cannot stand in for it: a second tab opened
before a save would post the old paths against the new revision, and the
database's revision condition would see nothing wrong.

A mismatch draws the page again with what was typed and the current revision,
so the next *Save* or *Remove* is a decision taken knowing the list changed.
"""

from __future__ import annotations

from haprion.digits import is_digits

FIELD = "expected_revision"


def seen(value: str | None) -> int | None:
    """The revision the form says it showed, or None for a form without one."""

    if value is None or not is_digits(value, limit=9):
        return None
    return int(value)


def stale(value: str | None, current: int) -> bool:
    """Whether a form drawn from `value` is older than the row, or names no revision."""

    return seen(value) != current


def moved(name: str, planned: int | None, current: int | None) -> str | None:
    """Why a command's planned step no longer fits the row, or None when it still does.

    A run over several lists plans them all, then queues one job at a time and
    waits for each. A list another hand created, changed or removed while an
    earlier job ran is not the list the plan printed (review 26-12-01, A3).
    `planned` is None for a list the plan creates.
    """

    if planned == current:
        return None
    if planned is None:
        return f"{name} was created after the plan was made"
    if current is None:
        return f"{name} was removed after the plan was made"
    return f"{name} changed after the plan was made (revision {planned}, now {current})"
