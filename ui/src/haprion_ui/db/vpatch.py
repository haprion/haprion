"""Virtual patching as the manager has it: its sources, the rules in force, the patches (0139, 0141)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from haprion import vpatch_store
from psycopg import Connection
from psycopg.rows import class_row, dict_row


@dataclass(frozen=True, slots=True)
class VpatchSource:
    """One source as root's file has it, and what the refresh timer last did with it."""

    source: str
    url: str
    every_hours: int
    attempted_at: datetime | None
    fetched_at: datetime | None
    failed_at: datetime | None
    """Equal to `attempted_at` while the last attempt failed; the source's rules stay."""
    failure: str
    """`source`: it did not answer as it should; `rules`: its rules were not taken."""
    error: str
    version: str
    taken_at: datetime | None
    patches: int
    alone: int
    """How many of the patches in force no other source has: what goes if it is removed."""
    held_at: datetime | None
    """When a version with less than half the patches was held; None while none is."""
    held_version: str
    held_patches: int


@dataclass(frozen=True, slots=True)
class VpatchState:
    """The rules in force and the sources they are of, as the poller read them."""

    enabled: bool
    failed_at: datetime | None
    """Since when what the sources have could not be put together; the rules in force stay."""
    error: str
    version: str
    taken_at: datetime | None
    patches: int
    """Each patch once, however many of the sources have it."""
    rules: int
    seen_at: datetime
    sources: tuple[VpatchSource, ...]
    """In the order they win in (`vpatch_store.KINDS`)."""

    def source(self, name: str) -> VpatchSource | None:
        return next((entry for entry in self.sources if entry.source == name), None)


@dataclass(frozen=True, slots=True)
class VpatchRule:
    """One patch in force, as its source describes it."""

    name: str
    label: str
    description: str
    cves: list[str]
    changed_at: datetime | None = None
    """When the manager got it, or got it changed; None for one of the first version."""


_VPATCH_SOURCE = (
    "source, url, every_hours, attempted_at, fetched_at, failed_at, failure, error, version, "
    "taken_at, patches, alone, held_at, held_version, held_patches"
)


def vpatch_state(connection: Connection[Any]) -> VpatchState | None:
    """What the poller last read; None before its first reading."""

    order = {kind: place for place, kind in enumerate(vpatch_store.KIND)}
    with connection.cursor(row_factory=class_row(VpatchSource)) as cursor:
        cursor.execute(f"select {_VPATCH_SOURCE} from vpatch_source_state order by source")  # noqa: S608 - fixed names
        sources = tuple(
            sorted(cursor.fetchall(), key=lambda entry: order.get(entry.source, len(order)))
        )
    with connection.cursor(row_factory=dict_row) as cursor:
        cursor.execute(
            "select enabled, failed_at, error, version, taken_at, patches, rules, seen_at "
            "  from vpatch_state"
        )
        row = cursor.fetchone()
    return None if row is None else VpatchState(**row, sources=sources)


def vpatch_rules(connection: Connection[Any]) -> list[VpatchRule]:
    """Every patch in force, by name."""

    with connection.cursor(row_factory=class_row(VpatchRule)) as cursor:
        cursor.execute(
            'select name, label, description, cves, changed_at from vpatch_rule order by name collate "C"'
        )
        return cursor.fetchall()


def record_vpatch(
    connection: Connection[Any], state: VpatchState, rules: Sequence[VpatchRule] | None
) -> None:
    """The poller's write: the state and its sources whole, and the patches unless they were left out.

    The columns of `vpatch_state` that were of the one source there was before
    0141 are written empty, but for its interval, which has no empty value.
    """

    with connection.cursor() as cursor:
        cursor.execute(
            "insert into vpatch_state (enabled, every_hours, failed_at, failure, error, version, "
            "       taken_at, patches, rules, held_version, held_patches, seen_at) "
            "values (%(enabled)s, %(every_hours)s, %(failed_at)s, %(failure)s, %(error)s, "
            "        %(version)s, %(taken_at)s, %(patches)s, %(rules)s, '', 0, %(seen_at)s) "
            "on conflict (singleton) do update set enabled = excluded.enabled, "
            "       every_hours = excluded.every_hours, failed_at = excluded.failed_at, "
            "       failure = excluded.failure, error = excluded.error, "
            "       version = excluded.version, taken_at = excluded.taken_at, "
            "       patches = excluded.patches, rules = excluded.rules, "
            "       attempted_at = null, fetched_at = null, held_at = null, "
            "       held_version = '', held_patches = 0, seen_at = excluded.seen_at",
            {
                "enabled": state.enabled,
                "every_hours": state.sources[0].every_hours,
                "failed_at": state.failed_at,
                "failure": "" if state.failed_at is None else "rules",
                "error": state.error[:500],
                "version": state.version,
                "taken_at": state.taken_at,
                "patches": state.patches,
                "rules": state.rules,
                "seen_at": state.seen_at,
            },
        )
        cursor.execute("delete from vpatch_source_state")
        cursor.executemany(
            f"insert into vpatch_source_state ({_VPATCH_SOURCE}) "  # noqa: S608 - fixed names
            "values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            [
                (
                    entry.source,
                    entry.url,
                    entry.every_hours,
                    entry.attempted_at,
                    entry.fetched_at,
                    entry.failed_at,
                    entry.failure,
                    entry.error[:500],
                    entry.version,
                    entry.taken_at,
                    entry.patches,
                    entry.alone,
                    entry.held_at,
                    entry.held_version,
                    entry.held_patches,
                )
                for entry in state.sources
            ],
        )
        if rules is None:
            return
        cursor.execute("delete from vpatch_rule")
        cursor.executemany(
            "insert into vpatch_rule (name, label, description, cves, changed_at) "
            "values (%s, %s, %s, %s, %s)",
            [
                (rule.name, rule.label, rule.description, rule.cves, rule.changed_at)
                for rule in rules
            ],
        )
