"""Virtual patching as the manager has it: the settings applied, the timer's state, the patches (0139, B628)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from psycopg import Connection
from psycopg.rows import class_row


@dataclass(frozen=True, slots=True)
class VpatchState:
    """The settings in root's file and what the refresh timer last did, as the poller read them."""

    enabled: bool
    every_hours: int
    attempted_at: datetime | None
    fetched_at: datetime | None
    failed_at: datetime | None
    """Equal to `attempted_at` while the last attempt failed; the rules in force stay."""
    failure: str
    """`source`: it did not answer as it should; `rules`: its rules were not taken."""
    error: str
    version: str
    taken_at: datetime | None
    patches: int
    rules: int
    held_at: datetime | None
    """When a version with less than half the patches was held; None while none is."""
    held_version: str
    held_patches: int
    seen_at: datetime


@dataclass(frozen=True, slots=True)
class VpatchRule:
    """One patch in force, as its source describes it."""

    name: str
    label: str
    description: str
    cves: list[str]
    changed_at: datetime | None = None
    """When the manager got it, or got it changed; None for one of the first version."""


def vpatch_state(connection: Connection[Any]) -> VpatchState | None:
    """What the poller last read; None before its first reading."""

    with connection.cursor(row_factory=class_row(VpatchState)) as cursor:
        cursor.execute(
            "select enabled, every_hours, attempted_at, fetched_at, failed_at, failure, error, "
            "       version, taken_at, patches, rules, held_at, held_version, held_patches, "
            "       seen_at "
            "  from vpatch_state"
        )
        return cursor.fetchone()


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
    """The poller's write: the state, and the patches whole unless the reading left them out."""

    with connection.cursor() as cursor:
        cursor.execute(
            "insert into vpatch_state (enabled, every_hours, attempted_at, fetched_at, "
            "       failed_at, failure, error, version, taken_at, patches, rules, held_at, "
            "       held_version, held_patches, seen_at) "
            "values (%(enabled)s, %(every_hours)s, %(attempted_at)s, %(fetched_at)s, "
            "        %(failed_at)s, %(failure)s, %(error)s, %(version)s, %(taken_at)s, "
            "        %(patches)s, %(rules)s, %(held_at)s, %(held_version)s, %(held_patches)s, "
            "        %(seen_at)s) "
            "on conflict (singleton) do update set enabled = excluded.enabled, "
            "       every_hours = excluded.every_hours, attempted_at = excluded.attempted_at, "
            "       fetched_at = excluded.fetched_at, failed_at = excluded.failed_at, "
            "       failure = excluded.failure, error = excluded.error, "
            "       version = excluded.version, taken_at = excluded.taken_at, "
            "       patches = excluded.patches, rules = excluded.rules, "
            "       held_at = excluded.held_at, held_version = excluded.held_version, "
            "       held_patches = excluded.held_patches, seen_at = excluded.seen_at",
            {
                "enabled": state.enabled,
                "every_hours": state.every_hours,
                "attempted_at": state.attempted_at,
                "fetched_at": state.fetched_at,
                "failed_at": state.failed_at,
                "failure": state.failure,
                "error": state.error[:500],
                "version": state.version,
                "taken_at": state.taken_at,
                "patches": state.patches,
                "rules": state.rules,
                "held_at": state.held_at,
                "held_version": state.held_version,
                "held_patches": state.held_patches,
                "seen_at": state.seen_at,
            },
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
