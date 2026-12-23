"""The path lists Settings keeps for *Denied paths* (0125, B527, B532)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from haprion.path_lists import MAX_LISTS
from psycopg import Connection
from psycopg.rows import class_row

from haprion_ui.db.core import next_definition_revision


class PathListChanged(Exception):
    """The row is not at the revision the caller saw: another save came first."""


class PathListsFull(Exception):
    """Settings already keeps `MAX_LISTS` path lists (review 26-11-24, PWA03)."""


def _room_for_one_more_path_list(connection: Connection[Any]) -> None:
    """Refuse a new row at `MAX_LISTS`, counted one save at a time.

    The lock is held until the caller's transaction ends, so two lists added at
    once are counted one after the other and cannot both be the last.
    """

    with connection.cursor() as cursor:
        cursor.execute("select pg_advisory_xact_lock(hashtext('path_list_count'))")
        cursor.execute("select count(*) from path_list")
        row = cursor.fetchone()
    if row is not None and row[0] >= MAX_LISTS:
        raise PathListsFull(MAX_LISTS)


@dataclass(frozen=True)
class PathList:
    name: str
    description: str
    paths: list[str]
    revision: int
    created_at: datetime
    updated_at: datetime
    updated_by: str
    match: str = "prefix"


@dataclass(frozen=True)
class AppliedPathList:
    """The worker's read: what the apply helper is sent."""

    name: str
    description: str
    paths: list[str]
    revision: int
    match: str = "prefix"


def path_lists(connection: Connection[Any]) -> list[PathList]:
    with connection.cursor(row_factory=class_row(PathList)) as cursor:
        cursor.execute(
            "select name, description, paths, match, revision, created_at, updated_at, updated_by "
            "  from path_list order by name"
        )
        return cursor.fetchall()


def path_list_names(connection: Connection[Any]) -> list[str]:
    """The poller's read (0125: it may select the name and nothing else)."""

    with connection.cursor() as cursor:
        cursor.execute("select name from path_list order by name")
        return [name for (name,) in cursor.fetchall()]


def path_list(connection: Connection[Any], name: str) -> PathList | None:
    with connection.cursor(row_factory=class_row(PathList)) as cursor:
        cursor.execute(
            "select name, description, paths, match, revision, created_at, updated_at, updated_by "
            "  from path_list where name = %(name)s",
            {"name": name},
        )
        return cursor.fetchone()


def save_path_list(
    connection: Connection[Any],
    *,
    name: str,
    previous: int | None,
    description: str,
    paths: Sequence[str],
    actor: str,
    match: str = "prefix",
) -> PathList:
    """Insert a new list (`previous` None) or replace one, fenced on `previous`.

    The save's number is drawn in the statement (`next_definition_revision`).
    """

    values = {
        "name": name,
        "description": description,
        "paths": list(paths),
        "match": match,
        "actor": actor,
        "previous": previous,
    }
    if previous is None:
        _room_for_one_more_path_list(connection)
    with connection.cursor(row_factory=class_row(PathList)) as cursor:
        if previous is None:
            cursor.execute(
                "insert into path_list (name, description, paths, match, revision, updated_by) "
                "values (%(name)s, %(description)s, %(paths)s, %(match)s, "
                "        public.next_definition_revision(0), %(actor)s) "
                "on conflict (name) do nothing "
                "returning name, description, paths, match, revision, created_at, updated_at, updated_by",
                values,
            )
        else:
            cursor.execute(
                "update path_list set description = %(description)s, paths = %(paths)s, match = %(match)s, "
                "       revision = public.next_definition_revision(revision), "
                "       updated_at = statement_timestamp(), "
                "       updated_by = %(actor)s "
                " where name = %(name)s and revision = %(previous)s "
                "returning name, description, paths, match, revision, created_at, updated_at, updated_by",
                values,
            )
        row = cursor.fetchone()
    if row is None:
        raise PathListChanged(name)
    return row


def take_in_path_list(
    connection: Connection[Any],
    *,
    name: str,
    description: str,
    paths: Sequence[str],
    revision: int,
    actor: str,
    match: str = "prefix",
) -> PathList:
    """Insert the row a file on the manager has no row for, at the file's own revision.

    The number is then drawn past, so no later save is given it again.
    """

    _room_for_one_more_path_list(connection)
    with connection.cursor(row_factory=class_row(PathList)) as cursor:
        cursor.execute(
            "insert into path_list (name, description, paths, match, revision, updated_by) "
            "values (%(name)s, %(description)s, %(paths)s, %(match)s, %(revision)s, %(actor)s) "
            "on conflict (name) do nothing "
            "returning name, description, paths, match, revision, created_at, updated_at, updated_by",
            {
                "name": name,
                "description": description,
                "paths": list(paths),
                "match": match,
                "revision": revision,
                "actor": actor,
            },
        )
        row = cursor.fetchone()
    if row is None:
        raise PathListChanged(name)
    next_definition_revision(connection, after=revision)
    return row


def applied_path_list(connection: Connection[Any], name: str) -> AppliedPathList | None:
    """The worker's read, under its own grant."""

    with connection.cursor(row_factory=class_row(AppliedPathList)) as cursor:
        cursor.execute(
            "select name, description, paths, match, revision from path_list where name = %(name)s",
            {"name": name},
        )
        return cursor.fetchone()


def delete_path_list(connection: Connection[Any], name: str, revision: int) -> bool:
    """Delete exactly the row whose list the helper removed."""

    with connection.cursor() as cursor:
        cursor.execute(
            "delete from path_list where name = %(name)s and revision = %(revision)s",
            {"name": name, "revision": revision},
        )
        return cursor.rowcount == 1
