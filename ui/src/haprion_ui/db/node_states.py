"""What each node last said it runs, and the proxies of the versions they run (0148).

`cluster_status` holds the newest reading alone. A node that stops answering
is then a node nothing is known about, although it goes on serving what it
last said it ran. These rows keep that, and the proxies as that version has
them, so that what visitors are served can be shown with where it comes from.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from psycopg import Connection
from psycopg.rows import class_row
from psycopg.types.json import Jsonb

from haprion_ui import health

COMMIT_SHAPE = re.compile(r"^[0-9a-f]{40,64}$")
#
# How long a version that could not be read waits before it is asked for again.
# A repository started over (`haprion-history-reset`) never has it back, and
# asking is a privileged call.
#
VERSION_RETRY_SECONDS = 600
MAX_VERSION_ERROR = 2000
#
# What the column holds. A number beyond it is no version of anybody's.
#
MAX_VERSION = 2**31 - 1


@dataclass(frozen=True, slots=True)
class NodeLastStatus:
    """What one node said the last time it answered."""

    cluster: str
    node: str
    #
    # None for a node that runs no release.
    #
    version: int | None
    commit: str | None
    #
    # None when it answered without being able to say.
    #
    holds_vip: bool | None
    answered_at: datetime
    #
    # When it was last the only node that said it held the VIP.
    #
    held_vip_at: datetime | None
    #
    # What it ran then, which is what visitors were served: it may have been
    # given another version since, without holding the VIP.
    #
    held_version: int | None
    held_commit: str | None


@dataclass(frozen=True, slots=True)
class VersionObjects:
    """The proxies as one version has them, or why they could not be read."""

    cluster: str
    commit: str
    result: dict[str, Any] | None
    error: str | None
    read_at: datetime


def node_release(status: Mapping[str, Any]) -> tuple[int | None, str | None]:
    """The version a node says it runs and its commit; both None when it runs none."""

    release = status.get("release")
    if not isinstance(release, Mapping):
        return None, None
    version, commit = release.get("version"), release.get("hash")
    if (
        not isinstance(version, int)
        or isinstance(version, bool)
        or not 0 <= version <= MAX_VERSION
        or not isinstance(commit, str)
        or not COMMIT_SHAPE.fullmatch(commit)
    ):
        return None, None
    return version, commit


def node_answered(entry: Mapping[str, Any]) -> bool:
    """Whether a node gave a usable status, as the deploy reads it (`cluster_status`)."""

    return (
        entry.get("status_ok") is True
        and isinstance(entry.get("status"), Mapping)
        and bool(entry["status"])
    )


def record_node_last_status(
    connection: Connection[Any], *, cluster: str, result: Mapping[str, Any]
) -> None:
    """Keep what each node that answered said; leave the others as they were.

    In the transaction that writes the reading itself, so the two never
    disagree. A reading that names no node says nothing about any of them.
    """

    entries = result.get("nodes")
    named = {
        name: entry
        for entry in (entries if isinstance(entries, list) else ())
        if isinstance(entry, Mapping) and isinstance(name := entry.get("name"), str) and name
    }
    if not named:
        return
    said = {name: entry["status"] for name, entry in named.items() if node_answered(entry)}
    holders = [name for name, status in said.items() if health.vip_owner(status) is True]
    with connection.cursor() as cursor:
        for name, status in said.items():
            version, commit = node_release(status)
            cursor.execute(
                "insert into node_last_status as kept "
                "    (cluster, node, version, commit, holds_vip, answered_at, held_vip_at, "
                "     held_version, held_commit) "
                "values (%(cluster)s, %(node)s, %(version)s, %(commit)s, %(holds)s, "
                "        transaction_timestamp(), "
                "        case when %(only)s then transaction_timestamp() end, "
                "        case when %(only)s then %(version)s::integer end, "
                "        case when %(only)s then %(commit)s::text end) "
                "on conflict (cluster, node) do update set "
                "    version = excluded.version, "
                "    commit = excluded.commit, "
                "    holds_vip = excluded.holds_vip, "
                "    answered_at = excluded.answered_at, "
                "    held_vip_at = coalesce(excluded.held_vip_at, kept.held_vip_at), "
                "    held_version = case when excluded.held_vip_at is null "
                "                        then kept.held_version else excluded.held_version end, "
                "    held_commit = case when excluded.held_vip_at is null "
                "                       then kept.held_commit else excluded.held_commit end",
                {
                    "cluster": cluster,
                    "node": name,
                    "version": version,
                    "commit": commit,
                    "holds": health.vip_owner(status),
                    "only": holders == [name],
                },
            )
        cursor.execute(
            "delete from node_last_status "
            " where cluster = %(cluster)s and node <> all(%(nodes)s::text[])",
            {"cluster": cluster, "nodes": list(named)},
        )


def node_last_statuses(
    connection: Connection[Any], *, cluster: str | None = None
) -> list[NodeLastStatus]:
    """Every node's last answer, by cluster and name."""

    with connection.cursor(row_factory=class_row(NodeLastStatus)) as cursor:
        cursor.execute(
            "select cluster, node, version, commit, holds_vip, answered_at, held_vip_at, "
            "       held_version, held_commit "
            "  from node_last_status "
            " where %(cluster)s::text is null or cluster = %(cluster)s "
            " order by cluster, node",
            {"cluster": cluster},
        )
        return cursor.fetchall()


#
# The newest good objects reading: its version's proxies, and the basis every
# kept version is held against. Not one that came with a warning: its network
# could not be read, and a copy would go on having no addresses. One without a
# basis has the working copy's network: it is no version's, and is not copied.
#
NEWEST_LISTING = (
    "select result, result ->> 'commit' as commit, coalesce(result ->> 'basis', '') as basis "
    "  from cluster_objects where cluster = %(cluster)s and outcome = 'done' "
    "                             and warnings = '[]'::jsonb"
)
#
# How many versions before the one that runs the panel steps back to (B643).
#
VERSIONS_BACK = 3
#
# What each node runs, and what the last one to hold the VIP ran then. By when
# their node held it.
#
RUNNING_VERSIONS = (
    "select commit, max(held_vip_at) as held_vip_at from ("
    "    select commit, held_vip_at from node_last_status where cluster = %(cluster)s "
    "    union all "
    "    (select held_commit, held_vip_at from node_last_status "
    "      where cluster = %(cluster)s and held_vip_at is not null "
    "      order by held_vip_at desc limit 1)) every "
    " where commit is not null group by commit"
)
#
# The versions there is a use for: those, and the ones just before each of
# them in the history as it was last read. `back` is 0 for what runs, which is
# asked for first.
#
IN_USE = (
    f"with running as ({RUNNING_VERSIONS}), "  # noqa: S608 - constants of this module
    "listed as (select one ->> 'hash' as commit, "
    "                  row_number() over (order by place) as place "
    "             from cluster_history history, "
    "                  jsonb_array_elements(case "
    "                      when jsonb_typeof(history.result -> 'versions') = 'array' "
    "                      then history.result -> 'versions' else '[]'::jsonb end) "
    "                  with ordinality every (one, place) "
    "            where history.cluster = %(cluster)s) "
    "select commit, max(held_vip_at) as held_vip_at, min(back) as back from ("
    "    select commit, held_vip_at, 0 as back from running "
    "    union all "
    "    select before.commit, null, before.place - runs.place "
    "      from running join listed runs using (commit) "
    f"      join listed before on before.place between runs.place + 1 and runs.place + {VERSIONS_BACK}"
    ") every "
    f" where commit ~ '{COMMIT_SHAPE.pattern}' group by commit"
)


def keep_newest_for_nodes(connection: Connection[Any], *, cluster: str) -> None:
    """Drop the versions out of use (`IN_USE`), and copy the newest one's proxies when it is in it.

    Nearly every version a node runs was the newest when it was deployed, so
    its proxies are kept here before the next publish replaces them, and the
    helper is asked only for one that was missed. While the history cannot be
    read nobody knows what came before what runs, and nothing is dropped.
    """

    with connection.cursor() as cursor:
        cursor.execute(
            f"with used as ({IN_USE}) "  # noqa: S608 - a constant of this module
            "delete from version_objects kept "
            " where cluster = %(cluster)s "
            "   and not exists (select 1 from used where used.commit = kept.commit) "
            "   and not exists (select 1 from cluster_history history "
            "                    where history.cluster = %(cluster)s "
            "                      and jsonb_typeof(history.result -> 'versions') "
            "                          is distinct from 'array')",
            {"cluster": cluster},
        )
        cursor.execute(
            f"with newest as ({NEWEST_LISTING}), used as ({IN_USE}) "  # noqa: S608 - constants
            "insert into version_objects as kept (cluster, commit, basis, result, error, read_at) "
            "select %(cluster)s, commit, basis, result, null, transaction_timestamp() from newest "
            " where newest.basis <> '' "
            "   and exists (select 1 from used where used.commit = newest.commit) "
            "   and not exists (select 1 from version_objects held "
            "                    where held.cluster = %(cluster)s and held.commit = newest.commit "
            "                      and held.basis = newest.basis "
            "                      and held.result is not null and held.error is null) "
            "on conflict (cluster, commit) do update set "
            "    basis = excluded.basis, "
            "    result = excluded.result, "
            "    error = null, "
            "    read_at = excluded.read_at",
            {"cluster": cluster},
        )


def versions_to_read(connection: Connection[Any], *, cluster: str, limit: int) -> tuple[str, ...]:
    """The versions in use whose proxies are not kept, or were read by another engine.

    The VIP holder's first: it is what visitors are served. What runs comes
    before the versions the panel steps back to. One tried within
    `VERSION_RETRY_SECONDS` waits.
    """

    with connection.cursor() as cursor:
        cursor.execute(
            f"with newest as ({NEWEST_LISTING}), used as ({IN_USE}) "  # noqa: S608 - constants
            "select used.commit from used "
            "  left join version_objects kept "
            "         on kept.cluster = %(cluster)s and kept.commit = used.commit "
            " where kept.commit is null "
            "    or (kept.read_at < transaction_timestamp() - make_interval(secs => %(retry)s) "
            "        and (kept.result is null "
            "             or kept.basis = '' "
            "             or kept.basis <> (select basis from newest where basis <> ''))) "
            " order by used.back, used.held_vip_at desc nulls last, used.commit "
            " limit %(limit)s",
            {"cluster": cluster, "retry": VERSION_RETRY_SECONDS, "limit": limit},
        )
        return tuple(row[0] for row in cursor.fetchall())


def record_version_objects(
    connection: Connection[Any],
    *,
    cluster: str,
    commit: str,
    result: Mapping[str, Any] | None,
    error: str | None = None,
) -> None:
    """Keep one version's proxies, or why they could not be read.

    A failure leaves proxies read before it: the version is what it was. Both a
    result and an error is a reading that lacks something - the addresses, when
    its network could not be read. It is kept while there is no whole one, and
    asked for again as if by another engine.
    """

    whole = result is not None and error is None
    basis = str(result.get("basis") or "") if whole and result is not None else ""
    with connection.cursor() as cursor:
        cursor.execute(
            "insert into version_objects as kept (cluster, commit, basis, result, error, read_at) "
            "values (%(cluster)s, %(commit)s, %(basis)s, %(result)s, %(error)s, "
            "        transaction_timestamp()) "
            "on conflict (cluster, commit) do update set "
            "    basis = case when %(whole)s or kept.result is null "
            "                 then excluded.basis else kept.basis end, "
            "    result = case when %(whole)s then excluded.result "
            "                  else coalesce(kept.result, excluded.result) end, "
            "    error = excluded.error, "
            "    read_at = excluded.read_at",
            {
                "cluster": cluster,
                "commit": commit,
                "basis": basis,
                "result": None if result is None else Jsonb(dict(result)),
                "whole": whole,
                "error": None if whole else (error or "no reason given")[:MAX_VERSION_ERROR],
            },
        )


def read_version_objects(
    connection: Connection[Any], *, cluster: str, commit: str
) -> VersionObjects | None:
    """One version's proxies as kept; None while it has not been read."""

    with connection.cursor(row_factory=class_row(VersionObjects)) as cursor:
        cursor.execute(
            "select cluster, commit, result, error, read_at from version_objects "
            " where cluster = %(cluster)s and commit = %(commit)s",
            {"cluster": cluster, "commit": commit},
        )
        return cursor.fetchone()
