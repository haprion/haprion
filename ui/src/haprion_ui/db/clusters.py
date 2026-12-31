"""What the poller read from each cluster, and the search index built from it."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any

from haprion import node_resources
from psycopg import Connection, sql
from psycopg.rows import class_row, dict_row
from psycopg.types.json import Jsonb

from haprion_ui import dns_tcp, search_index
from haprion_ui.db.node_states import COMMIT_SHAPE, record_node_last_status
from haprion_ui.traffic_logs import like_pattern


@dataclass(frozen=True, slots=True)
class ClusterStatus:
    cluster: str
    observed_at: datetime
    outcome: str
    result: dict[str, Any]
    warnings: list[Any]
    error: dict[str, Any] | None
    poll_error: str | None


@dataclass(frozen=True, slots=True)
class ClusterInventory:
    """The last published configuration inventory the poller could read."""

    cluster: str
    observed_at: datetime
    outcome: str
    result: dict[str, Any]
    warnings: list[Any]
    error: dict[str, Any] | None
    poll_error: str | None


@dataclass(frozen=True, slots=True)
class ClusterBackups:
    """The last state backup listing the poller could read for one cluster."""

    cluster: str
    observed_at: datetime
    outcome: str
    result: dict[str, Any]
    warnings: list[Any]
    error: dict[str, Any] | None
    poll_error: str | None


@dataclass(frozen=True, slots=True)
class ClusterCertificates:
    """The last certificate metadata the poller could read for one cluster."""

    cluster: str
    observed_at: datetime
    outcome: str
    result: dict[str, Any]
    warnings: list[Any]
    error: dict[str, Any] | None
    poll_error: str | None


@dataclass(frozen=True, slots=True)
class ManagerCertificates:
    """The last reading of what the manager holds - the registry and what the
    interface is served with - asked for with no cluster (B304)."""

    observed_at: datetime
    outcome: str
    result: dict[str, Any]
    warnings: list[Any]
    error: dict[str, Any] | None
    poll_error: str | None


@dataclass(frozen=True, slots=True)
class ClusterSettingsRow:
    """The last settings reading - log targets and metrics - for one cluster (Fas 15)."""

    cluster: str
    observed_at: datetime
    outcome: str
    result: dict[str, Any]
    warnings: list[Any]
    error: dict[str, Any] | None
    poll_error: str | None


@dataclass(frozen=True, slots=True)
class ClusterRegeneration:
    """The last reading of whether publishing a cluster again would change what it runs (0.99.11).

    `outcome` is whether the reading was made; the engine's answer, with its own
    `outcome` (unchanged, changed, refused, unpublished), is in `result`.
    """

    cluster: str
    observed_at: datetime
    outcome: str
    result: dict[str, Any]
    warnings: list[Any]
    error: dict[str, Any] | None
    poll_error: str | None


@dataclass(frozen=True, slots=True)
class ClusterHandwritten:
    """The last reading of whether core/ or manual/ holds files not published (B529).

    `outcome` is whether the reading was made; the engine's answer, with its
    `state` (clean, pending, refused), is in `result`.
    """

    cluster: str
    observed_at: datetime
    outcome: str
    result: dict[str, Any]
    warnings: list[Any]
    error: dict[str, Any] | None
    poll_error: str | None


@dataclass(frozen=True, slots=True)
class ClusterNetwork:
    """The last network description the poller could read for one cluster."""

    cluster: str
    observed_at: datetime
    outcome: str
    result: dict[str, Any]
    warnings: list[Any]
    error: dict[str, Any] | None
    poll_error: str | None


@dataclass(frozen=True, slots=True)
class ClusterObjects:
    """The last reading of one cluster's proxy objects as they are written.

    Distinct from `ClusterInventory`, which holds published HAProxy
    configuration. That answers what a node is serving; this answers what an
    edit is made against, and the two are the same only until somebody edits.
    """

    cluster: str
    observed_at: datetime
    outcome: str
    result: dict[str, Any]
    warnings: list[Any]
    error: dict[str, Any] | None
    poll_error: str | None


@dataclass(frozen=True, slots=True)
class ClusterHistory:
    """The last version listing the poller could read for one cluster."""

    cluster: str
    observed_at: datetime
    outcome: str
    result: dict[str, Any]
    warnings: list[Any]
    error: dict[str, Any] | None
    poll_error: str | None


#
# Older than this, the previous reading is not used for a CPU share: an average
# over a poller that stood still for an hour describes that hour, not now.
#
CPU_READING_MAX_GAP = timedelta(minutes=5)


def _with_cpu_shares(result: Mapping[str, Any], previous: Any) -> Mapping[str, Any]:
    """Each node's CPU share since its previous reading, as `cpu_percent` beside its status.

    `null` without a previous reading of the same node, so the first answer
    after a gap shows a dash rather than a figure averaged over the gap.
    """

    nodes = result.get("nodes")
    if not isinstance(nodes, list):
        return result
    before: dict[str, Any] = {}
    if isinstance(previous, Mapping) and isinstance(previous.get("nodes"), list):
        for node in previous["nodes"]:
            if isinstance(node, Mapping) and isinstance(node.get("status"), Mapping):
                before[str(node.get("name"))] = node["status"].get("resources")
    shared: list[Any] = []
    for node in nodes:
        if not isinstance(node, Mapping):
            shared.append(node)
            continue
        status = node.get("status")
        current = status.get("resources") if isinstance(status, Mapping) else None
        shared.append(
            {
                **node,
                "cpu_percent": node_resources.cpu_percent(
                    before.get(str(node.get("name"))), current
                ),
            }
        )
    return {**result, "nodes": shared}


def _forward_receivers(node: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    status = node.get("status")
    forwarding = status.get("log_forwarding") if isinstance(status, Mapping) else None
    receivers = forwarding.get("receivers") if isinstance(forwarding, Mapping) else None
    if not isinstance(receivers, list):
        return []
    return [receiver for receiver in receivers if isinstance(receiver, Mapping)]


def _with_forward_waiting(
    result: Mapping[str, Any], previous: Any, now: datetime
) -> Mapping[str, Any]:
    """Per node, since when each log receiver's queue has not been empty (26-10-12).

    A receiver that keeps up empties its queue within seconds; one whose queue
    is still not empty minutes later is not being reached - on a quiet cluster
    long before the queue is long enough to say so by its size. Carried from
    reading to reading as `forward_waiting_since`, beside the node's status,
    as the CPU share is; a receiver whose queue is empty, or a node without a
    recent previous reading, starts again from now.

    So does a queue shorter than at the previous reading: lines left it, so the
    receiver is reached. One far away always has a few lines on their way, and
    a clock that waited for an empty queue would call it unreached (review
    26-10-12 F3). One out of reach keeps or grows its queue.
    """

    nodes = result.get("nodes")
    before: dict[str, Mapping[str, Any]] = {}
    queued_before: dict[str, dict[str, Any]] = {}
    if isinstance(previous, Mapping):
        carried_over = previous.get("forward_waiting_carried")
        if isinstance(carried_over, Mapping):
            before = {
                str(name): since
                for name, since in carried_over.items()
                if isinstance(since, Mapping)
            }
        sizes_over = previous.get("forward_queued_carried")
        if isinstance(sizes_over, Mapping):
            queued_before = {
                str(name): dict(sizes)
                for name, sizes in sizes_over.items()
                if isinstance(sizes, Mapping)
            }
    if isinstance(previous, Mapping) and isinstance(previous.get("nodes"), list):
        for node in previous["nodes"]:
            if not isinstance(node, Mapping):
                continue
            if isinstance(node.get("forward_waiting_since"), Mapping):
                before[str(node.get("name"))] = node["forward_waiting_since"]
            # A node that said nothing carries the sizes it had (R6); one that
            # answered has them in its receivers.
            if isinstance(node.get("forward_queued"), Mapping):
                queued_before[str(node.get("name"))] = dict(node["forward_queued"])
            else:
                queued_before[str(node.get("name"))] = {
                    str(receiver.get("name")): receiver.get("queued")
                    for receiver in _forward_receivers(node)
                }
    #
    # A failed reading, which has no node list, keeps the waiting under
    # `forward_waiting_carried` until a reading that has one.
    #
    # A reading with no node list (it failed) and a node that said nothing know
    # nothing of the receivers, and so of nothing being reached: the waiting
    # goes on from the earlier reading instead of starting again from now
    # (review 2026-10-30, E6).
    #
    if not isinstance(nodes, list):
        if not before:
            return result
        sizes_carried = {name: sizes for name, sizes in queued_before.items() if name in before}
        return {
            **result,
            "forward_waiting_carried": before,
            **({"forward_queued_carried": sizes_carried} if sizes_carried else {}),
        }
    carried: list[Any] = []
    for node in nodes:
        if not isinstance(node, Mapping):
            carried.append(node)
            continue
        earlier = before.get(str(node.get("name")), {})
        if not node.get("status_ok") or not isinstance(node.get("status"), Mapping):
            if earlier:
                silent_sizes = queued_before.get(str(node.get("name")), {})
                carried.append(
                    {
                        **node,
                        "forward_waiting_since": dict(earlier),
                        **({"forward_queued": silent_sizes} if silent_sizes else {}),
                    }
                )
            else:
                carried.append(node)
            continue
        sizes = queued_before.get(str(node.get("name")), {})
        waiting: dict[str, str] = {}
        for receiver in _forward_receivers(node):
            queued = receiver.get("queued")
            if isinstance(queued, int) and not isinstance(queued, bool) and queued > 0:
                name = str(receiver.get("name"))
                kept = earlier.get(name)
                size = sizes.get(name)
                shrank = isinstance(size, int) and not isinstance(size, bool) and queued < size
                waiting[name] = kept if isinstance(kept, str) and not shrank else now.isoformat()
        carried.append({**node, "forward_waiting_since": waiting})
    return {**result, "nodes": carried}


def _with_dns_tcp_failing(
    result: Mapping[str, Any], previous: Any, now: datetime
) -> Mapping[str, Any]:
    """Per node, since when each dns server that is up has not answered over TCP (26-12-25).

    One missed answer is not a fault, so *Needs attention* waits for readings
    in a row. Carried as `dns_tcp_failing_since`, as a log receiver's waiting
    is: a node that said nothing keeps what it had, and a failed reading, which
    has no node list, keeps every node's under `dns_tcp_failing_carried`. A
    server dnsdist holds as down is out of use already, and is not timed.
    """

    before: dict[str, Mapping[str, Any]] = {}
    if isinstance(previous, Mapping):
        kept = previous.get("dns_tcp_failing_carried")
        entries = previous.get("nodes")
        before = {
            str(name): since
            for name, since in [
                *(kept.items() if isinstance(kept, Mapping) else ()),
                *(
                    (node.get("name"), node.get("dns_tcp_failing_since"))
                    for node in (entries if isinstance(entries, list) else ())
                    if isinstance(node, Mapping)
                ),
            ]
            if isinstance(since, Mapping) and since
        }
    nodes = result.get("nodes")
    if not isinstance(nodes, list):
        return {**result, "dns_tcp_failing_carried": before} if before else result
    carried: list[Any] = []
    for node in nodes:
        earlier = before.get(str(node.get("name")), {}) if isinstance(node, Mapping) else {}
        if not isinstance(node, Mapping):
            carried.append(node)
            continue
        status = node.get("status")
        if not node.get("status_ok") or not isinstance(status, Mapping):
            since = dict(earlier)
        else:
            since = {
                name: earlier[name] if isinstance(earlier.get(name), str) else now.isoformat()
                for name in dns_tcp.failing(status)
            }
        carried.append({**node, "dns_tcp_failing_since": since} if since else node)
    return {**result, "nodes": carried}


def record_cluster_status(
    connection: Connection[Any],
    *,
    cluster: str,
    outcome: str,
    result: Mapping[str, Any],
    warnings: Any = None,
    error: Mapping[str, Any] | None = None,
    poll_error: str | None = None,
) -> None:
    """Write what one cluster last said. Insert or replace, never accumulate.

    One row per cluster rather than a history: this is a cache of the newest
    answer, and what happened over time belongs in metrics, which is a later
    phase with different retention. Keeping every poll here would grow without
    bound to answer a question nothing asks.

    `observed_at` appears nowhere in this statement. The database sets it, on
    insert by default and on update by trigger, so the freshness a reader
    trusts is not something the writer supplies.
    """

    with connection.cursor() as cursor:
        #
        # The previous answer, read before it is replaced: CPU use is a rate,
        # and this row is the only place the previous reading is kept (B239).
        #
        cursor.execute(
            "select result, now() - observed_at <= %(fresh)s "
            "  from cluster_status where cluster = %(cluster)s",
            {"cluster": cluster, "fresh": CPU_READING_MAX_GAP},
        )
        previous = cursor.fetchone()
        recent = previous[0] if previous and previous[1] else None
        result = _with_cpu_shares(result, recent)
        result = _with_forward_waiting(result, recent, datetime.now(UTC))
        result = _with_dns_tcp_failing(result, recent, datetime.now(UTC))
        cursor.execute(
            "insert into cluster_status (cluster, outcome, result, warnings, error, poll_error) "
            "values (%(cluster)s, %(outcome)s, %(result)s, %(warnings)s, %(error)s, %(poll)s) "
            "on conflict (cluster) do update set "
            "    outcome = excluded.outcome, "
            "    result = excluded.result, "
            "    warnings = excluded.warnings, "
            "    error = excluded.error, "
            "    poll_error = excluded.poll_error",
            {
                "cluster": cluster,
                "outcome": outcome,
                "result": Jsonb(dict(result)),
                "warnings": Jsonb(list(warnings or [])),
                "error": None if error is None else Jsonb(dict(error)),
                "poll": poll_error,
            },
        )
    record_node_last_status(connection, cluster=cluster, result=result)


def cluster_statuses(
    connection: Connection[Any], *, cluster: str | None = None
) -> list[ClusterStatus]:
    """Every cluster's newest reading, oldest observation first.

    Ordered by age rather than by name, so whatever has gone stale is what a
    reader sees at the top - which is the row that means something is wrong.
    """

    with connection.cursor(row_factory=class_row(ClusterStatus)) as cursor:
        cursor.execute(
            sql.SQL(
                "select cluster, observed_at, outcome, result, warnings, error, poll_error "
                "from cluster_status {scope} order by observed_at asc"
            ).format(scope=sql.SQL("where cluster = %(cluster)s" if cluster is not None else "")),
            {"cluster": cluster},
        )
        return cursor.fetchall()


def record_cluster_inventory(
    connection: Connection[Any],
    *,
    cluster: str,
    outcome: str,
    result: Mapping[str, Any],
    warnings: Any = None,
    error: Mapping[str, Any] | None = None,
    poll_error: str | None = None,
) -> None:
    """Replace one cluster's cached inventory with the newest helper answer."""

    with connection.cursor() as cursor:
        cursor.execute(
            "insert into cluster_inventory (cluster, outcome, result, warnings, error, poll_error) "
            "values (%(cluster)s, %(outcome)s, %(result)s, %(warnings)s, %(error)s, %(poll)s) "
            "on conflict (cluster) do update set "
            "    outcome = excluded.outcome, "
            "    result = excluded.result, "
            "    warnings = excluded.warnings, "
            "    error = excluded.error, "
            "    poll_error = excluded.poll_error",
            {
                "cluster": cluster,
                "outcome": outcome,
                "result": Jsonb(dict(result)),
                "warnings": Jsonb(list(warnings or [])),
                "error": None if error is None else Jsonb(dict(error)),
                "poll": poll_error,
            },
        )


def cluster_inventories(connection: Connection[Any]) -> list[ClusterInventory]:
    """Every cluster's newest inventory, with the stalest one first."""

    with connection.cursor(row_factory=class_row(ClusterInventory)) as cursor:
        cursor.execute(
            "select cluster, observed_at, outcome, result, warnings, error, poll_error "
            "  from cluster_inventory "
            " order by observed_at asc"
        )
        return cursor.fetchall()


def versions_without_diff(
    connection: Connection[Any], *, cluster: str, limit: int
) -> tuple[str, ...]:
    """The newest listed versions of a cluster whose diff is not kept yet.

    Read from the listing stored last. An ordinary pass asks before it has read
    its own, so the newest version's diff is asked for once more after it
    (`poller._newest_version_diff`).
    """

    with connection.cursor() as cursor:
        cursor.execute(
            "select version ->> 'hash' from cluster_history history, "
            "     jsonb_array_elements(case jsonb_typeof(history.result -> 'versions') "
            "         when 'array' then history.result -> 'versions' else '[]'::jsonb end) "
            "     with ordinality as listed(version, position) "
            " where history.cluster = %(cluster)s "
            "   and not exists (select 1 from version_diff kept "
            "                    where kept.cluster = history.cluster "
            "                      and kept.commit = version ->> 'hash') "
            " order by position limit %(limit)s",
            {"cluster": cluster, "limit": limit},
        )
        return tuple(
            row[0]
            for row in cursor.fetchall()
            if isinstance(row[0], str) and COMMIT_SHAPE.fullmatch(row[0])
        )


def record_version_diffs(
    connection: Connection[Any], *, cluster: str, result: Mapping[str, Any]
) -> int:
    """Keep the diffs a listing carried, once each; answer how many were new."""

    diffs = result.get("diffs")
    if not isinstance(diffs, Mapping):
        return 0
    written = 0
    with connection.cursor() as cursor:
        for commit, diff in diffs.items():
            if not isinstance(commit, str) or not COMMIT_SHAPE.fullmatch(commit):
                continue
            if not isinstance(diff, Mapping):
                continue
            cursor.execute(
                "insert into version_diff (cluster, commit, diff) "
                "values (%(cluster)s, %(commit)s, %(diff)s) on conflict do nothing",
                {"cluster": cluster, "commit": commit, "diff": Jsonb(dict(diff))},
            )
            written += cursor.rowcount
    return written


def read_version_diff(
    connection: Connection[Any], *, cluster: str, commit: str
) -> Mapping[str, Any] | None:
    """One version's diff as kept, or None when it has not been fetched yet."""

    if not COMMIT_SHAPE.fullmatch(commit):
        return None
    with connection.cursor() as cursor:
        cursor.execute(
            "select diff from version_diff where cluster = %(cluster)s and commit = %(commit)s",
            {"cluster": cluster, "commit": commit},
        )
        row = cursor.fetchone()
    return None if row is None else row[0]


def record_cluster_history(
    connection: Connection[Any],
    *,
    cluster: str,
    outcome: str,
    result: Mapping[str, Any],
    warnings: Any = None,
    error: Mapping[str, Any] | None = None,
    poll_error: str | None = None,
) -> None:
    """Replace one cluster's cached version listing with the newest answer.

    Without `diffs`: those are kept per version in `version_diff`
    (`record_version_diffs`, the source's second write), and a listing carrying
    up to ten of them on every pass would only make this row large.
    """

    result = {key: value for key, value in result.items() if key != "diffs"}

    with connection.cursor() as cursor:
        cursor.execute(
            "insert into cluster_history (cluster, outcome, result, warnings, error, poll_error) "
            "values (%(cluster)s, %(outcome)s, %(result)s, %(warnings)s, %(error)s, %(poll)s) "
            "on conflict (cluster) do update set "
            "    outcome = excluded.outcome, "
            "    result = excluded.result, "
            "    warnings = excluded.warnings, "
            "    error = excluded.error, "
            "    poll_error = excluded.poll_error",
            {
                "cluster": cluster,
                "outcome": outcome,
                "result": Jsonb(dict(result)),
                "warnings": Jsonb(list(warnings or [])),
                "error": None if error is None else Jsonb(dict(error)),
                "poll": poll_error,
            },
        )


def cluster_history(connection: Connection[Any], cluster: str) -> ClusterHistory | None:
    """One cluster's cached version listing, or nothing when it has never been read.

    Separate from `cluster_histories` rather than filtered out of it: the
    recovery path asks about exactly one cluster and needs the answer's age, and
    fetching every cluster to discard all but one would make the query's cost
    grow with an installation that has nothing to do with the question.
    """

    with connection.cursor(row_factory=class_row(ClusterHistory)) as cursor:
        cursor.execute(
            "select cluster, observed_at, outcome, result, warnings, error, poll_error "
            "  from cluster_history "
            " where cluster = %(cluster)s",
            {"cluster": cluster},
        )
        return cursor.fetchone()


def cluster_histories(
    connection: Connection[Any], *, cluster: str | None = None
) -> list[ClusterHistory]:
    """Every cluster's newest version listing, with the stalest one first."""

    with connection.cursor(row_factory=class_row(ClusterHistory)) as cursor:
        cursor.execute(
            sql.SQL(
                "select cluster, observed_at, outcome, result, warnings, error, poll_error "
                "from cluster_history {scope} order by observed_at asc"
            ).format(scope=sql.SQL("where cluster = %(cluster)s" if cluster is not None else "")),
            {"cluster": cluster},
        )
        return cursor.fetchall()


def record_cluster_backups(
    connection: Connection[Any],
    *,
    cluster: str,
    outcome: str,
    result: Mapping[str, Any],
    warnings: Any = None,
    error: Mapping[str, Any] | None = None,
    poll_error: str | None = None,
) -> None:
    """Replace one cluster's cached state backup listing with the newest helper answer."""

    with connection.cursor() as cursor:
        cursor.execute(
            "insert into cluster_backups (cluster, outcome, result, warnings, error, poll_error) "
            "values (%(cluster)s, %(outcome)s, %(result)s, %(warnings)s, %(error)s, %(poll)s) "
            "on conflict (cluster) do update set "
            "    outcome = excluded.outcome, "
            "    result = excluded.result, "
            "    warnings = excluded.warnings, "
            "    error = excluded.error, "
            "    poll_error = excluded.poll_error",
            {
                "cluster": cluster,
                "outcome": outcome,
                "result": Jsonb(dict(result)),
                "warnings": Jsonb(list(warnings or [])),
                "error": None if error is None else Jsonb(dict(error)),
                "poll": poll_error,
            },
        )


def cluster_backups(connection: Connection[Any]) -> list[ClusterBackups]:
    """Every cluster's newest state backup listing, with the stalest one first."""

    with connection.cursor(row_factory=class_row(ClusterBackups)) as cursor:
        cursor.execute(
            "select cluster, observed_at, outcome, result, warnings, error, poll_error "
            "  from cluster_backups "
            " order by observed_at asc"
        )
        return cursor.fetchall()


def record_cluster_certificates(
    connection: Connection[Any],
    *,
    cluster: str,
    outcome: str,
    result: Mapping[str, Any],
    warnings: Any = None,
    error: Mapping[str, Any] | None = None,
    poll_error: str | None = None,
) -> None:
    """Replace one cluster's cached certificate metadata with the newest helper answer."""

    with connection.cursor() as cursor:
        cursor.execute(
            "insert into cluster_certificates (cluster, outcome, result, warnings, error, poll_error) "
            "values (%(cluster)s, %(outcome)s, %(result)s, %(warnings)s, %(error)s, %(poll)s) "
            "on conflict (cluster) do update set "
            "    outcome = excluded.outcome, "
            "    result = excluded.result, "
            "    warnings = excluded.warnings, "
            "    error = excluded.error, "
            "    poll_error = excluded.poll_error",
            {
                "cluster": cluster,
                "outcome": outcome,
                "result": Jsonb(dict(result)),
                "warnings": Jsonb(list(warnings or [])),
                "error": None if error is None else Jsonb(dict(error)),
                "poll": poll_error,
            },
        )


def cluster_certificates(
    connection: Connection[Any], *, cluster: str | None = None
) -> list[ClusterCertificates]:
    """Every cluster's newest certificate metadata, with the stalest one first."""

    with connection.cursor(row_factory=class_row(ClusterCertificates)) as cursor:
        cursor.execute(
            sql.SQL(
                "select cluster, observed_at, outcome, result, warnings, error, poll_error "
                "from cluster_certificates {scope} order by observed_at asc"
            ).format(scope=sql.SQL("where cluster = %(cluster)s" if cluster is not None else "")),
            {"cluster": cluster},
        )
        return cursor.fetchall()


def record_receiver_fetches(
    connection: Connection[Any], fetched: Mapping[str, datetime], *, seen_at: datetime
) -> None:
    """Each receiver's newest fetch, moved forward and never back (B498, 0118).

    The logs it was read from rotate; a fetch learnt once stays known after its
    line is gone, so an older time than the stored one changes nothing but
    `seen_at`.
    """

    with connection.cursor() as cursor:
        for receiver, at in sorted(fetched.items()):
            cursor.execute(
                "insert into receiver_fetch (receiver, fetched_at, seen_at) "
                "values (%(receiver)s, %(at)s, %(seen)s) "
                "on conflict (receiver) do update "
                "set fetched_at = greatest(receiver_fetch.fetched_at, excluded.fetched_at), "
                "    seen_at = excluded.seen_at",
                {"receiver": receiver, "at": at, "seen": seen_at},
            )


def receiver_fetches(connection: Connection[Any]) -> dict[str, datetime]:
    """When each receiver last fetched, as far as the manager's logs have shown."""

    with connection.cursor() as cursor:
        cursor.execute("select receiver, fetched_at from receiver_fetch")
        return {str(row[0]): row[1] for row in cursor.fetchall()}


def record_receiver_witnesses(
    connection: Connection[Any], sources: Iterable[str], *, read_at: datetime
) -> None:
    """The sources the fetches were just read from: first read kept, last read moved (0121)."""

    with connection.cursor() as cursor:
        for source in sorted(set(sources)):
            cursor.execute(
                "insert into receiver_witness (source, first_read_at, read_at) "
                "values (%(source)s, %(at)s, %(at)s) "
                "on conflict (source) do update set read_at = excluded.read_at",
                {"source": source, "at": read_at},
            )


def receiver_witnesses(connection: Connection[Any]) -> dict[str, datetime]:
    """When each source was first read successfully; a source never read has no entry."""

    with connection.cursor() as cursor:
        cursor.execute("select source, first_read_at from receiver_witness")
        return {str(row[0]): row[1] for row in cursor.fetchall()}


def record_manager_certificates(
    connection: Connection[Any],
    *,
    outcome: str,
    result: Mapping[str, Any],
    warnings: Any = None,
    error: Mapping[str, Any] | None = None,
    poll_error: str | None = None,
) -> None:
    """Replace the manager's certificate reading with the newest helper answer (B304)."""

    with connection.cursor() as cursor:
        cursor.execute(
            "insert into manager_certificates (outcome, result, warnings, error, poll_error) "
            "values (%(outcome)s, %(result)s, %(warnings)s, %(error)s, %(poll)s) "
            "on conflict (id) do update set "
            "    outcome = excluded.outcome, "
            "    result = excluded.result, "
            "    warnings = excluded.warnings, "
            "    error = excluded.error, "
            "    poll_error = excluded.poll_error",
            {
                "outcome": outcome,
                "result": Jsonb(dict(result)),
                "warnings": Jsonb(list(warnings or [])),
                "error": None if error is None else Jsonb(dict(error)),
                "poll": poll_error,
            },
        )


def manager_certificates(connection: Connection[Any]) -> ManagerCertificates | None:
    """The manager's newest certificate reading; None before the poller has made one."""

    with connection.cursor(row_factory=class_row(ManagerCertificates)) as cursor:
        cursor.execute(
            "select observed_at, outcome, result, warnings, error, poll_error "
            "from manager_certificates where id = 1"
        )
        return cursor.fetchone()


def record_cluster_network(
    connection: Connection[Any],
    *,
    cluster: str,
    outcome: str,
    result: Mapping[str, Any],
    warnings: Any = None,
    error: Mapping[str, Any] | None = None,
    poll_error: str | None = None,
) -> None:
    """Replace one cluster's cached network description with the newest helper answer."""

    with connection.cursor() as cursor:
        cursor.execute(
            "insert into cluster_network (cluster, outcome, result, warnings, error, poll_error) "
            "values (%(cluster)s, %(outcome)s, %(result)s, %(warnings)s, %(error)s, %(poll)s) "
            "on conflict (cluster) do update set "
            "    outcome = excluded.outcome, "
            "    result = excluded.result, "
            "    warnings = excluded.warnings, "
            "    error = excluded.error, "
            "    poll_error = excluded.poll_error",
            {
                "cluster": cluster,
                "outcome": outcome,
                "result": Jsonb(dict(result)),
                "warnings": Jsonb(list(warnings or [])),
                "error": None if error is None else Jsonb(dict(error)),
                "poll": poll_error,
            },
        )


def cluster_networks(
    connection: Connection[Any], *, cluster: str | None = None
) -> list[ClusterNetwork]:
    """Every cluster's newest network description, with the stalest one first."""

    with connection.cursor(row_factory=class_row(ClusterNetwork)) as cursor:
        cursor.execute(
            sql.SQL(
                "select cluster, observed_at, outcome, result, warnings, error, poll_error "
                "from cluster_network {scope} order by observed_at asc"
            ).format(scope=sql.SQL("where cluster = %(cluster)s" if cluster is not None else "")),
            {"cluster": cluster},
        )
        return cursor.fetchall()


def record_cluster_settings(
    connection: Connection[Any],
    *,
    cluster: str,
    outcome: str,
    result: Mapping[str, Any],
    warnings: Any = None,
    error: Mapping[str, Any] | None = None,
    poll_error: str | None = None,
) -> None:
    """Replace one cluster's cached settings with the newest helper answer."""

    with connection.cursor() as cursor:
        cursor.execute(
            "insert into cluster_settings (cluster, outcome, result, warnings, error, poll_error) "
            "values (%(cluster)s, %(outcome)s, %(result)s, %(warnings)s, %(error)s, %(poll)s) "
            "on conflict (cluster) do update set "
            "    outcome = excluded.outcome, "
            "    result = excluded.result, "
            "    warnings = excluded.warnings, "
            "    error = excluded.error, "
            "    poll_error = excluded.poll_error",
            {
                "cluster": cluster,
                "outcome": outcome,
                "result": Jsonb(dict(result)),
                "warnings": Jsonb(list(warnings or [])),
                "error": None if error is None else Jsonb(dict(error)),
                "poll": poll_error,
            },
        )


def record_cluster_list(connection: Connection[Any], clusters: Sequence[str]) -> None:
    """Replace the list of clusters that exist with the poller's newest reading."""

    with connection.cursor() as cursor:
        cursor.execute(
            "insert into cluster_list (clusters) values (%(clusters)s) "
            "on conflict (id) do update set clusters = excluded.clusters",
            {"clusters": Jsonb(list(clusters))},
        )


def touch_cluster_list(connection: Connection[Any], fallback: Sequence[str]) -> None:
    """Move the cluster list's time without changing the list; `fallback` only where none is stored.

    The poller's heartbeat for a cycle whose list could not be read. The row's
    trigger sets `observed_at` on every update, so an update that leaves the
    list as it is says the cycle ran and nothing more.
    """

    with connection.cursor() as cursor:
        cursor.execute("update cluster_list set clusters = clusters where id = 1")
        if cursor.rowcount == 0:
            cursor.execute(
                "insert into cluster_list (clusters) values (%(clusters)s) on conflict (id) do nothing",
                {"clusters": Jsonb(list(fallback))},
            )


def replace_search_entries(
    connection: Connection[Any],
    *,
    cluster: str | None,
    source: str,
    entries: Sequence[search_index.Entry],
) -> int:
    """Replace what one reading of one cluster contributes to the search (B222).

    In the caller's transaction, so the search never sees the cluster with its
    old rows gone and its new ones not yet written.

    Rows that already say exactly this are left alone (review 2026-10-03, D5):
    most readings change nothing, and rewriting them every poll cost a delete
    and an insert in two indexes, one of them trigram, for each. Compared in
    the same transaction against what is stored, so a write that failed before
    is not mistaken for one that happened.
    """

    #
    # The manager's own rows have no cluster (B304), and `= null` matches none.
    #
    scope = sql.SQL(
        "where cluster is null and source = %(source)s"
        if cluster is None
        else "where cluster = %(cluster)s and source = %(source)s"
    )
    wanted = sorted(
        (entry.kind, entry.title, entry.label, entry.value, entry.href) for entry in entries
    )
    with connection.cursor() as cursor:
        cursor.execute(
            sql.SQL("select kind, title, label, value, href from search_entry {scope}").format(
                scope=scope
            ),
            {"cluster": cluster, "source": source},
        )
        if sorted(tuple(row) for row in cursor.fetchall()) == wanted:
            return len(entries)
        cursor.execute(
            sql.SQL("delete from search_entry {scope}").format(scope=scope),
            {"cluster": cluster, "source": source},
        )
        cursor.executemany(
            "insert into search_entry "
            "(cluster, source, kind, title, label, value, href) "
            "values (%(cluster)s, %(source)s, %(kind)s, %(title)s, %(label)s, %(value)s, "
            "%(href)s)",
            [
                {
                    "cluster": entry.cluster,
                    "source": entry.source,
                    "kind": entry.kind,
                    "title": entry.title,
                    "label": entry.label,
                    "value": entry.value,
                    "href": entry.href,
                }
                for entry in entries
            ],
        )
    return len(entries)


def prune_search_entries(connection: Connection[Any], clusters: Sequence[str]) -> int:
    """Remove what clusters that no longer exist left in the search."""

    with connection.cursor() as cursor:
        cursor.execute(
            "delete from search_entry "
            "where cluster is not null and not (cluster = any(%(clusters)s))",
            {"clusters": list(clusters)},
        )
        return cursor.rowcount


def backend_rows(
    connection: Connection[Any], *, cluster: str, addresses: Sequence[str]
) -> list[tuple[str, str, str]]:
    """(server, object, link) for the objects in `cluster` that name any of `addresses`."""

    if not addresses:
        return []
    with connection.cursor() as cursor:
        cursor.execute(
            "select value, title, href from search_entry "
            " where cluster = %(cluster)s and source = 'objects' and kind = 'proxy' "
            "   and label = %(label)s and value = any(%(addresses)s)",
            {
                "cluster": cluster,
                "label": search_index.BACKEND_LABEL,
                "addresses": list(addresses),
            },
        )
        return [(str(value), str(title), str(href)) for value, title, href in cursor.fetchall()]


def search(
    connection: Connection[Any],
    query: str,
    *,
    clusters: Sequence[str],
    page: int = 1,
) -> search_index.Results:
    """One page of the header's search, answered by the trigram index.

    Grouped per thing found, with every value of it that matched; a
    certificate is one thing however many clusters list it. The order and the
    page are the database's, so a page past the first costs what the first
    does.
    """

    query = search_index.normalise(query)
    if not query:
        return search_index.Results(query, (), 0, 1)
    page = max(1, page)
    kinds = list(search_index.KINDS)
    with connection.cursor() as cursor:
        cursor.execute(
            "select kind, shown_cluster, title, href, "
            "       string_agg(distinct case when label = '' then value "
            "                            else label || ' ' || value end, ', '), "
            "       count(*) over () "
            "  from (select kind, title, href, label, value, "
            "               case when kind = 'certificate' then '' else cluster end as shown_cluster "
            "          from search_entry "
            "         where lower(value) like lower(%(pattern)s) "
            "           and (cluster is null or cluster = any(%(clusters)s))) hits "
            " group by kind, shown_cluster, title, href "
            " order by array_position(%(kinds)s::text[], kind), shown_cluster, lower(title) "
            " limit %(limit)s offset %(offset)s",
            {
                "pattern": like_pattern(query),
                "clusters": list(clusters),
                "kinds": kinds,
                "limit": search_index.PAGE_SIZE,
                "offset": (page - 1) * search_index.PAGE_SIZE,
            },
        )
        rows = cursor.fetchall()
    total = int(rows[0][5]) if rows else 0
    hits = [
        search_index.Hit(
            kind=kind,
            cluster=cluster or None,
            title=title,
            matched=matched or "",
            href=href,
        )
        for kind, cluster, title, href, matched, _total in rows
    ]
    return search_index.Results(query, search_index.grouped(hits), total, page)


def cluster_list(connection: Connection[Any]) -> tuple[str, ...] | None:
    """The clusters the poller last read from the cluster file, in its order; None before it has."""

    with connection.cursor() as cursor:
        cursor.execute("select clusters from cluster_list where id = 1")
        row = cursor.fetchone()
    if row is None or not isinstance(row[0], list):
        return None
    return tuple(str(name) for name in row[0])


def cluster_list_observed(connection: Connection[Any]) -> datetime | None:
    """When the poller last wrote the cluster list - it does on every manager cycle; None before the first.

    This says the poller runs, not that every cluster is read: each cluster's
    own reading shows its age on its own row.
    """

    with connection.cursor() as cursor:
        cursor.execute("select observed_at from cluster_list where id = 1")
        row = cursor.fetchone()
    return None if row is None else row[0]


def retention_completed(connection: Connection[Any]) -> datetime | None:
    """When `haprion-retention prune` last finished a whole run (0090, 05-09)."""

    with connection.cursor() as cursor:
        cursor.execute("select completed_at from retention_run")
        row = cursor.fetchone()
    return row[0] if row else None


def partition_horizons(
    connection: Connection[Any], tables: Iterable[str]
) -> dict[str, date | None]:
    """The last day each partitioned table has a partition for, from the catalog.

    Partitions are named `<table>_YYYYMMDD` by the functions that make them;
    a default partition has no date and is not counted. None for a table with
    no dated partition, or that does not exist.
    """

    names = list(tables)
    with connection.cursor() as cursor:
        cursor.execute(
            "select parent.relname, max(substring(child.relname from '_([0-9]{8})$')) "
            "  from pg_inherits "
            "  join pg_class parent on parent.oid = pg_inherits.inhparent "
            "  join pg_class child on child.oid = pg_inherits.inhrelid "
            " where parent.relname = any(%(names)s) "
            " group by parent.relname",
            {"names": names},
        )
        found = {str(name): last for name, last in cursor.fetchall()}
    return {
        name: datetime.strptime(found[name], "%Y%m%d").date() if found.get(name) else None
        for name in names
    }


def begin_cluster_pass(connection: Connection[Any], cluster: str) -> None:
    """Mark the start of a pass over one cluster (0068). The moment is the database's."""

    with connection.cursor() as cursor:
        cursor.execute(
            "insert into cluster_pass (cluster) values (%(cluster)s) "
            "on conflict (cluster) do update set began_at = statement_timestamp()",
            {"cluster": cluster},
        )


def settle_cluster_pass(connection: Connection[Any], cluster: str) -> None:
    """Every reading of the pass begun last is recorded: it is what the cluster is read through."""

    with connection.cursor() as cursor:
        cursor.execute(
            "update cluster_pass set settled_from = began_at where cluster = %(cluster)s",
            {"cluster": cluster},
        )


def clusters_catching_up(
    connection: Connection[Any], clusters: Sequence[str], *, within: timedelta
) -> list[str]:
    """The clusters whose last finished job no whole pass has read since (0068).

    A job that ended more than `within` ago is caught up whatever the poller
    did: a poller that is down must not leave a page waiting on it for good,
    and the pages say for themselves how old their readings are. Only a
    cluster's two newest jobs are looked at - one runs at a time, so the newest
    finished one is among them - which the job's own index answers.
    """

    with connection.cursor() as cursor:
        cursor.execute(
            "select c.cluster"
            "  from unnest(%(clusters)s::text[]) as c (cluster)"
            "  cross join lateral ("
            "      select max(recent.finished_at) as finished"
            "        from (select finished_at from job"
            "               where job.cluster = c.cluster"
            "               order by created_at desc limit 2) recent"
            "  ) last"
            "  left join cluster_pass p on p.cluster = c.cluster"
            " where last.finished > statement_timestamp() - %(within)s"
            "   and (p.settled_from is null or p.settled_from <= last.finished)"
            " order by c.cluster",
            {"clusters": list(clusters), "within": within},
        )
        return [str(cluster) for (cluster,) in cursor.fetchall()]


def cluster_settings(connection: Connection[Any]) -> list[ClusterSettingsRow]:
    """Every cluster's newest settings reading, with the stalest one first."""

    with connection.cursor(row_factory=class_row(ClusterSettingsRow)) as cursor:
        cursor.execute(
            "select cluster, observed_at, outcome, result, warnings, error, poll_error "
            "  from cluster_settings "
            " order by observed_at asc"
        )
        return cursor.fetchall()


def record_cluster_objects(
    connection: Connection[Any],
    *,
    cluster: str,
    outcome: str,
    result: Mapping[str, Any],
    warnings: Any = None,
    error: Mapping[str, Any] | None = None,
    poll_error: str | None = None,
) -> None:
    """Replace one cluster's cached objects with the newest helper answer.

    Or confirm them, when the helper said the listing the poller holds still
    stands (B222): an update that changes nothing, which the table's trigger
    turns into a fresh `observed_at`. Rewriting the same eight megabytes every
    pass to say the same thing was the cost this avoids.
    """

    if outcome == "done" and result.get("unchanged") is True:
        with connection.cursor() as cursor:
            cursor.execute(
                "update cluster_objects set outcome = outcome "
                " where cluster = %(cluster)s and outcome = 'done'",
                {"cluster": cluster},
            )
        return

    with connection.cursor() as cursor:
        cursor.execute(
            "insert into cluster_objects (cluster, outcome, result, warnings, error, poll_error) "
            "values (%(cluster)s, %(outcome)s, %(result)s, %(warnings)s, %(error)s, %(poll)s) "
            "on conflict (cluster) do update set "
            "    outcome = excluded.outcome, "
            "    result = excluded.result, "
            "    warnings = excluded.warnings, "
            "    error = excluded.error, "
            "    poll_error = excluded.poll_error",
            {
                "cluster": cluster,
                "outcome": outcome,
                "result": Jsonb(dict(result)),
                "warnings": Jsonb(list(warnings or [])),
                "error": None if error is None else Jsonb(dict(error)),
                "poll": poll_error,
            },
        )


def objects_fingerprint(connection: Connection[Any], cluster: str) -> str | None:
    """The fingerprint of the objects listing the poller holds, if it holds one.

    None also when the listing has objects and the search holds none of them:
    an `unchanged` answer only confirms the listing, so rows whose write failed
    would otherwise stay missing until the objects change (D11-03).
    """

    with connection.cursor() as cursor:
        cursor.execute(
            "select result ->> 'fingerprint' from cluster_objects o "
            " where o.cluster = %(cluster)s and o.outcome = 'done' "
            "   and (coalesce(jsonb_array_length("
            "            case when jsonb_typeof(o.result -> 'objects') = 'array' "
            "                 then o.result -> 'objects' end), 0) = 0 "
            "        or exists (select 1 from search_entry s "
            "                    where s.cluster = o.cluster and s.source = 'objects'))",
            {"cluster": cluster},
        )
        row = cursor.fetchone()
    return row[0] if row is not None and isinstance(row[0], str) else None


def objects_head(connection: Connection[Any], cluster: str) -> str | None:
    """The commit of the good objects reading the poller holds, without the reading (B411).

    A reading is up to eight megabytes; whether it is worth reading is a
    question of one commit.
    """

    with connection.cursor() as cursor:
        cursor.execute(
            "select result ->> 'commit' from cluster_objects "
            " where cluster = %(cluster)s and outcome = 'done' and poll_error is null",
            {"cluster": cluster},
        )
        row = cursor.fetchone()
    return row[0] if row is not None and isinstance(row[0], str) and row[0] else None


def record_cluster_regeneration(
    connection: Connection[Any],
    *,
    cluster: str,
    outcome: str,
    result: Mapping[str, Any],
    warnings: Any = None,
    error: Mapping[str, Any] | None = None,
    poll_error: str | None = None,
) -> None:
    """Replace one cluster's regeneration reading with the newest helper answer.

    Or confirm it, when the helper said the answer the poller holds still
    stands: an update that changes nothing, which the table's trigger turns
    into a fresh `observed_at`. Like the objects, and for the same reason.
    """

    if outcome == "done" and result.get("unchanged") is True:
        with connection.cursor() as cursor:
            cursor.execute(
                "update cluster_regeneration set outcome = outcome "
                " where cluster = %(cluster)s and outcome = 'done'",
                {"cluster": cluster},
            )
        return

    with connection.cursor() as cursor:
        cursor.execute(
            "insert into cluster_regeneration "
            "    (cluster, outcome, result, warnings, error, poll_error) "
            "values (%(cluster)s, %(outcome)s, %(result)s, %(warnings)s, %(error)s, %(poll)s) "
            "on conflict (cluster) do update set "
            "    outcome = excluded.outcome, "
            "    result = excluded.result, "
            "    warnings = excluded.warnings, "
            "    error = excluded.error, "
            "    poll_error = excluded.poll_error",
            {
                "cluster": cluster,
                "outcome": outcome,
                "result": Jsonb(dict(result)),
                "warnings": Jsonb(list(warnings or [])),
                "error": None if error is None else Jsonb(dict(error)),
                "poll": poll_error,
            },
        )


def record_cluster_handwritten(
    connection: Connection[Any],
    *,
    cluster: str,
    outcome: str,
    result: Mapping[str, Any],
    warnings: Any = None,
    error: Mapping[str, Any] | None = None,
    poll_error: str | None = None,
) -> None:
    """Replace one cluster's handwritten reading with the newest helper answer (B529)."""

    with connection.cursor() as cursor:
        cursor.execute(
            "insert into cluster_handwritten "
            "    (cluster, outcome, result, warnings, error, poll_error) "
            "values (%(cluster)s, %(outcome)s, %(result)s, %(warnings)s, %(error)s, %(poll)s) "
            "on conflict (cluster) do update set "
            "    outcome = excluded.outcome, "
            "    result = excluded.result, "
            "    warnings = excluded.warnings, "
            "    error = excluded.error, "
            "    poll_error = excluded.poll_error",
            {
                "cluster": cluster,
                "outcome": outcome,
                "result": Jsonb(dict(result)),
                "warnings": Jsonb(list(warnings or [])),
                "error": None if error is None else Jsonb(dict(error)),
                "poll": poll_error,
            },
        )


def cluster_handwritten(
    connection: Connection[Any], *, cluster: str | None = None
) -> list[ClusterHandwritten]:
    """Every cluster's newest handwritten reading, with the stalest one first."""

    with connection.cursor(row_factory=class_row(ClusterHandwritten)) as cursor:
        cursor.execute(
            sql.SQL(
                "select cluster, observed_at, outcome, result, warnings, error, poll_error "
                "from cluster_handwritten {scope} order by observed_at asc"
            ).format(scope=sql.SQL("where cluster = %(cluster)s" if cluster is not None else "")),
            {"cluster": cluster},
        )
        return cursor.fetchall()


def regeneration_fingerprint(connection: Connection[Any], cluster: str) -> str | None:
    """The fingerprint of the regeneration answer the poller holds, if it holds one."""

    with connection.cursor() as cursor:
        cursor.execute(
            "select result ->> 'fingerprint' from cluster_regeneration "
            " where cluster = %(cluster)s and outcome = 'done'",
            {"cluster": cluster},
        )
        row = cursor.fetchone()
    return row[0] if row is not None and isinstance(row[0], str) else None


def cluster_regeneration(
    connection: Connection[Any], *, cluster: str | None = None
) -> list[ClusterRegeneration]:
    """Every cluster's newest regeneration reading, with the stalest one first."""

    with connection.cursor(row_factory=class_row(ClusterRegeneration)) as cursor:
        cursor.execute(
            sql.SQL(
                "select cluster, observed_at, outcome, result, warnings, error, poll_error "
                "from cluster_regeneration {scope} order by observed_at asc"
            ).format(scope=sql.SQL("where cluster = %(cluster)s" if cluster is not None else "")),
            {"cluster": cluster},
        )
        return cursor.fetchall()


def object_pools(connection: Connection[Any], cluster: str) -> list[dict[str, Any]]:
    """Each object's name, pools and servers, without its document: the poller asks every round."""

    with connection.cursor(row_factory=dict_row) as cursor:
        cursor.execute(
            "select entry -> 'name' as name, entry -> 'runtime_backends' as runtime_backends, "
            "       entry -> 'servers' as servers "
            "  from cluster_objects, jsonb_array_elements("
            "       case jsonb_typeof(result -> 'objects') when 'array' then result -> 'objects' "
            "            else '[]'::jsonb end) entry "
            " where cluster = %(cluster)s and jsonb_typeof(entry) = 'object'",
            {"cluster": cluster},
        )
        return cursor.fetchall()


def cluster_objects(
    connection: Connection[Any], *, cluster: str | None = None
) -> list[ClusterObjects]:
    """Every cluster's newest objects reading, with the stalest one first."""

    with connection.cursor(row_factory=class_row(ClusterObjects)) as cursor:
        cursor.execute(
            sql.SQL(
                "select cluster, observed_at, outcome, result, warnings, error, poll_error "
                "from cluster_objects {scope} order by observed_at asc"
            ).format(scope=sql.SQL("where cluster = %(cluster)s" if cluster is not None else "")),
            {"cluster": cluster},
        )
        return cursor.fetchall()
