"""What one proxy's page shows beside the document itself, a part at a time.

`pages.proxies.proxy_object` decides whether there is a page and hands these to
its template: the servers and who took them out, the traffic behind the object,
and what the cluster is busy with. Each part reads what it needs and is finished
when it returns; none of them changes what another one read.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any

from fastapi import Request
from haprion import proxy_model, server_state

from haprion_ui import (
    audit,
    blocked,
    db,
    deploy_bands,
    event_marks,
    jobs,
    metrics,
    search_index,
    server_card,
)
from haprion_ui.access import config_of
from haprion_ui.editor_flow import earlier_names
from haprion_ui.object_reading import ObjectReading, served_as_written
from haprion_ui.reading import read_concurrently
from haprion_ui.views import OBJECT_FIGURES


@dataclass(frozen=True, slots=True)
class Servers:
    """The card of the object's servers, or no card."""

    card: server_card.ServerCard | None = None
    # Who took a server out, by the server.
    set_by: Mapping[str, str] = field(default_factory=dict)
    # The other objects that send to the same server.
    shared: Mapping[str, tuple[search_index.Sharer, ...]] = field(default_factory=dict)


def servers_of(
    request: Request, cluster: str, name: str, proxy: proxy_model.Proxy, reading: ObjectReading
) -> Servers:
    """Drain, maintenance and ready (B263), under the stored object."""

    written = reading.written
    card = server_card.build(
        proxy,
        reading.status_rows,
        cluster=cluster,
        current=served_as_written(reading),
        sourced=written is not None and written.sourced,
    )
    if card is None:
        return Servers()
    return Servers(
        card,
        _set_by(request, cluster, name, card),
        _shared(request, cluster, name, card, reading.object_rows),
    )


def _set_by(
    request: Request, cluster: str, name: str, card: server_card.ServerCard
) -> dict[str, str]:
    """Who took a server out, and when (B275): the newest queue that asked for the state it is in now."""

    held = [
        (row.target, state)
        for row in card.rows
        for state in ("drain", "maint")
        if any(cell.label.startswith(state.upper()) for cell in row.cells)
    ]
    if not held:
        return {}
    with request.app.state.pool.connection() as connection:
        asked = audit.set_by(db.server_state_events(connection, cluster=cluster, object_name=name))
    said: dict[str, str] = {}
    for target, state in held:
        found = asked.get((target, state))
        if found is not None and target not in said:
            said[target] = f"Set by {found.actor} · {found.shown_at}"
    return said


def _shared(
    request: Request,
    cluster: str,
    name: str,
    card: server_card.ServerCard,
    object_rows: Iterable[Any],
) -> dict[str, tuple[search_index.Sharer, ...]]:
    """The same server in other objects (26-10-18): a drain here leaves them sending to it.

    From the search's rows, which the demo fixture builds in memory as the
    search page does.
    """

    if not card.rows:
        return {}
    address = {row.target: row.target.rsplit("/", 1)[1] for row in card.rows}
    addresses = sorted(set(address.values()))
    rows: Any
    if config_of(request).demo_fixture:
        rows = search_index.backend_rows(
            (
                entry
                for row in object_rows
                if row.cluster == cluster
                and row.outcome in ("done", "partial")
                and isinstance(row.result, Mapping)
                for entry in search_index.entries_for("objects", row.cluster, row.result) or []
            ),
            cluster,
        )
    else:
        with request.app.state.pool.connection() as connection:
            rows = db.backend_rows(connection, cluster=cluster, addresses=addresses)
    shared = search_index.shared_servers(rows, name, addresses)
    return {target: shared[at] for target, at in address.items() if at in shared}


@dataclass(frozen=True, slots=True)
class Traffic:
    """What has gone through the object's backends in the chosen window."""

    window: metrics.Window
    marked: metrics.Selection
    # The backends asked about, by the names the runtime serves them under.
    served: tuple[str, ...]
    cards: list[metrics.BackendTraffic]
    bands: tuple[deploy_bands.DeployBand, ...]


def traffic_of(
    request: Request,
    cluster: str,
    name: str,
    proxy: proxy_model.Proxy | None,
    published: Iterable[str],
    status_rows: Iterable[Any] = (),
) -> Traffic:
    """What has actually gone through this object's backends lately.

    Read from the samples the poller stores rather than from the nodes, so
    opening the page reaches nothing: it is history, and history is the one
    thing a node cannot be asked for.

    Which backends to ask about comes from two places, and it needs both. The
    inventory (`published`) knows proxies by the name the runtime serves them
    under, which for a managed object is the shared VIP frontend and never the
    object; it is the only name an *unmanaged* proxy has. The stored document
    (`proxy`) answers for the managed ones, through the same naming rule the
    generator uses.
    """

    window = metrics.window(request.query_params.get("traffic"))
    #
    # One moment for every backend on the page, so the cards share an axis and
    # can be compared against each other rather than each against the
    # instant its own query ran. Taken before the marked range is read,
    # because a range only means anything inside the window it was marked
    # in and is checked against these two.
    #
    now = datetime.now(UTC)
    since = now - window.span
    marked = metrics.selection(
        request.query_params.get("from"),
        request.query_params.get("to"),
        start=since,
        end=now,
        bucket=window.bucket,
    )
    #
    # A dns object's pool is counted by dnsdist (Fas 19a B4) and drawn with
    # a resolver's figures rather than HAProxy's.
    #
    figures = metrics.HTTP_FIGURES
    served = list(published)
    targets: dict[str, metrics.BackendTarget] = {}
    if proxy is not None:
        figures = OBJECT_FIGURES.get(proxy.listen.protocol, metrics.HTTP_FIGURES)
        #
        # One card per backend the object has now, each reading the
        # names it had before as well: the generator's older form
        # (B250) and any rename recorded at a publish.
        #
        targets = metrics.backend_targets({name: proxy})
        served.extend(
            dict.fromkeys(
                target.current for target in targets.values() if target.current not in served
            )
        )
    if not served:
        return Traffic(window, marked, (), [], ())
    #
    # The figures answer for the marked range where there is one, while the
    # drawing keeps the whole window. That is the point of marking: the
    # shape says where to look and the numbers say what was there, and a
    # graph that redrew itself to the marks would throw away the context
    # that made them worth marking.
    #
    counted_since, counted_until = marked.counted(since, now)
    with request.app.state.pool.connection() as connection:
        aliases = db.read_backend_aliases(connection, cluster=cluster)

    def samples(backend: str) -> Callable[[Any], list[metrics.Interval]]:
        return lambda connection: db.read_backend_series(
            connection,
            cluster=cluster,
            backend=backend,
            since=since,
            until=now,
            width=window.bucket,
            earlier=earlier_names(backend, targets, aliases),
        )

    def totals(backend: str) -> Callable[[Any], metrics.BackendMeasurement]:
        def read(connection: Any) -> metrics.BackendMeasurement:
            found = db.read_backend_totals(
                connection,
                cluster=cluster,
                backend=backend,
                since=counted_since,
                until=counted_until,
                earlier=earlier_names(backend, targets, aliases),
                counters=metrics.summed(figures),
            )
            return metrics.measured(figures, found)

        return read

    reads: list[Callable[[Any], Any]] = [
        read for backend in served for read in (samples(backend), totals(backend))
    ]
    #
    # The cluster's deploys in the same window, as bands behind every
    # card (B496, 8): asked beside the readings, after them in the list.
    #
    reads.append(
        lambda connection: db.deploy_jobs(connection, clusters=[cluster], since=since, until=now)
    )
    #
    # And what the nodes did on their own: the VIP moved, a server went down
    # (26-12-27).
    #
    reads.append(
        lambda connection: db.traffic_events(connection, clusters=[cluster], since=since, until=now)
    )
    answers = read_concurrently(request.app.state.pool, reads)
    drawing = event_marks.Drawing.of(
        answers.pop(), status_rows, start=since, end=now, bucket=window.bucket
    )
    cards = [
        replace(
            metrics.backend_traffic(
                metrics.backend_label(backend, targets),
                answers[index * 2],
                tick_format=window.tick,
                start=since,
                end=now,
                bucket=window.bucket,
                chosen=marked,
                measurement=answers[index * 2 + 1],
                figures=figures,
                note=targets[backend].description if backend in targets else "",
            ),
            marks=drawing.marks(cluster, backend, earlier_names(backend, targets, aliases)),
        )
        for index, backend in enumerate(served)
    ]
    bands = deploy_bands.bands(answers[-1], start=since, end=now, bucket=window.bucket, now=now)
    return Traffic(window, marked, tuple(served), cards, bands)


@dataclass(frozen=True, slots=True)
class Work:
    """What the cluster is busy with, as this page's two cards of buttons need it said."""

    cluster_busy: jobs.InFlight | None = None
    servers_busy: jobs.InFlight | None = None
    blocked_busy: jobs.InFlight | None = None
    servers_held: frozenset[str] = frozenset()
    blocked_held: frozenset[str] = frozenset()
    servers_missed: str = ""
    blocked_missed: str = ""


def work_on(request: Request, cluster: str, name: str) -> Work:
    """The card's buttons give way to whatever the cluster is busy with, as on every page that
    queues a job; and the last change of this object that not every node took is said until the
    next one.
    """

    with request.app.state.pool.connection() as connection:
        recent = db.recent_jobs(connection, cluster=cluster)
    writes = config_of(request).management_writes
    cluster_busy = jobs.in_flight(recent, writes=writes).get(cluster)
    #
    # The queue takes one job per cluster, so while any runs both
    # cards lose their buttons; the spinner says what runs on the card
    # it belongs to, and a job for the whole cluster on both (26-10-10).
    #
    running = next(
        (
            job.operation
            for job in recent
            if job.cluster == cluster and job.state in {"pending", "running"}
        ),
        None,
    )
    return Work(
        cluster_busy=cluster_busy,
        servers_busy=cluster_busy if running != server_state.UNBLOCK_OPERATION else None,
        blocked_busy=cluster_busy if running != server_state.OPERATION else None,
        #
        # The rows the running change is about stay ticked, and cannot be
        # unticked, until it ends: the page draws itself again when the
        # job is queued, and an empty box read as "nothing was chosen"
        # (2026-10-31).
        #
        servers_held=_held(recent, name, server_state.OPERATION, "servers"),
        blocked_held=_held(recent, name, server_state.UNBLOCK_OPERATION, "addresses"),
        servers_missed=_missed(
            recent,
            name,
            server_state.OPERATION,
            partial="Not every node took the last change.",
            not_made="The last change was not made.",
        ),
        blocked_missed=_missed(
            recent,
            name,
            server_state.UNBLOCK_OPERATION,
            partial="Not every node lifted the last unblock.",
            not_made="The last unblock was not made.",
        ),
    )


def _held(recent: Sequence[db.Job], name: str, operation: str, key: str) -> frozenset[str]:
    """What a pending or running job on this object is about, by `key` in its payload."""

    for job in recent:
        if (
            job.operation == operation
            and job.payload.get("object") == name
            and job.state in {"pending", "running"}
        ):
            chosen = job.payload.get(key)
            return (
                frozenset(str(one) for one in chosen) if isinstance(chosen, list) else frozenset()
            )
    return frozenset()


def _missed(
    recent: Sequence[db.Job], name: str, operation: str, *, partial: str, not_made: str
) -> str:
    """What the last one did, in its own words (review 26-10-09, F7), or "" when it was done.

    `partial` is a node that did not take it, anything else that is not `done`
    is a change that was not made at all - a refusal before any node was asked
    among them.
    """

    last = next(
        (job for job in recent if job.operation == operation and job.payload.get("object") == name),
        None,
    )
    if last is None or last.state in {"pending", "running"} or last.outcome == "done":
        return ""
    return partial if last.outcome == "partial" else not_made


def is_blocking(card: blocked.BlockedCard | None, proxy: proxy_model.Proxy | None) -> bool:
    """Whether the page can show a block, which comes and goes on its own time.

    Such a page draws itself again once per poll; other objects' pages stay
    still, since each drawing reads their traffic again.
    """

    return card is not None or (
        proxy is not None and (proxy.dynamic_block is not None or proxy.blocks_on_match)
    )
