"""The poller: ask the clusters how they are, so no page view has to.

A read that happens while somebody is looking at a screen is a read that fails
while somebody is looking at a screen. Reaching a node takes seconds and can
hang, so the interface never does it: one poller asks on a schedule and writes
the answer to a table, and everything that renders reads that table and states
how old the answer is.

**It reaches nothing privately.** The engine's configuration, the status
identity's key and the published release tree are all out of this account's
reach by design. The poller runs the same privileged helper the command line
runs, through one exact sudoers rule, and builds the request with the engine's
own code rather than a second copy of it - so the interface and the command line
cannot come to disagree about what was asked.

**One poller, enforced by the database.** A session-scoped advisory lock is held
for the process's life. A second poller finds the lock taken and exits rather
than doubling the load on every node and racing the first one's writes. The lock
is released by the server when the connection dies, including when the process
is killed without cleanup - which is exactly the case a lock file gets wrong.
"""

from __future__ import annotations

import functools
import importlib.metadata
import json
import logging
import os
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from haprion import exit_codes, package_inventory, receiver_fetches
from haprion.cli.cluster_list_helper import run_cluster_list_helper
from haprion.cli.inventory import run_inventory_helper
from haprion.cli.list_helper import MAX_DIFFS
from haprion.cli.readings_helper import run_readings_helper
from haprion.cli.status import run_status_helper
from haprion.envelope import new_request_id
from haprion.status_collect import STATUS_TIMEOUT_SECONDS
from haprion.version_history import MAX_LIST_LIMIT

from haprion_ui import (
    answers,
    db,
    diagnostics,
    labels,
    node_events,
    objects,
    pending,
    search_index,
    service,
    update_check,
    waf,
)
from haprion_ui.config import DEFAULT_CONFIG_PATH, DEFAULT_POLL_INTERVAL_SECONDS
from haprion_ui.config import load as load_config
from haprion_ui.service import StopRequest

logger = logging.getLogger("haprion_ui.poller")

#
# An arbitrary constant, and it only has to be stable and unlikely to collide
# with another application's advisory locks in the same database. The worker's
# key differs, and the installation's other advisory locks cannot meet it (see
# `worker.WORKER_LOCK_KEY`).
#
POLLER_LOCK_KEY = 0x48415052

#
# Enough of stderr to recognise the failure, not enough to put a helper's entire
# output in a row that is read on every page view.
#
MAX_ERROR_BYTES = 2000
#
# How many clusters are read at a time. Each runs its helpers in turn, and each
# helper asks its nodes at once; this bounds the SSH sessions and processes the
# poller can have open, not how many clusters there may be.
#
MAX_PARALLEL_CLUSTERS = 8
#
# How long a stop waits for readings in flight before the process leaves
# anyway. The unit sets no `TimeoutStopSec`, so systemd's default of 90 seconds
# applies; this stays well inside it. The unit's `KillMode=control-group` sends
# SIGTERM to the helpers with the poller, so a reading in flight ends with the
# stop at once (exit -15, no JSON) and is not written: a stopping poller writes
# nothing more (2026-11-01). What the wait is for is a write already begun, which
# finishes whole, and a helper that outlives the signal. Leaving costs the
# readings in flight and nothing else: each write is its own transaction, and
# the last reading of each cluster stands.
#
STOP_GRACE_SECONDS = 45

#
# What `_poll_cluster_sources` answers when the poller is leaving and the cluster's
# reading was dropped, as against the status outcome of a reading that was made.
#
DROPPED = "dropped"

type RunHelper = Callable[[str, str], Any]
type Recorder = Callable[..., None]
type ReadingsHelper = Callable[[str | None, str, Mapping[str, Mapping[str, Any]]], Any]
#
# A reading answered inside the readings helper's one call: the cluster it is
# called with is ignored, so the manager's reading (B304) can be one too.
#
type ReadingRun = Callable[[str | None, str], Any]


@dataclass(frozen=True, slots=True)
class Source:
    """One read the poller makes, and where the answer is written.

    Listed rather than written out per source, because every source is the same
    three steps - run one helper, judge one envelope, replace one row - and a
    fourth copy of those steps is a fourth place for them to drift.
    """

    operation: str
    #
    # A reading of its own helper, behind its own sudo rule - the two that
    # reach the nodes. None for a manager-local reading, which is asked for
    # with the others in one `haprion-readings-helper` call (N2) and says the
    # parameters its helper takes in `reading`.
    #
    run: RunHelper | None
    record: Recorder
    #
    # Partial is allowed only where the read has more than one place to fail.
    # Status reaches two nodes and one of them can answer; a backup listing
    # reads one directory per node and one of them can be missing. An inventory,
    # a version listing, a certificate listing and a network description are
    # each read in one place, so a partial outcome from those would mean the
    # helper is doing something it should not.
    #
    partial_ok: bool = False
    #
    # A second write from the same reading, where one exists. The cache answers
    # what is true now and is replaced; a sample answers what was true then and
    # is appended. Asking the nodes twice to get both would double the load on
    # every node to produce two readings of the same moment that could disagree.
    #
    # It is a separate field rather than something `record` does, because the
    # two writes must not share a transaction: a sample that cannot be written
    # is a gap in a graph, and a cache row that is not written is a dashboard
    # that says the cluster is stale. The second must not be caused by the
    # first. See the phase gate: missing stats data does not affect
    # reachability.
    #
    sample: Callable[..., int] | None = None
    #
    # Whether `sample` takes the poller's settle time (`metrics.samples`): the
    # status reading's does, the version listing's does not.
    #
    settles: bool = False
    #
    # What to ask for beyond the reading itself, decided from what is already
    # kept. The version listing uses it to name the versions whose diff it has
    # not fetched yet (B220, 2026-10-01): a diff never changes, so each one is
    # asked for once, a few per pass, rather than on every pass.
    #
    asks: Callable[[Any, str], Mapping[str, Any]] | None = None
    #
    # A manager-local reading's parameters, from what `asks` found: what its
    # own helper is sent inside the one readings call.
    #
    reading: Callable[[Mapping[str, Any]], dict[str, Any]] | None = None
    #
    # A third write from the status reading: what changed since the last one
    # (*Events → Nodes*, 26-10-12). Its own transaction and its own failure,
    # as a sample is - a change not written is a line missing from a log, and
    # never a reason for the reading to be one.
    #
    events: Callable[..., db.NodeEventsWritten] | None = None


def _every_version(extra: Mapping[str, Any]) -> dict[str, Any]:
    """Every version up to the helper's ceiling, not the terminal's ten.

    The Versions page pages through them in the browser (Fas 14 point 8), so a
    version older than the tenth is on the page rather than only in git.
    """

    diffs = list(extra.get("diffs") or ())
    return {"limit": MAX_LIST_LIMIT, **({"diffs": diffs} if diffs else {})}


def _every_backup(_extra: Mapping[str, Any]) -> dict[str, Any]:
    """Every archive the manager keeps for this cluster, not the command line's default.

    The archive list is where a restore is chosen from, and the retention is
    set per cluster from 1 to 365. A fixed page-sized limit here would make the
    older archives exist on disk and nowhere on the page; the page pages them
    instead.
    """

    return {"limit": None, "node": None}


def _nothing(_extra: Mapping[str, Any]) -> dict[str, Any]:
    return {}


def _record_nothing(*_args: Any, **_kwargs: Any) -> None:
    """A reading recorded by its own code rather than as a `Source` row."""


#
# What the alias table accepts of a name (its check), which a publish made
# outside the web is not held to before it reaches the poller.
#
MAX_BACKEND_NAME = 128


def _one_publish_after(result: Mapping[str, Any]) -> str | None:
    """The head `result` was made on, when it is a listing of a head that moved (B411).

    Nothing for a listing answered `unchanged`, for one without the commit it
    was made on (a first commit, a merge, a helper from before), and for one
    that is its own parent. The caller compares what it holds to this: only a
    stored head that *is* this commit's parent is one publish away.
    """

    head, parent = result.get("commit"), result.get("parent")
    if (
        result.get("unchanged") is True
        or not isinstance(head, str)
        or not head
        or not isinstance(parent, str)
        or not parent
        or parent == head
    ):
        return None
    return parent


def _backend_name(value: str) -> bool:
    return 0 < len(value) <= MAX_BACKEND_NAME


def outside_renames(
    before: db.ClusterObjects | None, result: Mapping[str, Any]
) -> tuple[dict[str, str], list[str]]:
    """What a publish made outside the web renamed, from the objects read before and now (B411).

    Nothing unless both readings are good and the head now is made directly on
    the one before: the objects are then the two sides of one publish. With
    two publishes between the readings the difference is their net, and a pool
    one removed and the other added would look like a rename that neither made -
    one backend's history drawn under another's name, which is worse than a
    history that stops. The objects are paired by name and judged by
    `metrics.renamed_backends`, as a web publish's are; an object that was
    renamed or is new has no earlier document to compare with and only brings
    its names into use. A name the alias table would refuse is left out.
    """

    parent = _one_publish_after(result)
    if (
        parent is None
        or before is None
        or before.outcome != "done"
        or before.poll_error
        or before.result.get("commit") != parent
    ):
        return {}, []
    stored = objects.cluster_object_views(before)
    renamed: dict[str, str] = {}
    introduced: list[str] = []
    for value in result.get("objects") or ():
        view = objects.object_view(value)
        if view is None or not view.readable:
            continue
        more, new = pending.backend_renames(stored, view.name, view.document, view.name)
        renamed.update(
            (old, name) for old, name in more.items() if _backend_name(old) and _backend_name(name)
        )
        introduced.extend(name for name in new if name not in introduced and _backend_name(name))
    return renamed, introduced


def record_objects(
    connection: Any,
    *,
    cluster: str,
    outcome: str,
    result: Mapping[str, Any],
    warnings: Any = None,
    error: Mapping[str, Any] | None = None,
    poll_error: str | None = None,
) -> None:
    """Store the objects reading, and with it the renames a publish outside the web made (B411).

    `haprion-objects apply` publishes through the engine, which never touches
    this database, so the worker has not written its renames down. They are
    written in the transaction that replaces the objects, so a head is
    compared once; one the worker recorded already is left as it is.

    The reading is never the price of this. What is read to compare, and what
    is written, each run in a savepoint with its failure caught: a Python error
    leaves the transaction as it was, and an SQL error is rolled back to the
    savepoint and not to the start, so the reading is stored whatever happens.
    The rename is lost then, as it was before B411.
    """

    renamed: dict[str, str] = {}
    introduced: list[str] = []
    parent = _one_publish_after(result) if outcome == "done" else None
    if parent is not None:
        try:
            with connection.transaction():
                #
                # The reading held is fetched only when it is the parent: the
                # commit alone says so, and the reading is up to eight megabytes.
                #
                before = None
                if db.objects_head(connection, cluster) == parent:
                    before = next(iter(db.cluster_objects(connection, cluster=cluster)), None)
            renamed, introduced = outside_renames(before, result)
        except Exception as exc:  # noqa: BLE001 - the reading is stored whatever this finds
            logger.warning("cluster %s renames not followed: %s", cluster, exc)
    db.record_cluster_objects(
        connection,
        cluster=cluster,
        outcome=outcome,
        result=result,
        warnings=warnings,
        error=error,
        poll_error=poll_error,
    )
    if renamed or introduced:
        try:
            with connection.transaction():
                db.record_backend_renames(
                    connection,
                    cluster=cluster,
                    renamed=renamed,
                    introduced=introduced,
                    keep_recorded=True,
                )
        except Exception as exc:  # noqa: BLE001 - the reading stays, the rename is lost
            logger.warning("cluster %s renames not recorded: %s", cluster, exc)


SOURCES: tuple[Source, ...] = (
    Source(
        "status",
        run_status_helper,
        db.record_cluster_status,
        partial_ok=True,
        sample=db.record_metric_samples,
        settles=True,
        events=db.record_node_events,
    ),
    Source("inventory", run_inventory_helper, db.record_cluster_inventory),
    #
    # The manager-local readings, asked for in one call (N2, 2026-10-08).
    #
    Source(
        "list",
        None,
        db.record_cluster_history,
        sample=db.record_version_diffs,
        asks=lambda connection, cluster: {
            "diffs": db.versions_without_diff(connection, cluster=cluster, limit=MAX_DIFFS)
        },
        reading=_every_version,
    ),
    Source("list_backups", None, db.record_cluster_backups, partial_ok=True, reading=_every_backup),
    Source("cert_list", None, db.record_cluster_certificates, reading=_nothing),
    Source("network", None, db.record_cluster_network, reading=_nothing),
    Source("cluster_settings", None, db.record_cluster_settings, reading=_nothing),
    #
    # The objects as they are written, which the inventory cannot answer for:
    # it parses published configuration, and an edit is made against the source
    # that produced it.
    #
    #
    # With the fingerprint of the listing already held (B222), so an unchanged
    # repository is answered without the helper reading every document again.
    #
    Source(
        "objects",
        None,
        record_objects,
        asks=lambda connection, cluster: (
            {"unchanged_since": known}
            if (known := db.objects_fingerprint(connection, cluster))
            else {}
        ),
        reading=dict,
    ),
    #
    # Whether publishing again would change what runs (0.99.11). With the
    # fingerprint of the answer already held, so a published version nothing has
    # changed under is answered without making its layer again.
    #
    Source(
        "regeneration",
        None,
        db.record_cluster_regeneration,
        asks=lambda connection, cluster: (
            {"unchanged_since": known}
            if (known := db.regeneration_fingerprint(connection, cluster))
            else {}
        ),
        reading=dict,
    ),
    #
    # Whether core/ or manual/ holds files written by hand that are not
    # published (B529): the reader the publish takes them with, so what the
    # page shows is what *Publish & deploy* sends.
    #
    Source("handwritten", None, db.record_cluster_handwritten, reading=_nothing),
)


def _excerpt(text: str) -> str:
    """What a failed reading stores and the pages show of a helper's words.

    Redacted before it is cut, as the contract asks of anything from stderr
    a reader can see: it was stored as it came, and /network showed it to
    every signed-in role (review 26-10-24, 08-02). A NUL, which no text column
    stores, is shown as the replacement character.
    """

    text = diagnostics.redact(text.replace(diagnostics.NUL, diagnostics.NUL_SHOWN)).strip()
    return text if len(text) <= MAX_ERROR_BYTES else text[:MAX_ERROR_BYTES] + " […]"


def _nodes_redacted(result: Any) -> Any:
    """The reading, with what a node said about its own failure redacted before it is stored.

    The words are the node's (its stderr, in `error.details`): redacted as a
    helper's are, since every signed-in role can read the dashboard.
    """

    if not isinstance(result, dict) or not isinstance(result.get("nodes"), list):
        return result
    nodes = []
    for node in result["nodes"]:
        error = node.get("error") if isinstance(node, dict) else None
        if isinstance(error, dict):
            details = error.get("details")
            node = {
                **node,
                "error": {
                    **error,
                    "message": diagnostics.redact(str(error.get("message", ""))),
                    "details": (
                        {**details, "stderr": diagnostics.redact(str(details.get("stderr", "")))}
                        if isinstance(details, dict) and "stderr" in details
                        else details
                    ),
                },
            }
        nodes.append(node)
    return {**result, "nodes": nodes}


def _why(exc: Exception) -> str:
    """Why a helper gave no answer, in the words of the row (D11-05)."""

    if isinstance(exc, subprocess.TimeoutExpired):
        return f"the helper did not answer within {int(exc.timeout or 0)} s"
    return str(exc)


def poll_cluster(
    cluster: str,
    run_helper: RunHelper = run_status_helper,
    *,
    operation: str = "status",
    partial_ok: bool | None = None,
    request_id: str | None = None,
) -> dict[str, Any]:
    """Ask one cluster, and turn every way that can go wrong into a row.

    Never raises. A poller that dies on one unreachable cluster stops reporting
    the others, and the others are usually the ones that are fine - which is
    information somebody is waiting for.

    The two failure kinds are kept apart. `poll_error` means this process could
    not get an answer: sudo refused, the helper is missing, the output was not
    JSON. An `outcome` of failed or partial means the cluster answered and the
    answer is bad news. Collapsing them would hide which one to go and fix.
    """

    asked = request_id or new_request_id()
    try:
        completed = run_helper(cluster, asked)
    except Exception as exc:  # noqa: BLE001 - any failure to run the helper is one row
        return {
            "outcome": "unavailable",
            "result": {},
            "poll_error": _excerpt(f"could not run the {operation} helper: {_why(exc)}"),
        }
    return _judge(
        completed,
        cluster=cluster,
        operation=operation,
        accept_partial=operation == "status" if partial_ok is None else partial_ok,
        asked=asked,
    )


def _judge(
    completed: Any, *, cluster: str | None, operation: str, accept_partial: bool, asked: str
) -> dict[str, Any]:
    """A helper's answer as a row: its reading, or why there is none."""

    try:
        json.loads(completed.stdout)
    except (json.JSONDecodeError, TypeError):
        return {
            "outcome": "unavailable",
            "result": {},
            "poll_error": _excerpt(
                f"the helper returned exit {completed.returncode} and no usable JSON. "
                f"stderr: {completed.stderr}"
            ),
        }

    expected_outcomes = ("done", "partial", "failed") if accept_partial else ("done", "failed")
    #
    # The worker's check (review 26-10-13, K3): this cluster, this request,
    # schema 1 and consistent fields, or the answer is not this reading's.
    #
    envelope = answers.accepted(
        completed.stdout,
        operation=operation,
        cluster=cluster,
        request_id=asked,
        outcomes=expected_outcomes,
    )
    if envelope is None:
        return {
            "outcome": "unavailable",
            "result": {},
            "poll_error": (
                f"the helper did not answer this request with a valid {operation} envelope"
            ),
        }
    outcome = envelope["outcome"]
    if outcome == "done" and completed.returncode != 0:
        return {
            "outcome": "unavailable",
            "result": {},
            "poll_error": f"the helper answered done but exited {completed.returncode}",
        }

    return {
        "outcome": outcome,
        "result": _nodes_redacted(envelope.get("result") or {}),
        "warnings": envelope.get("warnings") or [],
        "error": envelope.get("error"),
        "poll_error": None,
    }


def _sample(
    pool: Any,
    source: Source,
    *,
    cluster: str,
    result: Mapping[str, Any],
    interval_seconds: int = DEFAULT_POLL_INTERVAL_SECONDS,
) -> None:
    """Write this reading's samples, and never let that failure reach the poll.

    A partial reading is sampled too: the nodes that answered are exactly the
    measurement worth keeping on a day when one did not.

    Every failure is swallowed to a log line, and the reason is the phase gate -
    missing stats data must not affect reachability. The likeliest failure is a
    day with no partition, which is a maintenance problem to go and fix and not
    a reason for the dashboard to stop saying which nodes are up.
    """

    if source.sample is None or not result:
        return
    try:
        with pool.connection() as connection:
            #
            # Two intervals and a status read's own time - the age at which the
            # poller itself calls a reading stale (`Poller.stale_after`): the
            # first reading after a reload falls inside it, a missed round
            # included (B548, re-review 26-12-04).
            #
            settle = (
                {"settle_seconds": 2 * interval_seconds + STATUS_TIMEOUT_SECONDS}
                if source.settles
                else {}
            )
            written = source.sample(connection, cluster=cluster, result=result, **settle)
            connection.commit()
    except Exception as exc:  # noqa: BLE001 - a sample is never worth a failed pass
        logger.warning("cluster %s samples not written: %s", cluster, exc)
        return
    logger.debug("cluster %s: %s", cluster, labels.counted(written, "sample row"))


def _events(
    pool: Any,
    source: Source,
    *,
    cluster: str,
    reading: Mapping[str, Any],
    joining_seconds: float,
) -> frozenset[str]:
    """Write what changed since the last reading, and never let that failure reach the poll.

    Only from a reading the cluster answered. One the poller could not get
    says nothing about the nodes, and comparing it would read as every node
    having stopped answering at once. Returns the nodes that have not answered
    yet (B329).
    """

    result = reading.get("result")
    if (
        source.events is None
        or reading.get("outcome") not in ("done", "partial", "failed")
        or not isinstance(result, Mapping)
        or not result
    ):
        return frozenset()
    try:
        with pool.connection() as connection:
            written = source.events(
                connection, cluster=cluster, result=result, joining_seconds=joining_seconds
            )
            connection.commit()
    except Exception as exc:  # noqa: BLE001 - an event is never worth a failed pass
        logger.warning("cluster %s node events not written: %s", cluster, exc)
        return frozenset()
    if written.events:
        logger.info("cluster %s: %s", cluster, labels.counted(written.events, "node event"))
    return written.joining


def with_joining(result: Mapping[str, Any], joining: frozenset[str]) -> Mapping[str, Any]:
    """The reading with `joining: true` on each node that has not answered yet (B329).

    The status helper cannot know it - it reads the nodes as they are now -
    so the poller says it beside the reading it stores, and the cards show
    *Joining* rather than a failed connection.
    """

    nodes = result.get("nodes")
    if not joining or not isinstance(nodes, list):
        return result
    return {
        **result,
        "nodes": [
            {**entry, "joining": True}
            if isinstance(entry, Mapping) and entry.get("name") in joining
            else entry
            for entry in nodes
        ],
    }


def without_fingerprint(result: Mapping[str, Any]) -> Mapping[str, Any]:
    """The reading without its fingerprint, so that the next round reads the listing in full."""

    if not isinstance(result, Mapping) or "fingerprint" not in result:
        return result
    return {key: value for key, value in result.items() if key != "fingerprint"}


def _index(pool: Any, source: Source, *, cluster: str, reading: Mapping[str, Any]) -> bool:
    """Replace what this reading contributes to the search (B222).

    Only from a reading that answered. A listing that failed says nothing about
    what exists, so the rows from the last one that answered stay: a search that
    lost a cluster's objects because one read timed out would say they were gone.

    Its own transaction and its own failure, like a sample: the search being a
    pass behind is not a reason for the cached reading to be one. False when
    the search could not be written: the caller then stores the reading
    without its fingerprint (V07).
    """

    result = reading.get("result")
    if reading.get("outcome") not in ("done", "partial") or not isinstance(result, Mapping):
        return True
    #
    # An unchanged objects listing changes nothing in the search either.
    #
    if result.get("unchanged") is True:
        return True
    try:
        #
        # A node says which pool a server is in; the objects say whose it is.
        #
        pools: list[dict[str, Any]] = []
        if source.operation == "status":
            with pool.connection() as connection:
                pools = db.object_pools(connection, cluster)
        entries = search_index.entries_for(source.operation, cluster, result, objects=pools)
        if entries is None:
            return True
        with pool.connection() as connection:
            db.replace_search_entries(
                connection, cluster=cluster, source=source.operation, entries=entries
            )
            connection.commit()
    except Exception as exc:  # noqa: BLE001 - the search is never worth a failed pass
        logger.warning("cluster %s %s: search not updated: %s", cluster, source.operation, exc)
        return False
    return True


def index_cluster_list(pool: Any, clusters: tuple[str, ...], *, listed: bool = True) -> None:
    """The clusters themselves in the search, and nothing left of removed ones.

    Removed ones are pruned only against a list read this cycle: the fallback
    may be an empty one, and pruning against it emptied the search (D11-03).
    """

    try:
        with pool.connection() as connection:
            if listed:
                db.prune_search_entries(connection, clusters)
            for cluster in clusters:
                db.replace_search_entries(
                    connection,
                    cluster=cluster,
                    source="cluster_list",
                    entries=search_index.cluster_entries([cluster]),
                )
            connection.commit()
    except Exception as exc:  # noqa: BLE001 - as above
        logger.warning("the search's cluster list was not updated: %s", exc)


def clusters_at_start(
    pool: Any, listed: tuple[str, ...] | None, configured: tuple[str, ...]
) -> tuple[str, ...]:
    """The clusters to begin with: the list read, else the one stored, else the configured one.

    The stored list is the last one the poller read from the cluster file; the
    configured one is what the installation shipped with, an empty list as a
    rule (D11-03).
    """

    if listed is not None:
        return listed
    try:
        with pool.connection() as connection:
            stored = db.cluster_list(connection)
    except Exception as exc:  # noqa: BLE001 - the configured list is the last resort
        logger.warning("the stored cluster list could not be read: %s", exc)
        return configured
    return stored if stored is not None else configured


def read_cluster_list(
    run: Callable[[str], Any] = run_cluster_list_helper,
) -> tuple[str, ...] | None:
    """Which clusters exist, from the cluster file; None when that cannot be said.

    None is not "no clusters". It is a helper that could not be run or did not
    answer, and the caller keeps polling the clusters it already knew rather
    than emptying every page because one read failed.
    """

    asked = new_request_id()
    try:
        completed = run(asked)
    except Exception as exc:  # noqa: BLE001 - any failure is "not known this cycle"
        logger.warning("the cluster list could not be read: %s", exc)
        return None
    envelope = answers.accepted(
        str(completed.stdout),
        operation="cluster_list",
        cluster=None,
        request_id=asked,
        outcomes=("done",),
    )
    result = envelope["result"] if envelope is not None else None
    if (
        envelope is None
        or completed.returncode != 0
        or not isinstance(result, dict)
        or not isinstance(result.get("clusters"), list)
    ):
        logger.warning("the cluster list helper did not answer with a list")
        return None
    #
    # An empty list is an answer - no cluster yet, or the last one removed
    # (B302) - and is recorded as such. Entries none of which name a cluster
    # are not one.
    #
    if not result["clusters"]:
        return ()
    names = tuple(
        str(entry["id"])
        for entry in result["clusters"]
        if isinstance(entry, dict) and isinstance(entry.get("id"), str)
    )
    return names or None


#
# How often what the WAF exceptions let through is kept (0147). The hours it is
# read from stay for a day at least, and the page adds what is not kept yet, so
# this is only how much a poller that stops can leave for its next start.
#
KEEP_EXCEPTIONS_SECONDS = 600

#
# How many days of hours one question reads. All that are held are read each
# time - a node that was away brings old ones - a week at a time, since a busy
# site's may be ninety days of them.
#
KEEP_EXCEPTIONS_DAYS = 7


class ExceptionCounts:
    """One cluster's exceptions and what they let through, kept without a time limit (0147).

    At the poller's start, every ten minutes, and as soon as a new head is
    read: a publish may have renamed an object, whose counts then move with it.
    The documents are read from the database only for a new head; a reading is
    up to eight megabytes. While the objects cannot be read the exceptions last
    known are kept on: the nodes go on counting them.
    """

    def __init__(self) -> None:
        self.head: str | None = None
        self.due = 0.0
        self.scopes: list[db.CounterScope] = []

    def keep(self, pool: Any, cluster: str, *, now: datetime | None = None) -> None:
        """Never raises: the hours are still there on the next pass."""

        try:
            with pool.connection() as connection:
                head = db.objects_head(connection, cluster) or self.head
                if head is None or (head == self.head and time.monotonic() < self.due):
                    return
                if head != self.head:
                    reading = next(iter(db.cluster_objects(connection, cluster=cluster)), None)
                    views = objects.cluster_object_views(reading)
                    self.scopes = waf.counter_scopes(
                        {(cluster, view.name): view.document for view in views if view.readable}
                    )
                    db.waf_hold_exceptions(
                        connection,
                        cluster=cluster,
                        scopes=self.scopes,
                        published=[view.name for view in views],
                    )
                    connection.commit()
                    self.head = head
                self._counts(connection, now or datetime.now(UTC))
        except Exception as exc:  # noqa: BLE001 - the readings matter more than the counts
            logger.warning("cluster %s: the exceptions' counts were not kept: %s", cluster, exc)
            return
        self.due = time.monotonic() + KEEP_EXCEPTIONS_SECONDS

    def _counts(self, connection: Any, now: datetime) -> None:
        """All the hours there are, in whole UTC days, a transaction a week."""

        oldest = db.waf_oldest_hour(connection) if self.scopes else None
        if oldest is None:
            return
        today = now.astimezone(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
        since = oldest.astimezone(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
        # Past tomorrow: a node whose clock is ahead is counted too.
        end = today + timedelta(days=2)
        while since < end:
            until = min(since + timedelta(days=KEEP_EXCEPTIONS_DAYS), end)
            db.waf_keep_counted(connection, scopes=self.scopes, since=since, until=until)
            connection.commit()
            since = until


class _Reader:
    """One cluster's reading thread and what it is told."""

    __slots__ = ("exceptions", "heads", "last_read", "retired", "thread", "wake")

    def __init__(self) -> None:
        self.wake = threading.Event()
        self.retired = False
        self.last_read: bool | None = None
        # The newest version seen, by cluster (`_newest_version_diff`).
        self.heads: dict[str, str] = {}
        self.exceptions = ExceptionCounts()
        self.thread: threading.Thread | None = None


class ClusterReaders:
    """Every listed cluster is read at its own pace (2026-11-01).

    One thread per cluster: read its sources, then wait the interval from *its
    own* finish, or until a finished job wakes it. A node that connects and
    never answers holds its cluster's reading for up to a minute and costs that
    cluster alone; the others go on being read every interval, and none of them
    turns stale because of it. When the clusters were read in passes, the next
    pass waited for the slowest one.

    Threads rather than a scheduler because each cluster's cycle is a plain
    loop and the only thing shared is a count: a semaphore holds at most
    `MAX_PARALLEL_CLUSTERS` readings at once. A thread waiting for a slot holds
    no database connection, and neither does one running a helper; the writes
    stay short transactions from the pool.

    Each source of each cluster is written in its own transaction. A reading
    that fails halfway then leaves what it did read updated, rather than
    discarding good readings because a later one went wrong.
    """

    def __init__(
        self,
        pool: Any,
        *,
        interval_seconds: int,
        sources: tuple[Source, ...] = SOURCES,
        limit: int | None = None,
        stop_requested: Callable[[], bool] = lambda: False,
    ) -> None:
        self._pool = pool
        # Asked, not copied: a stop is requested by the signal handler, up to
        # a second before `stop()` is reached, and systemd has signalled the
        # helpers by then. One source of truth, no polling delay.
        self._stop_requested = stop_requested
        self._interval = interval_seconds
        self._sources = sources
        self._slots = threading.BoundedSemaphore(limit or MAX_PARALLEL_CLUSTERS)
        self._lock = threading.Lock()
        self._readers: dict[str, _Reader] = {}
        self._stopped = False

    def follow(self, clusters: Sequence[str]) -> None:
        """Read exactly these clusters: start the new, retire the gone.

        A retired cluster's reading in flight finishes; nothing is started for
        it afterwards. One put back before its thread has left is kept as it is,
        and a thread that died is replaced.
        """

        with self._lock:
            if self._stopped:
                return
            for name, reader in self._readers.items():
                if name not in clusters:
                    reader.retired = True
                    reader.wake.set()
            for name in clusters:
                kept = self._readers.get(name)
                if kept is not None and kept.thread is not None and kept.thread.is_alive():
                    kept.retired = False
                    continue
                if kept is not None:
                    logger.error("cluster %s: its reader had stopped; started again", name)
                fresh = _Reader()
                fresh.thread = threading.Thread(
                    target=self._run, args=(name, fresh), name=f"read-{name}", daemon=True
                )
                self._readers[name] = fresh
                fresh.thread.start()

    def wake(self) -> None:
        """A finished job: every cluster not reading now reads again at once."""

        with self._lock:
            for reader in self._readers.values():
                reader.wake.set()

    def stop(self, grace: float = STOP_GRACE_SECONDS) -> list[str]:
        """Start nothing more and write nothing more; the clusters still being read.

        A reading that ends after this is dropped, finished or not: when the
        poller is stopped its helpers are signalled with it and end without an
        answer, and when it has lost its lock another poller may be writing
        already. It waits for the threads, up to the grace, so a write begun
        is not cut off.
        """

        with self._lock:
            self._stopped = True
            readers = dict(self._readers)
            for reader in readers.values():
                reader.wake.set()
        deadline = time.monotonic() + grace
        for reader in readers.values():
            if reader.thread is not None:
                reader.thread.join(max(0.0, deadline - time.monotonic()))
        still = sorted(
            name for name, r in readers.items() if r.thread is not None and r.thread.is_alive()
        )
        if still:
            logger.warning("leaving with %s still being read", ", ".join(still))
        return still

    def _leaving(self, name: str, reader: _Reader) -> bool:
        with self._lock:
            if not (self._stopped or self._stop_requested() or reader.retired):
                return False
            if self._readers.get(name) is reader:
                del self._readers[name]
            return True

    def _run(self, name: str, reader: _Reader) -> None:
        while not self._leaving(name, reader):
            #
            # Cleared before the reading, not after: a job that ends while the
            # cluster is being read asks for another reading, as it did when
            # the notification waited in the queue for the next sleep.
            #
            reader.wake.clear()
            if not self._slots.acquire(timeout=1):
                continue
            try:
                outcome = _poll_cluster_sources(
                    self._pool,
                    name,
                    self._sources,
                    discard=lambda: self._stopped or self._stop_requested(),
                    interval_seconds=self._interval,
                    heads=reader.heads,
                )
                #
                # Read is read, whatever it found: a node down is the node's
                # news (partial, failed), told by the reading's own line.
                #
                read = outcome not in (None, "unavailable")
                if outcome != DROPPED:
                    reader.exceptions.keep(self._pool, name)
            except Exception:  # one cluster's failure is not the others'
                logger.exception("cluster %s: the reading failed", name)
                outcome = None
                read = False
            finally:
                self._slots.release()
            if outcome == DROPPED:
                continue
            self._noted(name, reader, read)
            reader.wake.wait(self._interval)

    @staticmethod
    def _noted(name: str, reader: _Reader, read: bool) -> None:
        """A cluster's change between read and not read; not a line per interval."""

        if read != reader.last_read:
            if not read:
                logger.warning("cluster %s is not being read", name)
            elif reader.last_read is not None:
                logger.info("cluster %s is read again", name)
        reader.last_read = read


def _extra(pool: Any, cluster: str | None, source: Source) -> Mapping[str, Any]:
    """What a source asks for beyond its reading, decided from what is kept."""

    if source.asks is None or cluster is None:
        return {}
    try:
        with pool.connection() as connection:
            return source.asks(connection, cluster)
    except Exception as exc:  # noqa: BLE001 - the reading itself must still be made
        logger.warning("cluster %s %s: extra request not built: %s", cluster, source.operation, exc)
        return {}


def _local_readings(
    pool: Any,
    cluster: str | None,
    sources: Sequence[Source],
    readings: ReadingsHelper = run_readings_helper,
) -> tuple[str, dict[str, ReadingRun]]:
    """The manager-local readings of one cluster, from one helper call (N2).

    Each comes back as the `run` its source is polled with, answering with the
    envelope its own helper wrote, so the judging and the writing below are
    the same for it as for a reading of its own. When the one call fails, every
    reading in it answers with that failure, as each would have on its own.
    Returned with the request ID, which the helper gives each reading inside.
    """

    reads = {
        source.operation: source.reading(_extra(pool, cluster, source))
        for source in sources
        if source.reading is not None
    }
    asked = new_request_id()
    try:
        completed = readings(cluster, asked, reads)
        outer = answers.accepted(
            completed.stdout,
            operation="readings",
            cluster=cluster,
            request_id=asked,
            outcomes=("done",),
        )
        if outer is None or completed.returncode != 0:
            raise TypeError("not a done readings envelope for this request")
        given = outer["result"].get("reads")
        if not isinstance(given, dict):
            raise TypeError("reads is not an object")
    except Exception as exc:  # noqa: BLE001 - one failure, reported on every reading it carried
        failure = exc

        def failed(_cluster: str | None, _request_id: str) -> Any:
            raise RuntimeError(f"the readings helper gave no answer: {_why(failure)}")

        return asked, dict.fromkeys(reads, failed)

    def answered(name: str) -> ReadingRun:
        found = given.get(name)
        answer: dict[str, Any] = found if isinstance(found, dict) else {}
        document = answer.get("envelope")
        stdout = json.dumps(document) if document is not None else ""
        code = answer.get("exit_code")
        result = subprocess.CompletedProcess(
            args=[name],
            returncode=code if isinstance(code, int) else 1,
            stdout=stdout,
            stderr=str(answer.get("stderr") or ""),
        )
        return lambda _cluster, _request_id: result

    return asked, {name: answered(name) for name in reads}


#
# What the manager holds - the certificate registry and what the interface is
# served with - is asked for with no cluster, once a cycle, whether or not a
# cluster exists (B304). It travelled in each cluster's certificate listing,
# so a manager with no cluster yet said nothing about its own certificates.
#
MANAGER_CERTIFICATES = Source("cert_list", None, db.record_cluster_certificates, reading=_nothing)


class PackageWatch:
    """The manager's packages with a newer version waiting (0088, B357), kept when that changes.

    Read from dpkg's status and apt's lists on this host, which the poller's
    sandbox leaves readable; the reader reads them again only when one has
    changed, so a cycle that finds nothing new costs a stat of each file.
    """

    def __init__(self, reader: package_inventory.Reader | None = None) -> None:
        self.reader = reader or package_inventory.Reader()
        self.kept: tuple[tuple[str, str, str], ...] | None = None

    def poll(self, pool: Any) -> None:
        """Never raises: a package listing is never worth a failed pass."""

        try:
            found = tuple((p.name, p.installed, p.available) for p in self.reader.read())
        except Exception as exc:  # noqa: BLE001 - one failure is one log line
            logger.warning("the manager's packages were not read: %s", exc)
            return
        if found == self.kept:
            return
        try:
            with pool.connection() as connection:
                db.replace_package_waiting(connection, found, at=datetime.now(UTC))
                connection.commit()
        except Exception as exc:  # noqa: BLE001 - kept again on the next cycle
            logger.warning("the manager's packages were not recorded: %s", exc)
            return
        self.kept = found


class ReceiverFetchWatch:
    """When each certificate receiver last fetched (B496, 10; B498), read with the manager's certificates.

    The `receiver_fetches` reading goes in the same readings call as
    `cert_list`, so it costs no sudo call of its own. It is asked from where
    the last complete reading left off, less a margin for a log line written a
    moment late; the first reading of a process asks the helper's default, a
    week and a day back. A reading with a witness it could not read keeps the
    old starting point, so nothing that witness held is skipped when it can be
    read again.
    """

    MARGIN = timedelta(minutes=10)

    def __init__(self) -> None:
        self.since: datetime | None = None

    def parameters(self) -> dict[str, Any]:
        if self.since is None:
            return {}
        return {"since": self.since.isoformat().replace("+00:00", "Z")}

    def record(self, pool: Any, completed: Any, *, asked: str, at: datetime) -> None:
        """Never raises: a receiver's fetch is never worth a failed pass."""

        reading = _judge(
            completed, cluster=None, operation="receiver_fetches", accept_partial=False, asked=asked
        )
        if reading["outcome"] != "done":
            logger.warning(
                "receiver fetches: %s%s",
                reading["outcome"],
                f" ({reading['poll_error']})" if reading.get("poll_error") else "",
            )
            return
        result = reading["result"]
        fetched: dict[str, datetime] = {}
        for entry in result.get("receivers") or ():
            stamp = entry.get("fetched_at") if isinstance(entry, Mapping) else None
            if isinstance(stamp, str) and isinstance(entry.get("id"), str):
                try:
                    fetched[entry["id"]] = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
                except ValueError:
                    continue
        unread = [entry for entry in result.get("unread") or () if isinstance(entry, Mapping)]
        #
        # Which sources answered, kept beside the fetches: a source that was
        # never read, or began after a copy was written, says nothing about
        # that copy, and the pages must not read its silence as "not fetched".
        #
        answered = set(receiver_fetches.WITNESSES) - {str(entry.get("source")) for entry in unread}
        try:
            with pool.connection() as connection:
                db.record_receiver_fetches(connection, fetched, seen_at=at)
                db.record_receiver_witnesses(connection, answered, read_at=at)
                connection.commit()
        except Exception as exc:  # noqa: BLE001 - asked again from the same point next cycle
            logger.warning("receiver fetches were not recorded: %s", exc)
            return
        for entry in unread:
            logger.warning("receiver fetches: %s", entry.get("reason"))
        if not unread:
            self.since = at - self.MARGIN


def record_blocklist_states(pool: Any, completed: Any, *, asked: str, at: datetime) -> None:
    """What the blocklist timer last did with each list (B496, 13; B500), into `blocklist_state`.

    Asked in the manager's readings call with the certificates. Written whole:
    a list the timer no longer keeps state for goes. A reading that did not
    answer leaves the rows as they were, so Settings keeps saying what was last
    known rather than that nothing was. Never raises.
    """

    reading = _judge(
        completed, cluster=None, operation="blocklist_states", accept_partial=False, asked=asked
    )
    if reading["outcome"] != "done":
        logger.warning(
            "blocklist states: %s%s",
            reading["outcome"],
            f" ({reading['poll_error']})" if reading.get("poll_error") else "",
        )
        return

    def when(value: Any) -> datetime | None:
        return (
            datetime.fromisoformat(value.replace("Z", "+00:00")) if isinstance(value, str) else None
        )

    def held(entry: Mapping[str, Any]) -> dict[str, Any]:
        found = entry.get("held")
        if not isinstance(found, dict):
            return {}
        return {
            "held_at": when(found["at"]),
            "held_entries": found["entries"],
            "held_reach": found["reach"],
        }

    try:
        states = [
            db.BlocklistState(
                name=entry["name"],
                fetched_at=when(entry["fetched_at"]),
                attempted_at=when(entry["attempted_at"]),
                failed_at=when(entry["failed_at"]),
                error=entry["error"],
                entries=entry["entries"],
                skipped=entry["skipped"],
                seen_at=at,
                **held(entry),
            )
            for entry in reading["result"]["lists"]
        ]
        with pool.connection() as connection:
            db.record_blocklist_states(connection, states)
            connection.commit()
    except Exception as exc:  # noqa: BLE001 - read again on the next cycle
        logger.warning("blocklist states were not recorded: %s", exc)


def record_list_files(pool: Any, completed: Any, *, asked: str, at: datetime) -> None:
    """The files root keeps for path lists and blocklists (B534, PW02), into `list_file`.

    Asked with the certificates, as the blocklist states are. Written whole; a
    reading that did not answer leaves the rows as they were, so the card keeps
    saying what was last known. Never raises.
    """

    reading = _judge(
        completed, cluster=None, operation="list_files", accept_partial=False, asked=asked
    )
    if reading["outcome"] != "done":
        logger.warning(
            "list files: %s%s",
            reading["outcome"],
            f" ({reading['poll_error']})" if reading.get("poll_error") else "",
        )
        return
    try:
        files = [
            db.ListFile(
                kind=kind,
                name=entry["name"],
                revision=entry["revision"],
                digest=entry["digest"],
                description=entry.get("description"),
                paths=entry.get("paths"),
                match=entry.get("match", "prefix")
                if kind == "path_list" and entry["revision"]
                else None,
                seen_at=at,
            )
            for kind, key in (("path_list", "path_lists"), ("blocklist", "blocklists"))
            for entry in reading["result"][key]
        ]
        with pool.connection() as connection:
            db.record_list_files(connection, files, read_at=at)
            connection.commit()
    except Exception as exc:  # noqa: BLE001 - read again on the next cycle
        logger.warning("list files were not recorded: %s", exc)


def record_vpatch_state(pool: Any, completed: Any, *, asked: str, at: datetime) -> None:
    """The virtual patches as the manager has them (B628, B633), into the `vpatch_` tables.

    Asked with the certificates, as the blocklist states are. The patches come
    only when they are others than the ones written before (`_known_patches`).
    A reading that did not answer leaves the rows as they were. Never raises.
    """

    reading = _judge(
        completed, cluster=None, operation="vpatch_state", accept_partial=False, asked=asked
    )
    if reading["outcome"] != "done":
        logger.warning(
            "virtual patching: %s%s",
            reading["outcome"],
            f" ({reading['poll_error']})" if reading.get("poll_error") else "",
        )
        return

    def when(value: Any) -> datetime | None:
        return (
            datetime.fromisoformat(value.replace("Z", "+00:00")) if isinstance(value, str) else None
        )

    try:
        found = reading["result"]
        unmerged = found["unmerged"] or {"at": None, "error": ""}
        state = db.VpatchState(
            enabled=found["enabled"],
            failed_at=when(unmerged["at"]),
            error=unmerged["error"],
            version=found["version"],
            taken_at=when(found["taken_at"]),
            patches=found["patches"],
            rules=found["rules"],
            seen_at=at,
            sources=tuple(
                db.VpatchSource(
                    source=entry["source"],
                    url=entry["url"],
                    every_hours=entry["every_hours"],
                    attempted_at=when(entry["attempted_at"]),
                    fetched_at=when(entry["fetched_at"]),
                    failed_at=when(entry["failed_at"]),
                    failure=entry["failure"],
                    error=entry["error"],
                    version=entry["version"],
                    taken_at=when(entry["taken_at"]),
                    patches=entry["patches"],
                    alone=entry["alone"],
                    held_at=when(held["at"]),
                    held_version=held["version"],
                    held_patches=held["patches"],
                )
                for entry in found["sources"]
                for held in (entry["held"] or {"at": None, "version": "", "patches": 0},)
            ),
        )
        listed = found["listed"]
        rules = (
            None
            if listed is None
            else [
                db.VpatchRule(
                    name=entry["name"],
                    label=entry["label"],
                    description=entry["description"],
                    cves=list(entry["cves"]),
                    changed_at=when(entry["changed_at"]),
                )
                for entry in listed
            ]
        )
        with pool.connection() as connection:
            db.record_vpatch(connection, state, rules)
            connection.commit()
    except Exception as exc:  # noqa: BLE001 - read again on the next cycle
        logger.warning("virtual patching was not recorded: %s", exc)


def _known_patches(pool: Any) -> dict[str, str]:
    """When the patches in the database were taken, for the reading to leave them out; empty to have them."""

    try:
        with pool.connection() as connection:
            state = db.vpatch_state(connection)
    except Exception as exc:  # noqa: BLE001 - the reading is made without it, and says more
        logger.warning("virtual patching: the known patches were not read: %s", exc)
        return {}
    if state is None or state.taken_at is None:
        return {}
    return {"known_taken_at": state.taken_at.isoformat()}


def _known_path_lists(pool: Any) -> list[str]:
    """The names of the path lists the database has: the reading gives content for the others."""

    try:
        with pool.connection() as connection:
            return db.path_list_names(connection)
    except Exception as exc:  # noqa: BLE001 - the reading is made without it, and says more
        logger.warning("list files: the known path lists were not read: %s", exc)
        return []


def poll_manager(
    pool: Any,
    readings: ReadingsHelper = run_readings_helper,
    fetches: ReceiverFetchWatch | None = None,
    *,
    blocklists: bool = False,
) -> bool:
    """The manager's own certificate reading; True when it was done. Never raises.

    With `fetches`, the receivers' fetches are asked in the same call and
    recorded on their own (`ReceiverFetchWatch`); with `blocklists`, so is
    what the blocklist timer last did (`record_blocklist_states`), the files
    root keeps for the lists (`record_list_files`) and the virtual patches
    (`record_vpatch_state`).
    """

    sources: tuple[Source, ...] = (MANAGER_CERTIFICATES,)
    if fetches is not None:
        wanted = fetches.parameters()
        sources += (
            Source("receiver_fetches", None, _record_nothing, reading=lambda _extra: dict(wanted)),
        )
    if blocklists:
        known = _known_path_lists(pool)
        patches = _known_patches(pool)
        sources += (
            Source("blocklist_states", None, _record_nothing, reading=lambda _extra: {}),
            Source(
                "list_files",
                None,
                _record_nothing,
                reading=lambda _extra: {"known_path_lists": known},
            ),
            Source("vpatch_state", None, _record_nothing, reading=lambda _extra: dict(patches)),
        )
    at = datetime.now(UTC)
    asked, answered = _local_readings(pool, None, sources, readings)
    if blocklists:
        try:
            record_blocklist_states(
                pool, answered["blocklist_states"](None, asked), asked=asked, at=at
            )
        except Exception as exc:  # noqa: BLE001 - one failure is one log line
            logger.warning("blocklist states: the readings helper gave no answer: %s", exc)
        try:
            record_list_files(pool, answered["list_files"](None, asked), asked=asked, at=at)
        except Exception as exc:  # noqa: BLE001 - one failure is one log line
            logger.warning("list files: the readings helper gave no answer: %s", exc)
        try:
            record_vpatch_state(pool, answered["vpatch_state"](None, asked), asked=asked, at=at)
        except Exception as exc:  # noqa: BLE001 - one failure is one log line
            logger.warning("virtual patching: the readings helper gave no answer: %s", exc)
    if fetches is not None:
        try:
            fetches.record(pool, answered["receiver_fetches"](None, asked), asked=asked, at=at)
        except Exception as exc:  # noqa: BLE001 - one failure is one log line
            logger.warning("receiver fetches: the readings helper gave no answer: %s", exc)
    try:
        completed = answered[MANAGER_CERTIFICATES.operation](None, asked)
    except Exception as exc:  # noqa: BLE001 - one failure is one row, as for a cluster
        reading: dict[str, Any] = {
            "outcome": "unavailable",
            "result": {},
            "poll_error": _excerpt(f"could not run the cert_list helper: {exc}"),
        }
    else:
        reading = _judge(
            completed, cluster=None, operation="cert_list", accept_partial=False, asked=asked
        )
    try:
        with pool.connection() as connection:
            db.record_manager_certificates(
                connection,
                outcome=reading["outcome"],
                result=reading["result"],
                warnings=reading.get("warnings"),
                error=reading.get("error"),
                poll_error=reading.get("poll_error"),
            )
            connection.commit()
    except Exception as exc:  # noqa: BLE001 - a cluster's readings must still be made
        logger.warning("the manager's certificates were not recorded: %s", exc)
        return False
    if reading["outcome"] == "done":
        #
        # The registry's certificates in the search, with no cluster: found
        # once, linked to their own row. Only from a reading that answered,
        # as for a cluster's (`_index`).
        #
        try:
            with pool.connection() as connection:
                db.replace_search_entries(
                    connection,
                    cluster=None,
                    source="manager",
                    entries=search_index.manager_entries(reading["result"]),
                )
                connection.commit()
        except Exception as exc:  # noqa: BLE001 - the search is never worth a failed pass
            logger.warning("the manager's certificates: search not updated: %s", exc)
    else:
        logger.warning(
            "manager cert_list: %s%s",
            reading["outcome"],
            f" ({reading['poll_error']})" if reading.get("poll_error") else "",
        )
    return bool(reading["outcome"] == "done")


def _poll_cluster_sources(
    pool: Any,
    cluster: str,
    sources: tuple[Source, ...],
    *,
    discard: Callable[[], bool] = lambda: False,
    interval_seconds: int = DEFAULT_POLL_INTERVAL_SECONDS,
    heads: dict[str, str] | None = None,
) -> str | None:
    """One cluster's sources in order; the status reading's outcome, None without one.

    `heads` is what the caller keeps from one pass to the next: the newest
    version seen, so that a new one has its changes fetched at once.

    `DROPPED` when `discard()` turned true: the poller is leaving, and a reading
    that ended after that is not written - it may have been cut short by the
    stop that is under way, and after a lost lock another poller may be the one
    writing. What is already written stays. A reading dropped between its
    sources leaves the pass begun and not settled; harmless, since every row
    is judged by its own age and the marker only holds a page that waits for a
    finished job until that job is older than two intervals (2026-11-01).
    """

    status: str | None = None
    listing: Mapping[str, Any] = {}
    joining_seconds = node_events.joining_limit(interval_seconds)

    def dropped() -> bool:
        if discard():
            logger.info(
                "cluster %s: the poller is leaving; the reading in hand is dropped", cluster
            )
            return True
        return False

    if dropped():
        return DROPPED
    #
    # Before anything is read (0068): a page that watched a job finish redraws
    # once a pass begun after the job's end is recorded whole, not on the first
    # reading of a pass that may have started before it.
    #
    _mark_pass(pool, db.begin_cluster_pass, cluster)
    local = [source for source in sources if source.run is None]
    asked, answered = _local_readings(pool, cluster, local) if local else ("", {})
    for source in sources:
        if dropped():
            return DROPPED
        if source.run is None:
            run = answered[source.operation]
            request_id: str | None = asked
        else:
            run = functools.partial(source.run, **_extra(pool, cluster, source))
            request_id = None
        reading = poll_cluster(
            cluster,
            run,
            operation=source.operation,
            partial_ok=source.partial_ok,
            request_id=request_id,
        )
        if dropped():
            return DROPPED
        #
        # The events first: they say which nodes are still joining, and the
        # reading is stored with that (B329).
        #
        #
        # One reading that cannot be stored costs that reading, not the pass:
        # it used to raise through the pool of cluster threads and out of the
        # main loop, and every other cluster and source went unread until
        # systemd started the poller again (B335). The page shows the reading
        # as old, and the log says why.
        #
        try:
            joining = _events(
                pool, source, cluster=cluster, reading=reading, joining_seconds=joining_seconds
            )
            #
            # The search first: the reading is stored with its fingerprint only
            # once the search holds what it lists. A fingerprint kept over a
            # search that missed the write would have the next round answer
            # `unchanged` and leave it stale until the objects changed (V07).
            #
            indexed = _index(pool, source, cluster=cluster, reading=reading)
            stored = reading["result"] if indexed else without_fingerprint(reading["result"])
            with pool.connection() as connection:
                source.record(
                    connection,
                    cluster=cluster,
                    outcome=reading["outcome"],
                    result=with_joining(stored, joining),
                    warnings=reading.get("warnings"),
                    error=reading.get("error"),
                    poll_error=reading.get("poll_error"),
                )
                connection.commit()
            _sample(
                pool,
                source,
                cluster=cluster,
                result=reading["result"],
                interval_seconds=interval_seconds,
            )
        except Exception:  # any failure to store is this reading's alone
            logger.exception("cluster %s %s: the reading was not stored", cluster, source.operation)
            continue
        if source.operation == "status":
            status = reading["outcome"]
        if source.operation == "list" and reading["outcome"] == "done":
            listing = reading["result"]
        if reading["outcome"] == "done":
            continue
        logger.warning(
            "cluster %s %s: %s%s",
            cluster,
            source.operation,
            reading["outcome"],
            f" ({reading['poll_error']})" if reading.get("poll_error") else "",
        )
    _keep_newest_for_nodes(pool, cluster)
    _mark_pass(pool, db.settle_cluster_pass, cluster)
    if heads is not None and not discard():
        _newest_version_diff(pool, cluster, listing, heads, discard)
        _versions_the_nodes_run(pool, cluster, discard)
    return status


def _keep_newest_for_nodes(pool: Any, cluster: str) -> None:
    """The newest version's proxies kept as a node's own, before the next publish replaces them.

    Before the pass is settled: a page that waited for a deploy redraws then,
    and what the nodes now run is what it redraws.
    """

    try:
        with pool.connection() as connection:
            db.keep_newest_for_nodes(connection, cluster=cluster)
            connection.commit()
    except Exception as exc:  # noqa: BLE001 - the readings are written; the next pass tries again
        logger.warning("cluster %s: the nodes' versions were not kept: %s", cluster, exc)


#
# How many versions one pass asks for. A cluster has rarely more than two
# versions running, and nearly all are kept without being asked for.
#
MAX_VERSIONS_READ = 2


def _versions_the_nodes_run(pool: Any, cluster: str, discard: Callable[[], bool]) -> None:
    """Read the proxies of versions nodes run that are not kept (0148).

    After the pass is settled, so nobody waits for it; an ordinary pass finds
    none and asks for nothing. One that cannot be read is kept as that, with
    why: the newest version's proxies are never written in its place.
    """

    try:
        with pool.connection() as connection:
            wanted = db.versions_to_read(connection, cluster=cluster, limit=MAX_VERSIONS_READ)
    except Exception as exc:  # noqa: BLE001 - the next pass asks again
        logger.warning("cluster %s: the nodes' versions were not looked up: %s", cluster, exc)
        return
    for commit in wanted:
        if discard():
            return
        source = next(source for source in SOURCES if source.operation == "objects")
        alone = replace(source, asks=None, reading=functools.partial(_at_commit, commit))
        asked, answered = _local_readings(pool, cluster, (alone,))
        reading = poll_cluster(
            cluster, answered[alone.operation], operation=alone.operation, request_id=asked
        )
        if discard():
            return
        result: Mapping[str, Any] | None = reading["result"]
        error: str | None = None
        if reading["outcome"] != "done" or reading["result"].get("commit") != commit:
            said = reading.get("error")
            result, error = (
                None,
                (
                    reading.get("poll_error")
                    or (said.get("message") if isinstance(said, Mapping) else None)
                    or "the answer was for another version"
                ),
            )
            logger.warning("cluster %s: version %s was not read: %s", cluster, commit[:12], error)
        elif reading.get("warnings"):
            #
            # Its network could not be read, so its proxies have no addresses.
            #
            error = "; ".join(str(one.get("message")) for one in reading["warnings"])
            logger.warning("cluster %s: version %s lacks some: %s", cluster, commit[:12], error)
        try:
            with pool.connection() as connection:
                db.record_version_objects(
                    connection, cluster=cluster, commit=commit, result=result, error=error
                )
                connection.commit()
        except Exception as exc:  # noqa: BLE001 - the next pass asks again
            logger.warning("cluster %s: version %s was not kept: %s", cluster, commit[:12], exc)


def _at_commit(commit: str, _extra: Mapping[str, Any]) -> dict[str, Any]:
    return {"commit": commit}


def _newest_version_diff(
    pool: Any,
    cluster: str,
    listing: Mapping[str, Any],
    heads: dict[str, str],
    discard: Callable[[], bool],
) -> None:
    """Fetch what a version changed in the pass that first listed it (26-12-26).

    A listing is asked for the diffs the listing before it was missing, so the
    changes of a version just published came one interval after the version. The
    first time a newest version is seen, its own are asked for alone.

    After the pass is settled, so nobody waits for it, and only the diff is
    kept: the listing in this answer is newer than the pass's other readings.
    Asked once for a version, whatever comes of it; the next passes ask for
    what is still missing as before.
    """

    versions = listing.get("versions")
    newest = versions[0] if isinstance(versions, list) and versions else None
    head = newest.get("hash") if isinstance(newest, Mapping) else None
    if not isinstance(head, str) or heads.get(cluster) == head:
        return
    heads[cluster] = head
    source = next(source for source in SOURCES if source.operation == "list")
    alone = replace(source, asks=None, reading=lambda _extra: {"limit": 1, "diffs": [head]})
    try:
        with pool.connection() as connection:
            if db.versions_without_diff(connection, cluster=cluster, limit=1) != (head,):
                return
        asked, answered = _local_readings(pool, cluster, (alone,))
        reading = poll_cluster(
            cluster, answered[alone.operation], operation=alone.operation, request_id=asked
        )
    except Exception as exc:  # noqa: BLE001 - the next pass asks for it again
        reading = {"outcome": "unavailable", "poll_error": _why(exc)}
    if discard():
        return
    if reading["outcome"] == "done":
        _sample(pool, alone, cluster=cluster, result=reading["result"])
        return
    logger.warning(
        "cluster %s: the newest version's changes were not read: %s",
        cluster,
        reading.get("poll_error") or reading["outcome"],
    )


def _mark_pass(pool: Any, mark: Callable[[Any, str], None], cluster: str) -> None:
    """Record where a pass stands. A hint for the pages, so it never stops a reading.

    Missing, a page that watched a job keeps waiting until the job is older
    than two intervals, and then draws what is there.
    """

    try:
        with pool.connection() as connection:
            mark(connection, cluster)
            connection.commit()
    except Exception as exc:  # noqa: BLE001 - the readings matter more than the marker
        logger.warning("cluster %s: pass not marked: %s", cluster, exc)


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(format="%(levelname)s %(message)s", level=logging.INFO)
    path = Path(os.environ.get("HAPRION_UI_CONFIG", str(DEFAULT_CONFIG_PATH)))
    config = load_config(path)

    #
    # The cluster file decides which clusters exist (B206); `ui.toml`'s list is
    # the fallback while the list helper cannot be read, and the only list
    # before it was installed. None at all is an installation whose first
    # cluster is not created yet (B302): the poller runs its cycles, records
    # that there is none, and takes up the first one the cycle after it exists.
    #
    installed = importlib.metadata.version("haprion-ui")
    listed_at_start = read_cluster_list()

    pool = db.pool(config.database, min_size=1, max_size=4)
    pool.open(wait=True, timeout=10)
    known = clusters_at_start(pool, listed_at_start, config.clusters)
    #
    # Its own connection, held for the process's life, for the same reason the
    # worker's listener has one: the pool exists for short queries, and lending
    # one out permanently leaves it a size smaller than it says it is.
    #
    listener = db.listener(config.database, db.CLUSTER_CHANNEL)
    try:
        #
        # The lock is taken on its own autocommit connection, held for the whole
        # run and never pooled. Two things would otherwise take it away: a pooled
        # connection is returned between cycles, and a session-scoped lock goes
        # back with it - and a lock taken in transaction mode leaves an open
        # transaction that `idle_in_transaction_session_timeout` closes ten
        # seconds later, releasing the lock while this process keeps polling.
        #
        with db.lock_session(config.database) as lock_connection:
            identity, database = db.connected_identity(lock_connection)
            if not db.try_singleton_lock(lock_connection, POLLER_LOCK_KEY):
                logger.error("another poller holds the lock on %s; exiting", database)
                return exit_codes.BLOCKED
            logger.info(
                "polling %s every %ds as %s on %s",
                labels.counted(len(known), "cluster"),
                config.poller.interval_seconds,
                identity,
                database,
            )

            #
            # Readings in flight are finished before the process leaves, for a
            # bounded time. Killing a poller mid-write would corrupt nothing -
            # each write is one transaction - but finishing means no row is
            # left looking stale for no reason.
            #
            stopping = StopRequest(what="after the readings in flight")
            asker = update_check.Asker()
            packages = PackageWatch()
            fetches = ReceiverFetchWatch()
            readers = ClusterReaders(
                pool,
                interval_seconds=config.poller.interval_seconds,
                stop_requested=stopping.requested,
            )
            woken = False
            try:
                while not stopping.requested():
                    #
                    # Asked again before every cycle, and again before each of
                    # the manager's own writes. The lock lives as long as its
                    # session, and that session can end on its own while the
                    # pool works on - a second poller could then take the lock
                    # while this one kept writing (review 2026-10-18, A1).
                    # Leaving with 75 lets systemd start a fresh one, which
                    # takes the lock or finds it held. Readings under way are
                    # dropped; the helpers of the manager's cycle (the list,
                    # the manager's own reading) take their time, hence the
                    # look before the writes that follow them.
                    #
                    def lock_held() -> bool:
                        if db.holds_singleton_lock(lock_connection, POLLER_LOCK_KEY):
                            return True
                        logger.error("the poller lock on %s was lost; exiting", database)
                        return False

                    listed = read_cluster_list()
                    if not lock_held():
                        return exit_codes.BLOCKED
                    if listed is not None:
                        if listed != known:
                            logger.info("the cluster list changed: %s", ", ".join(listed))
                        known = listed
                    #
                    # Every cycle, read or not: the row's age is the cycle's
                    # heartbeat (Needs attention), and a list helper that
                    # cannot be read - or is not installed yet - does not stop
                    # the cycle. Unread, only the time moves: the list stored
                    # is the last one read, and overwriting it with the
                    # fallback (empty, as a rule) would tell every page there
                    # is no cluster (review 26-11-01, omvända 3 P2-1).
                    #
                    with pool.connection() as connection:
                        if listed is not None:
                            db.record_cluster_list(connection, known)
                        else:
                            db.touch_cluster_list(connection, known)
                        connection.commit()
                    index_cluster_list(pool, known, listed=listed is not None)
                    #
                    # The clusters are read by their own threads, each at its
                    # own pace; this loop is the manager's cycle, one interval,
                    # and no cluster that hangs holds it up. A cluster added to
                    # the list is picked up here, a removed one let go.
                    #
                    readers.follow(known)
                    #
                    # After the list, not before: a removal's notification
                    # would else wake the reader of the cluster it removed.
                    #
                    if woken:
                        readers.wake()
                    if not known:
                        logger.info("no cluster yet; Settings - Create cluster makes the first")
                    if not lock_held():
                        return exit_codes.BLOCKED
                    poll_manager(pool, fetches=fetches, blocklists=True)
                    if not lock_held():
                        return exit_codes.BLOCKED
                    packages.poll(pool)
                    #
                    # Once a day at most, and only while its switch is on (B342);
                    # it decides that itself, so most cycles it reads one row. On
                    # its own thread: GitHub never holds up the clusters.
                    #
                    asker.start(pool, installed=installed, now=datetime.now(UTC))
                    #
                    # Woken by a finished job as well as by the clock. A publish
                    # that changed a cluster used to sit invisible until the next
                    # tick, so a page said "observed just now" about a reading
                    # taken before the change it was being consulted about. The
                    # clusters are told too, so they read again at once - on
                    # the next turn, once the list has been read again.
                    #
                    woken = service.sleep_until_notified(
                        stopping, listener, config.poller.interval_seconds
                    )
            finally:
                readers.stop()
    finally:
        listener.close()
        pool.close()
    return 0


def _entry() -> None:  # pragma: no cover - console script shim
    sys.exit(main())


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
