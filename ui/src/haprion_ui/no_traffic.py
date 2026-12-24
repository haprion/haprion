"""*Proxies > No traffic*: the proxies nobody has asked for anything in a while.

A statement of when, and nothing else: no warning, no number on the tab and no
proposal to remove anything. When a pool was last asked is kept by the database
(migration 0143); this decides what may be said from it.

A proxy is listed only when the whole choice is behind it. One that was first
seen a month ago has not been without requests for ninety days, and a cluster
whose history is shorter than the choice says from which day it counts instead
of pointing at anybody.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from haprion_ui.db import PoolRequest
from haprion_ui.objects import ObjectView
from haprion_ui.proxies import ProxyView

CHOICES: Mapping[int, str] = {30: "30 days", 90: "90 days", 180: "180 days", 365: "1 year"}
DEFAULT_DAYS = 90

#
# The counters are read a moment after the request, and a log line carries the
# time its request began. Only a request the counters saw well after the log's
# newest is one the log does not hold: a visitor under *Not logged from*, or a
# time when the cluster sent no log.
#
SAME_REQUEST = timedelta(hours=1)


@dataclass(frozen=True, slots=True)
class LastRequest:
    counted_from: datetime
    at: datetime | None = None
    client: str | None = None


def last_request(pools: Iterable[Sequence[PoolRequest]]) -> LastRequest | None:
    """The newest request to any of a proxy's pools; None when none of them is counted."""

    counted: list[datetime] = []
    found: list[tuple[datetime, str | None]] = []
    for readings in pools:
        counted.extend(reading.counted_from for reading in readings)
        logged = _newest(readings, "log")
        seen = _newest(readings, "counter")
        if logged is not None and (seen is None or seen[0] <= logged[1] + SAME_REQUEST):
            found.append(logged[1:])
        elif seen is not None:
            found.append(seen[1:])
    if not counted:
        return None
    at, client = max(found, key=lambda request: request[0], default=(None, None))
    return LastRequest(min(counted), at, client)


def _newest(
    readings: Iterable[PoolRequest], source: str
) -> tuple[datetime, datetime, str | None] | None:
    """(the request came no earlier than, no later than, client) of one source's newest."""

    asked = [
        (reading.after_at or reading.last_at, reading.last_at, reading.client)
        for reading in readings
        if reading.source == source and reading.last_at is not None
    ]
    return max(asked, key=lambda request: request[1], default=None)


@dataclass(frozen=True, slots=True)
class Row:
    name: str
    href: str
    hosts: str
    known: LastRequest
    days: int
    """Whole days since the last request; since the first day counted where there is none."""


@dataclass(frozen=True, slots=True)
class Cluster:
    cluster: str
    accent: int | None
    tone: str
    rows: tuple[Row, ...]
    total: int
    counted_from: datetime | None
    """The first day any of its pools is counted from; None where nothing is counted yet."""
    reached: bool

    @property
    def detail(self) -> str:
        if not self.total:
            return "No proxies"
        return f"{len(self.rows)} of {self.total} {'proxy' if self.total == 1 else 'proxies'}"


@dataclass(frozen=True, slots=True)
class Notice:
    """Clusters whose history is shorter than the choice, and the day it is long enough."""

    clusters: tuple[str, ...]
    counted_from: datetime | None
    reached_on: datetime | None


@dataclass(frozen=True, slots=True)
class View:
    days: int
    clusters: tuple[Cluster, ...]
    notices: tuple[Notice, ...]

    @property
    def shown(self) -> tuple[Cluster, ...]:
        """The clusters with a card: those the choice reaches, and those with no proxy at all."""

        return tuple(cluster for cluster in self.clusters if cluster.reached or not cluster.total)


def chosen_days(asked: str) -> int:
    """The choice in the address, or the usual one for anything else."""

    return next((days for days in CHOICES if str(days) == asked), DEFAULT_DAYS)


def view(
    clusters: Sequence[tuple[str, int | None, str]],
    stored: Mapping[str, Sequence[ObjectView]],
    unmanaged: Mapping[str, Sequence[ProxyView]],
    asked: Mapping[str, Mapping[str, Sequence[PoolRequest]]],
    *,
    days: int,
    now: datetime,
) -> View:
    before = now - timedelta(days=days)
    built: list[Cluster] = []
    for cluster, accent, tone in clusters:
        pools = asked.get(cluster, {})
        proxies: list[ObjectView | ProxyView] = [
            *stored.get(cluster, ()),
            *unmanaged.get(cluster, ()),
        ]
        rows = []
        for proxy in proxies:
            names = proxy.runtime_backends if isinstance(proxy, ObjectView) else proxy.backends
            known = last_request(pools[name] for name in names or () if name in pools)
            since = None if known is None else known.at or known.counted_from
            if known is None or since is None or since > before:
                continue
            rows.append(
                Row(
                    name=proxy.name,
                    href=f"/proxies/{cluster}/{proxy.name}",
                    hosts=", ".join(proxy.hostnames or map(str, proxy.ports)) or "—",
                    known=known,
                    days=(now - since).days,
                )
            )
        counted_from = min(
            (reading.counted_from for readings in pools.values() for reading in readings),
            default=None,
        )
        built.append(
            Cluster(
                cluster=cluster,
                accent=accent,
                tone=tone,
                rows=tuple(sorted(rows, key=lambda row: row.name)),
                total=len(proxies),
                counted_from=counted_from,
                reached=counted_from is not None and counted_from <= before,
            )
        )
    return View(days=days, clusters=tuple(built), notices=_notices(built, days))


def _notices(clusters: Iterable[Cluster], days: int) -> tuple[Notice, ...]:
    """One line for every cluster that began to be counted at the same time."""

    short: dict[datetime | None, list[str]] = {}
    for cluster in clusters:
        if cluster.total and not cluster.reached:
            short.setdefault(cluster.counted_from, []).append(cluster.cluster)
    return tuple(
        Notice(
            clusters=tuple(names),
            counted_from=since,
            reached_on=None if since is None else since + timedelta(days=days),
        )
        for since, names in short.items()
    )
