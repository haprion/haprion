"""*Proxies > Last request*: when each proxy was last asked for something, and by whom.

Every proxy, the one longest without a request first, in a table that sorts on
every column. A statement of when, and nothing else: no warning, no number on
the tab and no proposal to remove anything. When a pool was last asked is kept
by the database (migration 0143); this decides what may be said from it.

Until 1.5.1 the page listed only those quiet for a chosen number of days, and
said nothing about a cluster counted for a shorter time. The order answers the
same question with no choice to make (26-12-25).
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timedelta

from haprion_ui import proxies, sorting
from haprion_ui.addresses import order_key
from haprion_ui.db import PoolRequest
from haprion_ui.objects import ObjectView
from haprion_ui.proxies import ProxyView

#
# The counters are read a moment after the request, and a log line carries the
# time its request began. Only a request the counters saw well after the log's
# newest is one the log does not hold: a visitor under *Not logged from*, or a
# time when the cluster sent no log.
#
SAME_REQUEST = timedelta(hours=1)

#
# In a cluster with addresses under *Not logged from*, a pool the counters saw
# and the log did not was asked by a monitor - while the log arrives. The log is
# taken at its word only when some visitor to some proxy of the cluster is in it
# within this time; otherwise the counters count, monitors and all, so that a
# log that stopped never makes a proxy in use look unused.
#
LOG_ARRIVES = timedelta(days=1)

LOGGED = frozenset({"http", "https"})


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


@dataclass(frozen=True, slots=True)
class Monitors:
    """Whose requests are not a visitor's, in a cluster whose log arrives."""

    networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    log_from: datetime
    """The first request the cluster's log is known to hold."""

    def names(self, client: str | None) -> bool:
        try:
            address = ipaddress.ip_address(client or "")
        except ValueError:
            return False
        return any(address in network for network in self.networks)

    def last_visit(self, pools: Iterable[Sequence[PoolRequest]]) -> LastRequest | None:
        """The newest logged request of a proxy's pools; with none, since when there was none."""

        readings = [reading for known in pools for reading in known]
        if not readings:
            return None
        counted_from = min(reading.counted_from for reading in readings)
        visited = _newest(self.visits(readings), "log")
        if visited is not None:
            return LastRequest(counted_from, *visited[1:])
        # A monitor's, kept from before it was named: what came earlier is not known.
        asked = _newest(readings, "log")
        return LastRequest(max(counted_from, self.log_from) if asked is None else asked[1])

    def visits(self, readings: Iterable[PoolRequest]) -> list[PoolRequest]:
        return [reading for reading in readings if not self.names(reading.client)]


def monitors(
    not_logged_from: Iterable[str],
    pools: Mapping[str, Sequence[PoolRequest]],
    now: datetime,
) -> Monitors | None:
    networks = tuple(ipaddress.ip_network(source, strict=False) for source in not_logged_from)
    logged = [reading for known in pools.values() for reading in known if reading.source == "log"]
    if not networks or not logged:
        return None
    found = Monitors(networks, min(reading.counted_from for reading in logged))
    #
    # A monitor's request kept from before it was named says nothing about
    # whether the visitors' arrive.
    #
    newest = _newest(found.visits(logged), "log")
    return found if newest is not None and newest[1] >= now - LOG_ARRIVES else None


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
    known: LastRequest | None
    """None until the poller has counted any of its pools."""
    days: int = 0
    """Whole days, by the calendar on the wall, since the last request."""

    @property
    def last(self) -> str:
        if self.known is None:
            return ""
        if self.known.at is None:
            return "None"
        if self.days < 1:
            return "Today"
        return f"{self.days} day{'' if self.days == 1 else 's'} ago"


def _quiet_since(row: Row, _context: object = None) -> datetime | None:
    """The last request; for one never asked the day it is counted from, since it was not asked after it."""

    return None if row.known is None else row.known.at or row.known.counted_from


def _quiet_for(row: Row, _context: object) -> float | None:
    """The same order seen as days: the longest without a request is the most."""

    since = _quiet_since(row)
    return None if since is None else -since.timestamp()


#
# The question is who has been quiet the longest, so that is the default order
# and the first click on both columns that tell the time (THEME.md has past
# times from the newest otherwise).
#
TABLE = sorting.Table(
    columns=(
        sorting.Column("last", _quiet_for, descending_first=True),
        sorting.Column("name", lambda row, _: sorting.text(row.name)),
        sorting.Column("hosts", lambda row, _: sorting.text(row.hosts)),
        sorting.Column("time", _quiet_since),
        sorting.Column(
            "from",
            lambda row, _: order_key(row.known.client) if row.known and row.known.client else None,
        ),
    ),
    cookie="haprion_ui_last_requests_sort",
    path="/proxies/last-request",
)


@dataclass(frozen=True, slots=True)
class Cluster:
    cluster: str
    accent: int | None
    tone: str
    rows: tuple[Row, ...]
    """The page's own rows; `total` counts them all."""
    total: int
    page: int = 1

    @property
    def detail(self) -> str:
        if not self.total:
            return "No proxies"
        return f"{self.total} {'proxy' if self.total == 1 else 'proxies'}"

    @property
    def pages(self) -> int:
        return max(1, -(-self.total // proxies.PAGE_SIZE))

    @property
    def first(self) -> int:
        return (self.page - 1) * proxies.PAGE_SIZE + 1


def view(
    clusters: Sequence[tuple[str, int | None, str]],
    stored: Mapping[str, Sequence[ObjectView]],
    unmanaged: Mapping[str, Sequence[ProxyView]],
    asked: Mapping[str, Mapping[str, Sequence[PoolRequest]]],
    *,
    now: datetime,
    not_logged_from: Mapping[str, Sequence[str]] | None = None,
    sort: str = TABLE.default,
    paging: Mapping[str, int] | None = None,
) -> tuple[Cluster, ...]:
    built: list[Cluster] = []
    for cluster, accent, tone in clusters:
        listed: list[ObjectView | ProxyView] = [
            *stored.get(cluster, ()),
            *unmanaged.get(cluster, ()),
        ]
        pools = asked.get(cluster, {})
        watching = monitors((not_logged_from or {}).get(cluster, ()), pools, now)
        # By name first: what ties keeps it.
        rows = TABLE.ordered(
            sorted(
                (_row(cluster, proxy, pools, watching, now) for proxy in listed),
                key=lambda row: row.name.casefold(),
            ),
            sort,
        )
        whole = Cluster(cluster, accent, tone, tuple(rows), len(rows))
        page = min(max((paging or {}).get(cluster, 1), 1), whole.pages)
        start = (page - 1) * proxies.PAGE_SIZE
        built.append(replace(whole, rows=whole.rows[start : start + proxies.PAGE_SIZE], page=page))
    return tuple(built)


def _row(
    cluster: str,
    proxy: ObjectView | ProxyView,
    pools: Mapping[str, Sequence[PoolRequest]],
    watching: Monitors | None,
    now: datetime,
) -> Row:
    names = proxy.runtime_backends if isinstance(proxy, ObjectView) else proxy.backends
    own = [pools[name] for name in names or () if name in pools]
    #
    # Only what Haprion generates for http and https is in the log: a tcp proxy
    # and one written by hand have the counters alone.
    #
    logged = isinstance(proxy, ObjectView) and proxy.protocol in LOGGED
    known = watching.last_visit(own) if watching and logged else last_request(own)
    return Row(
        name=proxy.name,
        href=f"/proxies/{cluster}/{proxy.name}",
        hosts=", ".join(proxy.hostnames or map(str, proxy.ports)),
        known=known,
        days=(
            0
            if known is None or known.at is None
            else (now.astimezone().date() - known.at.astimezone().date()).days
        ),
    )
