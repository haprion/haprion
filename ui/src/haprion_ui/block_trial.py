"""Who a dynamic block's limits would have stopped, counted in the traffic log.

*Dynamic blocking* has no *log only*: it stops visitors from its first second.
The log already holds every request with its visitor, so the limits on screen
can be counted against it before they are published.

It counts what the block counts (`generate._dynamic_block_lines`), and nothing
else:

* the requests that reached one of the object's pools. One refused in the
  frontend, by an access rule or *Denied*, never reaches the counter;
* as errors, the 4xx answers a server gave. HAProxy's own refusals have no
  response time, because no server answered. An answer is counted after the
  request it is for was let in, so it is the next request that meets it;
* nobody the object never blocks;
* per visitor, as the log names them: behind a trusted proxy, the forwarded
  address.

An estimate all the same. HAProxy keeps a sliding average where this counts
exactly, each node counts for itself where the cluster shares no counters, and
a visitor the block had stopped would have behaved differently after it.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import psycopg
from haprion.proxy_model import Proxy, duration_ms
from psycopg import sql
from psycopg.rows import class_row

from haprion_ui import labels

#
# The page lists this many, the furthest over first, and says how many more.
#
LISTED = 50
#
# Longer than a page's own queries may take (5 s): a week's log is counted
# whole, by one admin who asked for it. Two million requests took 2.6 s
# (26-12-24).
#
TIMEOUT = "20s"

#
# A client is over a limit in some window only if two neighbouring periods of
# the window's length hold more than the limit between them. So the whole log
# is counted by period first, and only the clients that pass are counted
# request by request.
#
COUNTED = """
with asked as not materialized (
    select client, occurred_at,
           floor(extract(epoch from occurred_at) * 1000 / %(window)s)::bigint as period,
           status between 400 and 499 and response_time >= 0 as failed
      from traffic_log_read
     where cluster = %(cluster)s and backend = any(%(backends)s)
       and not coalesce(traffic_log_client_inet(client) <<= any(%(spared)s::inet[]), false)
), periods as materialized (
    select client, period, count(*) as requests, count(*) filter (where failed) as errors
      from asked group by client, period
), busy as (
    select distinct client from (
        select client,
               requests + case when lead(period) over following = period + 1
                               then lead(requests) over following else 0 end as requests,
               errors + case when lead(period) over following = period + 1
                             then lead(errors) over following else 0 end as errors
          from periods window following as (partition by client order by period)
    ) as pairs
     where requests > %(max_requests)s or errors > %(max_errors)s
), sliding as (
    select client, occurred_at,
           count(*) over past as requests,
           count(*) filter (where failed) over past - failed::int as errors
      from asked where client in (select client from busy)
    window past as (partition by client order by occurred_at
                    range between %(window)s * interval '1 millisecond' preceding and current row)
), highest as (
    select client, max(requests) as requests, max(errors) as errors,
           min(occurred_at) filter (
               where requests > %(max_requests)s or errors > %(max_errors)s
           ) as at
      from sliding group by client
)
select client as address, requests, errors, at, count(*) over () as found
  from highest where at is not null
 order by greatest(requests / %(max_requests)s::float8, errors / %(max_errors)s::float8) desc,
          client
 limit %(listed)s
"""

#
# What the answer stands on: how many requests, and how far back the log goes.
#
REACH = """
select (select count(*) from traffic_log_read
         where cluster = %(cluster)s and backend = any(%(backends)s)) as requests,
       (select min(occurred_at) from traffic_log_read where cluster = %(cluster)s) as since
"""

#
# A limit that is not set, as a number no count passes.
#
UNSET = 2**31 - 1


@dataclass(frozen=True, slots=True)
class Stopped:
    """One address the block would have held."""

    address: str
    requests: int
    """The most requests it made in one window, and the most errors it had when it asked again."""
    errors: int
    at: datetime
    """When it first went over."""
    found: int


@dataclass(frozen=True, slots=True)
class Trial:
    addresses: tuple[Stopped, ...] = ()
    found: int = 0
    requests: int = 0
    since: datetime | None = None
    window: str = ""
    by_requests: bool = False
    by_errors: bool = False
    unlogged: bool = False
    """Whether some sources are kept out of the log, and so out of the count."""
    problem: str = ""

    @property
    def more(self) -> int:
        return self.found - len(self.addresses)

    @property
    def counted(self) -> str:
        return labels.counted(self.requests, "request")

    @property
    def verdict(self) -> str:
        if not self.found:
            return "No address would have been blocked"
        return f"{labels.counted(self.found, 'address', 'addresses')} would have been blocked"


def spared_by(proxy: Proxy, networks: Mapping[str, Sequence[str]]) -> list[str]:
    """The addresses the object never blocks, its groups written out."""

    return [member for named in proxy.never_blocked for member in networks.get(named, (named,))]


def run(
    connection: psycopg.Connection[Any],
    cluster: str,
    proxy: Proxy,
    backends: Sequence[str],
    networks: Mapping[str, Sequence[str]],
    *,
    unlogged: bool = False,
) -> Trial:
    """The object's limits counted against every request the log holds for `backends`.

    `backends` are the pools as published: their names are what the log has,
    whatever the form calls them now.
    """

    block = proxy.dynamic_block
    if block is None or (block.max_requests is None and block.max_errors is None):
        return Trial(problem="Set Requests or Errors first.")
    if not backends:
        return Trial(problem="The traffic log has nothing about a proxy that is not published.")
    asked: dict[str, Any] = {
        "cluster": cluster,
        "backends": list(backends),
        "spared": spared_by(proxy, networks),
        "window": duration_ms(block.window),
        "max_requests": UNSET if block.max_requests is None else block.max_requests,
        "max_errors": UNSET if block.max_errors is None else block.max_errors,
        "listed": LISTED,
    }
    try:
        with connection.transaction(), connection.cursor() as cursor:
            cursor.execute(sql.SQL("set local statement_timeout = {}").format(sql.Literal(TIMEOUT)))
            cursor.execute(REACH, asked)
            requests, since = cursor.fetchone() or (0, None)
            with connection.cursor(row_factory=class_row(Stopped)) as rows:
                rows.execute(COUNTED, asked)
                addresses = tuple(rows.fetchall())
    except psycopg.errors.QueryCanceled:
        return Trial(problem="The traffic log is too large to count in 20 seconds.")
    if not requests:
        return Trial(problem="The traffic log holds no request to this proxy.")
    return Trial(
        addresses=addresses,
        found=addresses[0].found if addresses else 0,
        requests=requests,
        since=since,
        window=block.window,
        by_requests=block.max_requests is not None,
        by_errors=block.max_errors is not None,
        unlogged=unlogged,
    )
