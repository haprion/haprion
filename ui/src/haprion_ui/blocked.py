"""Addresses an object blocks, as the nodes report them (B271).

Read from the poller's newest status reading, as the *Servers* card is: each
node's `blocked` names, per object, how many addresses its table holds and the
first hundred of them with the milliseconds left. The object page lists them
with a box each and an *Unblock* button; the dashboard says how many there are
per cluster and which objects hold them.

How many is the largest count any node reports, or the number of different
addresses listed if that is more. With shared counters every node holds the
same block, so the largest count is the block; without them each node blocks
on its own, and the list is the union of what each one said.
"""

from __future__ import annotations

import ipaddress
import math
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from haprion.server_state import MAX_ADDRESSES

#
# Why an address is blocked, as the nodes report it (B424), and how the page
# says it. A block the old configuration placed has no reason: shown as none.
# The reason is the limit that last renewed the block, not necessarily the one
# that placed it: each request over a limit writes it again, so a limit a
# block placed through the API later goes over replaces `manual` (accepted, 26-11-01).
#
REASON_TEXT = {
    "requests": "Too many requests",
    "errors": "Too many errors",
    "connections": "Too many new connections",
    "manual": "Blocked through the API",
    "rule": "Deny rule",
    "paths": "Denied path",
}


@dataclass(frozen=True, slots=True)
class BlockedAddress:
    address: str
    nodes: tuple[str, ...]
    until: datetime | None
    """When the longest of the nodes' blocks ends, from the reading's time."""

    reason: str | None = None
    """Which limit placed the block, or None where the node did not say (an older block)."""

    ending: bool = False
    """The time ran out by the reading's account, and no reading has said since.

    Drawn faded as *Ending…* rather than dropped: the attack may have extended
    the block after the reading, and a row that went and came back would say
    something untrue twice (26-10-10). The next reading settles it.
    """

    @property
    def reason_text(self) -> str:
        """The reason as the page says it; empty where the node did not say."""

        return REASON_TEXT.get(self.reason or "", "")


@dataclass(frozen=True, slots=True)
class BlockedCard:
    addresses: tuple[BlockedAddress, ...]
    count: int
    observed_at: datetime | None

    @property
    def more(self) -> int:
        """How many the nodes hold beyond the ones they listed."""

        return max(self.count - len(self.addresses), 0)


def unblock_payload(name: str, entries: Iterable[object]) -> dict[str, Any]:
    """The job *Unblock* queues: the object and the ticked addresses, as the page and the API both send it.

    One past the bound, so the helper's own limit refuses a request over it
    rather than this quietly sending part of one.
    """

    chosen = list(dict.fromkeys(str(entry)[:64] for entry in entries))[: MAX_ADDRESSES + 1]
    return {"object": name, "addresses": chosen}


def _reading(rows: Iterable[Any], cluster: str) -> Mapping[str, Any]:
    row = next((row for row in rows if getattr(row, "cluster", None) == cluster), None)
    return row.result if row is not None and isinstance(row.result, Mapping) else {}


def _observed(rows: Iterable[Any], cluster: str) -> datetime | None:
    row = next((row for row in rows if getattr(row, "cluster", None) == cluster), None)
    observed = getattr(row, "observed_at", None) if row is not None else None
    return observed if isinstance(observed, datetime) else None


def _reported(entry: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """What the node says it blocks, or None where it did not say (down, or an older node)."""

    status = entry.get("status")
    found = status.get("blocked") if isinstance(status, Mapping) else None
    return found if isinstance(found, Mapping) else None


def _node_entries(rows: Iterable[Any], cluster: str) -> list[Mapping[str, Any]]:
    entries = _reading(rows, cluster).get("nodes")
    return [
        entry
        for entry in (entries if isinstance(entries, Sequence) else ())
        if isinstance(entry, Mapping)
    ]


def _nodes(rows: Iterable[Any], cluster: str) -> list[tuple[str, Mapping[str, Any]]]:
    return [
        (str(entry.get("name", "")), _reported(entry) or {})
        for entry in _node_entries(rows, cluster)
    ]


def is_read(
    rows: Iterable[Any], *, cluster: str, stale_after: timedelta, now: datetime | None = None
) -> bool:
    """Whether every node of the cluster has lately reported its blocked addresses.

    Only then does an empty card mean nothing is blocked. An older node, a node
    that did not answer, a failed poll and a reading older than the page calls
    stale (`Poller.stale_after`) all say nothing, which is not the same as
    saying there are none.
    """

    rows = list(rows)
    row = next((row for row in rows if getattr(row, "cluster", None) == cluster), None)
    observed = _observed(rows, cluster)
    if row is None or getattr(row, "poll_error", None) or observed is None:
        return False
    if (now or datetime.now(UTC)) - observed > stale_after:
        return False
    entries = _node_entries(rows, cluster)
    return bool(entries) and all(_reported(entry) is not None for entry in entries)


def object_card(
    rows: Iterable[Any], *, cluster: str, name: str, now: datetime | None = None
) -> BlockedCard | None:
    """The object's blocked addresses on every node, or None where none is blocked.

    An address whose time ran out by the reading's own account is marked
    `ending` and still counted, until the next reading says whether it is
    gone or was extended.
    """

    rows = list(rows)
    observed = _observed(rows, cluster)
    moment = now or datetime.now(UTC)
    counts: list[int] = []
    found: dict[str, tuple[list[str], int]] = {}
    reasons: dict[str, tuple[str, int]] = {}
    for node, blocked in _nodes(rows, cluster):
        mine = blocked.get(name)
        if not isinstance(mine, Mapping):
            continue
        count = mine.get("count")
        count = count if isinstance(count, int) and not isinstance(count, bool) else 0
        listed = mine.get("addresses")
        rows_listed = 0
        seen_here: set[str] = set()
        for item in listed if isinstance(listed, list) else ():
            if not isinstance(item, Mapping) or not isinstance(item.get("address"), str):
                continue
            rows_listed += 1
            seen_here.add(item["address"])
            left = item.get("expires_in_ms")
            left = left if isinstance(left, int) and not isinstance(left, bool) else 0
            nodes, longest = found.get(item["address"], ([], 0))
            found[item["address"]] = (
                nodes if node in nodes else [*nodes, node],
                max(longest, left),
            )
            #
            # The node with the most time left placed (or renewed) the block
            # last, so its reason is the one shown.
            #
            reason = item.get("reason")
            if reason in REASON_TEXT and left >= reasons.get(item["address"], ("", -1))[1]:
                reasons[item["address"]] = (reason, left)
        #
        # The node counts an address once for every table that holds it. When
        # its list is complete the repeats are known and are taken off; past
        # the listing limit the sum is only an upper bound (`show table`
        # counts per table) and stays as the node said it.
        #
        if rows_listed == count:
            count = len(seen_here)
        counts.append(count)
    addresses = tuple(
        BlockedAddress(
            address=address,
            nodes=tuple(nodes),
            until=until,
            reason=reasons.get(address, (None, 0))[0],
            ending=until is not None and until <= moment,
        )
        for address, (nodes, left) in sorted(found.items(), key=lambda pair: _sort_key(pair[0]))
        for until in (observed + timedelta(milliseconds=left) if observed is not None else None,)
    )
    count = max([*counts, len(found)], default=0)
    if not count:
        return None
    return BlockedCard(addresses=addresses, count=count, observed_at=observed)


def _object_names(rows: Iterable[Any], cluster: str) -> list[str]:
    names = {
        str(name)
        for _node, blocked in _nodes(rows, cluster)
        for name, mine in blocked.items()
        if isinstance(mine, Mapping)
    }
    return sorted(names)


def cluster_counts(
    rows: Iterable[Any], *, cluster: str, now: datetime | None = None
) -> dict[str, int]:
    """How many addresses each object of the cluster holds blocked, objects in name order."""

    rows = list(rows)
    counts: dict[str, int] = {}
    for name in _object_names(rows, cluster):
        card = object_card(rows, cluster=cluster, name=name, now=now)
        if card is not None:
            counts[name] = card.count
    return counts


def next_change(
    rows: Iterable[Any], clusters: Iterable[str], now: datetime | None = None
) -> float | None:
    """Seconds until the next listed block in these clusters runs out, or None.

    What a page showing blocks redraws itself at, so a block that ends says
    *Ending…* when it ends rather than a poll later. One already ending waits
    for the next reading, at the poll's own pace.
    """

    rows = list(rows)
    moment = now or datetime.now(UTC)
    ends = [
        row.until
        for cluster in clusters
        for name in _object_names(rows, cluster)
        if (card := object_card(rows, cluster=cluster, name=name, now=moment)) is not None
        for row in card.addresses
        if row.until is not None and not row.ending
    ]
    return min((end - moment).total_seconds() for end in ends) if ends else None


def live_seconds(interval: int, change: float | None) -> int:
    """The poll interval, or sooner when a block runs out before it: a second after it does."""

    if change is None:
        return interval
    return max(1, min(interval, math.ceil(change) + 1))


def time_left(until: datetime | None, now: datetime | None = None) -> str:
    """`27 min`, `1 h 5 min`, `< 1 min`; a dash where the reading had no time."""

    if until is None:
        return "—"
    seconds = (until - (now or datetime.now(UTC))).total_seconds()
    minutes = int(seconds // 60)
    if minutes < 1:
        return "< 1 min"
    hours, minutes = divmod(minutes, 60)
    if not hours:
        return f"{minutes} min"
    return f"{hours} h {minutes} min" if minutes else f"{hours} h"


def _sort_key(address: str) -> tuple[int, int, str]:
    """IPv4 before IPv6, each in address order: `192.0.2.7` before `192.0.2.10`."""

    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return (2, 0, address)
    return (parsed.version, int(parsed), address)
