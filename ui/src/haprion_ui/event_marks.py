"""What the nodes did on their own, marked in the traffic graph (26-12-27).

A dip in the line and the reason for it stood on two pages: the graph, and
*Events → Nodes*. The same events are drawn here where they happened - a dashed
line where the VIP moved, a red band for the time a server was down - and each
leads to its rows in *Events*.

**A card marks its own.** A backend's card has the outages of the servers in
that backend, under the names it had before as well. The VIP is the cluster's,
so its moves are on every card; a frontend's card has only those.

**An outage is a pair of events**, and the window may hold one of them. One
that ended with no beginning here had begun before the window. One with no end
lasts until now only where the newest reading still says the server is down;
otherwise the server was taken out, or is held by somebody, and only the moment
it went down is known.

**A place in the pool is not a server.** `s2` may be another machine tomorrow, so
events with another address are another server's: its return does not end the
first one's outage.

**A server that goes up and down is one mark with a count.** Fourteen bands
beside each other hide the line and say less than "went down 14 times".
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from itertools import groupby
from typing import Any, Literal
from urllib.parse import urlencode

from haprion.digits import is_digits

from haprion_ui import metrics, moments, node_events
from haprion_ui.db import TRAFFIC_EVENTS_BOUND, EarlierName, NodeEvent
from haprion_ui.deploy_bands import across, span

#
# Outages of one server with at most this many buckets between them are one mark.
#
MERGED_BUCKETS = 3
#
# How many servers a mark names before it counts the rest.
#
NAMED = 3

type Events = Mapping[str, Mapping[str, Sequence[NodeEvent]]]


@dataclass(frozen=True, slots=True)
class EventMark:
    kind: Literal["down", "vip"]
    #
    # In the drawing's own units, as `deploy_bands.DeployBand`: a band's left
    # edge and width, or the line's place and no width.
    #
    x: float
    width: float
    #
    # The buckets it covers, as percentages, which the box is shown for.
    #
    left: float
    right: float
    began: datetime
    heading: str
    detail: str
    events_link: str


@dataclass(frozen=True, slots=True)
class _Outage:
    subject: str
    #
    # None where it began before what was read, and where it is not known to
    # have ended: `lasting` then says whether it still is.
    #
    began: datetime | None
    ended: datetime | None
    lasting: bool = False
    times: int = 1
    name: str = ""


def by_cluster(found: Iterable[NodeEvent]) -> Events:
    """The events by cluster and by pool, the VIP's under the empty name, in their order."""

    listed: dict[str, dict[str, list[NodeEvent]]] = {}
    for event in found:
        pool = node_events.split(event.subject)[0] if event.event != "vip_moved" else ""
        listed.setdefault(event.cluster, {}).setdefault(pool, []).append(event)
    return listed


def down_now(rows: Iterable[Any]) -> dict[tuple[str, str], str]:
    """The servers each cluster's newest reading says are down, by cluster and subject, with their address."""

    found: dict[tuple[str, str], str] = {}
    for row in rows:
        if not isinstance(row.result, Mapping):
            continue
        observed = node_events.observe(row.result)
        for (kind, subject), value in observed.state.items():
            if kind == node_events.SERVER and value == "down":
                found[(row.cluster, subject)] = observed.checks.get(subject, {}).get("address", "")
    return found


@dataclass(frozen=True, slots=True)
class Drawing:
    """One page's events and the window they are drawn in."""

    events: Events
    down: Mapping[tuple[str, str], str]
    start: datetime
    end: datetime
    bucket: timedelta
    #
    # How far back the events were read: the window, or less where it holds
    # more than one page reads.
    #
    known_from: datetime

    @classmethod
    def of(
        cls,
        found: Sequence[NodeEvent],
        rows: Iterable[Any],
        *,
        start: datetime,
        end: datetime,
        bucket: timedelta,
    ) -> Drawing:
        full = len(found) >= TRAFFIC_EVENTS_BOUND
        return cls(
            by_cluster(found), down_now(rows), start, end, bucket, found[0].at if full else start
        )

    def marks(
        self, cluster: str, backend: str = "", earlier: Iterable[EarlierName] = ()
    ) -> tuple[EventMark, ...]:
        """One card's marks, the outages first so that a VIP's line is drawn over them.

        `earlier` are the backend's names before this one, each its own until
        somebody gave it to another backend, as the readings are read.
        """

        events = self.events.get(cluster, {})
        servers = [
            event
            for name in (EarlierName(backend), *(one for one in earlier if one.name != backend))
            if name.name
            for event in events.get(name.name, ())
            if name.until is None or event.at < name.until
        ]
        return (*self._down(cluster, servers), *self._moved(cluster, events.get("", ())))

    def _place(self, began: datetime, ended: datetime) -> tuple[float, float] | None:
        return across(began, ended, start=self.start, end=self.end, bucket=self.bucket)

    def _when(self, began: datetime, ended: datetime | None) -> str:
        long_window = self.end - self.start > timedelta(days=1)
        if ended == began:
            return moments.moment(began) if long_window else moments.time_of_day(began)
        return span(began, ended, long_window=long_window)

    def _link(self, cluster: str, began: datetime, ended: datetime | None) -> str:
        """*Events → Nodes* from the mark's first minute to its last."""

        asked = {
            "view": "nodes",
            "cluster": cluster,
            "from": moments.picked(metrics.shown(began)),
        }
        if ended is not None:
            asked["to"] = moments.picked(metrics.shown(ended))
        return f"/jobs?{urlencode(asked)}"

    def _down(self, cluster: str, events: Iterable[NodeEvent]) -> list[EventMark]:
        outages: list[_Outage] = []
        subjects: dict[str, list[NodeEvent]] = {}
        for event in events:
            subjects.setdefault(event.subject, []).append(event)
        for subject, listed in subjects.items():
            now = self.down.get((cluster, subject))
            for index, (address, own) in enumerate(_servers(listed)):
                lasting = now is not None and own[-1] is listed[-1] and _same(address, now)
                outages += self._merged(_outages(subject, own, lasting=lasting, first=index == 0))
        placed: dict[tuple[float, float, bool], list[_Outage]] = {}
        for outage in outages:
            place = self._place(self._from(outage), self._to(outage))
            if place is not None:
                placed.setdefault((*place, outage.lasting), []).append(outage)
        return sorted(
            (
                self._band(cluster, left, right, sharing)
                for (left, right, _lasting), sharing in placed.items()
            ),
            key=lambda mark: (mark.began, mark.heading),
        )

    def _from(self, outage: _Outage) -> datetime:
        return outage.began or self.known_from

    def _to(self, outage: _Outage) -> datetime:
        if outage.ended is not None:
            return outage.ended
        return self.end if outage.lasting else self._from(outage)

    def _merged(self, found: Iterable[_Outage]) -> list[_Outage]:
        """One server's outages, those close together as one with their count."""

        merged: list[_Outage] = []
        for outage in found:
            last = merged[-1] if merged else None
            if last is None or self._from(outage) - self._to(last) > self.bucket * MERGED_BUCKETS:
                merged.append(outage)
                continue
            merged[-1] = replace(
                last,
                ended=outage.ended if outage.ended or outage.lasting else outage.began,
                lasting=outage.lasting,
                times=last.times + outage.times,
                name=outage.name,
            )
        return merged

    def _band(
        self, cluster: str, left: float, right: float, sharing: Sequence[_Outage]
    ) -> EventMark:
        """The servers that were down over the same buckets, as one band."""

        began = min(self._from(outage) for outage in sharing)
        lasting = sharing[0].lasting
        ended = None if lasting else max(self._to(outage) for outage in sharing)
        names = [outage.name for outage in sharing]
        times = sum(outage.times for outage in sharing)
        since_before = all(outage.began is None for outage in sharing)
        if since_before and ended is not None:
            when = f"until {self._when(ended, ended)}"
        elif since_before:
            when = "still down"
        else:
            when = self._when(began, ended)
        if len(sharing) > 1:
            more = len(names) - NAMED
            named = ", ".join(names[:NAMED]) + (f" and {more} more" if more > 0 else "")
            heading = f"{len(names)} servers " + (
                f"went down {times} times" if times > len(names) else "down"
            )
            when = f"{named} · {when}"
        elif times > 1:
            heading = f"{names[0]} went down {times} times"
        elif ended == began:
            heading = f"{names[0]} went down"
        else:
            heading = f"{names[0]} down"
        return EventMark(
            kind="down",
            x=left * metrics.SPARK_WIDTH,
            width=(right - left) * metrics.SPARK_WIDTH,
            left=round(left * 100, 2),
            right=round(right * 100, 2),
            began=began,
            heading=heading,
            detail=when,
            events_link=self._link(cluster, began, ended),
        )

    def _moved(self, cluster: str, events: Iterable[NodeEvent]) -> list[EventMark]:
        """The VIP's moves, those within one bucket as one line."""

        marks: list[EventMark] = []
        for _bucket, found in groupby(
            events, key=lambda event: metrics.bucket_of(event.at, self.bucket)
        ):
            moves = list(found)
            first, last = moves[0], moves[-1]
            place = self._place(last.at, last.at)
            if place is None:
                continue
            source = first.detail.get("from")
            at = (last.at - self.start) / (self.end - self.start)
            marks.append(
                EventMark(
                    kind="vip",
                    x=at * metrics.SPARK_WIDTH,
                    width=0.0,
                    left=round(place[0] * 100, 2),
                    right=round(place[1] * 100, 2),
                    began=first.at,
                    heading=f"VIP moved to {last.node}"
                    if len(moves) == 1
                    else f"VIP moved {len(moves)} times",
                    detail=(f"from {source} · " if source and len(moves) == 1 else "")
                    + (f"last to {last.node} · " if len(moves) > 1 else "")
                    + self._when(first.at, last.at),
                    events_link=self._link(cluster, first.at, last.at),
                )
            )
        return marks


def _same(one: str, other: str) -> bool:
    """Whether two addresses may be one server's: one that was not kept may be anybody's."""

    return not one or not other or one == other


def _servers(events: Iterable[NodeEvent]) -> list[tuple[str, list[NodeEvent]]]:
    """One place's events, oldest first, by the server that held it, with its address."""

    held: list[tuple[str, list[NodeEvent]]] = []
    for event in events:
        address = str(event.detail.get("address") or "")
        if held and _same(held[-1][0], address):
            held[-1][1].append(event)
            held[-1] = (held[-1][0] or address, held[-1][1])
        else:
            held.append((address, [event]))
    return held


def _outages(
    subject: str, events: Iterable[NodeEvent], *, lasting: bool, first: bool
) -> list[_Outage]:
    """One server's events, oldest first, as the times it was down.

    Coming back with nothing before it is an outage from before the window for
    the first server in the place; for one that took the place over it is its
    arrival, and no outage. A dip that left it down, and is not the reading
    that also saw it go down, says that it was down before the dip.
    """

    found: list[_Outage] = []
    down: _Outage | None = None
    listed = list(events)
    for index, event in enumerate(listed):
        name = node_events.named(subject, event.detail)[1]
        if event.event == "server_down":
            if down is None:
                down = _Outage(subject, event.at, None, name=name)
        elif event.event == "server_up":
            if down is not None or (first and not found):
                before = down or _Outage(subject, None, None, name=name)
                found.append(replace(before, ended=event.at))
            down = None
        else:
            count = str(event.detail.get("times", ""))
            times = int(count) if is_digits(count) else 1
            if down is not None:
                down = replace(down, times=down.times + times)
            elif (
                event.detail.get("now") == "down"
                and _next_turn(listed[index + 1 :]) != "server_down"
            ):
                earlier = first and not found
                began = None if earlier else event.at
                down = _Outage(subject, began, None, times=times + earlier, name=name)
                dipped = event.at
            else:
                found.append(_Outage(subject, event.at, event.at, times=times, name=name))
    if down is not None and down.began is None and not lasting:
        # Neither when it went down nor when it came back is known: only its dips are.
        down = replace(down, began=dipped, ended=listed[-1].at, times=down.times - 1)
    if down is not None:
        found.append(replace(down, lasting=lasting))
    return found


def _next_turn(events: Iterable[NodeEvent]) -> str:
    """The next time the server is seen to go down or come back, if there is one."""

    return next((event.event for event in events if event.event != "server_dipped"), "")
