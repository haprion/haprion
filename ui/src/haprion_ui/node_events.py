"""What the nodes did on their own, between two status readings (26-10-12).

*Events → Nodes*: a server that went down or came back, the VIP moving to
the other node, a node that stopped answering or answers again. Nobody did
these, so the audit record has none of them, and the status reading only ever
says what is true now. This module compares a reading with the last state
kept, and names what changed.

Servers are read from the node that holds the VIP, as the metrics are (B94):
the other node's check leaves from an address it does not have and reports
down servers that are up. So a server is one state per cluster, seen by
whichever node holds the address, and the VIP moving changes nothing about
it. A server somebody holds (drain, maintenance) or nobody checks keeps its
last state until it is checked again.

A key seen for the first time is a starting point, not an event: a new
server, a new installation and the first reading after this table existed
say nothing happened.

An outage that began and ended between two readings leaves the state as it
was. HAProxy's own count of a server's transitions to DOWN tells it, and only
the transitions no other event tells of are written, as `server_dipped`.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from haprion import node_join

from haprion_ui import health, moments

type Event = Literal[
    "server_down", "server_up", "server_dipped", "vip_moved", "node_silent", "node_back"
]
EVENTS: tuple[Event, ...] = (
    "server_down",
    "server_up",
    "server_dipped",
    "vip_moved",
    "node_silent",
    "node_back",
)
SERVER_EVENTS = frozenset({"server_down", "server_up", "server_dipped"})

#
# The state kept per cluster, by kind and subject. A server's subject is its
# pool and name; the VIP has one; a node's is its name.
#
SERVER = "server"
VIP = "vip"
NODE = "node"
#
# How many times a server had gone down when it was last read (26-12-25), with
# the node and the worker that counted: only a count by the same two says
# anything about the time between.
#
DOWNS = "downs"
VIP_SUBJECT = ""

#
# A node's state before it has ever answered (B329, 26-10-18): a node just
# added was shown as unreachable for minutes, and its first answer was logged
# as answering again. It is joining until it answers, and that answer is no event.
#
JOINING = "joining"
#
# A node that was joining past the limit and never answered (D11-01): silent,
# but it did not stop, so its first answer is no more an event than a joining
# node's is (V09).
#
NEVER_ANSWERED = "never answered"

#
# How long a node may stay joining (D11-01, B455): the join's own timeout,
# which is how long the node can still be being added, and two poller rounds
# for the first reading after it. A node that has not answered by then is read
# as any other node that does not, with a row and an alarm.
#
JOIN_TIMEOUT_SECONDS = node_join.JOIN_TIMEOUT_SECONDS


def joining_limit(interval_seconds: int) -> int:
    return JOIN_TIMEOUT_SECONDS + 2 * interval_seconds


#
# HAProxy's `last_change_sec` is how long ago the server changed. Beyond a day
# it is not a moment between two readings, whatever it says; the reading's own
# time is the better answer then.
#
MAX_CHANGE_SECONDS = 86_400


@dataclass(frozen=True, slots=True)
class Change:
    event: Event
    node: str
    subject: str
    #
    # How long before the reading it happened, where the node said; None is
    # the reading's own moment.
    #
    seconds_ago: int | None = None
    detail: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Observed:
    """One reading's state, and what a server's change would say."""

    state: dict[tuple[str, str], str]
    #
    # Servers the VIP holder listed at all, held or unchecked included: a key
    # that is not among them has gone from the configuration.
    #
    listed: frozenset[str] | None
    holder: str | None
    changed_ago: dict[str, int | None]
    checks: dict[str, dict[str, str]]
    #
    # The nodes the reading listed, answering or not; None when it had no node
    # list. A node that is not among them has been taken out, and one added
    # again under its name starts as joining (review 2026-10-30, E7).
    #
    nodes: frozenset[str] | None = None


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _verdict(member: Mapping[str, Any]) -> str | None:
    """`up` or `down` by the status's first word; None for what is no verdict."""

    if health.member_health(member).held:
        return None
    word = _text(member.get("status")).strip().split(" ")[0].upper()
    if word == "UP":
        return "up"
    if word == "DOWN":
        return "down"
    return None


def _worker(status: Any) -> int | None:
    """The pid of the HAProxy worker that answered; None from a node that does not say."""

    runtime = status.get("runtime") if isinstance(status, Mapping) else None
    pid = runtime.get("pid") if isinstance(runtime, Mapping) else None
    return pid if isinstance(pid, int) and not isinstance(pid, bool) else None


def _went_down(before: str | None, now: str) -> int:
    """The transitions to DOWN between two kept counts, 0 where they do not compare."""

    if before is None:
        return 0
    *counted_by, earlier = before.split(" ")
    *counts_now, later = now.split(" ")
    return max(0, int(later) - int(earlier)) if counted_by == counts_now else 0


def _missed(
    previous: Mapping[tuple[str, str], str], observed: Observed, subject: str
) -> Change | None:
    """The times a server went down that the states before and now do not show."""

    downs = _went_down(previous.get((DOWNS, subject)), observed.state[(DOWNS, subject)])
    verdict = observed.state[(SERVER, subject)]
    if verdict == "down" and previous.get((SERVER, subject)) == "up":
        downs -= 1
    if downs < 1:
        return None
    address = observed.checks.get(subject, {}).get("address")
    return Change(
        "server_dipped",
        observed.holder or "",
        subject,
        detail={"times": str(downs), "now": verdict} | ({"address": address} if address else {}),
    )


def observe(result: Mapping[str, Any]) -> Observed:
    state: dict[tuple[str, str], str] = {}
    listed: set[str] | None = None
    changed_ago: dict[str, int | None] = {}
    checks: dict[str, dict[str, str]] = {}
    holders: list[str] = []
    entries = result.get("nodes")
    for entry in entries if isinstance(entries, list) else ():
        if not isinstance(entry, Mapping):
            continue
        name = _text(entry.get("name"))
        if not name:
            continue
        answered = entry.get("status_ok") is True
        state[(NODE, name)] = "answering" if answered else "silent"
        if not answered or health.vip_owner(entry.get("status")) is not True:
            continue
        holders.append(name)
        said, members = health.node_members(entry.get("status"))
        if not said:
            continue
        listed = set()
        worker = _worker(entry.get("status"))
        for member in members:
            backend, server = _text(member.get("backend")), _text(member.get("server"))
            if not backend or not server or not health.is_member(member):
                continue
            subject = f"{backend}/{server}"
            listed.add(subject)
            verdict = _verdict(member)
            if verdict is None:
                continue
            state[(SERVER, subject)] = verdict
            downs = health.member_health(member).counters.get("chkdown")
            if worker is not None and downs is not None:
                state[(DOWNS, subject)] = f"{name} {worker} {downs}"
            ago = member.get("last_change_sec")
            changed_ago[subject] = (
                ago
                if isinstance(ago, int)
                and not isinstance(ago, bool)
                and 0 <= ago <= MAX_CHANGE_SECONDS
                else None
            )
            checks[subject] = {
                key: _text(member.get(key))
                for key in ("check_status", "check_code")
                if _text(member.get(key))
            }
            #
            # A server's name is its place in the pool, and the place may be
            # another server's tomorrow; the address says which it was (26-12-27).
            #
            address = health.member_health(member).address
            if address:
                checks[subject]["address"] = address
    #
    # Two nodes both saying they hold it is keepalived split in two; neither
    # is the holder until one of them stops.
    #
    holder = holders[0] if len(holders) == 1 else None
    if holder is not None:
        state[(VIP, VIP_SUBJECT)] = holder
    else:
        listed = None
        state = {key: value for key, value in state.items() if key[0] not in (SERVER, DOWNS)}
    return Observed(
        state=state,
        listed=frozenset(listed) if listed is not None else None,
        holder=holder,
        changed_ago=changed_ago,
        checks=checks,
        nodes=frozenset(key[1] for key in state if key[0] == NODE)
        if isinstance(entries, list)
        else None,
    )


def compare(
    previous: Mapping[tuple[str, str], str],
    observed: Observed,
    *,
    kept_for: Mapping[tuple[str, str], float] | None = None,
    joining_seconds: float | None = None,
) -> tuple[list[Change], dict[tuple[str, str], str], list[tuple[str, str]]]:
    """What changed, the state to keep, and the keys to forget.

    A key absent from the reading keeps its state, except a server the VIP
    holder no longer lists and a node a reading with a node list no longer
    names: those have left the configuration. A node that has been joining
    for longer than `joining_seconds` (`kept_for` is how long each key's state
    has stood) is silent, without an event: it never answered, so it did not
    stop (D11-01), and its first answer is no event either (V09).
    """

    changes: list[Change] = []
    state = dict(observed.state)
    for key, value in sorted(observed.state.items()):
        if key[0] == DOWNS:
            missed = _missed(previous, observed, key[1])
            if missed is not None:
                changes.append(missed)
            continue
        before = previous.get(key)
        if key[0] == NODE and before in (None, JOINING, NEVER_ANSWERED):
            if value != "answering":
                expired = (
                    before == JOINING
                    and joining_seconds is not None
                    and (kept_for or {}).get(key, 0.0) > joining_seconds
                )
                state[key] = NEVER_ANSWERED if expired or before == NEVER_ANSWERED else JOINING
            continue
        if before is None or before == value:
            continue
        kind, subject = key
        if kind == NODE:
            changes.append(
                Change("node_back" if value == "answering" else "node_silent", subject, subject)
            )
        elif kind == VIP:
            changes.append(Change("vip_moved", value, subject, detail={"from": before}))
        else:
            changes.append(
                Change(
                    "server_up" if value == "up" else "server_down",
                    observed.holder or "",
                    subject,
                    seconds_ago=observed.changed_ago.get(subject),
                    detail=observed.checks.get(subject, {}),
                )
            )
    gone = [
        key
        for key in previous
        if (key[0] == SERVER and observed.listed is not None and key[1] not in observed.listed)
        or (key[0] == NODE and observed.nodes is not None and key[1] not in observed.nodes)
        #
        # A count says something only of two readings in a row: one missed, or
        # a server held or unchecked in between, and it starts again.
        #
        or (key[0] == DOWNS and key not in observed.state)
    ]
    return changes, state, gone


def joining(state: Mapping[tuple[str, str], str]) -> frozenset[str]:
    """The nodes that have not answered yet, from the state `compare` keeps."""

    return frozenset(
        subject for (kind, subject), value in state.items() if kind == NODE and value == JOINING
    )


def split(subject: str) -> tuple[str, str]:
    """A server's subject as its pool and its name."""

    backend, _, server = subject.partition("/")
    return backend, server


def named(subject: str, detail: Mapping[str, Any]) -> tuple[str, str]:
    """The pool and the server, with the address the server had where it was kept."""

    backend, server = split(subject)
    address = _text(detail.get("address"))
    return backend, f"{server} ({address})" if address else server


def described(event: str, subject: str, detail: Mapping[str, Any], node: str) -> str:
    """One event as a sentence, for the *Nodes* view."""

    if event in ("server_down", "server_up"):
        backend, server = named(subject, detail)
        status = _text(detail.get("check_status"))
        why = health.check_phrase(status, _text(detail.get("check_code"))) if status else ""
        verb = "went down" if event == "server_down" else "came back up"
        return f"Server {server} in {backend} {verb}" + (f" · {why}" if why else "")
    if event == "server_dipped":
        backend, server = named(subject, detail)
        count = _text(detail.get("times"))
        times = {"1": "once", "2": "twice"}.get(count, f"{count} times")
        now = "Down now" if detail.get("now") == "down" else "Up now"
        return f"Server {server} in {backend} went down {times} between two readings · {now}"
    if event == "vip_moved":
        source = _text(detail.get("from"))
        return f"The VIP moved to {node}" + (f" from {source}" if source else "")
    if event == "node_silent":
        return f"{node} stopped reporting its status"
    if event == "node_back":
        return f"{node} reports its status again"
    return event


@dataclass(frozen=True, slots=True)
class Row:
    id: int
    at: Any
    shown_at: str
    node: str
    what: str
    cluster: str
    #
    # The object a server's pool belongs to now, for the link; empty for the
    # VIP, a node, or a pool no object owns any longer.
    #
    obj: str


def rows(events: Iterable[Any], owners: Mapping[str, Mapping[str, str]]) -> tuple[Row, ...]:
    built: list[Row] = []
    for event in events:
        detail = event.detail if isinstance(event.detail, Mapping) else {}
        server = event.event in SERVER_EVENTS
        built.append(
            Row(
                id=event.id,
                at=event.at,
                shown_at=moments.moment(event.at),
                node=event.node,
                what=described(event.event, event.subject, detail, event.node),
                cluster=event.cluster,
                obj=(
                    owners.get(event.cluster, {}).get(split(event.subject)[0], "") if server else ""
                ),
            )
        )
    return tuple(built)
