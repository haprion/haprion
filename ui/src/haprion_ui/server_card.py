"""The object page's *Servers* card: each server's state on each node (Fas 20, B263).

One row per server the object is written with, one column per node, and the
sessions and weight beside them. The boxes and the buttons above them queue a
`server_state` job; this module only reads.

Where a node's answer comes from
--------------------------------
The poller's newest status reading, as every other card on the page. A node
names a server by its position (`s1`, `s2`, ...), which is the generator's name
for it, so a row is found by its place in the pool. That is only the same
server while the nodes run the version the page shows: an edit that reorders a
pool and is not yet deployed would put one server's state on another's row.
So the cells are drawn only while the object is served as written, and say
so otherwise. The buttons stay - the job names servers by address and the node
by GUID, and a node that does not have one yet says so.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any

from haprion.cluster_status import ServerHealth, node_statuses
from haprion.dnsdist_config import is_address
from haprion.generate import backend_name
from haprion.guid import server_guid
from haprion.proxy_model import Proxy, server_name
from haprion.server_state import resolve
from haprion.servers_left import read_nodes, sentences

from haprion_ui.health import answers_for, member_health, vip_owner

#
# HAProxy's own weight for a server line that names none.
#
DEFAULT_WEIGHT = 1


@dataclass(frozen=True, slots=True)
class Cell:
    """One node's word for one server, and the colour of its dot."""

    label: str
    tone: str
    title: str = ""
    #
    # What the check found as a code (`up`, `down`, `no_check`, `standby`,
    # `unknown`), for the API: the label is the page's word and may be
    # reworded. Not part of the cell's identity.
    #
    check: str = field(default="", compare=False)
    #
    # For a server written as a name (B635): the address this node sends to,
    # and whether the node could not look the name up. Two nodes on different
    # addresses is not a fault: a name may have several.
    #
    address: str = ""
    unresolved: bool = False

    @property
    def beside(self) -> str:
        """What stands muted after the state; a failed lookup only where the state is a drain."""

        if self.unresolved:
            return "" if self.label == DNS_FAILED else "DNS failed"
        return self.address


@dataclass(frozen=True, slots=True)
class ServerRow:
    #
    # What the job is asked for: always with the pool, so a server written in
    # two pools of one object is never ambiguous.
    #
    target: str
    shown: str
    backup: bool
    weight: int
    cells: tuple[Cell, ...]
    sessions: int | None


@dataclass(frozen=True, slots=True)
class ServerCard:
    pools: tuple[str, ...]
    nodes: tuple[str, ...]
    rows: tuple[ServerRow, ...]
    observed_at: datetime | None
    #
    # Whether the nodes serve the object as written; the cells are blank
    # otherwise (see the module's note).
    #
    current: bool
    #
    # Whether any server is written as a name, so a cell may hold an address too.
    #
    named: bool = False


DNS_FAILED = "DNS FAILED"
UNRESOLVED_TITLE = "This node has no address for the server's name, so it sends the server nothing"
NOT_CURRENT = Cell("—", "unknown", "The nodes do not run this version of the proxy yet", "unknown")
NOT_SAID = Cell("—", "unknown", "The node did not report this server", "unknown")
#
# An object that leaves from a source address is checked only where that
# address is: on the node holding the VIP. The other node's check binds an
# address it does not have and fails - HAProxy telling the truth about the
# binding and a lie about the server (`health.answers_for`). Its drain or maintenance is still its own, and still shown.
# Standby is the dashboard's word for that node; keepalived's BACKUP would read as the server's `backup` option
# (review 2026-10-22, 7-8).
#
STANDBY = Cell(
    "STANDBY", "unknown", "The proxy leaves from an address only the VIP holder carries", "standby"
)


def lost(state: str) -> Cell:
    """A drain or maintenance the node keeps for the server but HAProxy does not hold.

    A reload or a start that could not put it back (review 26-10-09, F1): the
    server takes traffic on this node although somebody took it out.
    """

    return Cell(
        f"{state.upper()} LOST",
        "critical",
        f"Kept as {state} on this node, but HAProxy does not hold it. Set it again.",
        "unknown",
    )


def _check_code(check: str) -> str:
    upper = check.upper()
    if upper.startswith("UP"):
        return "up"
    if upper.startswith("DOWN"):
        return "down"
    if upper == "NO CHECK":
        return "no_check"
    return "unknown"


def cell(member: ServerHealth | None, *, standby: bool = False, named: bool = False) -> Cell:
    """A server as one node reports it: drain or maintenance first, then the name, then the check.

    `named` is a server written as a name, whose address is worth showing.
    """

    if member is None:
        return NOT_SAID
    if member.unresolved and not member.held:
        #
        # On the standby node as well: the lookup is the node's own and fails
        # there just as truly, whoever holds the VIP.
        #
        return Cell(DNS_FAILED, "critical", UNRESOLVED_TITLE, "unknown", unresolved=True)
    found = _state(member, standby=standby)
    if member.unresolved:
        found = replace(found, title=UNRESOLVED_TITLE)
    return _with_address(found, member, named=named)


def _with_address(found: Cell, member: ServerHealth | None, *, named: bool) -> Cell:
    """`found` with what the node said of the server's name, whatever its state is."""

    if member is None:
        return found
    if member.unresolved:
        return replace(found, unresolved=True)
    return replace(found, address=member.address or "") if named else found


def _state(member: ServerHealth, *, standby: bool) -> Cell:
    check = (member.status or "").strip()
    if member.held:
        held = member.admin or check.lower()
        title = f"Check: {check}" if check else ""
        if held == "maint":
            return Cell("MAINT", "unknown", title, _check_code(check))
        return Cell("DRAIN", "warning", title, _check_code(check))
    if standby:
        return STANDBY
    upper = check.upper()
    code = _check_code(check)
    if upper.startswith("UP"):
        return Cell("UP", "healthy", check if check != "UP" else "", code)
    if upper.startswith("DOWN"):
        return Cell("DOWN", "critical", check if check != "DOWN" else "", code)
    if check.lower() == "no check":
        return Cell("UP", "healthy", "No health check", code)
    return Cell(upper or "—", "unknown", "", code)


def _members(entry: Mapping[str, Any]) -> list[ServerHealth]:
    status = entry.get("status")
    found = status.get("servers") if isinstance(status, Mapping) else None
    return [
        member_health(row)
        for row in (found if isinstance(found, list) else ())
        if isinstance(row, Mapping)
    ]


def build(
    proxy: Proxy, rows: Iterable[Any], *, cluster: str, current: bool, sourced: bool = False
) -> ServerCard | None:
    """The card for one object, or None where it has no HAProxy servers.

    A dns or syslog object's servers are run by dnsdist and keepalived, which
    have no drain or maintenance (the helper refuses them), and an object with
    only redirects has no servers at all. `sourced` is an object leaving
    from a fixed address (`ObjectView.sourced`).
    """

    if proxy.listen.protocol in ("dns", "syslog"):
        return None
    pools = tuple(name for name, backend in sorted(proxy.backends.items()) if backend.servers)
    if not pools:
        return None

    reading = next((row for row in rows if getattr(row, "cluster", None) == cluster), None)
    result = reading.result if reading is not None and isinstance(reading.result, Mapping) else {}
    entries = result.get("nodes")
    nodes: list[tuple[str, dict[tuple[str, str], ServerHealth]]] = []
    standby: list[bool] = []
    unapplied: list[Mapping[str, Any]] = []
    for entry in entries if isinstance(entries, Sequence) else ():
        if not isinstance(entry, Mapping):
            continue
        nodes.append(
            (
                str(entry.get("name", "")),
                {(member.backend, member.server): member for member in _members(entry)},
            )
        )
        status = entry.get("status")
        kept = status.get("server_state_unapplied") if isinstance(status, Mapping) else None
        unapplied.append(kept if isinstance(kept, Mapping) else {})
        standby.append(not answers_for(sourced, vip_owner(status)))

    listed: list[ServerRow] = []
    for pool in pools:
        names = (backend_name(proxy, pool),)
        for index, server in enumerate(proxy.backends[pool].servers):
            position = server_name(index)
            found = [
                next(
                    (members[(name, position)] for name in names if (name, position) in members),
                    None,
                )
                for _node, members in nodes
            ]
            sessions = [
                member.counters["scur"]
                for member in found
                if member is not None and "scur" in member.counters
            ]
            address = f"{server.host}:{server.port}"
            guid = server_guid(proxy.name, pool, server)
            named = not is_address(server.host)
            listed.append(
                ServerRow(
                    target=f"{pool}/{address}",
                    shown=address if len(pools) == 1 else f"{pool}/{address}",
                    backup=server.backup,
                    weight=server.weight if server.weight is not None else DEFAULT_WEIGHT,
                    cells=tuple(
                        _with_address(
                            lost(str(kept[guid])), member if current else None, named=named
                        )
                        if kept.get(guid) in ("drain", "maint")
                        else cell(member, standby=aside, named=named)
                        if current
                        else NOT_CURRENT
                        for member, aside, kept in zip(found, standby, unapplied, strict=True)
                    ),
                    sessions=sum(sessions) if current and sessions else None,
                )
            )

    return ServerCard(
        pools=pools,
        nodes=tuple(name for name, _members in nodes),
        # Alphabetical, as every list here is; the position is not the reader's.
        rows=tuple(sorted(listed, key=lambda row: row.shown)),
        observed_at=getattr(reading, "observed_at", None),
        current=current,
        named=any(
            not is_address(server.host) for pool in pools for server in proxy.backends[pool].servers
        ),
    )


def left(
    proxy: Proxy,
    rows: Iterable[Any],
    servers: Sequence[str],
    *,
    cluster: str,
    current: bool,
    sourced: bool,
    stale_after: timedelta,
    now: datetime | None = None,
) -> tuple[str, ...]:
    """What the pools have left without `servers`, in the engine's words (B635, 29).

    From the reading the card is drawn from. One that is old, or was not made,
    says nothing of the servers now, and the line says that it is not known.
    """

    targets = resolve(proxy, servers)
    reading = next((row for row in rows if getattr(row, "cluster", None) == cluster), None)
    observed_at = getattr(reading, "observed_at", None)
    fresh = observed_at is not None and (now or datetime.now(UTC)) - observed_at <= stale_after
    nodes = read_nodes(
        node_statuses(getattr(reading, "result", None)), current=current and fresh, sourced=sourced
    )
    return sentences(proxy, nodes, targets)
