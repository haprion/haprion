"""What an object's pools have left once some servers are taken out (B635, 29).

*Drain* and *Maintenance* do what they are told, and the last server that takes
new visitors goes out like any other. Whether it is the last one is not to be
seen at a glance: the nodes check for themselves and may differ, and a server
already down or drained does not count. So it is worked out here, from the
nodes' newest status, for the interface's *Servers* card and for
`haprion-server-state --check` alike. It is said and never refused: taking
everything out may be exactly what is wanted.

A server without a health check counts as taking traffic, since HAProxy sends
it some and the card calls it UP. What a node did not say is never counted as
healthy.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum

from haprion.cluster_status import NodeStatus, ServerHealth
from haprion.generate import backend_name
from haprion.guid import server_guid
from haprion.proxy_model import Proxy, server_name
from haprion.server_state import Target


@dataclass(frozen=True, slots=True)
class NodeServers:
    """One node's word for its servers, by HAProxy's names; None where it cannot be used."""

    name: str
    servers: Mapping[tuple[str, str], ServerHealth] | None
    #
    # The object leaves from an address this node does not hold now, so its
    # checks fail for want of the address and say nothing of the servers.
    #
    standby: bool = False


class _Server(Enum):
    TAKES = "takes"
    OUT = "out"
    STANDBY = "standby"
    UNKNOWN = "unknown"


class _Pool(Enum):
    KEPT = "kept"
    BACKUP = "backup"
    BACKUPS = "backups"
    NONE = "none"
    STANDBY = "standby"
    UNKNOWN = "unknown"


def read_nodes(
    nodes: Iterable[NodeStatus], *, current: bool, sourced: bool
) -> tuple[NodeServers, ...]:
    """The nodes of a status reading, as `sentences` takes them.

    `current` is whether every node runs the object as it is written: a node
    names a server by its place in the pool, and the place is another server's
    in another version. `sourced` is an object that leaves from a fixed address.
    """

    return tuple(
        NodeServers(
            name=node.name,
            servers={(member.backend, member.server): member for member in node.servers}
            if current and node.status_ok and node.servers is not None
            else None,
            standby=sourced and node.owns_vip is False,
        )
        for node in nodes
    )


def _server(member: ServerHealth | None, *, standby: bool) -> _Server:
    if member is None:
        return _Server.UNKNOWN
    if member.held:
        return _Server.OUT
    if standby:
        return _Server.STANDBY
    if member.up:
        return _Server.TAKES
    return _Server.OUT if member.status else _Server.UNKNOWN


def _pool(ordinary: Sequence[_Server], backups: Sequence[_Server]) -> _Pool:
    if _Server.TAKES in ordinary:
        return _Pool.KEPT
    for unsure, said in ((_Server.UNKNOWN, _Pool.UNKNOWN), (_Server.STANDBY, _Pool.STANDBY)):
        if unsure in ordinary:
            return said
    taking = backups.count(_Server.TAKES)
    if taking:
        return _Pool.BACKUP if taking == 1 else _Pool.BACKUPS
    for unsure, said in ((_Server.UNKNOWN, _Pool.UNKNOWN), (_Server.STANDBY, _Pool.STANDBY)):
        if unsure in backups:
            return said
    return _Pool.NONE


_LEFT = {
    _Pool.NONE: "No healthy server is left",
    _Pool.BACKUP: "Only the backup is left",
    _Pool.BACKUPS: "Only backups are left",
}


def _listed(names: Sequence[str]) -> str:
    return names[0] if len(names) == 1 else f"{', '.join(names[:-1])} and {names[-1]}"


def _sentence(pool: str, verdicts: Sequence[tuple[str, _Pool]]) -> str:
    """One pool's line, or nothing where the nodes that can say keep a healthy server."""

    told = {verdict for _node, verdict in verdicts}
    #
    # A standby alone is no news: the node that holds the address has a
    # healthy server left, and the other never knows.
    #
    if told <= {_Pool.KEPT, _Pool.STANDBY} and _Pool.KEPT in told:
        return ""
    grouped: dict[str, list[str]] = {}
    for node, verdict in verdicts:
        if verdict is not _Pool.KEPT:
            grouped.setdefault(_LEFT.get(verdict, ""), []).append(node)
    if list(grouped) == [""]:
        return f"What is left in {pool} is not known on {_listed(grouped[''])}."
    parts: list[str] = []
    for words, names in sorted(grouped.items(), key=lambda item: not item[0]):
        within = "" if parts else f" in {pool}"
        parts.append(f"{words or 'Not known'}{within} on {_listed(names)}.")
    return " ".join(parts)


def sentences(
    proxy: Proxy, nodes: Sequence[NodeServers], taken: Iterable[Target]
) -> tuple[str, ...]:
    """A line for each pool that keeps no server known to be healthy without `taken`.

    Nothing about a pool whose named servers are all out already: nothing in it
    changes, and somebody ticking them is about to put them back.
    """

    chosen = {(target.pool, target.guid) for target in taken}
    said = []
    for pool, backend in sorted(proxy.backends.items()):
        verdicts = []
        changes = not nodes
        for node in nodes:
            ordinary: list[_Server] = []
            backups: list[_Server] = []
            for index, server in enumerate(backend.servers):
                member = (node.servers or {}).get((backend_name(proxy, pool), server_name(index)))
                if (pool, server_guid(proxy.name, pool, server)) in chosen:
                    changes = changes or member is None or not member.held
                    continue
                state = _server(member, standby=node.standby)
                (backups if server.backup else ordinary).append(state)
            #
            # Not even with every server named: another version may have more.
            #
            known = node.servers is not None
            verdicts.append((node.name, _pool(ordinary, backups) if known else _Pool.UNKNOWN))
        if not changes or not any(name == pool for name, _guid in chosen):
            continue
        line = _sentence(pool, verdicts) if nodes else f"What is left in {pool} is not known."
        if line:
            said.append(line)
    return tuple(said)
