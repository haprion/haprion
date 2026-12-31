"""One reading of a cluster: who holds the address, what visitors are served, whether a deploy goes.

Every view asks here - the dashboard's card, the first cluster's guide, the
API, the panel - so that two of them cannot say different things about the
same reading. Nothing here decides: who owns the address is the status
helper's answer (`vip_state`, `vip_owners`), and whether a deploy would go is
the deploy's own rule (`haprion.deploy_plan`).

Two states look alike and are not. *Incomplete* is a node that gave no usable
status: a deploy goes on with the others and ends partial. *Unknown* is every
node having answered, one of them without being able to say whether it holds the
address: a deploy stops.

What a silent node ran is taken from what it last said (`db.node_last_statuses`)
and never passed off as current: `Served` carries where it is from and when.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any

from haprion import cluster_status, deploy_plan
from haprion.deploy_plan import Outlook, VipState

from haprion_ui import db, health

#
# The state in words, where a node's name stands when one node holds the
# address; the status code itself (`no_owner`) was shown before (B335).
#
VIP_WORDS = {
    VipState.NO_OWNER: "None",
    VipState.SPLIT_BRAIN: "Split brain",
    VipState.UNKNOWN: "Unknown",
    VipState.INCOMPLETE: "Not every node read",
}


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


class Source(StrEnum):
    """Why a node is the one whose version is shown as what visitors are served."""

    HOLDER = "holder"
    #
    # Split brain: one of those that say they hold the address.
    #
    ONE_HOLDER = "one_holder"
    #
    # Nobody is known to hold it now; this node was the last one confirmed to.
    #
    LAST_HOLDER = "last_holder"


@dataclass(frozen=True, slots=True)
class NodeState:
    """What is known of one node: this reading's answer, or its last one."""

    name: str
    answered: bool
    #
    # In this reading. None when it did not answer, or could not say.
    #
    holds_vip: bool | None
    #
    # None for a node that runs no release, and for one that has never answered
    # (`said_at` tells them apart).
    #
    version: int | None
    commit: str | None
    said_at: datetime | None
    held_vip_at: datetime | None = None
    #
    # What it ran then.
    #
    held_version: int | None = None
    held_commit: str | None = None


@dataclass(frozen=True, slots=True)
class Served:
    """The version visitors are served, and what says so."""

    node: str
    version: int | None
    commit: str | None
    source: Source
    #
    # When the node said it.
    #
    said_at: datetime | None
    #
    # Whether it is true now: the node answered, and the reading is not old.
    #
    current: bool


@dataclass(frozen=True, slots=True)
class ClusterState:
    #
    # None when the reading gives none: the poller could not read the cluster,
    # or has not yet. Not the engine's `unknown`, which is an answer.
    #
    vip_state: VipState | None
    owners: tuple[str, ...]
    #
    # Older than two polls: what the nodes said then, not what they say now.
    #
    stale: bool
    nodes: tuple[NodeState, ...]
    #
    # The reading itself, for `outlook`.
    #
    result: Mapping[str, Any]

    def behind(self, commit: str | None) -> bool:
        """A node last answered with another version."""

        return any(node.said_at is not None and node.commit != commit for node in self.nodes)

    @property
    def holder(self) -> str | None:
        """The one node every answer agrees carries the address, however old the reading."""

        if self.vip_state is VipState.SINGLE_OWNER and len(self.owners) == 1:
            return self.owners[0]
        return None

    @property
    def held(self) -> str | None:
        """The same by a reading still current; None otherwise."""

        return None if self.stale else self.holder

    @property
    def vip_words(self) -> str:
        """The holder's name, or the state in words."""

        if self.holder is not None:
            return self.holder
        words = VIP_WORDS.get(self.vip_state, "Unknown") if self.vip_state else "Unknown"
        if self.vip_state is VipState.SPLIT_BRAIN and len(self.owners) > 1:
            return f"{words} ({len(self.owners)} nodes)"
        return words

    @property
    def served(self) -> Served | None:
        """What visitors are served, by the best there is to go on; None when nothing says.

        A node that says it holds the address, also when another is silent or
        cannot say. With several, the one confirmed last before they were. With
        none, the last one confirmed, with what it ran then - which is what was
        served, not what is.
        """

        holding = [node for node in self.nodes if node.name in self.owners]
        source = Source.HOLDER if len(holding) == 1 else Source.ONE_HOLDER
        if not holding:
            holding = [node for node in self.nodes if node.held_vip_at is not None]
            source = Source.LAST_HOLDER
        if not holding:
            return None
        never = datetime.min.replace(tzinfo=UTC)
        node = max(holding, key=lambda node: node.held_vip_at or never)
        if source is Source.LAST_HOLDER:
            return Served(
                node=node.name,
                version=node.held_version,
                commit=node.held_commit,
                source=source,
                said_at=node.held_vip_at,
                current=False,
            )
        return Served(
            node=node.name,
            version=node.version,
            commit=node.commit,
            source=source,
            said_at=node.said_at,
            current=node.answered and not self.stale,
        )

    @property
    def differing(self) -> tuple[NodeState, ...]:
        """The nodes on another version than the one served, silent ones by their last answer.

        One that has never answered is not among them: nothing says what it runs.
        """

        served = self.served
        if served is None:
            return ()
        return tuple(
            node for node in self.nodes if node.said_at is not None and node.commit != served.commit
        )

    @property
    def silent(self) -> tuple[str, ...]:
        """The nodes that gave no usable status."""

        return tuple(node.name for node in self.nodes if not node.answered)

    @property
    def outlook(self) -> Outlook:
        """What a deploy asked for now would meet, by the deploy's own rule and reading.

        A reading the deploy would refuse to act on is blocked with its words.
        Read when asked for: it parses the whole reading, every server of it.
        """

        try:
            status = cluster_status.parse_status({"result": self.result})
        except cluster_status.StatusError as exc:
            return Outlook(blocked=str(exc))
        return deploy_plan.outlook(status.observation())


def _vip_state(value: object) -> VipState | None:
    try:
        return VipState(str(value))
    except ValueError:
        return None


def read(
    reading: db.ClusterStatus,
    *,
    now: datetime,
    stale_after: timedelta,
    last: Iterable[db.NodeLastStatus] = (),
) -> ClusterState:
    """The cluster as one status reading has it, with what its silent nodes said last."""

    result = _mapping(reading.result)
    summary = _mapping(result.get("summary"))
    owners = summary.get("vip_owners")
    before = {one.node: one for one in last if one.cluster == reading.cluster}
    entries = result.get("nodes")
    listed = [
        entry
        for entry in (entries if isinstance(entries, list) else ())
        if isinstance(entry, Mapping) and isinstance(entry.get("name"), str) and entry["name"]
    ]
    nodes = tuple(_node(entry, reading, before.get(entry["name"])) for entry in listed)
    if not nodes:
        #
        # The poller could not read the cluster, which says nothing about its nodes.
        #
        nodes = tuple(_silent(name, one) for name, one in sorted(before.items()))
    return ClusterState(
        vip_state=_vip_state(summary.get("vip_state")),
        owners=tuple(str(owner) for owner in owners) if isinstance(owners, list) else (),
        stale=now - reading.observed_at > stale_after,
        nodes=nodes,
        result=result,
    )


def _node(
    entry: Mapping[str, Any], reading: db.ClusterStatus, last: db.NodeLastStatus | None
) -> NodeState:
    name = str(entry["name"])
    if not db.node_answered(entry):
        return _silent(name, last)
    status = entry["status"]
    version, commit = db.node_release(status)
    return NodeState(
        name=name,
        answered=True,
        holds_vip=health.vip_owner(status),
        version=version,
        commit=commit,
        said_at=reading.observed_at,
        held_vip_at=last.held_vip_at if last is not None else None,
        held_version=last.held_version if last is not None else None,
        held_commit=last.held_commit if last is not None else None,
    )


def _silent(name: str, last: db.NodeLastStatus | None) -> NodeState:
    return NodeState(
        name=name,
        answered=False,
        holds_vip=None,
        version=last.version if last is not None else None,
        commit=last.commit if last is not None else None,
        said_at=last.answered_at if last is not None else None,
        held_vip_at=last.held_vip_at if last is not None else None,
        held_version=last.held_version if last is not None else None,
        held_commit=last.held_commit if last is not None else None,
    )
