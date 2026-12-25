"""A two-node cluster that can be put into the states a real pair cannot.

Plan §6 makes this a deliverable, not a convenience: split brain, zero VIP
owners, an indeterminate VIP answer and a failing reload cannot be provoked on
the production pair, and the DR node models one node rather than a pair. So the
matrix is driven against this instead.

What it is faithful to
----------------------
The contract, exactly. It answers with the envelope
`schemas/v1/haprion-status.schema.json` describes, derived the way
`haproxy-status-root` derives it, and it reacts to a trigger the way a node
does: a successful pull moves the node onto the target release, a failing reload
leaves it where it was and reports non-zero, and an unreachable node answers
nothing at all. Ownership of the address is state the harness holds and can hand
between nodes, including handing it to both at once.

What it is NOT faithful to, and must not be claimed to be
---------------------------------------------------------
There is no SSH here, no forced command, no keepalived and no address on an
interface. This proves that the decision, the parsing and the loop agree with
the matrix. It does not prove the wiring to a real node, and it cannot: for that
a rig with two actual machines is still required, and this harness is not a
substitute for one.

The VIP-state derivation below is deliberately a second implementation of the
one in `haproxy-status-root`. That is the point - it stands in for that helper -
but it does mean the two must be kept in step, so the rules are written out in
the same order as the original rather than restructured.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from haprion.haproxy_versions import BRANCH

TARGET_HASH = "1" * 40
OLD_HASH = "0" * 40

#
# Exit codes a node trigger can come back with. 255 is what SSH itself returns
# when it cannot reach the host, which is how an unreachable node shows up.
#
#
# Digests of an address list, made up rather than computed: nothing here hashes
# a file, and what the comparison needs is only whether two answers are equal.
#
PUBLISHED_ADDRESSES = "a1" * 32
OLD_ADDRESSES = "b2" * 32

TRIGGER_OK = 0
TRIGGER_RELOAD_FAILED = 1
TRIGGER_UNREACHABLE = 255


@dataclass
class FakeNode:
    """One node, with the handful of properties the matrix actually reads."""

    name: str
    mgmt_host: str
    owns_vip: bool | None = False
    release_hash: str | None = OLD_HASH
    reachable: bool = True
    #
    # The node answers, but with something that is not a usable status. Kept
    # separate from `reachable` because the two are different rows in the
    # matrix, and because the collecting helper treats "the JSON parsed" as
    # "the status is valid" - so `null` has to be representable.
    #
    answers: str = "status"
    reload_fails: bool = False
    #
    # (id, fingerprint) pairs the node is carrying. None models a node that
    # answers without mentioning certificates at all - which is what every real
    # node does today, because the node-side status script hardcodes an empty
    # list (Ö6/Ö7). The two are different states and the matrix treats them
    # differently, so both have to be representable here.
    #
    certificates: tuple[tuple[str, str], ...] | None = ()
    #
    # The CA files the node reports under `authorities`, in the same shape. None
    # leaves the field out, as a node does whose status script predates it.
    #
    authorities: tuple[tuple[str, str], ...] | None = None
    #
    # The blocklists the node reports under `blocklists`, the same way: None
    # leaves the field out, as a node does whose package predates it.
    #
    blocklists: tuple[tuple[str, str], ...] | None = None
    #
    # And the virtual patches under `vpatch_rules` (B628).
    #
    vpatch_rules: tuple[tuple[str, str], ...] | None = None
    #
    # How this node stands on the keepalived address list its release carries.
    # A release activates HAProxy and the addresses in two steps, so the node
    # can be on the new release with the old list - the state the release hash
    # alone cannot see. "silent" is a node running a status script from before
    # the list was reported, which is unknown and not the same as wrong.
    #
    addresses: str = "in_use"
    #
    # `release.complete`: False is a node whose steps after the HAProxy reload
    # did not all succeed (review 26-10-30, D1). None leaves the field out, as
    # a node does whose status script predates it.
    #
    complete: bool | None = True
    #
    # The `peers` the node reports (B270): None leaves the field out, as a
    # node does whose status script predates it.
    #
    peers: list[dict[str, Any]] | None = None
    #
    # Whether the node reports `traffic_stream` at all. False is a node whose
    # package predates the field and the check pull-deploy makes with it.
    #
    reports_traffic_stream: bool = True
    #
    # The running HAProxy's version, `runtime.version`; None leaves it out, as
    # a node does whose status script could not read it. The branch by default,
    # so a new branch moves every scenario with it.
    #
    haproxy_version: str | None = f"{BRANCH}.2-1"
    #
    # HAProxy's package as the node lists it; None leaves `packages` out.
    #
    haproxy_package: str | None = None

    def status(self) -> Any:
        if self.answers == "null":
            return None
        if self.answers == "garbage":
            return ["not", "a", "status"]
        return {
            "schema_version": 1,
            "node": self.name,
            "cluster": "alpha",
            "haproxy": {"active": True},
            "keepalived": {
                "active": True,
                "state": "MASTER" if self.owns_vip else "BACKUP",
                **({} if self.addresses == "silent" else {"addresses": self._addresses()}),
            },
            "vip": {
                "address": "192.0.2.10",
                "interface": "eth0",
                "owner": self.owns_vip,
            },
            "ip_nonlocal_bind": True,
            "release": {
                "cluster": "alpha",
                "version": 7,
                "hash": self.release_hash,
                "timestamp": "2026-01-02T03:04:05+00:00",
                **({} if self.complete is None else {"complete": self.complete}),
            },
            "config_validation": {"valid": True, "validated_at": "2026-01-02T03:04:05+00:00"},
            "stats_ok": True,
            "runtime": {
                **({} if self.haproxy_version is None else {"version": self.haproxy_version}),
                "uptime_sec": 3600,
            },
            "certificates": self._certificates(),
            **({} if self.authorities is None else {"authorities": self._listed(self.authorities)}),
            **({} if self.blocklists is None else {"blocklists": self._listed(self.blocklists)}),
            **(
                {}
                if self.vpatch_rules is None
                else {"vpatch_rules": self._listed(self.vpatch_rules)}
            ),
            **({} if self.peers is None else {"peers": self.peers}),
            **({"traffic_stream": None} if self.reports_traffic_stream else {}),
            **(
                {}
                if self.haproxy_package is None
                else {"packages": {"haproxy": self.haproxy_package}}
            ),
        }

    def _addresses(self) -> Any:
        """The three measurements the node reports about its address list."""

        if self.addresses == "unmanaged":
            return {
                "published": False,
                "published_sha256": None,
                "installed": False,
                "installed_sha256": None,
                "included": True,
            }
        installed = OLD_ADDRESSES if self.addresses == "stale" else PUBLISHED_ADDRESSES
        return {
            "published": True,
            "published_sha256": PUBLISHED_ADDRESSES,
            "installed": True,
            "installed_sha256": installed,
            "included": self.addresses != "not_included",
        }

    def _certificates(self) -> Any:
        """What the node reports carrying, in the shape the status schema wants.

        Identity and nothing else, per `carried_certificate` (B15): a node can
        measure which file it has and what bytes are in it, and cannot know
        where the certificate came from.
        """

        if self.certificates is None:
            return None
        return self._listed(self.certificates)

    @staticmethod
    def _listed(carried: tuple[tuple[str, str], ...]) -> list[dict[str, Any]]:
        return [
            {"id": identifier, "fingerprint_sha256": fingerprint, "valid": True}
            for identifier, fingerprint in carried
        ]


@dataclass
class FakeCluster:
    """Two or more nodes, in configured order, plus what happens on a deploy."""

    nodes: list[FakeNode]
    cluster: str = "alpha"
    target_hash: str = TARGET_HASH
    #
    # Scripted consequences: called with the cluster and the node that was just
    # deployed, so a test can say "when node-b is deployed the VIP moves" or
    # "the peer goes away". This is how a mid-run change is provoked.
    #
    on_deploy: Callable[[FakeCluster, FakeNode], None] | None = None
    #
    # When set, a trigger installs these certificates on the node instead of
    # moving it to a release. That is the whole difference between the two
    # operations from a node's point of view.
    #
    target_certificates: tuple[tuple[str, str], ...] | None = None
    reads: int = field(default=0, init=False)
    triggered: list[str] = field(default_factory=list, init=False)

    def node(self, name: str) -> FakeNode:
        for node in self.nodes:
            if node.name == name:
                return node
        raise KeyError(name)

    def move_vip(self, name: str | None) -> None:
        """Hand the address to one node, or to nobody."""

        for node in self.nodes:
            node.owns_vip = node.name == name

    def split_brain(self) -> None:
        for node in self.nodes:
            node.owns_vip = True

    def read_status(self) -> dict[str, Any]:
        """The envelope `haproxy-status-root --json` would print."""

        self.reads += 1
        entries = []
        for node in self.nodes:
            entry: dict[str, Any] = {
                "name": node.name,
                "mgmt_host": node.mgmt_host,
                "reachable": False,
                "status_ok": False,
                "status": None,
                "error": None,
            }
            if not node.reachable:
                entry["error"] = {"code": "ssh_unreachable", "message": "SSH failed with exit 255"}
            else:
                entry["reachable"] = True
                #
                # Set as soon as something parsed, exactly as the real helper
                # does - which is why a node answering `null` still arrives
                # claiming a status it does not have.
                #
                entry["status_ok"] = True
                entry["status"] = node.status()
            entries.append(entry)

        return {
            "schema_version": 1,
            "ok": True,
            "operation": "status",
            "cluster": self.cluster,
            "request_id": "00000000-0000-4000-8000-000000000000",
            "result": {"nodes": entries, "summary": self._summary(entries)},
            "warnings": [],
            "error": None,
        }

    def _summary(self, entries: list[dict[str, Any]]) -> dict[str, Any]:
        usable = [
            entry for entry in entries if entry["status_ok"] and isinstance(entry["status"], dict)
        ]
        owners = [entry["name"] for entry in usable if entry["status"]["vip"]["owner"] is True]
        unknown = [entry["name"] for entry in usable if entry["status"]["vip"]["owner"] is None]

        if len(usable) < len(entries):
            state = "incomplete"
        elif unknown:
            state = "unknown"
        elif not owners:
            state = "no_owner"
        elif len(owners) == 1:
            state = "single_owner"
        else:
            state = "split_brain"

        return {
            "configured_nodes": len(entries),
            "reachable_nodes": sum(1 for entry in entries if entry["reachable"]),
            "valid_status_nodes": len(usable),
            "vip_owner_count": len(owners),
            "vip_owners": owners,
            "vip_unknown_nodes": unknown,
            "vip_state": state,
        }

    def trigger(self, name: str) -> int:
        """Pull and reload one node, the way the forced command would."""

        self.triggered.append(name)
        node = self.node(name)

        if not node.reachable:
            return TRIGGER_UNREACHABLE

        if node.reload_fails:
            #
            # The node kept the configuration it had. That is the important part:
            # a failed reload must not look like a successful one that happens to
            # report an error.
            #
            return TRIGGER_RELOAD_FAILED

        if self.target_certificates is None:
            node.release_hash = self.target_hash
            if node.complete is False:
                node.complete = True
            #
            # A successful pull activated both halves. The node deploy syncs the
            # address list on every run, including one where the release itself
            # did not change, which is what makes a half-way node repairable by
            # the same command that left it that way.
            #
            if node.addresses == "stale":
                node.addresses = "in_use"
        else:
            node.certificates = self.target_certificates
        if self.on_deploy is not None:
            self.on_deploy(self, node)
        return TRIGGER_OK


def pair(**overrides: Any) -> FakeCluster:
    """The ordinary starting point: node-a owns the VIP, both behind."""

    nodes = [
        FakeNode(name="node-a", mgmt_host="node-a.example.com", owns_vip=True),
        FakeNode(name="node-b", mgmt_host="node-b.example.com", owns_vip=False),
    ]
    return FakeCluster(nodes=nodes, **overrides)
