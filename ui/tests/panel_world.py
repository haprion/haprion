"""Clusters whose nodes, versions, saved work and jobs a test changes while the panel is open (B641).

The panel reads a dozen tables. A test says what is so - which node runs which
version and holds the VIP, what the newest version has, what is saved - and the
rows are made from that by the engine's own functions, so that no test has to
keep twelve readings in step by hand.
"""

from __future__ import annotations

import copy
from collections import defaultdict
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest import mock
from uuid import uuid4

from haprion.config import Network, Vip
from haprion.objects import objects_result
from haprion.proxy_model import load_proxy

from haprion_ui import db
from tests.test_certificates import certificate, reading
from tests.test_cluster_state import SILENT, status
from tests.test_cluster_traffic import measurement

OFFICE = "198.51.100.0/24"
#
# When a silent node last answered.
#
EARLIER = timedelta(minutes=40)


def commit_of(version: int) -> str:
    return str(version) * 40


def document(name: str, *, port: int = 8080, servers: int = 1, extra: str = "") -> str:
    """One https proxy; `extra` is more of its document, `servers` how many it has."""

    listed = "".join(f"    - host: 192.0.2.{10 + n}\n      port: {port}\n" for n in range(servers))
    text = (
        f"schema: 1\nname: {name}\nhostnames:\n- {name}.example.com\n"
        "listen:\n  protocol: https\n  certificate: wildcard\n"
        f"{extra}"
        f"routes:\n- path: /\n  backend: {name}\n"
        f"backends:\n  {name}:\n    balance: roundrobin\n    health:\n      type: tcp\n"
        f"    servers:\n{listed}"
    )
    load_proxy(name, text.encode())
    return text


RESTRICTED = "allow_from:\n- office\n"


@dataclass
class Cluster:
    name: str
    newest: int
    #
    # Every version's proxies, by name.
    #
    versions: dict[int, dict[str, str]]
    #
    # Each node's version, and whether it holds the VIP: True, False, None or SILENT.
    #
    nodes: dict[str, tuple[int | None, bool | None | str]]
    published_by: dict[int, str] = field(default_factory=dict)
    layers: list[db.ProxyDraft] = field(default_factory=list)
    jobs: list[db.Job] = field(default_factory=list)
    lasts: list[db.NodeLastStatus] = field(default_factory=list)
    #
    # The proxies with a server that does not answer, on every node.
    #
    down: set[str] = field(default_factory=set)
    unread: dict[int, str] = field(default_factory=dict)
    #
    # The WAF engine on every node, and in the version: without it the editor
    # refuses a proxy that starts using it.
    #
    waf: dict[str, str] | None = None
    #
    # The VIP's TLS policy, by version.
    #
    tls: dict[int, str] = field(default_factory=lambda: defaultdict(lambda: "intermediate"))
    #
    # The VIP's own address, by version.
    #
    vip: dict[int, str] = field(default_factory=lambda: defaultdict(lambda: "192.0.2.20"))
    #
    # Other VIPs than `main`, by name.
    #
    vips: dict[str, str] = field(default_factory=dict)
    #
    # Why the newest version could not be read, while it cannot.
    #
    objects_error: str = ""
    #
    # Whether the history has come as far as the newest version.
    #
    history_behind: bool = False

    # - What a test does ----------------------------------------------------

    def publish(self, by: str, **changes: str | None) -> int:
        """A new version with these proxies changed; None takes one away."""

        self.newest += 1
        proxies = dict(self.versions[self.newest - 1])
        for name, text in changes.items():
            name = name.replace("_", "-")
            if text is None:
                del proxies[name]
            else:
                proxies[name] = text
        self.versions[self.newest] = proxies
        self.published_by[self.newest] = by
        return self.newest

    def save(
        self, name: str, text: str | None, *, by: str = "operator", stage: str = db.SAVED
    ) -> None:
        self.layers = [row for row in self.layers if (row.object_id, row.stage) != (name, stage)]
        self.layers.append(
            db.ProxyDraft(
                cluster=self.name,
                object_id=name,
                yaml=text or self.versions[self.newest].get(name, ""),
                base_version=self.newest,
                base_hash=commit_of(self.newest),
                revision=1,
                updated_by=by,
                updated_at=datetime.now(UTC),
                deleted=text is None,
                id=uuid4(),
                stage=stage,
                base_document=self.versions[self.newest].get(name),
            )
        )

    def layer(self, name: str, stage: str) -> db.ProxyDraft | None:
        return next((r for r in self.layers if (r.object_id, r.stage) == (name, stage)), None)

    def _drop(self, name: str, stage: str, revision: int | None) -> db.ProxyDraft | None:
        """The row at the revision the caller read, taken out; refused as the database refuses it."""

        row = self.layer(name, stage)
        if (row and row.revision) != revision:
            raise db.DraftConflict(f"the changes to {name} changed since they were read")
        self.layers = [one for one in self.layers if one is not row]
        return row

    def discard(self, name: str, stage: str, revision: int) -> None:
        self._drop(name, stage, revision)

    def write(
        self,
        stage: str,
        *,
        object_id: str,
        revision: int | None,
        draft_revision: int | None = None,
        new_object_id: str | None = None,
        **values: Any,
    ) -> db.ProxyDraft:
        kept = list(self.layers)
        try:
            if draft_revision is not None:
                self._drop(object_id, db.DRAFT, draft_revision)
            before = self._drop(object_id, stage, revision)
        except db.DraftConflict:
            self.layers = kept
            raise
        row = db.ProxyDraft(
            cluster=self.name,
            object_id=new_object_id or object_id,
            revision=(before.revision if before else 0) + 1,
            updated_at=datetime.now(UTC),
            id=before.id if before else uuid4(),
            stage=stage,
            **{"deleted": False, **values},
        )
        self.layers.append(row)
        return row

    def job(self, state: str, operation: str = "deploy", *, code: str = "") -> None:
        now = datetime.now(UTC)
        running = state in {"pending", "running"}
        self.jobs = [job for job in self.jobs if job.state not in {"pending", "running"}]
        self.jobs.insert(
            0,
            db.Job(
                id=max((job.id for job in self.jobs), default=100) + 1,
                request_id=uuid4(),
                operation=operation,
                cluster=self.name,
                payload={},
                state=state,
                created_at=now,
                started_at=now,
                finished_at=None if running else now,
                exit_code=None if running else 0 if state == "done" else 1,
                outcome=None if running else state,
                result={"ok": False, "error": {"code": code, "message": code}} if code else None,
                stderr_excerpt=None,
                idempotency_key=uuid4(),
                attempts=1,
            ),
        )

    # - What the database answers -------------------------------------------

    def _listed(self, version: int) -> dict[str, Any]:
        files = {
            f"managed/proxies/{name}.yaml": text.encode()
            for name, text in self.versions[version].items()
        }
        network = Network(
            vips={
                "main": Vip(
                    name="main",
                    address=self.vip[version],
                    source="192.0.2.25",
                    tls_policy=self.tls[version],
                ),
                **{
                    name: Vip(name=name, address=address, source="192.0.2.25", tls_policy="modern")
                    for name, address in self.vips.items()
                },
            },
            default_vip="main",
            sources={},
            networks={},
        )
        return {
            **objects_result(files, commit_of(version), network=network),
            **({"waf": self.waf} if self.waf else {}),
        }

    def objects(self) -> db.ClusterObjects:
        if self.objects_error:
            return db.ClusterObjects(
                self.name, datetime.now(UTC), "unavailable", {}, [], None, self.objects_error
            )
        return db.ClusterObjects(
            self.name, datetime.now(UTC), "done", self._listed(self.newest), [], None, None
        )

    def version_objects(self, commit: str) -> db.VersionObjects | None:
        version = next((one for one in self.versions if commit_of(one) == commit), None)
        if version is None:
            return None
        error = self.unread.get(version)
        return db.VersionObjects(
            self.name,
            commit,
            None if error else self._listed(version),
            error,
            datetime.now(UTC),
        )

    def version_diff(self, commit: str) -> dict[str, Any] | None:
        """What the poller keeps of a version: the proxies it changed, and a file for each."""

        version = next((one for one in self.versions if commit_of(one) == commit), None)
        if version is None:
            return None
        before, after = self.versions.get(version - 1, {}), self.versions[version]
        names = [name for name in sorted({*before, *after}) if before.get(name) != after.get(name)]
        return {
            "files": [
                {
                    "path": f"managed/proxies/{name}.yaml",
                    "old_path": None,
                    "status": "modified",
                    "added": 1,
                    "removed": 0,
                    "lines": [f"+# {name}"],
                }
                for name in names
            ],
            "objects": [
                {
                    "name": name,
                    "before": before.get(name),
                    "after": after.get(name),
                    "left_out": False,
                }
                for name in names
            ],
            "parts": [],
        }

    def network(self) -> db.ClusterNetwork:
        result = {
            "editable": True,
            "head": commit_of(self.newest),
            "default_vip": "main",
            "vips": [
                {
                    "name": "main",
                    "address": self.vip[self.newest],
                    "source": "192.0.2.25",
                    "tls": self.tls[self.newest],
                }
            ],
            "sources": [],
            "groups": [{"name": "office", "members": [OFFICE]}],
        }
        return db.ClusterNetwork(self.name, datetime.now(UTC), "done", result, [], None, None)

    def certificates(self) -> db.ClusterCertificates:
        """The one every document here names, so that the editor finds it to choose."""

        now = datetime.now(UTC)
        entry = certificate("wildcard") | {"not_after": (now + timedelta(days=60)).isoformat()}
        return replace(reading(cluster=self.name, certificates=[entry]), observed_at=now)

    def settings(self) -> db.ClusterSettingsRow:
        result = {
            "cluster": self.name,
            "head": commit_of(self.newest),
            "stored": True,
            "log_targets": [],
        }
        return db.ClusterSettingsRow(self.name, datetime.now(UTC), "done", result, [], None, None)

    def history(self) -> db.ClusterHistory:
        rows = [
            {
                "version": version,
                "hash": commit_of(version),
                "created_at": "2026-12-30T14:02:11+00:00",
                "comment": f"Change {version}",
                "current": version == self.newest,
                "requested_by": self.published_by.get(version),
            }
            for version in sorted(self.versions, reverse=True)
            if not (self.history_behind and version == self.newest)
        ]
        result = {
            "published_version": self.newest,
            "published_hash": commit_of(self.newest),
            "current_version": self.newest,
            "total_versions": len(rows),
            "unpublished": 0,
            "truncated": False,
            "versions": rows,
        }
        return db.ClusterHistory(self.name, datetime.now(UTC), "done", result, [], None, None)

    def status(self) -> db.ClusterStatus:
        read = status(*((name, version, vip) for name, (version, vip) in self.nodes.items()))
        for entry in read.result["nodes"]:
            version, vip = self.nodes[entry["name"]]
            if vip == SILENT or version is None:
                continue
            entry["status"] = copy.deepcopy(entry["status"])
            entry["status"]["node"] = entry["name"]
            if self.waf:
                entry["status"]["waf_engine"] = {"version": self.waf["engine"]}
            entry["status"]["servers"] = [
                {
                    "backend": backend,
                    "server": f"s{number}",
                    "status": "DOWN" if view["name"] in self.down else "UP",
                    "check_status": "L4OK",
                    "last_change_sec": 60,
                }
                for view in self._listed(version)["objects"]
                for backend in view.get("runtime_backends") or ()
                for number in range(1, 9)
            ]
        return replace(read, cluster=self.name, observed_at=datetime.now(UTC))

    def last(self) -> list[db.NodeLastStatus]:
        """What the poller has kept: each node that answers now, and what `lasts` says of the others."""

        now = datetime.now(UTC)
        alone = [name for name, (_version, vip) in self.nodes.items() if vip is True]
        answered = [
            db.NodeLastStatus(
                cluster=self.name,
                node=name,
                version=version,
                commit=None if version is None else commit_of(version),
                holds_vip=vip if isinstance(vip, bool) else None,
                answered_at=now,
                **(
                    {
                        "held_vip_at": now,
                        "held_version": version,
                        "held_commit": None if version is None else commit_of(version),
                    }
                    if alone == [name]
                    else self._held(name)
                ),
            )
            for name, (version, vip) in self.nodes.items()
            if vip != SILENT
        ]
        return [
            *answered,
            *(kept for kept in self.lasts if self.nodes[kept.node][1] == SILENT),
        ]

    def _held(self, node: str) -> dict[str, Any]:
        kept = next((kept for kept in self.lasts if kept.node == node), None)
        return {
            name: getattr(kept, name, None)
            for name in ("held_vip_at", "held_version", "held_commit")
        }

    def said_earlier(self, node: str, version: int, *, held: bool = False) -> None:
        then = datetime.now(UTC) - EARLIER
        self.lasts = [kept for kept in self.lasts if kept.node != node]
        self.lasts.append(
            db.NodeLastStatus(
                cluster=self.name,
                node=node,
                version=version,
                commit=commit_of(version),
                holds_vip=held,
                answered_at=then,
                held_vip_at=then if held else None,
                held_version=version if held else None,
                held_commit=commit_of(version) if held else None,
            )
        )


class World:
    """The clusters, and every reading the panel and the classic pages make of them."""

    def __init__(self, *clusters: Cluster) -> None:
        self.clusters = {cluster.name: cluster for cluster in clusters}

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(self.clusters)

    def _rows(self, what: str) -> Any:
        def read(_connection: object, *, cluster: str | None = None, **_more: Any) -> list[Any]:
            chosen = [self.clusters[cluster]] if cluster else list(self.clusters.values())
            return [getattr(one, what)() for one in chosen]

        return read

    def patches(self) -> list[Any]:
        def jobs(_c: object, *, cluster: str | None = None, **_more: Any) -> list[db.Job]:
            return [
                job
                for one in self.clusters.values()
                if cluster in (None, one.name)
                for job in one.jobs
            ]

        answers = {
            "cluster_statuses": self._rows("status"),
            "cluster_objects": self._rows("objects"),
            "cluster_networks": self._rows("network"),
            "cluster_certificates": self._rows("certificates"),
            "cluster_settings": self._rows("settings"),
            "cluster_histories": self._rows("history"),
            "node_last_statuses": lambda _c, *, cluster=None: [
                row
                for one in self.clusters.values()
                if cluster in (None, one.name)
                for row in one.last()
            ],
            "read_version_objects": lambda _c, *, cluster, commit: self.clusters[
                cluster
            ].version_objects(commit),
            "read_version_diff": lambda _c, *, cluster, commit: self.clusters[cluster].version_diff(
                commit
            ),
            "cluster_drafts": lambda _c, cluster: list(self.clusters[cluster].layers),
            "live_drafts": lambda _c, clusters: [
                row for name in clusters for row in self.clusters[name].layers
            ],
            "read_draft": lambda _c, cluster, name, stage=db.DRAFT: self.clusters[cluster].layer(
                name, stage
            ),
            "save_draft": lambda _c, *, cluster, expected_revision, **values: self.clusters[
                cluster
            ].write(db.DRAFT, revision=expected_revision, **values),
            "save_change": lambda _c, *, cluster, saved_revision, **values: self.clusters[
                cluster
            ].write(db.SAVED, revision=saved_revision, **values),
            "discard_draft": lambda _c, *, cluster, object_id, expected_revision, stage=db.DRAFT: (
                self.clusters[cluster].discard(object_id, stage, expected_revision)
            ),
            "lock_cluster_changes": lambda _c, _cluster: None,
            "read_backend_series": lambda *_a, **_k: [],
            "read_backend_totals": lambda *_a, **_k: measurement(),
            "read_backend_aliases": lambda *_a, **_k: {},
            "draft_publishes": lambda _c, **_more: [],
            "dns_profiles": lambda _c: [],
            "ndes_profiles": lambda _c: [],
            "recent_jobs": jobs,
        }
        return [
            mock.patch(f"haprion_ui.db.{name}", side_effect=answer)
            for name, answer in answers.items()
        ]
