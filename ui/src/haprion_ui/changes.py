"""Saved work, drafts and published versions still waiting for a node."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from fastapi import Request

from haprion_ui import cluster_state, db, history, jobs, objects, pending, setting_changes
from haprion_ui.config import Config
from haprion_ui.editor_flow import proxy_path
from haprion_ui.history import HistoryClusterView, VersionView
from haprion_ui.reading import (
    HISTORY_SOURCE,
    NETWORK_SOURCE,
    NODE_LAST_SOURCE,
    OBJECTS_SOURCE,
    SETTINGS_SOURCE,
    STATUS_SOURCE,
    Source,
    read_source,
)
from haprion_ui.saved_work import heads_of, objects_reading_of, settled_changes, settled_drafts


@dataclass(frozen=True, slots=True)
class Work:
    cluster: str
    row: db.ClusterObjects | None
    state: cluster_state.ClusterState | None
    history: HistoryClusterView | None
    layers: list[db.ProxyDraft]
    changes: dict[str, db.ClusterChange]
    known: bool

    @property
    def versions(self) -> tuple[VersionView, ...]:
        return self.history.versions if self.history else ()

    @property
    def saved(self) -> int:
        return sum(layer.stage == db.SAVED for layer in self.layers) + len(self.changes)

    @property
    def drafts(self) -> list[db.ProxyDraft]:
        return [layer for layer in self.layers if layer.stage == db.DRAFT]

    @property
    def deploy(self) -> VersionView | None:
        """The published version, while a node runs another."""

        published = next((v for v in self.versions if v.published), None)
        behind = published and self.state and self.state.behind(published.expected_commit)
        return published if behind else None


@dataclass(frozen=True, slots=True)
class Readings:
    work: list[Work]
    networks: list[db.ClusterNetwork]
    status: list[db.ClusterStatus]


def read(request: Request, config: Config) -> Readings:
    """Read each source once for all clusters. A single open proxy still has a global count."""

    clusters, status_rows = read_source(request, config, STATUS_SOURCE)

    def rows(source: Source) -> dict[str, Any]:
        return {
            row.cluster: row for row in read_source(request, config, source, clusters=clusters)[1]
        }

    status = {row.cluster: row for row in status_rows}
    last = list(read_source(request, config, NODE_LAST_SOURCE, clusters=clusters)[1])
    stored = rows(OBJECTS_SOURCE)
    networks = rows(NETWORK_SOURCE)
    settings = rows(SETTINGS_SOURCE)
    histories = rows(HISTORY_SOURCE)
    stale_after = config.poller.stale_after
    listed = {
        view.cluster: view
        for view in history.build_history_overview(
            clusters, histories.values(), stale_after=stale_after
        ).clusters
    }
    now = datetime.now(UTC)
    work = []
    for cluster in clusters:
        row = stored.get(cluster)
        state = (
            cluster_state.read(status[cluster], now=now, stale_after=stale_after, last=last)
            if cluster in status
            else None
        )
        setting = settings.get(cluster)
        heads = heads_of(networks.get(cluster), setting)
        with request.app.state.pool.connection() as connection:
            layers = settled_drafts(connection, cluster, objects_reading_of(row))
            changes = settled_changes(connection, cluster, heads)
        known = all(
            item and item.outcome == "done" and not item.poll_error
            for item in (
                row,
                status.get(cluster),
                histories.get(cluster),
                networks.get(cluster),
                setting,
            )
        )
        work.append(Work(cluster, row, state, listed.get(cluster), layers, changes, known))
    return Readings(work, list(networks.values()), list(status.values()))


@dataclass(frozen=True, slots=True)
class Summary:
    label: str
    waiting: bool = False


def summary(request: Request, readings: Readings | None = None) -> Summary:
    # A missing reading must not take the page that explains it down with it.
    try:
        if readings is None:
            readings = read(request, request.app.state.config)
        if any(not item.known for item in readings.work):
            return Summary("not known")
        saved = sum(item.saved for item in readings.work)
        drafts = sum(len(item.drafts) for item in readings.work)
        if saved or drafts:
            return Summary(f"{saved} saved · {drafts} draft", True)
        if any(item.deploy for item in readings.work):
            return Summary("deploy waits", True)
        return Summary("nothing waits")
    except Exception:
        logging.getLogger(__name__).exception("Could not read the changes for the header")
        return Summary("not known")


@dataclass(frozen=True, slots=True)
class Line:
    """One saved change or draft, and the settings that differ, in the form's words."""

    row: pending.PendingRow
    settings: tuple[setting_changes.Setting, ...] = ()


@dataclass(frozen=True, slots=True)
class Group:
    """One cluster in *Changes*: what waits, the publish that would carry it, and what runs."""

    work: Work
    lines: tuple[Line, ...]
    package: pending.Package | None
    running: jobs.InFlight | None


def group(
    request: Request, config: Config, work: Work, running: jobs.InFlight | None = None
) -> Group:
    package = pending.pending_package(request, config, work.cluster) if work.saved else None
    published = {view.name: view.document for view in objects.cluster_object_views(work.row)}
    saved = {layer.object_id: layer for layer in work.layers if layer.stage == db.SAVED}

    def settings(layer: db.ProxyDraft, before: str | None) -> tuple[setting_changes.Setting, ...]:
        if before is None or layer.deleted or before == layer.yaml:
            return ()
        return setting_changes.changed(before, layer.yaml, renamed=bool(layer.replaces))

    def runs(layer: db.ProxyDraft) -> str | None:
        return published.get(layer.replaces or layer.object_id) or published.get(layer.object_id)

    lines = []
    for row in package.rows if package else ():
        layer = saved.get(row.name) if row.kind == "object" else None
        lines.append(Line(row, settings(layer, runs(layer)) if layer else ()))
    for layer in work.drafts:
        name = layer.object_id
        #
        # Beside a saved change a draft is what comes after it.
        #
        under = saved.get(name)
        before = under.yaml if under and not under.deleted else runs(layer)
        lines.append(
            Line(
                pending.PendingRow(
                    kind="draft",
                    name=name,
                    what=pending.object_description(layer, published),
                    updated_at=layer.updated_at,
                    updated_by=layer.updated_by,
                    stale=False,
                    link=proxy_path(work.cluster, name, "edit"),
                    read_link=proxy_path(work.cluster, name),
                ),
                settings(layer, before),
            )
        )
    lines.sort(key=lambda line: (line.row.name.casefold(), line.row.kind == "draft"))
    return Group(work, tuple(lines), package, running)
