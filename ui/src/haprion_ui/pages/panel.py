"""The panel: every cluster on one page, as it runs now or as the next publish leaves it (B641)."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from haprion.proxy_model import NAME

from haprion_ui import (
    auth,
    blocked,
    cluster_state,
    dashboard,
    db,
    features,
    history,
    jobs,
    next_version,
    objects,
    panel,
    proxies,
    traffic_summary,
    view_choice,
)
from haprion_ui.access import config_of, current_session
from haprion_ui.config import Config
from haprion_ui.editor import moved_sentence
from haprion_ui.editor_flow import editor_state, object_moved
from haprion_ui.panel_proxy import Tool
from haprion_ui.pending import publish_network
from haprion_ui.reading import (
    HISTORY_SOURCE,
    INVENTORY_SOURCE,
    NETWORK_SOURCE,
    NODE_LAST_SOURCE,
    OBJECTS_SOURCE,
    STATUS_SOURCE,
    read_source,
    read_version_objects,
)
from haprion_ui.saved_work import (
    objects_reading_of,
    reading_heads,
    saved_network_rows,
    settled_changes,
    settled_drafts,
)
from haprion_ui.templates import TEMPLATES
from haprion_ui.views import attention_items, attention_jobs

router = APIRouter()

#
# While a job runs somewhere: how it ends is what the page is watched for.
#
JOB_SECONDS = 4


def _by_cluster(rows: Iterable[Any]) -> dict[str, Any]:
    return {row.cluster: row for row in rows}


def _groups(row: Any) -> frozenset[str]:
    result = getattr(row, "result", None)
    groups = result.get("groups") if isinstance(result, Mapping) else None
    return frozenset(
        str(group.get("name"))
        for group in (groups if isinstance(groups, list) else ())
        if isinstance(group, Mapping)
    )


def _unread(row: Any) -> str:
    """Why the newest version's proxies are not known; empty when they are."""

    if objects.was_read(row):
        return ""
    if row is None:
        return "the poller has not read it yet"
    said = row.error.get("message") if isinstance(row.error, Mapping) else None
    return str(row.poll_error or said or "no reason given")


#
# Why the version visitors are served is not drawn. The newest one is never
# put in its place: it is another version, and the page would say that it runs.
#
NOT_YET = "has not been read yet; the poller reads it within a minute"


def _version(
    request: Request, config: Config, cluster: str, commit: str, newest: Any
) -> tuple[tuple[objects.ObjectView, ...] | None, str]:
    """One version's proxies, or None and why they are not known."""

    matches = objects.was_read(newest) and newest.result.get("commit") == commit
    if matches and newest.result.get("basis") and not newest.warnings:
        return objects.cluster_object_views(newest), ""
    kept = read_version_objects(request, config, cluster, commit)
    if matches and (kept is None or kept.result is None):
        return objects.cluster_object_views(newest), ""
    if kept is None:
        return None, NOT_YET
    if kept.result is None:
        return None, f"could not be read: {kept.error}"
    listed = kept.result.get("objects")
    found = [objects.object_view(value) for value in (listed if isinstance(listed, list) else ())]
    return tuple(view for view in found if view is not None), ""


def _readings(request: Request, config: Config, only: str = "") -> list[panel.Reading]:
    """Every cluster's reading, or one's, from the sources the classic pages read."""

    listed, status_rows = read_source(request, config, STATUS_SOURCE)
    clusters = tuple(cluster for cluster in listed if only in ("", cluster))
    if not clusters and only:
        raise HTTPException(status_code=404)
    status = _by_cluster(status_rows)
    _, last_rows = read_source(request, config, NODE_LAST_SOURCE)
    last = list(last_rows)
    _, object_rows = read_source(request, config, OBJECTS_SOURCE)
    stored = _by_cluster(object_rows)
    _, network_rows = read_source(request, config, NETWORK_SOURCE)
    networks = list(network_rows)
    _, history_rows = read_source(request, config, HISTORY_SOURCE)
    stale_after = config.poller.stale_after
    versions = {
        view.cluster: view.versions
        for view in history.build_history_overview(
            clusters, history_rows, stale_after=stale_after
        ).clusters
    }
    _, inventory_rows = read_source(request, config, INVENTORY_SOURCE)
    by_hand = {
        view.cluster: objects.unmanaged_only(view.proxies)
        for view in proxies.build_proxy_overview(
            clusters, inventory_rows, stale_after=stale_after
        ).clusters
    }
    now = datetime.now(UTC)
    window = traffic_summary.recent_window(config.poller.interval_seconds)
    with request.app.state.pool.connection() as connection:
        rates = db.read_backend_rates(
            connection, clusters=list(clusters), since=now - window, until=now
        )
        coming_networks, _saved = saved_network_rows(connection, networks)
        failures = jobs.last_failure(attention_jobs(connection, clusters)[1])
    published, coming = _by_cluster(networks), _by_cluster(coming_networks)
    readings = []
    for cluster in clusters:
        row = stored.get(cluster)
        state = (
            cluster_state.read(status[cluster], now=now, stale_after=stale_after, last=last)
            if cluster in status
            else None
        )
        views = objects.cluster_object_views(row)
        reading = objects_reading_of(row)
        heads = reading_heads(request, config, cluster)
        #
        # The network the next publish goes out with, as the publish has it.
        #
        editor = editor_state(request, config, cluster)
        with request.app.state.pool.connection() as connection:
            layers = settled_drafts(connection, cluster, reading)
            cluster_changes = settled_changes(connection, cluster, heads)
            recent = db.recent_jobs(connection, cluster=cluster)
        described = publish_network(editor)
        served = state.served if state else None
        running, problem = _served(request, config, cluster, served, row)
        others: dict[str | None, tuple[objects.ObjectView, ...]] = {
            node.commit: found
            for node in (state.differing if state else ())
            if node.answered
            and node.commit is not None
            and (found := _version(request, config, cluster, node.commit, row)[0]) is not None
        }
        saved = [layer for layer in layers if layer.stage == db.SAVED]
        readings.append(
            panel.Reading(
                cluster=cluster,
                state=state,
                stored=views,
                head=reading.commit,
                running=running,
                running_problem=problem,
                unread=_unread(row),
                others=others,
                coming=next_version.views(
                    views, layers, described, network_changed="network" in cluster_changes
                ),
                layers=tuple(layers),
                drafts=next_version.listed(
                    {
                        layer.object_id: layer.yaml
                        for layer in layers
                        if layer.stage == db.DRAFT and not layer.deleted
                    },
                    described,
                ),
                waiting=len(saved) + len(cluster_changes),
                versions=versions.get(cluster, ()),
                by_hand=by_hand.get(cluster, ()),
                groups=_groups(published.get(cluster)) | _groups(coming.get(cluster)),
                recent=tuple(recent),
                failed=failures[cluster].label if cluster in failures else "",
                rates={name: rate for (where, name), rate in rates.items() if where == cluster},
                moved={
                    layer.object_id: moved_sentence(
                        layer.object_id, layer.stage, layer.base_version, editor.base_version
                    )
                    #
                    # The draft's last, as it is the one that is drawn.
                    #
                    for layer in sorted(layers, key=lambda layer: layer.stage == db.DRAFT)
                    if object_moved(editor, layer)
                },
            )
        )
    return readings


def _served(
    request: Request,
    config: Config,
    cluster: str,
    served: cluster_state.Served | None,
    newest: Any,
) -> tuple[tuple[objects.ObjectView, ...] | None, str]:
    if served is None:
        return None, "No node has said which version it runs while it held the VIP."
    if served.commit is None:
        return (), f"{served.node} runs no version yet."
    found, problem = _version(request, config, cluster, served.commit, newest)
    return found, f"{panel.version_name(served.version)} {problem}." if problem else ""


@router.get("/panel", response_class=HTMLResponse)
def panel_page(request: Request) -> Response:
    return _page(request)


@router.get("/view/{view}")
def change_view(request: Request, view: str) -> Response:
    """To the other view, of the same thing, and that is the one chosen from here on."""

    config = config_of(request)
    if current_session(request) is None:
        return RedirectResponse("/login", status_code=303)
    if view not in view_choice.VIEWS:
        raise HTTPException(status_code=404)
    there = panel.back_to(request.query_params.get("to", "")) or panel.Asked()
    response = RedirectResponse(
        there.address if view == view_choice.PANEL else view_choice.classic_of(there),
        status_code=303,
    )
    view_choice.remember(response, view, secure=config.session.cookie_secure)
    return response


@router.get("/panel/{cluster}/{name}", response_class=HTMLResponse)
def panel_proxy(request: Request, cluster: str, name: str) -> Response:
    """One proxy, open: its cable at full length. The panel's filter and place stay in the address."""

    if not NAME.fullmatch(name):
        raise HTTPException(status_code=404)
    return _page(request, (cluster, name))


def _tools(
    config: Config, asked: panel.Asked, *, site: bool, editable: bool, stored: bool
) -> tuple[Tool, ...]:
    """What there is of the open proxy elsewhere, and what can be done with it besides its settings."""

    if asked.proxy is None:
        return ()
    cluster, name = asked.proxy
    page = f"/proxies/{cluster}/{name}"
    where = {"cluster": cluster, "object": name}
    logs = config.traffic_logs.enabled
    protected = features.is_on(features.WAF_ENGINE) or features.is_on(features.VIRTUAL_PATCHING)
    changes = asked.next and editable and stored
    back = urlencode({"back": asked.leads_back(cluster, name)})
    #
    # What *Now* and *Next* both have comes first: nothing moves between them. The classic view
    # is the header's button.
    #
    found = (
        (logs, "Traffic log", f"/logs?{urlencode(where)}"),
        (
            logs and site and protected,
            "WAF logs",
            f"/waf?{urlencode({'view': 'requests', **where})}",
        ),
        (changes, "Duplicate", f"/proxies/{cluster}/new?{urlencode({'from': name})}&{back}"),
        (changes, "Remove", f"{page}/remove?{back}"),
    )
    return tuple(Tool(label, href) for there, label, href in found if there)


def _day(request: Request, cluster: str, view: objects.ObjectView | None) -> str:
    """What went through the proxy in the last day; empty where nothing was read of it."""

    if view is None or not view.runtime_backends:
        return ""
    now = datetime.now(UTC)
    with request.app.state.pool.connection() as connection:
        rates = db.read_backend_rates(
            connection,
            clusters=[cluster],
            since=now - traffic_summary.DAY,
            until=now,
            backends=view.runtime_backends,
        )
    if not rates:
        return ""
    seconds = traffic_summary.DAY.total_seconds()
    events = round(sum(rate.events for rate in rates.values()) * seconds)
    octets = round(sum(rate.octets for rate in rates.values()) * seconds)
    what = {"dns": "queries", "syslog": "messages"}.get(view.protocol or "", "requests")
    counted = f"{traffic_summary.count(events)} {what}" if events else traffic_summary.size(octets)
    return f"{counted}, 24 h"


def _page(request: Request, open_: tuple[str, str] | None = None) -> Response:
    config = config_of(request)
    session = current_session(request)
    if session is None:
        return RedirectResponse("/login", status_code=303)
    asked = panel.asked(request.query_params.multi_items(), open_)
    #
    # Reads the feature switches as well, which decide what the rows offer.
    #
    items = attention_items(request, config).items
    readings = _readings(request, config, open_[0] if open_ else "")
    with request.app.state.pool.connection() as connection:
        accepted, _view = db.review_state(connection)
    editable = config.management_writes and session.role == "admin"
    waf_offered = features.is_on(features.WAF_ENGINE)
    patching_offered = features.is_on(features.VIRTUAL_PATCHING)
    tools: tuple[Tool, ...] = ()
    day = ""
    if open_:
        reading = readings[0]
        stored = {view.name: view for view in reading.stored}.get(open_[1])
        shown = {view.name: view for view in reading.running or ()}.get(open_[1]) or stored
        tools = _tools(
            config,
            asked,
            site=shown is not None and shown.protocol in ("http", "https"),
            editable=editable,
            stored=stored is not None,
        )
        day = _day(request, open_[0], shown)
    racks = tuple(
        panel.rack(
            reading,
            asked,
            items=items,
            accepted=accepted,
            editable=editable,
            writes=config.management_writes,
            waf_offered=waf_offered,
            patching_offered=patching_offered,
            reader=session.username,
            tools=tools,
        )
        for reading in readings
    )
    offered = waf_offered or patching_offered
    status_rows = list(read_source(request, config, STATUS_SOURCE)[1])
    interval = config.poller.interval_seconds
    token = request.cookies.get(auth.SESSION_COOKIE, "")
    return TEMPLATES.TemplateResponse(
        request,
        "panel-proxy.html" if open_ else "panel.html",
        {
            "panel": panel.Panel(
                asked=asked,
                alarms=panel.alarms(items),
                racks=racks,
                filters=tuple(
                    one for one in panel.FILTERS if offered or one.key != panel.UNSHIELDED
                ),
            ),
            #
            # As often as the dashboard, and timed from the readings as it is
            # (`dashboard.next_reading`). Not for the demo data, which stands still.
            #
            "refresh_seconds": None
            if config.demo_fixture
            else JOB_SECONDS
            if any(rack.busy for rack in racks)
            else blocked.live_seconds(interval, dashboard.next_reading(status_rows, interval)),
            "day": day,
            "username": session.username,
            "role": session.role,
            "management_writes": config.management_writes,
            "editable": editable,
            "csrf_token": auth.csrf_token(token),
            "section": "panel",
            "classic_page": view_choice.classic_of(asked),
            "demo_fixture": config.demo_fixture,
        },
    )
