"""The panel: every cluster on one page, now, as the next publish leaves it or as it was (B641, B643)."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from haprion.proxy_model import NAME

from haprion_ui import (
    attention,
    auth,
    blocked,
    changes,
    cluster_state,
    dashboard,
    db,
    features,
    jobs,
    next_version,
    objects,
    panel,
    panel_reading,
    proxies,
    traffic_summary,
    view_choice,
)
from haprion_ui.access import config_of, current_session
from haprion_ui.config import Config
from haprion_ui.editor import moved_sentence
from haprion_ui.editor_flow import editor_state, object_moved
from haprion_ui.own_pages import own_page
from haprion_ui.pages.dashboard import checklist_shown
from haprion_ui.pages.proxies import review_count
from haprion_ui.panel_proxy import Tool
from haprion_ui.pending import publish_network
from haprion_ui.reading import INVENTORY_SOURCE, read_source, read_version_objects
from haprion_ui.saved_work import objects_reading_of, saved_network_rows
from haprion_ui.templates import TEMPLATES
from haprion_ui.views import attention_items, attention_jobs

router = APIRouter()
TEMPLATES.env.globals["changes_summary"] = changes.summary
TEMPLATES.env.globals["steps_back"] = panel.BACK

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

    #
    # A newest listing with no `basis` has the working copy's network, which
    # may be published nowhere: it is no version's, and is not shown as one.
    #
    if (
        objects.was_read(newest)
        and newest.result.get("commit") == commit
        and newest.result.get("basis")
        and not newest.warnings
    ):
        return objects.cluster_object_views(newest), ""
    kept = read_version_objects(request, config, cluster, commit)
    if kept is None:
        return None, NOT_YET
    if kept.result is None:
        return None, f"could not be read: {kept.error}"
    listed = kept.result.get("objects")
    found = [objects.object_view(value) for value in (listed if isinstance(listed, list) else ())]
    return tuple(view for view in found if view is not None), ""


def _then(request: Request, config: Config, item: changes.Work, steps: int) -> panel.Then | None:
    """The version so many steps back from what runs, with its proxies; None where none is asked for."""

    if not steps:
        return None
    then = panel.version_before(item.versions, item.state, steps)
    if then.version is None:
        return then
    found, problem = _version(request, config, item.cluster, then.version.expected_commit, item.row)
    said = f"{then.version.version} {problem}." if problem else ""
    return panel.Then(then.version, found, said)


def _readings(
    request: Request, config: Config, shared: changes.Readings, only: str = "", steps: int = 0
) -> list[panel.Reading]:
    """Every cluster's reading, or one's, from the sources the classic pages read."""

    work = [item for item in shared.work if only in ("", item.cluster)]
    clusters = tuple(item.cluster for item in work)
    if not clusters and only:
        raise HTTPException(status_code=404)
    networks = shared.networks
    stale_after = config.poller.stale_after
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
    for item in work:
        cluster, row, state = item.cluster, item.row, item.state
        layers, cluster_changes = item.layers, item.changes
        views = objects.cluster_object_views(row)
        reading = objects_reading_of(row)
        #
        # The network the next publish goes out with, as the publish has it.
        #
        editor = editor_state(request, config, cluster)
        with request.app.state.pool.connection() as connection:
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
                waiting=item.saved,
                versions=item.versions,
                history=item.history,
                then=_then(request, config, item, steps),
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
        return None, panel.NOBODY_SAID
    if served.commit is None:
        return (), f"{served.node} runs no version yet."
    found, problem = _version(request, config, cluster, served.commit, newest)
    return found, f"{panel.version_name(served.version)} {problem}." if problem else ""


@router.get("/changes", response_class=HTMLResponse)
def changes_page(request: Request) -> Response:
    config = config_of(request)
    session = current_session(request)
    if session is None:
        return RedirectResponse("/login", status_code=303)
    if view_choice.drawn(request) != view_choice.PANEL:
        return RedirectResponse("/history", status_code=303)
    readings = changes.read(request, config)
    only = request.query_params.get("cluster", "")
    if only and all(item.cluster != only for item in readings.work):
        raise HTTPException(status_code=404)
    with request.app.state.pool.connection() as connection:
        running = jobs.in_flight(db.recent_jobs(connection), writes=config.management_writes)
    groups = [
        changes.group(request, config, item, running.get(item.cluster))
        for item in sorted(readings.work, key=lambda item: item.cluster.casefold())
        if only in ("", item.cluster)
        and (item.saved or item.drafts or item.deploy or not item.known or item.cluster in running)
    ]
    return TEMPLATES.TemplateResponse(
        request,
        "changes.html",
        {
            "groups": groups,
            "outlooks": {item.cluster: panel.deploy_said(item.state) for item in readings.work},
            #
            # Where a publish or a deploy leads back to. The drawer writes the
            # page behind it here instead (drawer.js).
            #
            "here": own_page(request, f"{request.url.path}?{request.url.query}") or "/changes",
            "change_readings": readings,
            "username": session.username,
            "role": session.role,
            "editable": config.management_writes and session.role == "admin",
            "csrf_token": auth.csrf_token(request.cookies.get(auth.SESSION_COOKIE, "")),
            "section": "history",
        },
    )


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
    asked = request.query_params.get("to", "")
    there = panel.back_to(asked)
    if there is not None:
        to = there.address if view == view_choice.PANEL else view_choice.classic_of(there)
    else:
        to = own_page(request, asked) or ("/panel" if view == view_choice.PANEL else "/")
    response = RedirectResponse(to, status_code=303)
    view_choice.remember(response, view, secure=config.session.cookie_secure)
    return response


@router.get("/panel/{cluster}/{name}", response_class=HTMLResponse)
def panel_proxy(request: Request, cluster: str, name: str) -> Response:
    """One proxy, open: its cable at full length. The panel's filter and place stay in the address."""

    if not NAME.fullmatch(name):
        raise HTTPException(status_code=404)
    return _page(request, (cluster, name))


@router.get("/panel/{cluster}/{name}/yaml", response_class=HTMLResponse)
def panel_yaml(request: Request, cluster: str, name: str) -> Response:
    """One proxy as an earlier version has it written. Of what is stored the proxy's own page says it."""

    if not NAME.fullmatch(name):
        raise HTTPException(status_code=404)
    config = config_of(request)
    session = current_session(request)
    if session is None:
        return RedirectResponse("/login", status_code=303)
    asked = panel.asked(request.query_params.multi_items(), (cluster, name))
    item = next(
        (one for one in changes.read(request, config).work if one.cluster == cluster),
        None,
    )
    then = _then(request, config, item, asked.back) if item else None
    if then is None:
        raise HTTPException(status_code=404)
    return TEMPLATES.TemplateResponse(
        request,
        "panel-yaml.html",
        {
            "cluster": cluster,
            "name": name,
            "then": then,
            "proxy": next((one for one in then.proxies or () if one.name == name), None),
            "back": asked.address,
            "username": session.username,
            "role": session.role,
            "csrf_token": auth.csrf_token(request.cookies.get(auth.SESSION_COOKIE, "")),
            "section": "panel",
        },
    )


MOVED = "These settings have changed since you opened the page."


@router.get("/panel/{cluster}/{name}/settings", response_class=HTMLResponse)
def panel_settings(request: Request, cluster: str, name: str) -> Response:
    """One part of the proxy that is drawn, in the form's words: for who cannot change it, or not there."""

    if not NAME.fullmatch(name):
        raise HTTPException(status_code=404)
    config = config_of(request)
    session = current_session(request)
    if session is None:
        return RedirectResponse("/login", status_code=303)
    #
    # Its time and nothing else: a filter in the address is not this page's.
    #
    time = panel.asked(request.query_params.multi_items()).time
    asked = panel.Asked(time=time, proxy=(cluster, name))
    context = panel_context(request, config, session, asked)
    #
    # Of the cable itself, as it is drawn now. Opened from one that was drawn
    # before, it may have other settings, or be gone: it says so.
    #
    rack = context["panel"].racks[0]
    opened = rack.opened
    part = request.query_params.get("part", "")
    cards = (
        panel_reading.build(part, opened.form, opened.also, opened.steps)
        if opened and opened.form
        else ()
    )
    was = request.query_params.get("of", "")
    moved = bool(was) and was != (opened.of if opened else "")
    if not cards and not moved:
        raise HTTPException(status_code=404)
    marked = {card.kind for card in cards} | {line.kind for card in cards for line in card.lines}
    marked.discard("")
    notes = (
        MOVED if moved else "",
        rack.problem
        if opened is None
        else f"{opened.row.band_said}: {opened.row.band_title}"
        if opened.form is None
        else ""
        if cards
        else "This part is not there any more.",
        *(opened.beyond if opened else ()),
    )
    return TEMPLATES.TemplateResponse(
        request,
        "panel-reading.html",
        {
            **context,
            "cluster": cluster,
            "name": name,
            "cards": cards,
            "marked": marked,
            "notes": tuple(note for note in notes if note),
        },
    )


def _tools(
    config: Config,
    asked: panel.Asked,
    *,
    site: bool,
    editable: bool,
    stored: bool,
    known: bool,
) -> tuple[Tool, ...]:
    """What there is of the open proxy elsewhere, and what can be done with it besides its settings."""

    if asked.proxy is None:
        return ()
    cluster, name = asked.proxy
    if asked.back:
        #
        # The rest is of what runs, or of what comes.
        #
        written = f"/panel/{cluster}/{name}/yaml?{urlencode({'time': asked.time})}"
        return (Tool("YAML", written, drawer=True),) if known else ()
    page = f"/proxies/{cluster}/{name}"
    where = {"cluster": cluster, "object": name}
    logs = config.traffic_logs.enabled
    protected = features.is_on(features.WAF_ENGINE) or features.is_on(features.VIRTUAL_PATCHING)
    changes = editable and stored
    back = urlencode({"back": asked.leads_back(cluster, name)})
    advanced = changes and features.is_on(features.ADVANCED_CONFIG)
    #
    # The same in *Now* and *Next*: nothing moves between them. The classic view is the header's button.
    #
    found = (
        (logs, "Traffic log", f"/logs?{urlencode(where)}&{back}"),
        (
            logs and site and protected,
            "WAF logs",
            f"/waf?{urlencode({'view': 'requests', **where})}&{back}",
        ),
        (stored, "Servers", f"{page}?{back}#servers"),
        (known, "Metrics", f"{page}?{back}#metrics"),
        (stored, "YAML", f"{page}?{back}#yaml"),
        (advanced, "Advanced config", f"{page}?open=advanced&{back}"),
        (changes, "Duplicate", f"/proxies/{cluster}/new?{urlencode({'from': name})}&{back}"),
        (changes, "Remove", f"{page}/remove?{back}"),
    )
    return tuple(Tool(label, href, label == "Remove") for there, label, href in found if there)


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
    sort, chosen = panel.SORTS.chosen(request)
    if sort != panel.SORTS.default:
        asked = replace(asked, sort=sort)
    response = TEMPLATES.TemplateResponse(
        request,
        "panel-proxy.html" if open_ else "panel.html",
        {
            **panel_context(request, config, session, asked),
            "classic_page": view_choice.classic_of(asked),
        },
    )
    #
    # Opened by its address: that chooses it, or its own menu would lead
    # straight out of it again.
    #
    if view_choice.chosen(request) != view_choice.PANEL:
        view_choice.remember(response, view_choice.PANEL, secure=config.session.cookie_secure)
    #
    # A page that keeps itself current asks with the order it has, which is no choice.
    #
    if chosen and "x-haprion-refresh" not in request.headers:
        panel.SORTS.remember(response, sort, secure=config.session.cookie_secure)
    return response


def panel_context(
    request: Request, config: Config, session: db.AuthenticatedSession, asked: panel.Asked
) -> dict[str, Any]:
    """The same reading draws a cable on its own and above its form."""

    open_ = asked.proxy
    #
    # Reads the feature switches as well, which decide what the rows offer.
    #
    items = attention_items(request, config).items
    shared = changes.read(request, config)
    readings = _readings(request, config, shared, open_[0] if open_ else "", asked.back)
    with request.app.state.pool.connection() as connection:
        accepted, _view = db.review_state(connection)
        under_way = db.recent_jobs(connection)
        catching_up = db.clusters_catching_up(
            connection,
            [item.cluster for item in shared.work],
            within=timedelta(seconds=config.poller.interval_seconds * 2),
        )
    editable = config.management_writes and session.role == "admin"
    waf_offered = features.is_on(features.WAF_ENGINE)
    patching_offered = features.is_on(features.VIRTUAL_PATCHING)
    tools: tuple[Tool, ...] = ()
    day = ""
    if open_:
        reading = readings[0]
        stored = {view.name: view for view in reading.stored}.get(open_[1])
        shown = {view.name: view for view in reading.running or ()}.get(open_[1]) or stored
        if asked.back:
            had = reading.then.proxies if reading.then else None
            stored, shown = None, next((one for one in had or () if one.name == open_[1]), None)
        tools = _tools(
            config,
            asked,
            site=shown is not None and shown.protocol in ("http", "https"),
            editable=editable,
            stored=stored is not None,
            known=shown is not None
            or (not asked.back and any(one.name == open_[1] for one in reading.by_hand)),
        )
        day = "" if asked.back else _day(request, open_[0], shown)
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
    checklist, offered_again = (None, False) if open_ else checklist_shown(request, config, session)
    interval = config.poller.interval_seconds
    token = request.cookies.get(auth.SESSION_COOKIE, "")
    return {
        "change_readings": shared,
        "panel": panel.Panel(
            asked=asked,
            alarms=panel.alarms(items),
            racks=racks,
            filters=tuple(one for one in panel.FILTERS if offered or one.key != panel.UNSHIELDED),
        ),
        #
        # As often as the dashboard, and timed from the readings as it is
        # (`dashboard.next_reading`). Not for the demo data, which stands still.
        #
        "refresh_seconds": None
        if config.demo_fixture
        else JOB_SECONDS
        if any(rack.busy for rack in racks)
        else blocked.live_seconds(interval, dashboard.next_reading(shared.status, interval)),
        "being_put_right": attention.being_put_right(
            under_way, catching_up=catching_up, writes=config.management_writes
        ),
        "getting_started": checklist,
        "show_getting_started": offered_again,
        "tools": tools,
        #
        # What still weakens a proxy, as the review counts it.
        #
        "review_count": 0 if open_ else review_count(request, config, session),
        "day": day,
        "username": session.username,
        "role": session.role,
        "management_writes": config.management_writes,
        "editable": editable,
        "csrf_token": auth.csrf_token(token),
        "section": "panel",
        "demo_fixture": config.demo_fixture,
    }
