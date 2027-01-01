"""The proxy pages: the list, the editor, saved changes and what a cluster serves."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from urllib.parse import urlencode
from uuid import UUID, uuid4

from fastapi import APIRouter, Form, HTTPException, Request, Response
from fastapi.responses import (
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
)
from haprion import (
    proxy_model,
    server_state,
)
from haprion.proxy_model import (
    ModelError,
    load_proxy,
)

from haprion_ui import (
    advanced_dialog,
    auth,
    blocked,
    db,
    features,
    form_groups,
    health,
    job_payloads,
    last_requests,
    metrics,
    network,
    object_page,
    objects,
    operations,
    panel,
    protection_review,
    proxies,
    proxy_settings,
    refusals,
    server_card,
    view_choice,
)
from haprion_ui import editor as editor_module
from haprion_ui.access import admin_write_gate, config_of, current_session, forbidden_page
from haprion_ui.config import Config
from haprion_ui.db import AuthenticatedSession
from haprion_ui.editor_flow import (
    SAVED_NOTICE,
    advanced_submit,
    editor_page,
    editor_state,
    editor_submit,
    lookup_again,
    moved_dns_servers,
    removal_basis,
    removal_submit,
    state_reading,
    way_back,
)
from haprion_ui.object_reading import read_object, served_as_written
from haprion_ui.own_pages import LONGEST, own_page
from haprion_ui.path_question import path_question
from haprion_ui.pending import removal_takeovers
from haprion_ui.reading import (
    INVENTORY_SOURCE,
    OBJECTS_SOURCE,
    STATUS_SOURCE,
    listed_clusters,
    read_source,
)
from haprion_ui.refusals import refusal_page
from haprion_ui.saved_work import objects_reading_of, settled_drafts, settled_work, top_layers
from haprion_ui.templates import TEMPLATES
from haprion_ui.views import (
    BLOCKED_NOTICES,
    SERVER_NOTICES,
    posted_form,
    traffic_marks,
)

DISCARD_NOTICE_MINUTES = 10


def _discarded_by(request: Request, actor: str, asked: str) -> str:
    """`asked` when `actor` discarded the only draft of a proxy by that name a moment ago, else "".

    The name travels in the address, and the page says it only where the record
    of what was done says the same (nothing on the page is text out of the
    address).
    """

    if not proxy_model.NAME.fullmatch(asked):
        return ""
    with request.app.state.pool.connection() as connection:
        events = db.audit_events(
            connection,
            actor=actor,
            search=asked,
            since=datetime.now(UTC) - timedelta(minutes=DISCARD_NOTICE_MINUTES),
            limit=20,
        )
    done = any(
        event.action == "discard_draft" and event.detail.get("object") == asked for event in events
    )
    return asked if done else ""


def _nodes_reported(rows: Iterable[Any], cluster: str) -> bool:
    """Whether any node in this cluster answered with a server list at all.

    A cluster nobody has read is not a cluster serving nothing, and the two
    must not come out the same. Without this a poll that had never run made
    every object look undeployed.
    """

    reading = next((row for row in rows if getattr(row, "cluster", None) == cluster), None)
    result = getattr(reading, "result", None)
    nodes = result.get("nodes") if isinstance(result, Mapping) else None
    return any(
        isinstance(entry, Mapping)
        and isinstance(entry.get("status"), Mapping)
        and isinstance(entry["status"].get("servers"), list)
        for entry in (nodes if isinstance(nodes, Sequence) else ())
    )


def proxy_listing(
    request: Request,
    config: Config,
    query: Mapping[str, str],
    *,
    only: str | None = None,
) -> dict[str, Any]:
    """Everything the proxy table draws, for the page, its refresh and the API.

    Read once here rather than twice in two handlers. The refresh replaces
    the rows in place while something is on its way, and a second gathering
    of the same facts would be free to disagree with the first about what a
    row says - which is the disagreement nobody would see until a row
    changed shape halfway through a deploy.
    """

    clusters, inventory_rows = read_source(request, config, INVENTORY_SOURCE)
    overview = proxies.build_proxy_overview(
        clusters,
        inventory_rows,
        stale_after=config.poller.stale_after,
    )
    #
    # One cluster's objects using one VIP, source or group, from the
    # network page's *Used by* (26-10-11). Only that cluster is read at all.
    #
    used = proxies.used_asked(query, clusters)
    if used is not None:
        overview = proxies.ProxyOverview(
            clusters=tuple(view for view in overview.clusters if view.cluster == used.cluster)
        )
    #
    # One cluster, for a reader that wants no other (the API).
    #
    if only is not None:
        overview = proxies.ProxyOverview(
            clusters=tuple(view for view in overview.clusters if view.cluster == only)
        )
    #
    # The listing is built from published frontends, so an object that has
    # been committed but not deployed appears in none of them - which is
    # the object somebody is working on. Carried separately rather than
    # merged into the same table: they are a different state, and half a
    # table of empty ports and backend counts would say so badly.
    #
    _, object_rows = read_source(request, config, OBJECTS_SOURCE)
    rows = {reading.cluster: reading for reading in object_rows}
    #
    # Objects, not frontends. The generator names a frontend after the
    # address and protocol it binds, and every object on that address goes
    # through it - so a listing of frontends showed the implementation
    # rather than the work, and an https object that redirects plain HTTP
    # appeared twice under two names its author never chose.
    #
    #
    # Read before the listing, because the listing asks it what the nodes
    # are serving. The same reading the health lamp uses, and for the same
    # reason: it is measured on the node rather than derived from a release
    # the nodes may not have pulled yet.
    #
    _, health_rows = read_source(request, config, STATUS_SOURCE)
    #
    # Read from the same rows as the lamps. Publishing does not deploy, and
    # the listing was the one page that never said so for an object that
    # was changed rather than added or removed.
    #
    behind = health.clusters_behind(health_rows)
    listed = {}
    served: dict[str, frozenset[str]] = {}
    with request.app.state.pool.connection() as connection:
        #
        # Names a finished removal took away, asked about beside the ones
        # still in the repository. The nodes can only answer about a name
        # somebody names, and these are precisely the names the repository
        # no longer has.
        #
        recent = {
            view.cluster: db.recent_jobs(connection, cluster=view.cluster)
            for view in overview.clusters
        }
    gone = {cluster: objects.removed_names(jobs) for cluster, jobs in recent.items()}
    #
    # Each cluster's objects read out of the cache once per request, not
    # once per use: at ten thousand objects every pass over them cost a
    # sixth of a second (2026-10-01).
    #
    stored = {
        view.cluster: objects.cluster_object_views(rows.get(view.cluster))
        for view in overview.clusters
    }
    #
    # Whose each backend the nodes report is, by the objects' own account
    # and a removal's (B250): a pool's name no longer says.
    #
    owners = {
        view.cluster: health.backend_owners(
            stored[view.cluster], objects.removed_backends(recent[view.cluster])
        )
        for view in overview.clusters
    }
    for view in overview.clusters:
        names = [obj.name for obj in stored[view.cluster]]
        served[view.cluster] = health.served_objects(
            health_rows,
            cluster=view.cluster,
            names=[*names, *gone[view.cluster]],
            owners=owners[view.cluster],
        )
        listed[view.cluster] = objects.listed_objects(
            rows.get(view.cluster),
            view.proxies,
            #
            # `None` where no node said anything, so the hostname match
            # answers instead. Silence is not "nothing is served".
            #
            served=served[view.cluster] if _nodes_reported(health_rows, view.cluster) else None,
            views=stored[view.cluster],
        )
    #
    # What is left of the published inventory once the managed frontends are
    # accounted for above: configuration this platform does not own, where
    # the frontend really is the only thing there is to show.
    #
    unmanaged = {
        view.cluster: () if used else objects.unmanaged_only(view.proxies)
        for view in overview.clusters
    }
    #
    # The passive health answer, per object, for the lamp in the listing.
    # Not a probe: probing is an SSH operation against a node, and a page
    # that ran one per row on every load would turn opening a list into a
    # burst of connections nobody asked for. This is what HAProxy on the
    # nodes has already decided, read out of the same status reading the
    # dashboard draws.
    #
    #
    # Whether the object is checked and whether it leaves from a source
    # address come from the objects helper (B222), not from reading the
    # document here. The second decides which node may answer: only the
    # node holding the address can bind it, and the other reports the
    # backend down.
    #
    backend_lamps = {
        view.cluster: health.object_healths(
            health_rows,
            cluster=view.cluster,
            owners=owners[view.cluster],
            objects={
                #
                # Every listed name is a candidate owner, so a server is
                # never lent to an object whose name is a prefix of another.
                #
                **{other.name: (True, False) for other in listed[view.cluster]},
                **{obj.name: (obj.health_checked, obj.sourced) for obj in stored[view.cluster]},
            },
            redirecting={obj.name for obj in stored[view.cluster] if obj.backend_count == 0},
            out_of_service=health.out_of_service(health_rows, cluster=view.cluster),
        )
        for view in overview.clusters
    }
    #
    # And a step earlier than that: a draft has not reached the cluster
    # repository at all, so it is in neither the inventory nor the objects
    # cache. It is listed for the same reason the waiting objects are - the
    # period when somebody needs to find their work is exactly the period
    # before it is anywhere else - and separately, because "saved here" and
    # "committed but not deployed" are different answers to "where is it".
    #
    with request.app.state.pool.connection() as connection:
        drafts = {
            #
            # One row per object, the one its editor opens: a draft over a
            # saved change (B257), each carrying its stage for the badge.
            #
            view.cluster: tuple(
                top_layers(
                    settled_drafts(
                        connection,
                        view.cluster,
                        objects_reading_of(
                            rows.get(view.cluster),
                            {listing.name for listing in listed[view.cluster]},
                        ),
                    )
                )
            )
            for view in overview.clusters
        }
        #
        # Which of those drafts are already on their way. Publishing is a
        # job, so between the click and the row there is a stretch where
        # the work is neither a draft anybody is still editing nor a
        # published object - and a row that says "Draft" through all of it
        # reads as though the button did nothing.
        #
        #
        # One read per cluster, two questions. `publishing` is what is
        # still trying; `failed` is what stopped and changed nothing - and
        # until the second existed a refused publish said nothing anywhere
        # a person looks, which read as the object turning back into a
        # draft by itself.
        #
        recent = {
            view.cluster: db.recent_jobs(connection, cluster=view.cluster)
            for view in overview.clusters
        }
        publishing = {
            cluster: objects.names_being_published(rows, writes=config.management_writes)
            for cluster, rows in recent.items()
        }
        failed = {cluster: objects.publish_failures(rows) for cluster, rows in recent.items()}
        #
        # Per object, not per cluster. What the nodes are behind on is a
        # release, but which objects that release changed is not: a row that
        # wore the cluster's fact claimed every site had been reconfigured when
        # one had.
        #
        # Read from the status rather than from the jobs. The jobs knew only
        # what this application published recently enough to still be in the
        # listing, so an object changed from the command line, or changed
        # longer ago than the window reaches, wore no badge at all.
        #
        # The jobs are still asked where the releases cannot answer - the
        # nodes run a release built before manifests existed - and only for
        # what they say in the positive. A badge for "could not be
        # compared" was tried and reverted the same afternoon: it landed on
        # every object at once, which is the cluster-wide claim this badge
        # was made per object to avoid.
        #
        reconfigured = {
            view.cluster: objects.awaiting_deploy(
                health.object_states(health_rows, cluster=view.cluster),
                recent[view.cluster],
            )
            for view in overview.clusters
        }
        #
        # And what a finished removal took away that the nodes have not
        # stopped serving. A removal is a publish, so between it and the
        # deploy the object is gone from the repository while the site is
        # still answering - and until this the listing showed neither,
        # which is the one direction it must not fail in.
        #
        removed = {
            view.cluster: objects.removed_awaiting_deploy(
                db.recent_jobs(connection, cluster=view.cluster),
                listed[view.cluster],
                served[view.cluster],
            )
            for view in overview.clusters
        }
    #
    # The three numbers above the table, counted from the table's own rows
    # rather than from published frontends. A frontend is not a proxy
    # anybody wrote - an https object that redirects plain HTTP is two of
    # them, and every object on one address shares one - so the old count
    # disagreed with the list underneath it in both directions.
    #
    #
    # Narrowed last, so the lamps and badges above were worked out against
    # every object, as they are on the whole listing.
    #
    if used is not None:
        chosen = used.names(network.usage(stored[used.cluster]))
        listed[used.cluster] = tuple(
            listing for listing in listed[used.cluster] if listing.name in chosen
        )
    counts = objects.counted(listed, unmanaged)
    return {
        "proxies": overview,
        #
        # Every cluster's stored objects, for the count on *Protection review*'s
        # tab (B517, 12), read here rather than a second time.
        #
        "stored": stored,
        "listed": listed,
        "counts": counts,
        "health": backend_lamps,
        "unmanaged": unmanaged,
        #
        # Every role is shown the drafts: a reader reads what an admin has
        # written and not yet published.
        #
        #
        # Filtered, the table is what the objects say they use: a draft,
        # a publish on its way and a removal have no such answer yet.
        #
        "drafts": drafts if used is None else {},
        "publishing": publishing if used is None else {},
        "behind": behind,
        "reconfigured": reconfigured,
        "unforwarded": {
            view.cluster: health.syslog_unforwarded(health_rows, cluster=view.cluster)
            for view in overview.clusters
        },
        "failed": failed,
        "removed": removed if used is None else {},
        "used": used,
    }


POOL_PREFIX = re.compile(r"^pool-([1-9][0-9]{0,2})-(.+)$")


def _opened(asked: str) -> str:
    """The group or the route `?open=` names; a route is named by its match and path."""

    return asked if asked.startswith("route:") else _known(asked, form_groups.GROUPS)


def _known(asked: str, names: Mapping[str, object]) -> str:
    """`asked` where it names one of `names`, or one of them in a further pool (B578), else "".

    A further pool's group and field are the first pool's under `pool-<n>-`.
    """

    found = POOL_PREFIX.fullmatch(asked)
    return asked if asked in names or (found and found.group(2) in names) else ""


def _review(
    request: Request,
    config: Config,
    session: AuthenticatedSession,
    *,
    clusters: Sequence[proxies.ProxyClusterView],
    stored: Mapping[str, Sequence[objects.ObjectView]],
    unmanaged: Mapping[str, Sequence[proxies.ProxyView]],
    read: Mapping[str, Iterable[str]] | None = None,
) -> protection_review.Review:
    """*Protection review* from what the page has read (B517, 12).

    `read` is every name in each cluster with good readings of its objects and
    its inventory; an acceptance of an object they no longer hold is forgotten
    when the page is viewed. An object removed and made again under its name between two
    views keeps its acceptance, and a changed weakness reopens the row anyway.
    """

    with request.app.state.pool.connection() as connection:
        acks, view = db.review_state(connection)
        if read is not None:
            present = {cluster: frozenset(names) for cluster, names in read.items()}
            gone = protection_review.gone(acks, present)
            if gone:
                db.forget_review_acks(connection, gone)
                connection.commit()
                acks = {key: ack for key, ack in acks.items() if key not in gone}
    return protection_review.review(
        [(view_.cluster, view_.accent, view_.tone) for view_ in clusters],
        stored,
        unmanaged,
        acks,
        view,
        waf_offered=features.is_on(features.WAF_ENGINE),
        patching_offered=features.is_on(features.VIRTUAL_PATCHING),
        editable=config.management_writes and session.role == "admin",
    )


def review_count(request: Request, config: Config, session: AuthenticatedSession) -> int:
    """How many rows wait on *Protection review*, for the link to it."""

    clusters, stored, unmanaged, _ = _review_page_inputs(request)
    return _review(
        request, config, session, clusters=clusters, stored=stored, unmanaged=unmanaged
    ).count


def review_row(
    request: Request, config: Config, session: AuthenticatedSession, cluster: str, name: str
) -> protection_review.ReviewRow | None:
    """One proxy as *Protection review* has it, for the editor that is opened at a gap."""

    clusters, stored, unmanaged, _ = _review_page_inputs(request)
    review = _review(
        request, config, session, clusters=clusters, stored=stored, unmanaged=unmanaged
    )
    return protection_review.row_of(review, cluster, name)


def _reviewed(request: Request, return_to: str) -> Response:
    """Back to the page it was accepted or undone on."""

    return RedirectResponse(own_page(request, return_to) or "/proxies/review", status_code=303)


router = APIRouter()


def _review_page_inputs(
    request: Request,
) -> tuple[
    Sequence[proxies.ProxyClusterView],
    dict[str, tuple[objects.ObjectView, ...]],
    dict[str, tuple[proxies.ProxyView, ...]],
    dict[str, list[str]],
]:
    """The clusters, their stored objects and their proxies written by hand."""

    config = config_of(request)

    clusters, inventory_rows = read_source(request, config, INVENTORY_SOURCE)
    inventories = list(inventory_rows)
    overview = proxies.build_proxy_overview(
        clusters, inventories, stale_after=config.poller.stale_after
    )
    inventory = {reading.cluster: reading for reading in inventories}
    _, object_rows = read_source(request, config, OBJECTS_SOURCE)
    rows = {reading.cluster: reading for reading in object_rows}
    stored = {
        view.cluster: objects.cluster_object_views(rows.get(view.cluster))
        for view in overview.clusters
    }
    unmanaged = {view.cluster: objects.unmanaged_only(view.proxies) for view in overview.clusters}
    read = {
        cluster: [
            *(entry.name for entry in stored[cluster]),
            *(proxy.name for proxy in unmanaged[cluster]),
        ]
        for cluster in stored
        #
        # Both readings good, or the cluster is not read at all: the stored
        # objects come from one, the proxies written by hand from the other,
        # and a name missing from a failed one is not a name gone (26-11-20).
        #
        if objects.was_read(rows.get(cluster)) and objects.was_read(inventory.get(cluster))
    }
    return overview.clusters, stored, unmanaged, read


@router.get("/proxies/review", response_class=HTMLResponse)
def protection_review_page(request: Request) -> Response:
    config = config_of(request)
    session = current_session(request)
    if session is None:
        return RedirectResponse("/login", status_code=303)
    token = request.cookies.get(auth.SESSION_COOKIE, "")
    clusters, stored, unmanaged, read = _review_page_inputs(request)
    review = _review(
        request,
        config,
        session,
        clusters=clusters,
        stored=stored,
        unmanaged=unmanaged,
        read=read,
    )
    return TEMPLATES.TemplateResponse(
        request,
        "proxy-review.html",
        {
            "username": session.username,
            "role": session.role,
            "csrf_token": auth.csrf_token(token),
            "section": "proxies",
            "proxy_view": "review",
            "review": review,
            "review_count": review.count,
            "can_change": config.management_writes and session.role == "admin",
            "management_writes": config.management_writes,
            "demo_fixture": config.demo_fixture,
        },
    )


@router.get("/proxies/last-request", response_class=HTMLResponse)
def last_requests_page(request: Request) -> Response:
    config = config_of(request)
    session = current_session(request)
    if session is None:
        return RedirectResponse("/login", status_code=303)
    token = request.cookies.get(auth.SESSION_COOKIE, "")
    clusters, stored, unmanaged, _ = _review_page_inputs(request)
    review = _review(
        request, config, session, clusters=clusters, stored=stored, unmanaged=unmanaged
    )
    with request.app.state.pool.connection() as connection:
        asked = {
            view.cluster: db.read_pool_requests(connection, cluster=view.cluster)
            for view in clusters
        }
        not_logged_from = {
            row.cluster: [str(source) for source in row.result.get("not_logged_from") or ()]
            for row in db.cluster_settings(connection)
        }
    sort, chosen = last_requests.TABLE.chosen(request)
    paging = proxies.pages_asked(request.query_params)
    response = TEMPLATES.TemplateResponse(
        request,
        "proxy-last-requests.html",
        {
            "username": session.username,
            "role": session.role,
            "csrf_token": auth.csrf_token(token),
            "section": "proxies",
            "proxy_view": "last-request",
            "review_count": review.count,
            "clusters": last_requests.view(
                [(view.cluster, view.accent, view.tone) for view in clusters],
                stored,
                unmanaged,
                asked,
                now=datetime.now(UTC),
                not_logged_from=not_logged_from,
                sort=sort,
                paging=paging,
            ),
            "sorts": last_requests.TABLE.links(sort),
            "paging": paging,
            "path": last_requests.TABLE.path,
            "management_writes": config.management_writes,
            "demo_fixture": config.demo_fixture,
        },
    )
    if chosen:
        last_requests.TABLE.remember(response, sort, secure=config.session.cookie_secure)
    return response


def _review_write(request: Request, csrf_token: str) -> AuthenticatedSession | Response:
    config = config_of(request)
    gate = admin_write_gate(config, request)
    if not isinstance(gate, AuthenticatedSession):
        return gate
    token = request.cookies.get(auth.SESSION_COOKIE, "")
    if not auth.csrf_token_is_valid(token, csrf_token):
        return forbidden_page(request, config)
    return gate


@router.post("/proxies/review/accept")
def protection_review_accept(
    request: Request,
    cluster: Annotated[str, Form(max_length=64)],
    name: Annotated[str, Form(max_length=256)],
    csrf_token: Annotated[str, Form(max_length=128)] = "",
    return_to: Annotated[str, Form(max_length=LONGEST)] = "",
    seen: Annotated[list[str] | None, Form(max_length=64)] = None,
) -> Response:
    config = config_of(request)
    gate = _review_write(request, csrf_token)
    if not isinstance(gate, AuthenticatedSession):
        return gate
    clusters, stored, unmanaged, _ = _review_page_inputs(request)
    review = _review(request, config, gate, clusters=clusters, stored=stored, unmanaged=unmanaged)
    #
    # Accepted with the marks the page showed that the row still has: one that
    # came since it was drawn is not one anybody looked at, and is left open.
    #
    row = protection_review.row_of(review, cluster, name)
    looked_at = [key for key in row.keys if key in (seen or ())] if row is not None else []
    if row is not None and looked_at and row.state != "accepted":
        with request.app.state.pool.connection() as connection:
            # Somebody else may have accepted more of them since: that stands.
            before = db.review_state(connection)[0].get((cluster, name))
            held = before.weaknesses if before is not None else frozenset()
            looked_at = [key for key in row.keys if key in looked_at or key in held]
            db.accept_review(
                connection, cluster=cluster, subject=name, weaknesses=looked_at, actor=gate.username
            )
            db.record_audit_event(
                connection,
                actor=gate.username,
                action="protection_review_accepted",
                cluster=cluster,
                detail={"cluster": cluster, "subject": name, "weaknesses": looked_at},
            )
            connection.commit()
    return _reviewed(request, return_to)


@router.post("/proxies/review/undo")
def protection_review_undo(
    request: Request,
    cluster: Annotated[str, Form(max_length=64)],
    name: Annotated[str, Form(max_length=256)],
    csrf_token: Annotated[str, Form(max_length=128)] = "",
    return_to: Annotated[str, Form(max_length=LONGEST)] = "",
) -> Response:
    gate = _review_write(request, csrf_token)
    if not isinstance(gate, AuthenticatedSession):
        return gate
    with request.app.state.pool.connection() as connection:
        if db.undo_review(connection, cluster=cluster, subject=name):
            db.record_audit_event(
                connection,
                actor=gate.username,
                action="protection_review_undone",
                cluster=cluster,
                detail={"cluster": cluster, "subject": name},
            )
        connection.commit()
    return _reviewed(request, return_to)


@router.post("/proxies/review/view")
def protection_review_view(
    request: Request,
    switch: Annotated[str, Form(max_length=16)],
    on: Annotated[str, Form(max_length=1)],
    cluster: Annotated[str, Form(max_length=64)] = "",
    csrf_token: Annotated[str, Form(max_length=128)] = "",
) -> Response:
    """One of the view's switches, shared by everybody who opens it."""

    gate = _review_write(request, csrf_token)
    if not isinstance(gate, AuthenticatedSession):
        return gate
    if switch not in ("clean", "cluster") or on not in ("0", "1"):
        return PlainTextResponse("Bad request", status_code=400)
    with request.app.state.pool.connection() as connection:
        _, view = db.review_state(connection)
        hidden = set(view.hidden_clusters)
        if switch == "cluster" and cluster:
            (hidden.discard if on == "1" else hidden.add)(cluster)
        changed = db.ReviewView(
            show_clean=(on == "1") if switch == "clean" else view.show_clean,
            hidden_clusters=frozenset(hidden),
        )
        if changed != view:
            db.set_review_view(connection, changed, actor=gate.username)
            db.record_audit_event(
                connection,
                actor=gate.username,
                action="protection_review_view",
                detail={
                    "show_clean": changed.show_clean,
                    "hidden_clusters": sorted(changed.hidden_clusters),
                },
            )
        connection.commit()
    return RedirectResponse("/proxies/review", status_code=303)


def _proxy_listing(request: Request) -> dict[str, Any]:
    config = config_of(request)
    return proxy_listing(request, config, request.query_params)


@router.get("/proxies", response_class=HTMLResponse)
def proxy_overview(request: Request) -> Response:
    config = config_of(request)
    session = current_session(request)
    if session is None:
        return RedirectResponse("/login", status_code=303)
    if view_choice.drawn(request) == view_choice.PANEL:
        #
        # The list is the panel. What the network page counts is asked for by
        # name in one cluster, in words the panel's filter knows (`vip:main`).
        # It counts what is published, deployed or not, which is *Next*.
        #
        used = proxies.used_asked(request.query_params, listed_clusters(request, config))
        if used is None:
            return RedirectResponse("/panel", status_code=303)
        words = "cluster:" + used.cluster + " " + used.kind + ":" + used.value
        return RedirectResponse(
            "/panel?" + urlencode({"time": panel.NEXT, "q": words}), status_code=303
        )
    token = request.cookies.get(auth.SESSION_COOKIE, "")
    listing = _proxy_listing(request)
    sort, asked = proxies.TABLE.chosen(request)
    review = _review(
        request,
        config,
        session,
        clusters=listing["proxies"].clusters,
        stored=listing["stored"],
        unmanaged=listing["unmanaged"],
    )
    response = TEMPLATES.TemplateResponse(
        request,
        "proxies.html",
        {
            "username": session.username,
            "role": session.role,
            "csrf_token": auth.csrf_token(token),
            **listing,
            "section": "proxies",
            "discarded": _discarded_by(
                request, session.username, request.query_params.get("discarded", "")
            ),
            "management_writes": config.management_writes,
            "demo_fixture": config.demo_fixture,
            "proxy_sort": sort,
            "proxy_sorts": proxies.TABLE.links(
                sort, listing["used"].query() if listing["used"] else None
            ),
            "proxy_paging": proxies.pages_asked(request.query_params),
            "proxy_view": "all",
            "review_count": review.count,
        },
    )
    if asked:
        proxies.TABLE.remember(response, sort, secure=config.session.cookie_secure)
    return response


#
# The rows on their own, so a listing can catch up without the page being
# drawn again. A row moves for reasons that happen elsewhere - a publish
# finishes, a deploy reaches the nodes - and until this existed the only
# way to see it was to reload, which loses the scroll position and blinks
# the whole page for one changed cell.
#
# Rendered from the same macro the page uses, and never from a second copy
# of the markup. What comes back is markup for a `tbody` and the three
# numbers above it; the browser puts each where it belongs.
#
@router.get("/proxies/rows")
def proxy_rows(request: Request) -> Response:
    session = current_session(request)
    if session is None:
        return JSONResponse({"detail": "not signed in"}, status_code=401)
    listing = _proxy_listing(request)
    #
    # Fetched by name because a template module carries no type: the macro
    # is declared in the template and the checker cannot see it. The name
    # is bound to a test, which is what actually keeps the two in step.
    #
    template: Any = TEMPLATES.env.get_template("_proxy-rows.html").module
    macro = template.proxy_rows
    #
    # In the order the page was drawn in: the cookie the heading set comes
    # with this request too.
    #
    order, _asked = proxies.TABLE.chosen(request)
    clusters = {
        view.cluster: str(
            macro(
                view.cluster,
                listing["drafts"].get(view.cluster, ()),
                listing["publishing"].get(view.cluster, ()),
                listing["listed"].get(view.cluster, ()),
                listing["unmanaged"].get(view.cluster, ()),
                listing["health"].get(view.cluster, {}),
                listing["removed"].get(view.cluster, ()),
                listing["failed"].get(view.cluster, {}),
                listing["reconfigured"].get(view.cluster, frozenset())
                if view.cluster in listing["behind"]
                else frozenset(),
                order,
                proxies.pages_asked(request.query_params),
                listing["unforwarded"].get(view.cluster, ()),
                listing["used"],
            )
        )
        for view in listing["proxies"].clusters
    }
    counts = listing["counts"]
    return JSONResponse(
        {
            "clusters": clusters,
            "counts": {
                "published": counts.published,
                "managed": counts.managed,
                "unmanaged": counts.unmanaged,
            },
        }
    )


#
# Declared above `/proxies/{cluster}/{name}`, and the order is the whole
# reason it works: both are two segments, and the router takes the first
# that matches, so a route declared after it would never be reached and
# `new` would open the detail page for an object nobody has.
#
@router.get("/proxies/{cluster}/new", response_class=HTMLResponse)
def new_object_form(request: Request, cluster: str) -> Response:
    config = config_of(request)
    #
    # `?from=` is *Duplicate* on a stored proxy (B496, 2): the new form
    # starts from that proxy as it is stored.
    #
    return editor_page(
        request, config, cluster, "", None, copy_from=request.query_params.get("from", "")
    )


@router.post("/proxies/{cluster}/new", response_class=HTMLResponse)
def new_object_submit(
    request: Request,
    cluster: str,
    form: Annotated[editor_module.ObjectForm, Form()],
) -> Response:
    config = config_of(request)
    return editor_submit(request, config, cluster, "", form)


@router.get("/proxies/{cluster}/{name}/edit", response_class=HTMLResponse)
def edit_object_form(request: Request, cluster: str, name: str) -> Response:
    config = config_of(request)
    #
    # The form and its heading say the name the address gives, so only a
    # name a proxy can have is answered (O2-P3-1).
    #
    if not proxy_model.NAME.fullmatch(name):
        return PlainTextResponse("Not found", status_code=404)
    saved = request.query_params.get("saved") == "1"
    return editor_page(
        request,
        config,
        cluster,
        name,
        None,
        #
        # A group to open and a field to focus, from a link such as a
        # mark on *Protection review* (B517, 12): only names the form has.
        #
        open_group=_opened(request.query_params.get("open", "")),
        focus_field=_known(request.query_params.get("focus", ""), editor_module.FIELD_LABELS),
        #
        # The card under it says which: a draft or saved changes (B257).
        #
        notice=SAVED_NOTICE if saved else "",
    )


@router.post("/proxies/{cluster}/{name}/edit", response_class=HTMLResponse)
def edit_object_submit(
    request: Request,
    cluster: str,
    name: str,
    form: Annotated[editor_module.ObjectForm, Form()],
) -> Response:
    config = config_of(request)
    if not proxy_model.NAME.fullmatch(name):
        return PlainTextResponse("Not found", status_code=404)
    return editor_submit(request, config, cluster, name, form)


#
# *Publish again* beside the warning that a dns server's name has moved
# (B253): the stored object, published as the editor would publish it, so
# the name is looked up again. Nothing here bypasses the editor's checks.
#
@router.post("/proxies/{cluster}/{name}/lookup", response_class=HTMLResponse)
def lookup_object_again(
    request: Request,
    cluster: str,
    name: str,
    csrf_token: Annotated[str, Form()] = "",
) -> Response:
    config = config_of(request)
    return lookup_again(request, config, cluster, name, csrf_token)


#
# Removing an object. Declared before `/proxies/{cluster}/{name}` for the
# reason `new` is: the router takes the first route that matches, and both
# are two segments.
#
# It is a page of its own rather than a fifth button in the editor. It is
# the one action here that takes a site off the internet, going back cannot
# undo it, and a confirmation inside a browser dialog is one people click
# through without reading.
#
@router.get("/proxies/{cluster}/{name}/remove", response_class=HTMLResponse)
def remove_object_form(request: Request, cluster: str, name: str) -> Response:
    config = config_of(request)
    session = current_session(request)
    if session is None:
        return RedirectResponse("/login", status_code=303)
    if not config.management_writes:
        #
        # 404 and not 403, for the reason `/operations` gives: an
        # installation that does not do management writes has no editor,
        # and saying "forbidden" would announce one waiting to be switched
        # on.
        #
        return PlainTextResponse("Not found", status_code=404)
    if session.role != "admin":
        return forbidden_page(request, config)
    state = editor_state(request, config, cluster)
    stored = next((view for view in state.stored if view.name == name), None)
    if stored is None:
        return refusal_page(
            request,
            config,
            "This cluster has no proxy of that name to remove.",
            back="/proxies",
        )
    token = request.cookies.get(auth.SESSION_COOKIE, "")
    with request.app.state.pool.connection() as connection:
        work = settled_work(connection, cluster, name, state_reading(state))
    takeovers = removal_takeovers(request, state, cluster, name)
    taken = {takeover.hostname for takeover in takeovers}
    return TEMPLATES.TemplateResponse(
        request,
        "remove.html",
        {
            "username": session.username,
            "role": session.role,
            "csrf_token": auth.csrf_token(token),
            "cluster": cluster,
            "name": name,
            "basis": removal_basis(state, work, name),
            "takeovers": takeovers,
            "stopped": [name for name in stored.hostnames if name not in taken],
            "back": way_back(request),
            "section": "proxies",
            "management_writes": config.management_writes,
            "demo_fixture": config.demo_fixture,
        },
    )


@router.post("/proxies/{cluster}/{name}/remove", response_class=HTMLResponse)
def remove_object_submit(
    request: Request,
    cluster: str,
    name: str,
    object_fingerprint: Annotated[str, Form(max_length=64)] = "",
    saved_revision: Annotated[str, Form(max_length=16)] = "",
    expected_revision: Annotated[str, Form(max_length=16)] = "",
    csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
) -> Response:
    config = config_of(request)
    basis = {
        "object_fingerprint": object_fingerprint,
        "saved_revision": saved_revision,
        "expected_revision": expected_revision,
    }
    return removal_submit(request, config, cluster, name, csrf_token, basis)


#
# The advanced config dialog's *Check* and *Save* (Fas 17, B223). Answered
# with the part of the dialog that changes, never with a page: the dialog
# is the only way in (decided 2026-10-01), and a page of its own would be a
# second editor for the same draft.
#
@router.post("/proxies/{cluster}/{name}/advanced", response_class=HTMLResponse)
def advanced_config_submit(
    request: Request,
    cluster: str,
    name: str,
    action: Annotated[str, Form(max_length=16)] = "check",
    advanced: Annotated[str, Form()] = "",
    handwritten_pool: Annotated[bool, Form()] = False,
    expected_revision: Annotated[str, Form(max_length=16)] = "",
    object_fingerprint: Annotated[str, Form(max_length=64)] = "",
    csrf_token: Annotated[str, Form(max_length=128, alias=auth.CSRF_FIELD)] = "",
) -> Response:
    config = config_of(request)
    return advanced_submit(
        request,
        config,
        cluster,
        name,
        action=action,
        text=advanced,
        handwritten=handwritten_pool,
        expected_revision=expected_revision,
        object_fingerprint=object_fingerprint,
        csrf_token=csrf_token,
    )


@router.get("/proxies/{cluster}/{name}/servers/left")
def proxy_servers_left(request: Request, cluster: str, name: str) -> Response:
    """What the object's pools have left without the servers named (B635, 29).

    Asked for as the boxes on *Servers* are ticked. The engine's words, as
    `haprion-server-state --check` prints them; a line is said for a pool
    that keeps no server known to be healthy, and none is no line.
    """

    config = config_of(request)

    if current_session(request) is None:
        return PlainTextResponse("Sign in", status_code=401)
    clusters = listed_clusters(request, config)
    if cluster not in clusters or not proxy_model.NAME.fullmatch(name):
        return PlainTextResponse("Not found", status_code=404)
    reading = read_object(request, config, clusters, cluster, name)
    stored = reading.detail.stored
    if stored is None:
        return PlainTextResponse("Not found", status_code=404)
    try:
        lines = server_card.left(
            load_proxy(name, stored.document.encode()),
            reading.status_rows,
            request.query_params.getlist("server"),
            cluster=cluster,
            current=served_as_written(reading),
            sourced=reading.written is not None and reading.written.sourced,
            stale_after=config.poller.stale_after,
        )
    except (ModelError, server_state.ServerStateError):
        return PlainTextResponse("Unknown server", status_code=400)
    return JSONResponse({"lines": lines})


@router.post("/proxies/{cluster}/{name}/servers")
def proxy_servers(
    request: Request,
    cluster: str,
    name: str,
    csrf_token: Annotated[str, Form(max_length=128)],
    idempotency_key: Annotated[str, Form(max_length=64)],
    state: Annotated[str, Form(max_length=16)],
) -> Response:
    """Queue drain, maintenance or ready for the ticked servers (B263).

    The helper finds every server in the object's newest version again
    before a node is asked, so what is checked here is the shape only.
    """

    config = config_of(request)

    gate = admin_write_gate(config, request)
    if not isinstance(gate, AuthenticatedSession):
        return gate
    token = request.cookies.get(auth.SESSION_COOKIE, "")
    if not auth.csrf_token_is_valid(token, csrf_token):
        return forbidden_page(request, config)
    listed = next((one for one in listed_clusters(request, config) if one == cluster), None)
    if listed is None or not proxy_model.NAME.fullmatch(name):
        return PlainTextResponse("Not found", status_code=404)
    try:
        key = UUID(idempotency_key)
    except ValueError:
        return PlainTextResponse("A request key is required", status_code=400)
    back = "/proxies/" + listed + "/" + name
    posted = posted_form(request)
    chosen = job_payloads.chosen_servers(posted.getlist("server"))
    if not chosen:
        return RedirectResponse(back + "?servers=none", status_code=303)
    payload = job_payloads.server_state(name, chosen, state)
    try:
        operations.prepare(
            operation=server_state.OPERATION,
            cluster=listed,
            request_id=uuid4(),
            payload=payload,
        )
    except operations.BadPayload:
        return PlainTextResponse("Invalid operation parameters", status_code=400)
    with request.app.state.pool.connection() as connection:
        try:
            job = db.queue_job(
                connection,
                operation=server_state.OPERATION,
                cluster=listed,
                payload=payload,
                idempotency_key=key,
            )
        except db.ClusterBusy as busy:
            connection.rollback()
            return RedirectResponse(back + "?servers=" + refusals.busy_query(busy), status_code=303)
        db.record_audit_event(
            connection,
            actor=gate.username,
            action="queue_job",
            cluster=listed,
            request_id=job.request_id,
            detail={
                "operation": server_state.OPERATION,
                "job": job.id,
                "object": name,
                "state": state,
                "servers": chosen,
            },
        )
        connection.commit()
    return RedirectResponse(back, status_code=303)


@router.post("/proxies/{cluster}/{name}/unblock")
def proxy_unblock(
    request: Request,
    cluster: str,
    name: str,
    csrf_token: Annotated[str, Form(max_length=128)],
    idempotency_key: Annotated[str, Form(max_length=64)],
) -> Response:
    """Queue lifting the object's blocks on the ticked addresses (B271, B525).

    The helper reads each address and the object's newest version again
    before a node is asked; what is checked here is the shape only.
    """

    config = config_of(request)

    gate = admin_write_gate(config, request)
    if not isinstance(gate, AuthenticatedSession):
        return gate
    token = request.cookies.get(auth.SESSION_COOKIE, "")
    if not auth.csrf_token_is_valid(token, csrf_token):
        return forbidden_page(request, config)
    listed = next((one for one in listed_clusters(request, config) if one == cluster), None)
    if listed is None or not proxy_model.NAME.fullmatch(name):
        return PlainTextResponse("Not found", status_code=404)
    try:
        key = UUID(idempotency_key)
    except ValueError:
        return PlainTextResponse("A request key is required", status_code=400)
    back = "/proxies/" + listed + "/" + name
    posted = posted_form(request)
    payload = blocked.unblock_payload(name, posted.getlist("address"))
    if not payload["addresses"]:
        return RedirectResponse(back + "?blocked=none", status_code=303)
    try:
        operations.prepare(
            operation=server_state.UNBLOCK_OPERATION,
            cluster=listed,
            request_id=uuid4(),
            payload=payload,
        )
    except operations.BadPayload:
        return PlainTextResponse("Invalid operation parameters", status_code=400)
    with request.app.state.pool.connection() as connection:
        try:
            job = db.queue_job(
                connection,
                operation=server_state.UNBLOCK_OPERATION,
                cluster=listed,
                payload=payload,
                idempotency_key=key,
            )
        except db.ClusterBusy as busy:
            connection.rollback()
            return RedirectResponse(back + "?blocked=" + refusals.busy_query(busy), status_code=303)
        db.record_audit_event(
            connection,
            actor=gate.username,
            action="queue_job",
            cluster=listed,
            request_id=job.request_id,
            detail={
                "operation": server_state.UNBLOCK_OPERATION,
                "job": job.id,
                "object": name,
                "addresses": payload["addresses"],
            },
        )
        connection.commit()
    return RedirectResponse(back, status_code=303)


def _under_its_cable(
    request: Request, config: Config, session: AuthenticatedSession, cluster: str, name: str
) -> dict[str, Any]:
    # The panel counts the review's rows, which are read here.
    from haprion_ui.pages.panel import panel_context

    back = way_back(request)
    #
    # The form holds the newest settings, and an earlier version is not where they are.
    #
    asked = panel.Asked(
        time=back.time if back and not back.back else panel.NOW, proxy=(cluster, name)
    )
    return {
        **panel_context(request, config, session, asked),
        "back_address": back.address if back else asked.address,
    }


@router.get("/proxies/{cluster}/{name}", response_class=HTMLResponse)
def proxy_object(request: Request, cluster: str, name: str) -> Response:
    """One proxy as it is written, beside the row the nodes are serving.

    Every role reads it: a reader sees what an admin sees, without the
    buttons and forms that change something.
    """

    config = config_of(request)

    session = current_session(request)
    if session is None:
        return RedirectResponse("/login", status_code=303)
    token = request.cookies.get(auth.SESSION_COOKIE, "")
    clusters = listed_clusters(request, config)
    if cluster not in clusters:
        raise HTTPException(status_code=404)
    reading = read_object(request, config, clusters, cluster, name)
    detail, written, described = reading.detail, reading.written, reading.described
    status_rows, object_rows = reading.status_rows, reading.object_rows
    #
    # A draft makes a name a page too. An object that has only ever been
    # written here is stored nowhere and served nowhere, and without this it
    # would be a 404 - which is what somebody would meet immediately after
    # saving their first draft of it.
    #
    with request.app.state.pool.connection() as connection:
        #
        # `detail.stored` is this cluster's own reading of the object, so a
        # draft whose publish has finished is kept until that reading shows
        # it. Otherwise the page loses both between the job and the poll.
        #
        work = settled_work(
            connection,
            cluster,
            name,
            objects_reading_of(
                next((row for row in object_rows if row.cluster == cluster), None),
                {name} if detail.stored else set(),
            ),
        )
    draft = work.top
    #
    # A name that is neither stored, nor served, nor drafted is not a page.
    # Rendering an empty detail for any string would make every typo look
    # like a proxy somebody had deleted.
    #
    if detail.stored is None and detail.published is None and detail.available and not draft:
        raise HTTPException(status_code=404)
    #
    # What the advanced config dialog opens with: the draft's text when there
    # is a draft, as the editor opens the draft (Fas 17). Read whatever the
    # switch says, because the page says an object carries text either way
    # (B224) - the switch only hides the button.
    #
    base = (
        draft.yaml
        if draft is not None and not draft.deleted
        else (detail.stored.document if detail.stored is not None else "")
    )
    advanced = advanced_dialog.opened(base) if base else None
    #
    # Read with the engine's own reader, so nothing here holds a second
    # opinion about what the file says.
    #
    proxy: proxy_model.Proxy | None = None
    if detail.stored is not None:
        try:
            proxy = load_proxy(name, detail.stored.document.encode())
        except ModelError:
            proxy = None
    servers = (
        object_page.servers_of(request, cluster, name, proxy, reading)
        if proxy is not None
        else object_page.Servers()
    )
    traffic = object_page.traffic_of(
        request,
        cluster,
        name,
        proxy,
        detail.published.backends if detail.published else (),
        status_rows,
    )
    window = traffic.window
    settings = (
        proxy_settings.of(
            detail.stored.document,
            vip=" ".join(
                (("default " if detail.vip_is_default else "") + f"VIP {detail.vip}").split()
            )
            + (f", {detail.vip_address}" if detail.vip_address else "")
            if detail.vip
            else "",
            groups=None if described is None else [group.name for group in described.groups],
            opened=draft.yaml if draft is not None and not draft.deleted else None,
            waf_offered=features.is_on(features.WAF_ENGINE)
            or features.is_on(features.VIRTUAL_PATCHING),
        )
        if detail.stored is not None and proxy is not None
        else None
    )
    #
    # The addresses the object blocks, by dynamic blocking or a rule (B271, B525).
    #
    blocked_card = blocked.object_card(status_rows, cluster=cluster, name=name)
    blocking = object_page.is_blocking(blocked_card, proxy)
    work_now = (
        object_page.work_on(request, cluster, name)
        if servers.card is not None or blocking
        else object_page.Work()
    )
    in_panel = view_choice.drawn(request) == view_choice.PANEL
    #
    # The proxy's own cable above it, from the reading that draws the panel.
    #
    drawing = _under_its_cable(request, config, session, cluster, name) if in_panel else {}
    return TEMPLATES.TemplateResponse(
        request,
        "panel-object.html" if in_panel else "object.html",
        {
            **drawing,
            "dns_moved": moved_dns_servers(status_rows, cluster=cluster, pools=traffic.served),
            "in_maintenance": name in health.out_of_service(status_rows, cluster=cluster),
            "maintenance_label": health.MAINTENANCE_LABEL,
            "servers": servers.card,
            "server_set_by": servers.set_by,
            "server_shared": servers.shared,
            "servers_notice": SERVER_NOTICES.get(request.query_params.get("servers", "")),
            "servers_notice_tone": refusals.BUSY_TONES.get(request.query_params.get("servers", "")),
            "servers_busy": work_now.servers_busy,
            "blocked_busy": work_now.blocked_busy,
            "servers_held": work_now.servers_held,
            "blocked_held": work_now.blocked_held,
            "cluster_busy": work_now.cluster_busy,
            "servers_missed": work_now.servers_missed,
            "blocked": blocked_card,
            "blocking": blocking,
            "blocked_read": blocked.is_read(
                status_rows, cluster=cluster, stale_after=config.poller.stale_after
            ),
            "blocked_notice": BLOCKED_NOTICES.get(request.query_params.get("blocked", "")),
            "blocked_notice_tone": refusals.BUSY_TONES.get(request.query_params.get("blocked", "")),
            "blocked_missed": work_now.blocked_missed,
            "time_left": blocked.time_left,
            "live_seconds": (
                blocked.live_seconds(
                    config.poller.interval_seconds,
                    blocked.next_change(status_rows, (cluster,)),
                )
                if blocking and not config.demo_fixture
                else None
            ),
            "username": session.username,
            "role": session.role,
            "editable": config.management_writes and session.role == "admin",
            "csrf_token": auth.csrf_token(token),
            "section": "panel" if in_panel else "proxies",
            "object": detail,
            #
            # HTTP/3 is the VIP's (B280); an https object served on one that
            # has it says so, since nothing in the object does.
            #
            "http3_vip": next(
                (
                    item.name
                    for item in (described.vips if described else ())
                    if item.http3
                    and item.name == detail.vip
                    and written is not None
                    and written.protocol == "https"
                ),
                None,
            ),
            #
            # The exact names other objects answer under this one's
            # subdomain (B278): theirs, wholly, and said here.
            #
            "answered_elsewhere": objects.answered_elsewhere(
                name,
                detail.stored.hostnames if detail.stored is not None else (),
                objects.cluster_object_views(
                    next((row for row in object_rows if row.cluster == cluster), None)
                ),
            ),
            "draft": draft,
            "settings": settings,
            "path_test": path_question(
                name,
                detail.stored.document
                if detail.stored is not None
                and written is not None
                and written.protocol in ("http", "https")
                else None,
                request.query_params.get("path"),
                saved=work.saved,
                draft=work.draft,
                variant=request.query_params.get("variant"),
            ),
            "advanced": advanced,
            "object_fingerprint": editor_module.fingerprint(
                detail.stored.document if detail.stored is not None else None
            ),
            "stored_advanced": bool(
                detail.stored is not None and advanced_dialog.opened(detail.stored.document).text
            ),
            "advanced_offered": (
                config.management_writes
                and session.role == "admin"
                and advanced is not None
                and features.is_on(features.ADVANCED_CONFIG)
                and not (draft is not None and draft.deleted)
            ),
            #
            # What just happened, carried in the redirect. A 303 leaves
            # nothing behind, so without it a save that worked and a page
            # somebody merely opened look exactly alike.
            #
            "saved": request.query_params.get("saved") == "1",
            "discarded": request.query_params.get("discarded") == "1",
            "traffic": traffic.cards,
            "deploy_bands": traffic.bands,
            "traffic_window": window.label,
            "traffic_bucket": window.bucket_label,
            "traffic_rate_unit": window.rate_unit,
            "traffic_windows": metrics.WINDOWS,
            "traffic_chosen": window.key,
            **traffic_marks(request, traffic.marked),
            #
            # The object's own traffic and WAF requests are one link away
            # (26-10-10), where there is a traffic log to open.
            #
            "traffic_logs_enabled": config.traffic_logs.enabled,
            #
            # More than one backend is the only case where naming them helps.
            # With one, the name is the object's own backend written twice
            # in a row and answers nothing the page has not said.
            #
            "traffic_named": len(traffic.cards) > 1,
            "spark_width": metrics.SPARK_WIDTH,
            "spark_height": metrics.SPARK_HEIGHT,
            "management_writes": config.management_writes,
            "demo_fixture": config.demo_fixture,
        },
    )
