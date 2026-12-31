"""The WAF's findings as work: what it blocked, and the exceptions an admin allows or removes (K01, review 2026-10-28).

The WAF page groups a week's findings per object and rule; an exception made
from one is a change to the object, saved for the next publish like any other
and fenced on the reading it was made from. Whether the WAF works at all - a
node not sending, a rule set missing - is said on the dashboard too.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlencode

from fastapi import Request, Response
from fastapi.responses import (
    PlainTextResponse,
    RedirectResponse,
)
from haprion import (
    crs,
    proxy_model,
)
from haprion.digits import is_digits

from haprion_ui import (
    auth,
    db,
    features,
    finished_change,
    metrics,
    moments,
    objects,
    panel_logs,
    traffic_logs,
    waf,
)
from haprion_ui.access import current_session, forbidden_page
from haprion_ui.config import Config, cluster_id_of
from haprion_ui.db import AuthenticatedSession
from haprion_ui.editor_flow import (
    editor_state,
    published_document,
)
from haprion_ui.reading import (
    OBJECTS_SOURCE,
    listed_clusters,
    read_source,
)
from haprion_ui.saved_work import (
    objects_reading_of,
    settled_drafts,
    top_layers,
)
from haprion_ui.templates import TEMPLATES
from haprion_ui.traffic_log_scope import log_scope, one_object

# - WAF page (Fas 21 del B, B234) ------------------------------------------
#
# What the engine found per object and rule, and the exceptions objects carry.
# A finding is let through with an exception that is saved into the object's
# draft, as the editor saves one: the same row, the same revision check, the
# same refusal of a document the engine will not take. Publishing it is the
# object's own publish.
#
WAF_DAYS = 7


def waf_objects(request: Request, config: Config) -> list[Any]:
    """The objects reading, taken before a connection is: a read holds one at a time (26-11-01)."""

    return list(read_source(request, config, OBJECTS_SOURCE)[1])


def _waf_documents(
    object_rows: Sequence[Any],
    connection: Any,
    clusters: Sequence[str],
    *,
    drafts: bool,
) -> tuple[dict[tuple[str, str], str], dict[tuple[str, str], str]]:
    """Each object's stored document, and its draft's where it has one (not a removal).

    `drafts` says whether the unfinished work is read too; the WAF page and the
    API read it for every role, the attention list only what is published.
    """

    stored: dict[tuple[str, str], str] = {}
    readings: dict[str, Any] = {}
    for row in object_rows:
        if row.cluster not in clusters:
            continue
        readings[row.cluster] = row
        for view in objects.cluster_object_views(row):
            if view.readable:
                stored[(row.cluster, view.name)] = view.document
    drafted: dict[tuple[str, str], str] = {}
    for cluster in clusters if drafts else ():
        names = {name for owner, name in stored if owner == cluster}
        for draft in top_layers(
            settled_drafts(connection, cluster, objects_reading_of(readings.get(cluster), names))
        ):
            if not draft.deleted:
                drafted[(cluster, draft.object_id)] = draft.yaml
    return stored, drafted


@dataclass(frozen=True, slots=True)
class WafOverview:
    """What the WAF page's three tabs show, and the figure on each (mock round 7)."""

    days: int
    since: datetime
    """The start of the window, on a whole minute: what a link's *From* can say."""
    findings: list[Any]
    exceptions: list[Any]
    request_count: int
    #
    # True where the findings stop at the newest the database hands out; the
    # rest of the week is not shown (26-11-01). The limit is per class (R02),
    # so each says whether its own list was cut.
    #
    truncated_blocking: bool = False
    truncated_observed: bool = False
    truncated_patches: bool = False
    truncated_crs: bool = False

    @property
    def truncated(self) -> bool:
        return self.truncated_blocking or self.truncated_observed

    def truncated_in(self, show: str) -> bool:
        """Whether what `show` lists was cut: *CRS blocking* is not cut by the observed noise."""

        if show == "blocking":
            return self.truncated_crs
        if show == "observed":
            return self.truncated_observed
        if show == "patches":
            return self.truncated_patches
        return self.truncated

    def tab_counts(self, show: str = "all") -> dict[str, int]:
        return {
            "findings": sum(len(card.findings) for card in waf.shown_findings(self.findings, show)),
            "exceptions": len(self.exceptions),
            "requests": self.request_count,
        }


def waf_not_working(
    object_rows: Sequence[Any], config: Config, connection: Any, chosen: Sequence[str]
) -> set[tuple[str, str, Any]]:
    """The published exceptions the WAF page marks *Not working*, for the attention list."""

    days = min(WAF_DAYS, config.traffic_logs.retention_days)
    since = datetime.now(UTC) - timedelta(days=days)
    stored, _drafted = _waf_documents(object_rows, connection, chosen, drafts=False)
    rows = db.waf_findings(connection, clusters=chosen, since=since)
    reached = {
        (cluster, moment): done
        for cluster, moments in waf.exception_moments(rows, stored).items()
        for moment, done in db.deploys_carrying(
            connection, cluster=cluster, moments=sorted(moments)
        ).items()
    }
    return waf.ineffective_exceptions(rows, stored, reached)


def patches_changed(
    object_rows: Sequence[Any], connection: Any, chosen: Sequence[str]
) -> dict[tuple[str, str, str], datetime]:
    """The virtual patches changed since a published object let them through, for the attention list."""

    stored, _drafted = _waf_documents(object_rows, connection, chosen, drafts=False)
    if not any("patch_exceptions" in document for document in stored.values()):
        return {}
    return waf.changed_patches(stored, {rule.name: rule for rule in db.vpatch_rules(connection)})


def log_only(
    object_rows: Sequence[Any], connection: Any, chosen: Sequence[str]
) -> dict[tuple[str, str], tuple[str, ...]]:
    """Whose requests a published object's WAF only logs while it blocks others', by cluster and object."""

    stored, _drafted = _waf_documents(object_rows, connection, chosen, drafts=False)
    found: dict[tuple[str, str], tuple[str, ...]] = {}
    for key, document in stored.items():
        if "log_only_from" not in document:
            continue
        try:
            settings = proxy_model.load_proxy(key[1], document.encode()).waf
        except proxy_model.ModelError:
            continue
        if settings is not None and settings.sparing:
            found[key] = settings.sparing
    return found


def waf_overview(
    request: Request,
    config: Config,
    chosen: Sequence[str],
    *,
    count_requests: bool = True,
    show: str = "all",
    include_removed: bool = True,
    name: str = "",
) -> WafOverview:
    """What the WAF page shows: the published exceptions and the saved drafts, to every role.

    `name` narrows it to one object, in the one cluster that is then chosen.
    """

    days = min(WAF_DAYS, config.traffic_logs.retention_days)
    since = (datetime.now(UTC) - timedelta(days=days)).replace(second=0, microsecond=0)
    rules = crs.installed_catalog()
    object_rows = waf_objects(request, config)
    owned = (
        log_scope(object_rows, cluster=chosen[0], selected_object=name)[1]
        if name and count_requests
        else None
    )
    with request.app.state.pool.connection() as connection:
        stored, drafted = _waf_documents(object_rows, connection, chosen, drafts=True)
        rows = db.waf_findings(connection, clusters=chosen, since=since, name=name)
        patches = (
            {entry.name: entry for entry in db.vpatch_rules(connection)}
            if any(row.patch for row in rows)
            or any("patch_exceptions" in doc for docs in (stored, drafted) for doc in docs.values())
            else {}
        )
        verdicts = db.waf_verdicts(connection, clusters=chosen, since=since)
        observed = db.waf_observed(connection, clusters=chosen, since=since)
        # Only the page's third tab shows it; a script that asks for findings does not pay for the count.
        request_count = (
            db.waf_request_count(
                connection,
                clusters=chosen,
                since=since,
                waf=waf.SHOW_REQUESTS.get(show, "hits"),
                owned=owned,
            )
            if count_requests
            else 0
        )
        #
        # What each exception let through, as its counter counted it within
        # what the exception covers (B273, review 26-10-11).
        #
        counted = db.waf_counted(connection, scopes=waf.counter_scopes(stored, rules), since=since)
        #
        # When each published exception that covers a finding reached the
        # nodes, judged from the latest finished deploy once one carried it.
        # Matches after that mean the exception is not working.
        #
        reached = {
            (cluster, moment): done
            for cluster, moments in waf.exception_moments(rows, stored).items()
            for moment, done in db.deploys_carrying(
                connection, cluster=cluster, moments=sorted(moments)
            ).items()
        }
    findings = waf.build_findings(
        rows, verdicts, stored, drafted, rules, reached, observed, patches
    )
    exceptions = waf.build_exceptions(
        stored,
        drafted,
        rules,
        waf.ineffective_exceptions(rows, stored, reached),
        counted,
        crs.installed_reads(),
        include_removed=include_removed,
        patches=patches,
    )
    return WafOverview(
        days=days,
        since=since,
        findings=[card for card in findings if name in ("", card.name)],
        exceptions=[row for row in exceptions if name in ("", row.name)],
        request_count=request_count,
        truncated_blocking=getattr(rows, "truncated_blocking", False),
        truncated_observed=getattr(rows, "truncated_observed", False),
        truncated_patches=getattr(rows, "truncated_patches", False),
        truncated_crs=getattr(rows, "truncated_crs", False),
    )


def shown_choice(request: Request) -> str:
    """The page's *Show* (B557): one of `waf.SHOW`, `all` for anything else.

    *Virtual patches* is a choice only while the feature is on; an old link to
    it shows everything after that.
    """

    asked = request.query_params.get("show", "")
    if asked == "patches" and not features.is_on(features.VIRTUAL_PATCHING):
        return "all"
    return asked if asked in waf.SHOW else "all"


def waf_work_page(request: Request, config: Config, view: str, problem: str = "") -> Response:
    session = current_session(request)
    if session is None:
        return RedirectResponse("/login", status_code=303)
    token = request.cookies.get(auth.SESSION_COOKIE, "")
    clusters = listed_clusters(request, config)
    selected = cluster_id_of(request.query_params.get("cluster", ""))
    chosen = (selected,) if selected in clusters else tuple(clusters)
    show = shown_choice(request)
    shown_cluster = selected if selected in clusters else ""
    only = one_object(request, shown_cluster)
    overview = waf_overview(request, config, chosen, show=show, name=only)
    sort, asked = waf.EXCEPTION_TABLE.chosen(request)
    days, exceptions = overview.days, waf.sorted_exceptions(overview.exceptions, sort)
    findings = waf.shown_findings(overview.findings, show)
    #
    # The nodes whose journal the collector could not read: their findings are
    # missing here, and an empty list reads as no attacks (review 2026-11-05, T03).
    #
    uncollected = (
        [
            node
            for node in traffic_logs.read_freshness(config.traffic_logs.directory, chosen).nodes
            if node.waf_failed()
        ]
        if config.traffic_logs.enabled
        else []
    )
    place = {
        **panel_logs.way_back(request),
        "view": view,
        **({"show": show} if show != "all" else {}),
        **({"cluster": shown_cluster} if shown_cluster else {}),
    }
    response = TEMPLATES.TemplateResponse(
        request,
        "waf.html",
        {
            "username": session.username,
            "role": session.role,
            "csrf_token": auth.csrf_token(token),
            "section": "waf",
            "management_writes": config.management_writes,
            "view": view,
            "days": days,
            "clusters": clusters,
            "selected_cluster": shown_cluster,
            "selected_object": only,
            "all_objects": "/waf?"
            + urlencode(
                {key: value for key, value in place.items() if key != "back"}
                | panel_logs.way_from(request, shown_cluster, only)
            ),
            # What Show keeps.
            "waf_filters": {"object": only} if only else {},
            "findings": findings,
            "tab_counts": overview.tab_counts(show),
            "show": show,
            #
            # Where the card's figure leads: the same requests, from the same
            # minute. Left out where the log holds no more than the window, as
            # Requests refuses a From before its first day.
            #
            "judged_from": moments.picked(metrics.shown(overview.since))
            if days < config.traffic_logs.retention_days
            else "",
            "findings_truncated": overview.truncated_in(show),
            # Not working is read from both classes' rows, whatever Show says.
            "rows_truncated": overview.truncated,
            "uncollected": uncollected,
            "exceptions": exceptions,
            "sorts": waf.EXCEPTION_TABLE.links(
                sort,
                {**place, "view": "exceptions", **({"object": only} if only else {})},
            ),
            "where": waf.where,
            **_saved_notice(request, config),
            "can_write": config.management_writes and session.role == "admin",
            "problem": problem,
        },
        status_code=409 if problem else 200,
    )
    if asked and view == "exceptions":
        waf.EXCEPTION_TABLE.remember(response, sort, secure=config.session.cookie_secure)
    return response


def _kept(request: Request, cluster: str, name: str) -> dict[str, str]:
    """The object the page was narrowed to when a form was opened from it, for the way back."""

    return {"cluster": cluster, "object": name} if request.query_params.get("only") == "1" else {}


def _saved_notice(request: Request, config: Config) -> dict[str, str]:
    """What the *Saved* line says, from what the proxy holds and not from the address.

    The address names an object and, where an exception was removed because
    another covers it, that one's rule, field and paths. Each is looked up
    among what the proxy has: a name or an exception it does not have says
    nothing, so no text of the address is shown.
    """

    values = request.query_params
    cluster, name = cluster_id_of(values.get("in", "")), str(values.get("saved", ""))[:40]
    nothing = {"saved": "", "saved_in": "", "covered": ""}
    if not name or not _waf_target(request, config, cluster, name):
        return nothing
    stored, drafted = _object_document(request, config, cluster, name)
    if not stored and not drafted:
        return nothing
    covered = ""
    rule_text = str(values.get("covered_rule", ""))[:6]
    if is_digits(rule_text):
        wanted = waf.scope_of(
            int(rule_text),
            str(values.get("covered_field", ""))[:256],
            (str(path)[:1024] for path in values.getlist("covered_path")[:20]),
        )
        found = next(
            (
                e
                for e in waf.object_exceptions(drafted or stored) or ()
                if waf.scope_of(e.patch or e.rule, e.field, e.paths) == wanted
            ),
            None,
        )
        covered = waf.where(found, name) if found is not None else ""
    return {"saved": name, "saved_in": cluster, "covered": covered}


def _covered_query(plan: waf.ExceptionPlan) -> list[tuple[str, str]]:
    """The exception that covered the one removed, as the address names it for `_saved_notice`."""

    covering = waf.exception_of(plan.covering[0]) if plan.covering else None
    if covering is None:
        return []
    return [
        ("covered_rule", str(covering.rule)),
        ("covered_field", covering.field),
        *(("covered_path", path) for path in covering.paths),
    ]


def _waf_write_gate(
    request: Request, config: Config, csrf: str | None
) -> AuthenticatedSession | Response:
    session = current_session(request)
    if session is None:
        return RedirectResponse("/login", status_code=303)
    if not config.management_writes:
        return PlainTextResponse("Not found", status_code=404)
    token = request.cookies.get(auth.SESSION_COOKIE, "")
    if csrf is not None and not auth.csrf_token_is_valid(token, csrf):
        return forbidden_page(request, config)
    if session.role != "admin":
        return forbidden_page(request, config)
    return session


def _waf_save(
    request: Request,
    config: Config,
    session: AuthenticatedSession,
    *,
    cluster: str,
    name: str,
    change: Callable[[str], str],
    detail: dict[str, Any],
) -> str | None:
    """Apply one change to the object's draft (or its stored document); the problem, or None.

    An exception is finished work, so it is a saved change (B257), made on
    the saved change or the stored object and never on a draft somebody has
    not finished (`finished_change`).
    """

    return finished_change.save(
        request,
        session,
        editor_state(request, config, cluster),
        name=name,
        change=change,
        detail=detail,
    )


def _waf_target(request: Request, config: Config, cluster: str, name: str) -> bool:
    return cluster in listed_clusters(request, config) and bool(proxy_model.NAME.fullmatch(name))


def _object_document(request: Request, config: Config, cluster: str, name: str) -> tuple[str, str]:
    """The object's stored document and its saved change's, where it has one; empty where not."""

    rows = waf_objects(request, config)
    with request.app.state.pool.connection() as connection:
        stored, drafted = _waf_documents(rows, connection, [cluster], drafts=True)
    return stored.get((cluster, name), ""), drafted.get((cluster, name), "")


def _invalid_patch(values: Any) -> bool:
    return "patch" in values and (
        "rule" in values or not proxy_model.PATCH_NAME.fullmatch(str(values["patch"]))
    )


def allow_waf_exception(request: Request, config: Config, form: Any) -> Response:
    """The Allow dialog (B234, B235): where to let a finding through, as narrow as it allows."""

    values = form if form is not None else request.query_params
    gate = _waf_write_gate(
        request, config, str(values.get("csrf_token", "")) if form is not None else None
    )
    if not isinstance(gate, AuthenticatedSession):
        return gate
    session = gate
    cluster = cluster_id_of(str(values.get("cluster", "")))
    name = str(values.get("object", ""))[:40]
    if _invalid_patch(values):
        return PlainTextResponse("Invalid patch", status_code=400)
    patch = str(values.get("patch", ""))
    rule_text = "0" if patch else str(values.get("rule", ""))[:6]
    field = str(values.get("field", ""))[:256]
    offered = [str(path)[:1024] for path in values.getlist("path")][:20]
    if not _waf_target(request, config, cluster, name) or not is_digits(rule_text):
        return PlainTextResponse("Not found", status_code=404)
    rule = int(rule_text)
    if patch or (field and not proxy_model.waf_field(field)):
        field = ""
    #
    # A path the engine could not be told exactly - percent-encoded, with an
    # empty segment - is not offered; the object or the field still is.
    # The paths seen are offered with their IDs as `*` (26-12-08): the
    # thumbnails of twenty pictures are offered as /api/assets/*/thumbnail,
    # which covers the next picture too. Offered again on the answer, a
    # pattern stays as it is.
    #
    paths = list(
        waf.path_patterns(
            path for path in dict.fromkeys(offered) if proxy_model.WAF_PATH.fullmatch(path)
        )
    )
    #
    # Why, in one line (26-10-10): a pasted line break becomes a space, and
    # the engine refuses whatever else a note may not hold, in its own words.
    #
    reason = " ".join(str(values.get("reason", ""))[: proxy_model.MAX_NOTE].split())
    problem = ""
    if form is not None:
        chosen = str(values.get("scope", ""))
        at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        taken = [path for path in values.getlist("chosen_path") if path in paths]
        plans: list[waf.ExceptionPlan] = []
        #
        # What the audit log says was made: the paths the exception got, which
        # the change settles (a path already let through is left out), not the
        # ones ticked.
        #
        detail: dict[str, Any] = {
            "waf_exception": {
                k: v
                for k, v in {
                    "rule": rule,
                    "patch": patch,
                    "field": field if chosen.startswith("field") else "",
                    "reason": reason,
                }.items()
                if v
            }
        }

        def allow(base: str) -> str:
            #
            # What the object lets through now decides what is made: a path an
            # exception already covers is left out, and the change is the plan
            # the dialog's notes were made from (B597).
            #
            listed = waf.exceptions_in(base, patch)
            scope_field = field if chosen.startswith("field") else ""
            wanted = taken
            if chosen == "paths" and field:
                wanted = [
                    path
                    for path in paths
                    if path in taken or waf.let_through(listed, rule, field, path)
                ]
            left: list[str] = []
            if chosen in ("field_paths", "paths"):
                left = [
                    path
                    for path in wanted
                    if waf.let_through_by(listed, rule, scope_field, path, patch) is None
                ]
                if wanted and not left:
                    first = waf.let_through_by(listed, rule, scope_field, wanted[0], patch)
                    raise ValueError(
                        waf.plan_note(waf.ExceptionPlan("covered", [], (waf.said_of(name, first),)))
                    )
            made = waf.exception_for(
                chosen,
                rule=rule,
                field=field,
                paths=left,
                by=session.username,
                at=at,
                reason=reason,
                patch=patch,
            )
            document, plan = waf.planned_exception(name, base, made)
            plans.append(plan)
            if made.get("paths"):
                detail["waf_exception"]["paths"] = list(made["paths"])
            return document

        problem = (
            _waf_save(
                request,
                config,
                session,
                cluster=cluster,
                name=name,
                change=allow,
                detail=detail,
            )
            or ""
        )
        if not problem and plans and plans[-1].kind == "covered":
            problem = waf.plan_note(plans[-1])
        if not problem:
            return RedirectResponse(
                "/waf?"
                + urlencode(
                    {
                        "saved": name,
                        "in": cluster,
                        **panel_logs.way_back(request),
                        **_kept(request, cluster, name),
                    }
                ),
                status_code=303,
            )
    #
    # What it matched, read here rather than taken from the link (S1), in the
    # window the WAF page reads its findings from.
    #
    since = datetime.now(UTC) - timedelta(days=min(WAF_DAYS, config.traffic_logs.retention_days))
    with request.app.state.pool.connection() as connection:
        matched = db.waf_finding_matched(
            connection,
            cluster=cluster,
            object_=name,
            rule_id=rule,
            field=field,
            since=since,
            patch=patch,
        )
        patches = {entry.name: entry for entry in db.vpatch_rules(connection)} if patch else {}
    stored, drafted = _object_document(request, config, cluster, name)
    choices = waf.allow_choices(
        name,
        waf.exceptions_in(drafted or stored, patch),
        rule=rule,
        field=field,
        paths=paths,
        patch=patch,
    )
    asked = str(values.get("scope", ""))
    scope = (
        asked
        if asked in choices
        else next(
            (
                scope
                for scope in ("field_paths", "field", "paths", "object")
                if scope in choices and choices[scope].enabled
            ),
            "object",
        )
    )
    catalog = crs.installed_catalog().get(rule)
    kind, explanation, message, severity, cves = waf.describe(rule, catalog, patch, patches)
    token = request.cookies.get(auth.SESSION_COOKIE, "")
    return TEMPLATES.TemplateResponse(
        request,
        "waf-allow.html",
        {
            "username": session.username,
            "role": session.role,
            "csrf_token": auth.csrf_token(token),
            "section": "waf",
            "management_writes": config.management_writes,
            "cluster": cluster,
            "name": name,
            "only": bool(_kept(request, cluster, name)),
            "rule": rule,
            "patch": patch,
            "field": field,
            "shown_field": waf.shown_field(field) if field else "",
            "field_words": waf.field_words(field) if field else ("", ""),
            "paths": paths,
            "choices": choices,
            "kind": kind,
            "explanation": explanation,
            "message": message,
            "severity": severity,
            "cves": cves,
            "matched": matched,
            "reason": reason,
            "scope": scope,
            "problem": problem,
        },
        status_code=409 if problem else 200,
    )


GONE = "that exception is no longer on the proxy"


def _edit_target(
    request: Request, config: Config, values: Any
) -> tuple[str, str, int, str, list[str]] | Response:
    """The exception *Edit* is about, as the form names it: cluster, object, rule, field, paths."""

    cluster = cluster_id_of(str(values.get("cluster", "")))
    name = str(values.get("object", ""))[:40]
    rule_text = str(values.get("rule", ""))[:6]
    if not _waf_target(request, config, cluster, name) or not is_digits(rule_text):
        return PlainTextResponse("Not found", status_code=404)
    paths = [str(path)[:1024] for path in values.getlist("path")][:20]
    return cluster, name, int(rule_text), str(values.get("field", ""))[:256], paths


def edit_waf_exception(request: Request, config: Config, form: Any) -> Response:
    """The Edit dialog (B597): an exception narrowed in place, from what its counter let through."""

    values = form if form is not None else request.query_params
    gate = _waf_write_gate(
        request, config, str(values.get("csrf_token", "")) if form is not None else None
    )
    if not isinstance(gate, AuthenticatedSession):
        return gate
    session = gate
    target = _edit_target(request, config, values)
    if isinstance(target, Response):
        return target
    cluster, name, rule, field, paths = target
    stored, drafted = _object_document(request, config, cluster, name)
    wanted = waf.scope_of(rule, field, paths)
    current = next(
        (
            e
            for e in waf.object_exceptions(drafted or stored) or ()
            if waf.scope_of(e.patch or e.rule, e.field, e.paths) == wanted
        ),
        None,
    )
    if current is None:
        return waf_work_page(request, config, "exceptions", problem=GONE)
    #
    # Why, in one line, as when it was made; the same text goes back unchanged.
    #
    reason = " ".join(str(values.get("reason", current.reason))[: proxy_model.MAX_NOTE].split())
    problem = ""
    asked = str(values.get("scope", ""))
    if form is not None:
        key = asked[:4]
        chosen = str(values.get(f"kind_{key}", ""))
        picked = str(values.get(f"field_{key}", ""))[:256]
        taken = [str(p)[:1024] for p in values.getlist(f"chosen_{key}")][:20]
        at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        plans: list[waf.ExceptionPlan] = []

        def narrow(base: str) -> str:
            made = waf.exception_for(
                chosen,
                rule=rule,
                field=picked,
                paths=taken,
                by=session.username,
                at=at,
                reason=reason,
            )
            document, plan = waf.edited_exception(
                name, base, rule=rule, field=field, paths=paths, narrowed=made
            )
            plans.append(plan)
            return document

        problem = (
            _waf_save(
                request,
                config,
                session,
                cluster=cluster,
                name=name,
                change=narrow,
                detail={
                    "waf_exception_edited": {
                        "rule": rule,
                        "from": {"field": field, "paths": paths},
                        "to": {"field": picked, "paths": taken},
                    }
                },
            )
            or ""
        )
        if problem == GONE:
            return waf_work_page(request, config, "exceptions", problem=problem)
        if not problem:
            query = [
                ("view", "exceptions"),
                *panel_logs.way_back(request).items(),
                *_kept(request, cluster, name).items(),
            ]
            if plans and plans[-1].kind != "unchanged":
                query += [("saved", name), ("in", cluster)]
            if plans and plans[-1].kind == "covered":
                query += _covered_query(plans[-1])
            return RedirectResponse("/waf?" + urlencode(query), status_code=303)
    since = datetime.now(UTC) - timedelta(days=min(WAF_DAYS, config.traffic_logs.retention_days))
    rules = crs.installed_catalog()
    counter = waf.counter_scope_for(
        (cluster, name),
        stored,
        rules,
        rule=rule,
        field=field,
        paths=paths,
        reads=crs.installed_reads(),
    )
    with request.app.state.pool.connection() as connection:
        parts = (
            db.waf_counted_parts(connection, scope=counter, since=since)
            if counter is not None
            else []
        )
    own = waf.scope_of(rule, field, paths)
    choices = waf.edit_choices(
        current,
        parts,
        others=[
            item for item in waf.exceptions_in(drafted or stored) if waf.item_scope(item) != own
        ],
        name=name,
        counted=counter is not None,
    )
    shown = next((c.key for c in choices if c.key == asked), None) or next(
        (c.key for c in choices if c.checked), choices[0].key
    )
    catalog = rules.get(rule)
    kind, explanation = waf.kind(rule // 1000)
    token = request.cookies.get(auth.SESSION_COOKIE, "")
    return TEMPLATES.TemplateResponse(
        request,
        "waf-edit.html",
        {
            "username": session.username,
            "role": session.role,
            "csrf_token": auth.csrf_token(token),
            "section": "waf",
            "management_writes": config.management_writes,
            "cluster": cluster,
            "name": name,
            "only": bool(_kept(request, cluster, name)),
            "rule": rule,
            "field": field,
            "paths": paths,
            "choices": choices,
            "chosen": shown,
            "words": waf.field_words,
            "kind": kind,
            "explanation": explanation,
            "message": catalog.message
            if catalog is not None and catalog.message
            else f"Rule {rule}",
            "severity": catalog.severity if catalog is not None else "",
            "reason": reason,
            "problem": problem,
        },
        status_code=409 if problem else 200,
    )


def remove_waf_exception(
    request: Request, config: Config, form: Any, *, undo: bool = False
) -> Response:
    gate = _waf_write_gate(request, config, str(form.get("csrf_token", "")))
    if not isinstance(gate, AuthenticatedSession):
        return gate
    cluster = cluster_id_of(str(form.get("cluster", "")))
    name = str(form.get("object", ""))[:40]
    if _invalid_patch(form):
        return PlainTextResponse("Invalid patch", status_code=400)
    patch = str(form.get("patch", ""))
    rule_text = "0" if patch else str(form.get("rule", ""))[:6]
    if not _waf_target(request, config, cluster, name) or not is_digits(rule_text):
        return PlainTextResponse("Not found", status_code=404)
    field = str(form.get("field", ""))[:256]
    paths = [str(path)[:1024] for path in form.getlist("path")][:20]
    state = editor_state(request, config, cluster)

    def change(base: str) -> str:
        if undo:
            return waf.restore_exception(
                name,
                base,
                published_document(state, name),
                rule=int(rule_text),
                patch=patch,
                field=field,
                paths=paths,
            )
        return waf.without_exception(
            name, base, rule=int(rule_text), patch=patch, field=field, paths=paths
        )

    detail_key = "waf_exception_restored" if undo else "waf_exception_removed"
    problem = finished_change.save(
        request,
        gate,
        state,
        name=name,
        change=change,
        detail={
            detail_key: {"patch": patch, "paths": paths}
            if patch
            else {"rule": int(rule_text), "field": field, "paths": paths}
        },
        restore_published=undo,
    )
    if problem:
        return waf_work_page(request, config, "exceptions", problem=problem)
    # Keep the table in the same view without inserting a notice above the rows.
    query = {"view": "exceptions", **panel_logs.way_back(request)}
    if request.query_params.get("cluster") == cluster:
        query["cluster"] = cluster
        if one_object(request, cluster) == name:
            query["object"] = name
    return RedirectResponse("/waf?" + urlencode(query), status_code=303)
