"""*Settings → Virtual patching*: its sources, the patches in force, *Accept* and *Add to proxies* (B628, B633).

The card itself is drawn by the Settings page, and the switch is under
*Features*; these are the pages the card links to. What is saved goes through
`vpatch_form`, which the switch and `haprion-settings` share. The pages are
hidden while the feature is off; *Apply again* is not, since the manager's file
may differ from the switch either way.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from time import monotonic, sleep
from typing import Annotated, Any
from uuid import UUID, uuid4

from fastapi import APIRouter, Form, Request, Response
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from haprion import vpatch_store
from haprion.digits import is_digits
from haprion.vpatch_store import Source

from haprion_ui import auth, db, features, finished_change, jobs, vpatch_form
from haprion_ui.access import admin_write_gate, forbidden_page
from haprion_ui.blocklist_form import FormProblem
from haprion_ui.config import Config
from haprion_ui.db import AuthenticatedSession
from haprion_ui.editor_flow import editor_state
from haprion_ui.reading import STATUS_SOURCE, listed_clusters, read_source
from haprion_ui.refusals import refusal_page
from haprion_ui.templates import TEMPLATES
from haprion_ui.waf import patching_unavailable

APPLY_WAIT = 6.0
"""How long a save waits for its job before Settings is drawn, as a blocklist's does."""
NOT_FETCHED = (
    "No virtual patches have been fetched yet. Add them to the proxies once they have been."
)


def await_job(request: Request, job_id: int) -> None:
    deadline = monotonic() + APPLY_WAIT
    while monotonic() < deadline:
        sleep(0.25)
        with request.app.state.pool.connection() as connection:
            state = db.job_state(connection, job_id)
        if state not in {"pending", "running"}:
            return


def _key(typed: str) -> UUID | None:
    try:
        return UUID(typed)
    except ValueError:
        return None


def _hours(typed: str) -> int | str:
    return int(typed) if is_digits(typed) else typed


def _drawn(source: Source) -> str:
    """The source as a page was drawn from it, to tell whether it is still that."""

    return f"{source.every_hours} {source.url}"


def build_router(config: Config) -> APIRouter:
    router = APIRouter()

    def _context(request: Request, gate: AuthenticatedSession) -> dict[str, Any]:
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        return {
            "username": gate.username,
            "role": gate.role,
            "csrf_token": auth.csrf_token(token),
            "section": "settings",
            "management_writes": config.management_writes,
        }

    def _forged(request: Request, csrf_token: str) -> bool:
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        return not auth.csrf_token_is_valid(token, csrf_token)

    # - Add source, Edit and Remove -----------------------------------------

    def _switch(request: Request) -> tuple[db.FeatureSwitch, list[db.Job]]:
        with request.app.state.pool.connection() as connection:
            return (
                db.feature_switches(connection)[features.VIRTUAL_PATCHING],
                db.recent_jobs(connection),
            )

    def _wanted(switch: db.FeatureSwitch, name: str) -> Source | None:
        return next(
            (source for source in vpatch_form.sources(switch) if source.source == name), None
        )

    def _gone(request: Request, sentence: str = vpatch_form.GONE) -> Response:
        return refusal_page(request, config, sentence, back=vpatch_form.CARD, status_code=409)

    def _source_page(
        request: Request,
        gate: AuthenticatedSession,
        existing: Source | None,
        *,
        typed: Mapping[str, str] | None = None,
        problem: str = "",
        status_code: int = 200,
    ) -> Response:
        """One source: `existing` as it is stored, or None for *Add source*."""

        switch, recent = _switch(request)
        offered = (
            [existing.kind] if existing else vpatch_form.not_added(vpatch_form.sources(switch))
        )
        if not offered:
            return _gone(request, "Every source is added already.")
        shown = existing or Source(offered[0].id, offered[0].url)
        return TEMPLATES.TemplateResponse(
            request,
            "virtual-patching-form.html",
            {
                **_context(request, gate),
                "existing": existing,
                "offered": offered,
                "form": typed
                or {
                    "source": shown.source,
                    "url": shown.url,
                    "every_hours": str(shown.every_hours),
                },
                "default_url": offered[0].url,
                "expected": _drawn(existing) if existing else "",
                "hours": vpatch_store.FETCH_HOURS,
                "only_one": vpatch_form.ONLY_ONE if len(vpatch_form.sources(switch)) == 1 else "",
                "problem": problem,
                "certificate_job": jobs.certificate_in_flight(
                    recent, writes=config.management_writes
                ),
            },
            status_code=status_code,
        )

    def _save(
        request: Request,
        gate: AuthenticatedSession,
        key: UUID,
        change: Callable[[db.FeatureSwitch], list[Source]],
    ) -> FormProblem | None:
        """The sources as `change` makes them, saved and applied; None when they are, or were.

        A second click on a save that went through is that save.
        """

        with request.app.state.pool.connection() as connection:
            if db.job_for_key(connection, key, operation=vpatch_form.OPERATION, cluster=None):
                return None
            switch = db.feature_switches(connection)[features.VIRTUAL_PATCHING]
            try:
                job = vpatch_form.save(
                    connection, switch, change(switch), actor=gate.username, via="web", key=key
                )
            except FormProblem as problem:
                return problem
            connection.commit()
        await_job(request, job.id)
        return None

    @router.get("/settings/virtual-patching/new", response_class=HTMLResponse)
    def new(request: Request) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        return _source_page(request, gate, None)

    @router.post("/settings/virtual-patching/new", response_class=HTMLResponse)
    def add_source(
        request: Request,
        csrf_token: Annotated[str, Form(max_length=128)],
        idempotency_key: Annotated[str, Form(max_length=64)],
        source: Annotated[str, Form(max_length=32)],
        every_hours: Annotated[str, Form(max_length=4)],
        url: Annotated[str, Form(max_length=4096)] = "",
    ) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        if _forged(request, csrf_token):
            return forbidden_page(request, config)
        key = _key(idempotency_key)
        if key is None:
            return PlainTextResponse("A request key is required", status_code=400)

        def change(switch: db.FeatureSwitch) -> list[Source]:
            if _wanted(switch, source) is not None:
                raise FormProblem("That source is added already.", code="expected_target_changed")
            return vpatch_form.with_source(switch, source, url, _hours(every_hours))

        problem = _save(request, gate, key, change)
        if problem is None:
            return RedirectResponse(vpatch_form.CARD, status_code=303)
        return _source_page(
            request,
            gate,
            None,
            typed={"source": source, "url": url, "every_hours": every_hours},
            problem=str(problem),
            status_code=400 if problem.code == "bad_input" else 409,
        )

    @router.get("/settings/virtual-patching/{source}/edit", response_class=HTMLResponse)
    def edit(request: Request, source: str) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        existing = _wanted(_switch(request)[0], source)
        if existing is None:
            return PlainTextResponse("Not found", status_code=404)
        return _source_page(request, gate, existing)

    @router.post("/settings/virtual-patching/{source}/edit", response_class=HTMLResponse)
    def save(
        request: Request,
        source: str,
        csrf_token: Annotated[str, Form(max_length=128)],
        idempotency_key: Annotated[str, Form(max_length=64)],
        every_hours: Annotated[str, Form(max_length=4)],
        expected: Annotated[str, Form(max_length=4096)],
        url: Annotated[str, Form(max_length=4096)] = "",
    ) -> Response:
        """The address and how often; `expected` is the source as the page was drawn."""

        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        if _forged(request, csrf_token):
            return forbidden_page(request, config)
        key = _key(idempotency_key)
        if key is None:
            return PlainTextResponse("A request key is required", status_code=400)

        def change(switch: db.FeatureSwitch) -> list[Source]:
            stored = _wanted(switch, source)
            if stored is None:
                raise FormProblem(vpatch_form.GONE, code="expected_target_changed")
            if _drawn(stored) != expected:
                raise FormProblem(
                    f"{vpatch_form.CHANGED} Save replaces it with this form.",
                    code="expected_target_changed",
                )
            return vpatch_form.with_source(switch, source, url, _hours(every_hours))

        problem = _save(request, gate, key, change)
        if problem is None:
            return RedirectResponse(vpatch_form.CARD, status_code=303)
        existing = _wanted(_switch(request)[0], source)
        if existing is None:
            return _gone(request)
        return _source_page(
            request,
            gate,
            existing,
            typed={"source": source, "url": url, "every_hours": every_hours},
            problem=str(problem),
            status_code=400 if problem.code == "bad_input" else 409,
        )

    def _remove_page(
        request: Request,
        gate: AuthenticatedSession,
        existing: Source,
        *,
        problem: str = "",
        status_code: int = 200,
    ) -> Response:
        with request.app.state.pool.connection() as connection:
            consequence = vpatch_form.removal(
                existing.source, db.vpatch_state(connection), vpatch_form.users(connection)
            )
            recent = db.recent_jobs(connection)
        return TEMPLATES.TemplateResponse(
            request,
            "virtual-patching-remove.html",
            {
                **_context(request, gate),
                "source": existing,
                "expected": _drawn(existing),
                "consequence": consequence,
                "problem": problem,
                "certificate_job": jobs.certificate_in_flight(
                    recent, writes=config.management_writes
                ),
            },
            status_code=status_code,
        )

    @router.get("/settings/virtual-patching/{source}/remove", response_class=HTMLResponse)
    def remove_form(request: Request, source: str) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        switch, _recent = _switch(request)
        existing = _wanted(switch, source)
        if existing is None:
            return PlainTextResponse("Not found", status_code=404)
        if len(vpatch_form.sources(switch)) == 1:
            return _gone(request, vpatch_form.ONLY_ONE)
        return _remove_page(request, gate, existing)

    @router.post("/settings/virtual-patching/{source}/remove", response_class=HTMLResponse)
    def remove(
        request: Request,
        source: str,
        csrf_token: Annotated[str, Form(max_length=128)],
        idempotency_key: Annotated[str, Form(max_length=64)],
        expected: Annotated[str, Form(max_length=4096)] = "",
    ) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        if _forged(request, csrf_token):
            return forbidden_page(request, config)
        key = _key(idempotency_key)
        if key is None:
            return PlainTextResponse("A request key is required", status_code=400)

        def change(switch: db.FeatureSwitch) -> list[Source]:
            stored = _wanted(switch, source)
            if stored is None:
                raise FormProblem(vpatch_form.GONE, code="expected_target_changed")
            if _drawn(stored) != expected:
                raise FormProblem(vpatch_form.CHANGED, code="expected_target_changed")
            left = [kept for kept in vpatch_form.sources(switch) if kept.source != source]
            if not left:
                raise FormProblem(vpatch_form.ONLY_ONE, code="in_use")
            return left

        problem = _save(request, gate, key, change)
        if problem is None:
            return RedirectResponse(vpatch_form.CARD, status_code=303)
        existing = _wanted(_switch(request)[0], source)
        if existing is None or problem.code not in ("operation_locked", "expected_target_changed"):
            return _gone(request, str(problem))
        return _remove_page(request, gate, existing, problem=str(problem), status_code=409)

    # - Apply again and Accept ---------------------------------------------

    @router.post("/settings/apply-virtual-patching")
    def apply_again(request: Request, csrf_token: Annotated[str, Form(max_length=128)]) -> Response:
        """The switch and its sources written to root's file again, whichever way it stands."""

        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        if _forged(request, csrf_token):
            return forbidden_page(request, config)
        with request.app.state.pool.connection() as connection:
            switch = db.feature_switches(connection).get(features.VIRTUAL_PATCHING)
            if switch is None:
                return PlainTextResponse("Not found", status_code=404)
            try:
                job = vpatch_form.queue_settings(
                    connection,
                    enabled=switch.enabled,
                    sources=vpatch_form.sources(switch),
                    actor=gate.username,
                    via="web",
                    key=uuid4(),
                )
            except FormProblem as problem:
                refused = str(problem)
            else:
                connection.commit()
                refused = ""
        if refused:
            return refusal_page(request, config, refused, back=vpatch_form.CARD, status_code=409)
        await_job(request, job.id)
        return RedirectResponse(vpatch_form.CARD, status_code=303)

    @router.post("/settings/virtual-patching/{source}/accept")
    def accept(
        request: Request,
        source: str,
        csrf_token: Annotated[str, Form(max_length=128)],
        held_at: Annotated[str, Form(max_length=64)],
    ) -> Response:
        """*Accept*: take the version held for being much smaller than the source's last one."""

        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        if _forged(request, csrf_token):
            return forbidden_page(request, config)
        with request.app.state.pool.connection() as connection:
            try:
                job = vpatch_form.accept(
                    connection, source, held_at, actor=gate.username, via="web", key=uuid4()
                )
            except FormProblem as problem:
                refused = str(problem)
            else:
                connection.commit()
                refused = ""
        if refused:
            return refusal_page(request, config, refused, back=vpatch_form.CARD, status_code=409)
        await_job(request, job.id)
        return RedirectResponse(vpatch_form.CARD, status_code=303)

    # - Rules --------------------------------------------------------------

    @router.get("/settings/virtual-patching/rules", response_class=HTMLResponse)
    def rules(request: Request) -> Response:
        """Every patch in force: is the CVE in today's news covered?"""

        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        asked = request.query_params.get("find", "").strip()[:64]
        with request.app.state.pool.connection() as connection:
            listed = db.vpatch_rules(connection)
        return TEMPLATES.TemplateResponse(
            request,
            "virtual-patching-rules.html",
            {
                **_context(request, gate),
                "asked": asked,
                "total": len(listed),
                "rows": vpatch_form.rule_rows(listed, asked),
            },
        )

    # - Add to proxies -----------------------------------------------------

    def _add_page(
        request: Request,
        gate: AuthenticatedSession,
        *,
        chosen: tuple[str, ...] = (),
        problem: str = "",
        status_code: int = 200,
    ) -> Response:
        statuses = read_source(request, config, STATUS_SOURCE)[1]
        with request.app.state.pool.connection() as connection:
            state = db.vpatch_state(connection)
            reach = vpatch_form.reach(connection)
        refused = "" if state is not None and state.taken_at is not None else NOT_FETCHED
        return TEMPLATES.TemplateResponse(
            request,
            "virtual-patching-add.html",
            {
                **_context(request, gate),
                "clusters": [
                    (cluster, reach.get(cluster), patching_unavailable(cluster, statuses))
                    for cluster in listed_clusters(request, config)
                ],
                "chosen": chosen,
                "problem": problem or refused,
                "refused": bool(refused),
            },
            status_code=status_code,
        )

    @router.get("/settings/virtual-patching/add-to-proxies", response_class=HTMLResponse)
    def add_form(request: Request) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        return _add_page(request, gate)

    @router.post("/settings/virtual-patching/add-to-proxies", response_class=HTMLResponse)
    def add(
        request: Request,
        csrf_token: Annotated[str, Form(max_length=128)],
        clusters: Annotated[list[str] | None, Form(max_length=64)] = None,
    ) -> Response:
        """Virtual patching on every http and https proxy of the chosen clusters, as saved changes.

        Saved, not published, as a blocklist's *Add to proxies* is. It blocks
        where CRS blocks and logs everywhere else; a proxy that has it already
        is left as it is.
        """

        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        if _forged(request, csrf_token):
            return forbidden_page(request, config)
        with request.app.state.pool.connection() as connection:
            state = db.vpatch_state(connection)
        if state is None or state.taken_at is None:
            return refusal_page(
                request, config, NOT_FETCHED, back=vpatch_form.CARD, status_code=409
            )
        chosen = tuple(
            cluster
            for cluster in listed_clusters(request, config)
            if cluster in set(clusters or ())
        )
        if not chosen:
            return _add_page(request, gate, problem="Choose at least one cluster.", status_code=400)
        statuses = read_source(request, config, STATUS_SOURCE)[1]
        missing = [why for name in chosen if (why := patching_unavailable(name, statuses))]
        if missing:
            return _add_page(
                request, gate, chosen=chosen, problem=" ".join(missing), status_code=409
            )
        results = []
        for cluster in chosen:
            state_of = editor_state(request, config, cluster)
            blocking: list[str] = []
            logging: list[str] = []
            already: list[str] = []
            skipped: list[tuple[str, str]] = []
            for view in state_of.stored:
                if view.protocol not in vpatch_form.HTTP_PROTOCOLS:
                    continue
                written: list[str] = []

                def change(
                    document: str, name: str = view.name, written: list[str] = written
                ) -> str:
                    written[:] = [vpatch_form.with_patching(name, document)]
                    return written[0]

                applied = finished_change.apply(
                    request,
                    gate,
                    state_of,
                    name=view.name,
                    change=change,
                    detail={"virtual_patching_added": True},
                )
                if applied.problem:
                    skipped.append((view.name, applied.problem))
                elif not applied.changed:
                    already.append(view.name)
                elif vpatch_form.patching(view.name, written[0]) == "block":
                    blocking.append(view.name)
                else:
                    logging.append(view.name)
            results.append(
                {
                    "cluster": cluster,
                    "blocking": blocking,
                    "logging": logging,
                    "added": len(blocking) + len(logging),
                    "already": already,
                    "skipped": skipped,
                }
            )
        return TEMPLATES.TemplateResponse(
            request, "virtual-patching-added.html", {**_context(request, gate), "results": results}
        )

    return router
