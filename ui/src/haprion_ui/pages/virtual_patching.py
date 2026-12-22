"""*Settings → Virtual patching*: how often, the patches in force, *Accept* and *Add to proxies* (B628).

The card itself is drawn by the Settings page, and the switch is under
*Features*; these are the pages the card links to. What is saved goes through
`vpatch_form`, which the switch and `haprion-settings` share. The pages are
hidden while the feature is off; *Apply again* is not, since the manager's file
may differ from the switch either way.
"""

from __future__ import annotations

from time import monotonic, sleep
from typing import Annotated, Any
from uuid import UUID, uuid4

from fastapi import APIRouter, Form, Request, Response
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from haprion import vpatch_store
from haprion.digits import is_digits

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

    # - Edit ---------------------------------------------------------------

    def _edit_page(
        request: Request, gate: AuthenticatedSession, *, problem: str = "", status_code: int = 200
    ) -> Response:
        with request.app.state.pool.connection() as connection:
            switch = db.feature_switches(connection).get(features.VIRTUAL_PATCHING)
            recent = db.recent_jobs(connection)
        return TEMPLATES.TemplateResponse(
            request,
            "virtual-patching-form.html",
            {
                **_context(request, gate),
                "source": vpatch_form.SOURCE,
                "hours": vpatch_store.FETCH_HOURS,
                "every_hours": vpatch_form.every_hours(switch),
                "problem": problem,
                "certificate_job": jobs.certificate_in_flight(
                    recent, writes=config.management_writes
                ),
            },
            status_code=status_code,
        )

    @router.get("/settings/virtual-patching", response_class=HTMLResponse)
    def edit(request: Request) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        return _edit_page(request, gate)

    @router.post("/settings/virtual-patching", response_class=HTMLResponse)
    def save(
        request: Request,
        csrf_token: Annotated[str, Form(max_length=128)],
        idempotency_key: Annotated[str, Form(max_length=64)],
        every_hours: Annotated[str, Form(max_length=4)],
    ) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        if _forged(request, csrf_token):
            return forbidden_page(request, config)
        try:
            key = UUID(idempotency_key)
        except ValueError:
            return PlainTextResponse("A request key is required", status_code=400)
        hours = int(every_hours) if is_digits(every_hours) else every_hours
        refused = ""
        job: db.Job | None = None
        with request.app.state.pool.connection() as connection:
            # A second click on a save that went through is that save.
            if db.job_for_key(connection, key, operation=vpatch_form.OPERATION, cluster=None):
                return RedirectResponse(vpatch_form.CARD, status_code=303)
            switch = db.feature_switches(connection)[features.VIRTUAL_PATCHING]
            try:
                job = vpatch_form.save(
                    connection, switch, hours, actor=gate.username, via="web", key=key
                )
            except FormProblem as problem:
                refused = str(problem)
                status_code = 400 if problem.code == "bad_input" else 409
            else:
                connection.commit()
        if job is None:
            return _edit_page(request, gate, problem=refused, status_code=status_code)
        await_job(request, job.id)
        return RedirectResponse(vpatch_form.CARD, status_code=303)

    # - Apply again and Accept ---------------------------------------------

    @router.post("/settings/apply-virtual-patching")
    def apply_again(request: Request, csrf_token: Annotated[str, Form(max_length=128)]) -> Response:
        """The switch and its interval written to root's file again, whichever way it stands."""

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
                    hours=vpatch_form.every_hours(switch),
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

    @router.post("/settings/virtual-patching/accept")
    def accept(
        request: Request,
        csrf_token: Annotated[str, Form(max_length=128)],
        held_at: Annotated[str, Form(max_length=64)],
    ) -> Response:
        """*Accept*: send the version held for being much smaller than the one in force."""

        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        if _forged(request, csrf_token):
            return forbidden_page(request, config)
        with request.app.state.pool.connection() as connection:
            try:
                job = vpatch_form.accept(
                    connection, held_at, actor=gate.username, via="web", key=uuid4()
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
