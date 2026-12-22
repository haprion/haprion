"""*Settings → Blocklists*: a list's form, its Test, and its removal (B496, 13; B500).

The card itself is drawn by the Settings page; these are the pages it links
to. Saving and removing go through `blocklist_form`, which `haprion-blocklists`
shares. *Test* asks the blocklist check helper to fetch the list as the form
holds it and keeps nothing; a script asks it without leaving the page, so a
typed password stays in its field, and without script the form is drawn again
with the answer and without the password.
"""

from __future__ import annotations

from dataclasses import replace
from functools import partial
from time import monotonic, sleep
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Form, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from haprion import blocklist_check_socket
from haprion import blocklists as engine_blocklists
from haprion.blocklist_check import CheckError

from haprion_ui import (
    auth,
    blocklist_form,
    db,
    finished_change,
    jobs,
    list_removal,
    list_revision,
)
from haprion_ui.access import admin_write_gate, forbidden_page
from haprion_ui.config import Config
from haprion_ui.db import AuthenticatedSession
from haprion_ui.editor_flow import editor_state
from haprion_ui.reading import listed_clusters
from haprion_ui.refusals import refusal_page
from haprion_ui.templates import TEMPLATES
from haprion_ui.views import posted_form, read_dns_public_key

#
# How long a save waits for its apply job before Settings is drawn: the job
# is one helper call, done within a second when the queue is idle, as a DNS
# profile's is. In seconds.
#
APPLY_WAIT = 6.0
CARD = "/settings#blocklists"
GONE = "The blocklist is not there. It may have been removed while this page was open."
FORM_AGAIN = "The form needs another look."
CHECK_FAILED = "The test could not be run on this manager."
CHECK_WORDS = {
    "unavailable": "The test could not be run. Try again in a minute.",
    "bad_input": "The list's settings were refused. Check them and try again.",
    "no_secret": "Type the password or token to test this list.",
}
# What a test that could not be made says, with and without script: fixed words per
# code, never an exception's own text. A form problem is the form's own sentence, which
# the page draws; the script is told to submit the form so the page can.


def build_router(config: Config) -> APIRouter:
    router = APIRouter()

    def _existing(request: Request, name: str) -> db.Blocklist | None:
        with request.app.state.pool.connection() as connection:
            return db.blocklist(connection, name)

    def _page(
        request: Request,
        gate: AuthenticatedSession,
        form: blocklist_form.Form,
        *,
        existing: db.Blocklist | None,
        problem: str = "",
        tested: tuple[str, str] | None = None,
        conflict: bool = False,
        status_code: int = 200,
    ) -> Response:
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        with request.app.state.pool.connection() as connection:
            recent = db.recent_jobs(connection)
        return TEMPLATES.TemplateResponse(
            request,
            "blocklist-form.html",
            {
                "username": gate.username,
                "role": gate.role,
                "csrf_token": auth.csrf_token(token),
                "section": "settings",
                "management_writes": config.management_writes,
                "form": form,
                "existing": existing,
                "auth_labels": blocklist_form.AUTH_LABEL,
                "secret_labels": blocklist_form.SECRET_LABEL,
                "hours": engine_blocklists.FETCH_HOURS,
                "problem": problem,
                "conflict": conflict,
                "tested": tested,
                "public_key": read_dns_public_key(config),
                "certificate_job": jobs.certificate_in_flight(
                    recent, writes=config.management_writes
                ),
            },
            status_code=status_code,
        )

    def _posted(request: Request) -> dict[str, str] | None:
        """The form's text fields, or None when the CSRF token does not match."""

        posted = posted_form(request)
        text = {key: value for key, value in posted.items() if isinstance(value, str)}
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, text.get(auth.CSRF_FIELD, "")):
            return None
        return text

    def _await(request: Request, job_id: int) -> None:
        deadline = monotonic() + APPLY_WAIT
        while monotonic() < deadline:
            sleep(0.25)
            with request.app.state.pool.connection() as connection:
                state = db.job_state(connection, job_id)
            if state not in {"pending", "running"}:
                return

    @router.get("/settings/blocklists/new", response_class=HTMLResponse)
    def blocklist_new(request: Request) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        return _page(request, gate, blocklist_form.EMPTY, existing=None)

    @router.get("/settings/blocklists/{name}/edit", response_class=HTMLResponse)
    def blocklist_edit(request: Request, name: str) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        existing = _existing(request, name)
        if existing is None:
            # Also what a live page gets on its redraw when the list went
            # meanwhile: the reload lands on a page that says so (review
            # 26-12-03, P3-1).
            return refusal_page(request, config, GONE, back=CARD, status_code=409)
        return _page(request, gate, blocklist_form.from_row(existing), existing=existing)

    @router.post("/settings/blocklists/new", response_class=HTMLResponse)
    def blocklist_create(request: Request) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        text = _posted(request)
        if text is None:
            return forbidden_page(request, config)
        return _submit(request, gate, text, existing=None)

    @router.post("/settings/blocklists/{name}/edit", response_class=HTMLResponse)
    def blocklist_save(request: Request, name: str) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        text = _posted(request)
        if text is None:
            return forbidden_page(request, config)
        existing = _existing(request, name)
        if existing is None:
            #
            # Removed since the page was drawn (another tab, `apply --prune`):
            # the form is drawn again with what was typed, and Save creates it
            # (review 26-12-03, L3).
            #
            if "application/json" in request.headers.get("accept", ""):
                # The Test button's script: it sends the form as a page, and
                # that page says the list is gone and keeps what was typed.
                return JSONResponse(
                    {"tone": "critical", "answer": blocklist_form.GONE, "page": True},
                    status_code=409,
                )
            gone = replace(blocklist_form.from_posted(text, None), name=name)
            return _page(
                request, gate, gone, existing=None, problem=blocklist_form.GONE, status_code=409
            )
        return _submit(request, gate, text, existing=existing)

    def _submit(
        request: Request,
        gate: AuthenticatedSession,
        text: dict[str, str],
        *,
        existing: db.Blocklist | None,
    ) -> Response:
        form = blocklist_form.from_posted(text, existing)
        if text.get("action") == "test":
            return _test(request, gate, form, existing=existing)
        try:
            key = UUID(text.get("idempotency_key", ""))
        except ValueError:
            return PlainTextResponse("A request key is required", status_code=400)

        def again(problem: str, status_code: int = 400) -> Response:
            return _page(
                request, gate, form, existing=existing, problem=problem, status_code=status_code
            )

        public_key = read_dns_public_key(config)
        if public_key is None:
            return again(
                "This installation has no DNS profile key, which seals a blocklist's password; "
                "see The DNS profile key pair in the user manual.",
                409,
            )
        try:
            definition = blocklist_form.checked(form)
            secret, keep = blocklist_form.secret_choice(form, existing)
        except blocklist_form.FormProblem as problem:
            return again(str(problem))
        conflict = False
        with request.app.state.pool.connection() as connection:
            #
            # The request key first: a second click on a save that went
            # through is that save, not a page older than the row it made.
            #
            if db.job_for_key(connection, key, operation=blocklist_form.OPERATION, cluster=None):
                return RedirectResponse(CARD, status_code=303)
            if existing is not None and list_revision.stale(
                text.get(list_revision.FIELD), existing.revision
            ):
                refused, conflict = blocklist_form.CHANGED, True
            else:
                try:
                    job = blocklist_form.save(
                        connection,
                        definition,
                        existing=existing,
                        secret=secret,
                        keep=keep,
                        public_key=public_key,
                        actor=gate.username,
                        key=key,
                    )
                except blocklist_form.FormProblem as problem:
                    refused = str(problem)
                    conflict = existing is not None and problem.code == "expected_target_changed"
                else:
                    refused = ""
        if conflict and existing is not None:
            #
            # Drawn again from the row as it is now, with what was typed: the
            # form then carries the current revision, and *Save* replaces it.
            # A password typed here is not drawn back, as on every page.
            #
            current = _existing(request, existing.name)
            if current is None:
                return _page(
                    request, gate, form, existing=None, problem=blocklist_form.GONE, status_code=409
                )
            return _page(
                request,
                gate,
                form,
                existing=current,
                problem=refused,
                conflict=True,
                status_code=409,
            )
        if refused:
            return again(refused, 409)
        _await(request, job.id)
        return RedirectResponse(CARD, status_code=303)

    def _test(
        request: Request,
        gate: AuthenticatedSession,
        form: blocklist_form.Form,
        *,
        existing: db.Blocklist | None,
    ) -> Response:
        """Fetch the list as the form holds it; JSON for the page's script, the form otherwise."""

        wants_json = "application/json" in request.headers.get("accept", "")
        try:
            definition = blocklist_form.checked(form)
            secret, keep = blocklist_form.secret_choice(form, existing)
            tested = blocklist_check_socket.test(
                name=definition.name,
                url=definition.url,
                every_hours=definition.every_hours,
                authorization=definition.authorization,
                username=definition.username,
                excepts=definition.excepts,
                secret=secret,
                keep_secret=keep,
            )
        except blocklist_form.FormProblem as problem:
            answer = ("critical", blocklist_form.sentence(problem))
            said: dict[str, object] = {"tone": "critical", "answer": FORM_AGAIN, "page": True}
        except CheckError as problem:
            words = CHECK_WORDS.get(problem.code, CHECK_FAILED)
            answer = ("critical", words)
            said = {"tone": "critical", "answer": words}
        else:
            answer = (
                ("healthy", tested.sentence())
                if tested.answer == "fetched"
                else ("critical", tested.sentence())
            )
            said = {
                "tone": "healthy" if tested.answer == "fetched" else "critical",
                "answer": tested.sentence(),
            }
        if wants_json:
            return JSONResponse(said)
        return _page(request, gate, form, existing=existing, tested=answer)

    @router.get("/settings/blocklists/{name}/remove", response_class=HTMLResponse)
    def blocklist_remove_form(request: Request, name: str) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        with request.app.state.pool.connection() as connection:
            existing = db.blocklist(connection, name)
            verdict = None if existing is None else blocklist_form.removal(connection, name)
            recent = db.recent_jobs(connection)
        if existing is None or verdict is None:
            # A live page: its redraw lands here when the list went meanwhile
            # (review 26-12-03, P3-1).
            return refusal_page(request, config, GONE, back=CARD, status_code=409)
        return _remove_page(request, gate, existing, removal=verdict, recent=recent)

    def _remove_page(
        request: Request,
        gate: AuthenticatedSession,
        existing: db.Blocklist,
        *,
        removal: list_removal.Removal,
        recent: Any,
        problem: str = "",
        status_code: int = 200,
    ) -> Response:
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        return TEMPLATES.TemplateResponse(
            request,
            "blocklist-remove.html",
            {
                "username": gate.username,
                "role": gate.role,
                "csrf_token": auth.csrf_token(token),
                "section": "settings",
                "management_writes": config.management_writes,
                "blocklist": existing,
                "removal": removal,
                "problem": problem,
                "certificate_job": jobs.certificate_in_flight(
                    recent, writes=config.management_writes
                ),
            },
            status_code=status_code,
        )

    @router.post("/settings/blocklists/{name}/remove")
    def blocklist_remove(
        request: Request,
        name: str,
        csrf_token: Annotated[str, Form(max_length=128)],
        idempotency_key: Annotated[str, Form(max_length=64)],
        expected_revision: Annotated[str, Form(max_length=16)] = "",
    ) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, csrf_token):
            return forbidden_page(request, config)
        try:
            key = UUID(idempotency_key)
        except ValueError:
            return PlainTextResponse("A request key is required", status_code=400)
        #
        # A resend of a removal that went through is that removal, also once the
        # list is gone; the key is read before the list.
        #
        with request.app.state.pool.connection() as connection:
            resent = db.job_for_key(
                connection, key, operation=blocklist_form.OPERATION, cluster=None
            )
            existing = None if resent else db.blocklist(connection, name)
        if resent:
            return RedirectResponse(CARD, status_code=303)
        if existing is None:
            return refusal_page(request, config, GONE, back=CARD, status_code=409)
        with request.app.state.pool.connection() as connection:
            #
            # The confirmation is for the list as the page showed it; one that
            # changed since is shown again as it is now.
            #
            refused: str | None = None
            if list_revision.stale(expected_revision, existing.revision):
                refused = blocklist_form.CHANGED
            else:
                try:
                    job = blocklist_form.remove(connection, existing, actor=gate.username, key=key)
                except blocklist_form.FormProblem as problem:
                    # An `in_use` refusal is what the verdict says on the page.
                    refused = "" if problem.code == "in_use" else str(problem)
            if refused is not None:
                verdict = blocklist_form.removal(connection, name)
                recent = db.recent_jobs(connection)
        if refused is not None:
            return _remove_page(
                request,
                gate,
                existing,
                removal=verdict,
                recent=recent,
                problem=refused,
                status_code=409,
            )
        _await(request, job.id)
        return RedirectResponse(CARD, status_code=303)

    @router.post("/settings/blocklists/{name}/apply-again")
    def blocklist_apply_again(
        request: Request, name: str, csrf_token: Annotated[str, Form(max_length=128)]
    ) -> Response:
        """The stored revision applied again: a row root's file does not match (review 26-11-24, PW02)."""

        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, csrf_token):
            return forbidden_page(request, config)
        with request.app.state.pool.connection() as connection:
            existing = db.blocklist(connection, name)
            if existing is None:
                refused = GONE
            else:
                try:
                    job = blocklist_form.apply_again(
                        connection, existing, actor=gate.username, via="web"
                    )
                except blocklist_form.FormProblem as problem:
                    refused = str(problem)
                else:
                    refused = ""
        if refused:
            return refusal_page(request, config, refused, back=CARD, status_code=409)
        _await(request, job.id)
        return RedirectResponse(CARD, status_code=303)

    @router.post("/settings/blocklists/{name}/accept")
    def blocklist_accept(
        request: Request,
        name: str,
        csrf_token: Annotated[str, Form(max_length=128)],
        held_at: Annotated[str, Form(max_length=64)],
    ) -> Response:
        """*Accept*: send the version held for growing too far (review 26-12-12, A3)."""

        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, csrf_token):
            return forbidden_page(request, config)
        with request.app.state.pool.connection() as connection:
            existing = db.blocklist(connection, name)
            if existing is None:
                refused = GONE
            else:
                try:
                    job = blocklist_form.accept(
                        connection, existing, held_at, actor=gate.username, via="web"
                    )
                except blocklist_form.FormProblem as problem:
                    refused = str(problem)
                else:
                    refused = ""
        if refused:
            return refusal_page(request, config, refused, back=CARD, status_code=409)
        _await(request, job.id)
        return RedirectResponse(CARD, status_code=303)

    def _not_fetched(request: Request, name: str) -> str:
        """Why the list cannot be added yet, or "" when it has been fetched."""

        with request.app.state.pool.connection() as connection:
            fetched = blocklist_form.fetched_names(connection)
        if name in fetched:
            return ""
        return f"{name} has not been fetched yet. Add it to the proxies once it has been."

    def _add_page(
        request: Request,
        gate: AuthenticatedSession,
        name: str,
        *,
        chosen: tuple[str, ...] = (),
        problem: str = "",
        status_code: int = 200,
    ) -> Response:
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        refused = _not_fetched(request, name)
        with request.app.state.pool.connection() as connection:
            reach = blocklist_form.reach(connection, name)
        return TEMPLATES.TemplateResponse(
            request,
            "blocklist-add.html",
            {
                "username": gate.username,
                "role": gate.role,
                "csrf_token": auth.csrf_token(token),
                "section": "settings",
                "management_writes": config.management_writes,
                "name": name,
                "clusters": [
                    (cluster, reach.get(cluster)) for cluster in listed_clusters(request, config)
                ],
                "chosen": chosen,
                "problem": problem or refused,
                "refused": bool(refused),
            },
            status_code=status_code,
        )

    @router.get("/settings/blocklists/{name}/add-to-proxies", response_class=HTMLResponse)
    def blocklist_add_form(request: Request, name: str) -> Response:
        """Which clusters' proxies get the list (26-11-14): none is chosen until somebody does."""

        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        if _existing(request, name) is None:
            return PlainTextResponse("Not found", status_code=404)
        return _add_page(request, gate, name)

    @router.post("/settings/blocklists/{name}/add-to-proxies", response_class=HTMLResponse)
    def blocklist_add_to_proxies(
        request: Request,
        name: str,
        csrf_token: Annotated[str, Form(max_length=128)],
        clusters: Annotated[list[str] | None, Form(max_length=64)] = None,
    ) -> Response:
        """The list under Denied in each proxy of the chosen clusters, as saved changes (B496, 13).

        Saved, not published: each cluster's changes go out with its next
        publish, as an edit's do. An object with a draft is left as it is. Only
        the clusters chosen on the page are touched (26-11-14): a list that
        only refuses public addresses is of no use on a cluster that serves
        only private ones.
        """

        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, csrf_token):
            return forbidden_page(request, config)
        if _existing(request, name) is None:
            return refusal_page(request, config, GONE, back=CARD, status_code=409)
        not_fetched = _not_fetched(request, name)
        if not_fetched:
            return refusal_page(
                request,
                config,
                not_fetched,
                back=CARD,
                status_code=409,
            )
        listed = listed_clusters(request, config)
        chosen = tuple(cluster for cluster in listed if cluster in set(clusters or ()))
        if not chosen:
            return _add_page(
                request, gate, name, problem="Choose at least one cluster.", status_code=400
            )
        results: list[blocklist_form.Added] = []
        for cluster in chosen:
            state = editor_state(request, config, cluster)
            added: list[str] = []
            already: list[str] = []
            skipped: list[tuple[str, str]] = []
            for view in state.stored:
                if view.protocol not in blocklist_form.DENIED_PROTOCOLS:
                    continue
                applied = finished_change.apply(
                    request,
                    gate,
                    state,
                    name=view.name,
                    change=partial(blocklist_form.with_list, name, view.name),
                    detail={"blocklist_added": name},
                )
                if applied.problem:
                    skipped.append((view.name, applied.problem))
                elif applied.changed:
                    added.append(view.name)
                else:
                    already.append(view.name)
            results.append(
                blocklist_form.Added(cluster, tuple(added), tuple(already), tuple(skipped))
            )
        return TEMPLATES.TemplateResponse(
            request,
            "blocklist-added.html",
            {
                "username": gate.username,
                "role": gate.role,
                "csrf_token": auth.csrf_token(token),
                "section": "settings",
                "management_writes": config.management_writes,
                "name": name,
                "results": results,
            },
        )

    return router
