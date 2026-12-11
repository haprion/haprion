"""*Settings → TLS profiles*: a profile's page and its removal (B572, B579, B580).

The card is drawn by the Settings page; these are the pages it links to. A
save is a saved change of the cluster's settings, published with the cluster
from Versions as *Logs & metrics* is (B257): the document is the cluster's
settings as the next publish would carry them, with this one profile changed,
built here and parsed by the engine before it is stored.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import replace
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, Request, Response
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from haprion import cluster_settings
from haprion.config import ConfigError
from haprion.digits import is_digits
from haprion.tls_policy import (
    BUILT_IN_PROFILES,
    CURVE_NAMES,
    TLS_1_2_CIPHER_NAMES,
    TLS_1_3_SUITE_NAMES,
    VERSION_LABELS,
    TlsProfile,
)

from haprion_ui import auth, db, http01_page, tls_profiles
from haprion_ui.access import admin_write_gate, forbidden_page
from haprion_ui.cluster_settings_page import FormProblem
from haprion_ui.config import Config
from haprion_ui.db import AuthenticatedSession
from haprion_ui.reading import NETWORK_SOURCE, SETTINGS_SOURCE, read_source
from haprion_ui.refusals import refusal_page
from haprion_ui.saved_work import COMMIT_ID, reading_head, saved_network_rows, settled_changes
from haprion_ui.templates import TEMPLATES
from haprion_ui.views import posted_form

GONE = "The TLS profile is not there. It may have been removed while this page was open."
CONFLICT = (
    "The cluster's settings were saved again while this page was open. "
    "Open the profile again and make the change there."
)


def build_router(config: Config) -> APIRouter:
    router = APIRouter()

    def _reading(request: Request, cluster: str) -> Any:
        clusters, rows = read_source(request, config, SETTINGS_SOURCE)
        if cluster not in clusters:
            return None
        return next((row for row in rows if row.cluster == cluster and row.outcome == "done"), None)

    def _clusters(request: Request) -> list[str]:
        clusters, rows = read_source(request, config, SETTINGS_SOURCE)
        read = {row.cluster for row in rows if row.outcome == "done"}
        return [cluster for cluster in clusters if cluster in read]

    def _current(request: Request, cluster: str) -> tls_profiles.ClusterProfiles | None:
        row = _reading(request, cluster)
        if row is None:
            return None
        with request.app.state.pool.connection() as connection:
            saved = settled_changes(connection, cluster, {"settings": reading_head(row)}).get(
                "settings"
            )
        return tls_profiles.read_cluster(row, saved)

    def _used(request: Request, cluster: str, name: str) -> list[str]:
        _, rows = read_source(request, config, NETWORK_SOURCE, cluster=cluster)
        with request.app.state.pool.connection() as connection:
            rows, _saved = saved_network_rows(connection, list(rows))
        return sorted(tls_profiles.usage(rows).get(cluster, {}).get(name, []))

    def _context(request: Request, gate: AuthenticatedSession) -> dict[str, object]:
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        return {
            "username": gate.username,
            "role": gate.role,
            "csrf_token": auth.csrf_token(token),
            "section": "settings",
            "management_writes": config.management_writes,
        }

    def _page(
        request: Request,
        gate: AuthenticatedSession,
        form: tls_profiles.Form,
        *,
        existing: TlsProfile | None = None,
        current: tls_profiles.ClusterProfiles | None = None,
        used: Sequence[str] = (),
        problem: str = "",
        status_code: int = 200,
    ) -> Response:
        return TEMPLATES.TemplateResponse(
            request,
            "tls-profile-form.html",
            {
                **_context(request, gate),
                "form": form,
                "existing": existing,
                "clusters": _clusters(request) if existing is None else [form.cluster],
                "head": current.head if current is not None else "",
                "revision": (
                    current.saved.revision
                    if current is not None and current.saved is not None
                    else ""
                ),
                "used": used,
                "problem": problem,
                "versions": list(VERSION_LABELS.items()),
                "suites": TLS_1_3_SUITE_NAMES,
                "ciphers": TLS_1_2_CIPHER_NAMES,
                "curves": CURVE_NAMES,
            },
            status_code=status_code,
        )

    def _posted(request: Request) -> dict[str, Any] | None:
        """The posted form, or None when the CSRF token does not match."""

        raw = posted_form(request)
        posted: dict[str, Any] = {key: raw.get(key) for key in raw}
        #
        # The ticked boxes are several values under one name.
        #
        for key in ("suites", "ciphers", "curves"):
            posted[key] = [value for value in raw.getlist(key) if isinstance(value, str)]
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        field = posted.get(auth.CSRF_FIELD, "")
        if not isinstance(field, str) or not auth.csrf_token_is_valid(token, field):
            return None
        return posted

    def _store(
        request: Request,
        gate: AuthenticatedSession,
        current: tls_profiles.ClusterProfiles,
        change: Callable[[tuple[TlsProfile, ...]], tuple[TlsProfile, ...]],
        *,
        head: str,
        revision: int | None,
    ) -> None:
        """Save the cluster's settings with its profiles changed.

        Raises `FormProblem` for what the engine refuses and `db.DraftConflict`
        when the saved settings moved since `revision` was read.
        """

        row = _reading(request, current.cluster)
        if row is None:
            raise FormProblem("The cluster's settings have not been read yet.")
        try:
            settings = http01_page.settings_in_effect(
                row.result, current.saved.document if current.saved is not None else None
            )
            settings = replace(settings, tls_profiles=change(current.profiles))
            document = cluster_settings.dump_document(settings)
            cluster_settings.load_document(document)
        except ConfigError as exc:
            raise FormProblem(tls_profiles.sentence(str(exc))) from exc
        with request.app.state.pool.connection() as connection:
            saved = db.save_cluster_change(
                connection,
                cluster=current.cluster,
                kind="settings",
                document=document.decode("utf-8"),
                base_hash=head,
                updated_by=gate.username,
                expected_revision=revision,
            )
            db.record_audit_event(
                connection,
                actor=gate.username,
                action="save_change",
                cluster=current.cluster,
                request_id=uuid4(),
                detail={"kind": "settings", "revision": saved.revision},
            )
            connection.commit()

    def _revision(posted: dict[str, Any]) -> int | None:
        value = posted.get("saved_revision", "")
        return int(value) if isinstance(value, str) and is_digits(value) else None

    @router.get("/settings/tls-profiles/new", response_class=HTMLResponse)
    def tls_profile_new(request: Request) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        source = BUILT_IN_PROFILES.get(
            request.query_params.get("from", ""), BUILT_IN_PROFILES[tls_profiles.STARTING_POINT]
        )
        clusters = _clusters(request)
        form = tls_profiles.form_of(source, clusters[0] if clusters else "", copy=True)
        if "from" not in request.query_params:
            form = replace(form, copied_from="")
        return _page(request, gate, form)

    @router.post("/settings/tls-profiles/new", response_class=HTMLResponse)
    def tls_profile_create(request: Request) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        posted = _posted(request)
        if posted is None:
            return forbidden_page(request, config)
        cluster = posted.get("cluster", "")
        form = tls_profiles.posted_form(posted, cluster=cluster if isinstance(cluster, str) else "")
        current = _current(request, form.cluster) if form.cluster in _clusters(request) else None
        if current is None:
            return _page(request, gate, form, problem="Choose a cluster.", status_code=400)
        try:
            profile = tls_profiles.profile_from(form)
            #
            # Added to what is there now: a new name cannot overwrite anything,
            # so the page needs no revision of its own (B579).
            #
            _store(
                request,
                gate,
                current,
                lambda profiles: tls_profiles.with_profile(profiles, profile, replacing=None),
                head=current.head,
                revision=current.saved.revision if current.saved is not None else None,
            )
        except FormProblem as problem:
            return _page(request, gate, form, problem=str(problem), status_code=400)
        except db.DraftConflict:
            return _page(request, gate, form, problem=CONFLICT, status_code=409)
        return RedirectResponse(tls_profiles.CARD, status_code=303)

    def _found(
        request: Request, cluster: str, name: str
    ) -> tuple[tls_profiles.ClusterProfiles, TlsProfile] | None:
        current = _current(request, cluster)
        if current is None:
            return None
        profile = next((entry for entry in current.profiles if entry.name == name), None)
        return None if profile is None else (current, profile)

    @router.get("/settings/tls-profiles/{cluster}/{name}", response_class=HTMLResponse)
    def tls_profile_edit(request: Request, cluster: str, name: str) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        try:
            found = _found(request, cluster, name)
        except ConfigError as exc:
            return refusal_page(
                request, config, tls_profiles.sentence(str(exc)), back=tls_profiles.CARD
            )
        if found is None:
            return refusal_page(request, config, GONE, back=tls_profiles.CARD, status_code=409)
        current, profile = found
        return _page(
            request,
            gate,
            tls_profiles.form_of(profile, cluster),
            existing=profile,
            current=current,
            used=_used(request, cluster, name),
        )

    @router.post("/settings/tls-profiles/{cluster}/{name}", response_class=HTMLResponse)
    def tls_profile_save(request: Request, cluster: str, name: str) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        posted = _posted(request)
        if posted is None:
            return forbidden_page(request, config)
        head = posted.get("expected_head", "")
        if not isinstance(head, str) or not COMMIT_ID.fullmatch(head):
            return PlainTextResponse("Invalid operation parameters", status_code=400)
        found = _found(request, cluster, name)
        if found is None:
            return refusal_page(request, config, GONE, back=tls_profiles.CARD, status_code=409)
        current, existing = found
        form = replace(tls_profiles.posted_form(posted, cluster=cluster), name=name)
        try:
            profile = tls_profiles.profile_from(form)
            _store(
                request,
                gate,
                current,
                lambda profiles: tls_profiles.with_profile(profiles, profile, replacing=name),
                head=head,
                revision=_revision(posted),
            )
        except FormProblem as problem:
            return _page(
                request,
                gate,
                form,
                existing=existing,
                current=current,
                problem=str(problem),
                status_code=400,
            )
        except db.DraftConflict:
            return _page(
                request,
                gate,
                form,
                existing=existing,
                current=current,
                problem=CONFLICT,
                status_code=409,
            )
        return RedirectResponse(tls_profiles.CARD, status_code=303)

    def _remove_page(
        request: Request,
        gate: AuthenticatedSession,
        current: tls_profiles.ClusterProfiles,
        profile: TlsProfile,
        *,
        problem: str = "",
        status_code: int = 200,
    ) -> Response:
        return TEMPLATES.TemplateResponse(
            request,
            "tls-profile-remove.html",
            {
                **_context(request, gate),
                "cluster": current.cluster,
                "profile": profile,
                "head": current.head,
                "revision": current.saved.revision if current.saved is not None else "",
                "used": _used(request, current.cluster, profile.name),
                "problem": problem,
            },
            status_code=status_code,
        )

    @router.get("/settings/tls-profiles/{cluster}/{name}/remove", response_class=HTMLResponse)
    def tls_profile_remove_page(request: Request, cluster: str, name: str) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        found = _found(request, cluster, name)
        if found is None:
            return refusal_page(request, config, GONE, back=tls_profiles.CARD, status_code=409)
        return _remove_page(request, gate, *found)

    @router.post("/settings/tls-profiles/{cluster}/{name}/remove", response_class=HTMLResponse)
    def tls_profile_remove(request: Request, cluster: str, name: str) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        posted = _posted(request)
        if posted is None:
            return forbidden_page(request, config)
        head = posted.get("expected_head", "")
        if not isinstance(head, str) or not COMMIT_ID.fullmatch(head):
            return PlainTextResponse("Invalid operation parameters", status_code=400)
        found = _found(request, cluster, name)
        if found is None:
            return refusal_page(request, config, GONE, back=tls_profiles.CARD, status_code=409)
        current, profile = found
        #
        # Asked here so the page can say which VIPs; the generator refuses the
        # same at the publish whatever wrote the file (B579).
        #
        used = _used(request, cluster, name)
        if used:
            return _remove_page(
                request,
                gate,
                current,
                profile,
                problem=f"Used by {', '.join(used)}. Choose another TLS profile for "
                f"{'it' if len(used) == 1 else 'them'} on the Network page first.",
                status_code=409,
            )
        try:
            _store(
                request,
                gate,
                current,
                lambda profiles: tuple(entry for entry in profiles if entry.name != name),
                head=head,
                revision=_revision(posted),
            )
        except FormProblem as problem:
            return _remove_page(
                request, gate, current, profile, problem=str(problem), status_code=400
            )
        except db.DraftConflict:
            return _remove_page(request, gate, current, profile, problem=CONFLICT, status_code=409)
        return RedirectResponse(tls_profiles.CARD, status_code=303)

    return router
