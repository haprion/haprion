"""The settings pages: users, sign-in, clusters, nodes, the interface and its features."""

from __future__ import annotations

import contextlib
from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import UTC, datetime
from typing import Annotated, Any
from uuid import UUID, uuid4

from fastapi import APIRouter, Form, Request, Response
from fastapi.responses import (
    HTMLResponse,
    PlainTextResponse,
    RedirectResponse,
)
from haprion import blocklist_check, blocklist_check_socket
from haprion import cluster_settings as cluster_settings_module
from haprion.blocklist_check import CheckError
from haprion.config import CLUSTER_ID, ConfigError
from haprion.digits import is_digits
from haprion.tls_policy import TlsProfile

from haprion_ui import (
    api_token_apply,
    attention,
    auth,
    blocklist_form,
    certificates,
    cluster_identity,
    cluster_nodes,
    cluster_settings_page,
    dashboard,
    db,
    feature_switch,
    features,
    first_cluster,
    http01_page,
    jobs,
    labels,
    location_data,
    moments,
    network,
    oidc_web,
    path_list_form,
    tls_profiles,
    update_check,
    users,
    vpatch_form,
    waf,
)
from haprion_ui.access import admin_write_gate, forbidden_page, reading_gate
from haprion_ui.accounts import (
    HASHING_BUSY,
    UNAVAILABLE_PROVIDER,
    current_oidc_provider,
    hashed_password,
    listed_accounts,
    new_password_problem,
    oidc_page,
    start_oidc,
)
from haprion_ui.config import Config
from haprion_ui.db import AuthenticatedSession
from haprion_ui.reading import (
    NETWORK_SOURCE,
    OBJECTS_SOURCE,
    SETTINGS_SOURCE,
    STATUS_SOURCE,
    cluster_creations,
    listed_clusters,
    read_manager_certificates,
    read_source,
)
from haprion_ui.saved_work import COMMIT_ID, reading_head, saved_network_rows, settled_changes
from haprion_ui.templates import TEMPLATES
from haprion_ui.views import (
    certificate_page_context,
    posted_form,
    queue_node_job,
    read_backup_overview,
    read_dns_public_key,
    read_status_row,
    registry_overview,
)


def _unpublished(connection: Any, cluster: str) -> list[str]:
    """The cluster's drafts and saved changes, by what a person would open (11-02)."""

    names = [draft.object_id for draft in db.cluster_drafts(connection, cluster)]
    names += [f"the saved {kind}" for kind in db.cluster_changes(connection, cluster)]
    return names


def _address_answer(address: str) -> tuple[str, str]:
    """*Check address* (B500): which kept lists hold the address, as a tone and a sentence."""

    #
    # The address is the person's own text: what the page says of it is its own sentence, never
    # the text back (O3-F1). The command line keeps its own wording.
    #
    try:
        asked = blocklist_check.checked_address(address)
    except CheckError:
        return "critical", "That is not an IPv4 or IPv6 address."
    try:
        found = blocklist_check_socket.check_address(asked)
    except CheckError as problem:
        return "critical", blocklist_form.sentence(problem)
    return ("warning" if found.lists else "healthy"), found.sentence()


def build_router(config: Config) -> APIRouter:
    router = APIRouter()

    #
    # Settings (Fas 13, B161): what belongs to the application itself rather
    # than to what it manages. First the interface's own certificate (B188):
    # what nginx serves, the registry entry that serves it, a request made
    # for it, and the ways to replace it - the certificate forms, in their
    # interface mode.
    #
    @router.get("/settings/status-access", response_class=HTMLResponse)
    def status_access_edit(request: Request) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        return _status_access_page(request, gate)

    def _status_access_page(
        request: Request,
        gate: AuthenticatedSession,
        *,
        problem: str = "",
        entered: str | None = None,
        status_code: int = 200,
    ) -> Response:
        """The addresses that may ask /status/ (B274), on a page of its own (26-10-12)."""

        token = request.cookies.get(auth.SESSION_COOKIE, "")
        with request.app.state.pool.connection() as connection:
            entries = db.status_access(connection)
        return TEMPLATES.TemplateResponse(
            request,
            "settings-status-access.html",
            {
                "username": gate.username,
                "role": gate.role,
                "csrf_token": auth.csrf_token(token),
                "section": "settings",
                "management_writes": config.management_writes,
                "entries": entries,
                "networks": entered
                if entered is not None
                else "".join(f"{entry.network}\n" for entry in entries),
                "problem": problem,
            },
            status_code=status_code,
        )

    @router.post("/settings/status-access")
    def save_status_access(
        request: Request,
        csrf_token: Annotated[str, Form(max_length=128)],
        networks: Annotated[str, Form(max_length=4096)] = "",
    ) -> Response:
        """Replace the list of addresses that may ask /status/ (B274); empty switches it off."""

        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, csrf_token):
            return forbidden_page(request, config)
        try:
            checked = attention.access_list(networks)
        except ValueError as problem:
            return _status_access_page(
                request, gate, problem=str(problem), entered=networks, status_code=400
            )
        with request.app.state.pool.connection() as connection:
            db.set_status_access(connection, networks=checked, actor=gate.username)
            db.record_audit_event(
                connection,
                actor=gate.username,
                action="status_access_changed",
                detail={"networks": list(checked)},
            )
            connection.commit()
        return RedirectResponse("/settings#external-monitoring", status_code=303)

    @router.get("/settings", response_class=HTMLResponse)
    def settings_page(request: Request) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        return _settings_page(request, gate)

    def _settings_page(
        request: Request,
        gate: AuthenticatedSession,
        *,
        problem: str = "",
        status_code: int = 200,
    ) -> Response:
        _token, registry, context = certificate_page_context(config, request, gate)
        entry = registry.interface if registry else None
        served = certificates.interface_served(read_manager_certificates(request, config))
        sort, asked = users.TABLE.chosen(request)
        with request.app.state.pool.connection() as connection:
            switches = db.feature_switches(connection)
            provider = db.oidc_provider(connection)
            recent = db.recent_jobs(connection)
            status_access = db.status_access(connection)
            update_row = db.update_check(connection)
            token_rows = db.api_tokens(connection)
            #
            # What root's files say, as the poller last read them: a row they
            # do not match is *Not applied*, a file without a row *Only on the
            # manager* (review 26-11-24, PW02). Before the first reading (the first
            # poll after an upgrade) nothing is known and nothing is said; a reading
            # of empty directories is known, and a row without its file is *Not applied*.
            #
            block_files = {f.name: f for f in db.list_files(connection, blocklist_form.KIND)}
            path_files = {f.name: f for f in db.list_files(connection, path_list_form.KIND)}
            files_read_at = db.list_files_read_at(connection)
            blocklist_rows = blocklist_form.rows(
                db.blocklists(connection),
                db.blocklist_states(connection),
                db.latest_blocklist_jobs(connection),
                block_files,
                writes=config.management_writes,
                read_at=files_read_at,
            )
            patching_state = db.vpatch_state(connection)
            patching_card = vpatch_form.card(
                switches.get(features.VIRTUAL_PATCHING),
                patching_state,
                db.operation_jobs(connection, vpatch_form.OPERATION, limit=20),
                vpatch_form.users(connection),
                writes=config.management_writes,
            )
            saved_lists = db.path_lists(connection)
            path_list_rows = (
                path_list_form.rows(
                    saved_lists,
                    path_list_form.usage(connection),
                    db.latest_path_list_jobs(connection),
                    path_files,
                    writes=config.management_writes,
                    read_at=files_read_at,
                )
                if saved_lists or path_files
                else []
            )
        creation_rows = cluster_creations(request, recent)
        asked_address = request.query_params.get("address", "").strip()[:64]
        tls_rows = _tls_profile_rows(request)
        response = TEMPLATES.TemplateResponse(
            request,
            "settings.html",
            {
                **context,
                "section": "settings",
                #
                # Who may ask /status/ what needs doing (B274).
                #
                "status_access": status_access,
                #
                # The blocklists, and what Check address answered (B500).
                #
                "blocklists": blocklist_rows,
                #
                # Where the virtual patches come from and what is in force (B628).
                #
                "virtual_patching": patching_card,
                #
                # The path lists *Denied paths* names (B527).
                #
                "path_lists": path_list_rows,
                #
                # The TLS profiles a VIP may name: the built-in three and each
                # cluster's own (B572, B579).
                #
                "tls_profiles": tls_rows,
                "asked_address": asked_address,
                "address_answer": _address_answer(asked_address) if asked_address else None,
                #
                # Who may call the API: how many tokens work, how many end soon (B416).
                #
                "api_token_counts": api_token_apply.summary(token_rows, datetime.now(UTC)),
                "served": served,
                "entry": entry,
                "waiting": registry.interface_request if registry else None,
                "manager": registry.manager if registry else None,
                #
                # The registry marks one certificate and nginx serves another:
                # an install that has not happened yet, or a pair replaced by
                # hand with haprion-tls. Said, not resolved here.
                #
                "mismatch": entry is not None
                and served is not None
                and entry.readable
                and bool(entry.fingerprint)
                and entry.fingerprint != served.fingerprint,
                "users": users.user_views(
                    listed_accounts(config, request), signed_in_as=gate.username, sort=sort
                ),
                "user_sorts": users.TABLE.links(sort),
                # Which provider sign-in goes through, said where accounts are
                # (B197): a change to it is a change to who can be admin.
                "sso": oidc_web.summary(provider),
                "sso_on": provider is not None and provider.enabled,
                "cluster_settings": cluster_settings_page.card_views(
                    *read_source(request, config, SETTINGS_SOURCE),
                    waiting=network.awaiting_deploy(
                        recent,
                        part="settings",
                        readings=read_source(request, config, STATUS_SOURCE)[1],
                    ),
                    running=jobs.in_flight(
                        recent,
                        cluster_settings_page.SETTINGS_OPERATIONS,
                        writes=config.management_writes,
                    ),
                ),
                "cluster_nodes": cluster_nodes.card_rows(
                    *read_source(request, config, STATUS_SOURCE), creation_rows
                ),
                "location_data": location_data.card(
                    read_source(request, config, OBJECTS_SOURCE)[1]
                ),
                #
                # Whether a switch is locked is asked of every switch, on or
                # off: asked only of those that were on, an off switch read the
                # previous one's answer, or none at all when it came first.
                #
                #
                # What a switch's row says beside its name: for the WAF engine,
                # whether the machines can do what the switch offers (B231).
                #
                "feature_details": {
                    features.WAF_ENGINE: waf.engine(
                        read_source(request, config, OBJECTS_SOURCE)[1],
                        read_source(request, config, STATUS_SOURCE)[1],
                    ).summary(),
                    features.VIRTUAL_PATCHING: vpatch_form.detail(
                        patching_state,
                        on=features.is_on(features.VIRTUAL_PATCHING),
                        missing=waf.patching_missing(
                            read_source(request, config, STATUS_SOURCE)[1]
                        ),
                    ),
                    #
                    # When GitHub last answered, or since when it has not (B342).
                    #
                    features.UPDATE_CHECK: update_check.detail(
                        update_row,
                        on=switches[features.UPDATE_CHECK].enabled
                        if features.UPDATE_CHECK in switches
                        else False,
                        shown=moments.moment,
                    ),
                },
                "features": [
                    (feature, switches[feature.name].enabled)
                    for feature in features.FEATURES
                    if feature.name in switches
                ],
                "problem": problem,
            },
            status_code=status_code,
        )
        if asked:
            users.TABLE.remember(response, sort, secure=config.session.cookie_secure)
        return response

    # - Settings -> Features (§16.5, B193) ---------------------------------
    #
    # Two switches. Receivers off hides them; node backups off also stops
    # every cluster's backup timer with the schedule job the backup page
    # queues, remembers what it stopped, and on starts exactly that again.
    # The flip and its jobs are one transaction: a busy cluster refuses all of
    # it, so a switch never reads off while a timer it meant to stop still runs.
    #

    @router.get("/settings/features/{name}", response_class=HTMLResponse)
    def feature_page(request: Request, name: str) -> Response:
        """The question before turning a feature off, when off does more than hide."""

        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        feature = features.BY_NAME.get(name)
        if feature is None:
            return PlainTextResponse("Not found", status_code=404)
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        return TEMPLATES.TemplateResponse(
            request,
            "settings-feature.html",
            {
                "username": gate.username,
                "role": gate.role,
                "csrf_token": auth.csrf_token(token),
                "section": "settings",
                "management_writes": config.management_writes,
                "feature": feature,
            },
        )

    @router.post("/settings/features/{name}", response_class=HTMLResponse)
    def switch_feature(
        request: Request,
        name: str,
        enabled: str = Form(default="", max_length=3),
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
    ) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, csrf_token):
            return forbidden_page(request, config)
        feature = features.BY_NAME.get(name)
        if feature is None or enabled not in ("on", "off"):
            return PlainTextResponse("Not found", status_code=404)
        want = enabled == "on"
        #
        # What a refusal needs is read before the connection is taken: the
        # readers take their own, and two at once is how the pool runs dry.
        # They are the poller's cached readings, outside any lock: they lagged
        # before too, and the switch's own condition guards a double flip.
        #
        objects = (
            list(read_source(request, config, OBJECTS_SOURCE)[1])
            if name == features.WAF_ENGINE and not want
            else []
        )
        overview = (
            read_backup_overview(config, request)
            if name == features.NODE_BACKUPS and not want
            else None
        )
        refusal: features.SwitchRefused | None = None
        with request.app.state.pool.connection() as connection:
            readings = feature_switch.Readings(
                backup_overview=lambda: overview,
                objects=lambda: objects,
                restore_waiting=lambda: feature_switch.restore_waiting(connection),
            )
            try:
                feature_switch.switch(
                    connection,
                    name=name,
                    want=want,
                    actor=gate.username,
                    via="web",
                    readings=readings,
                )
            except feature_switch.UnknownFeature:
                connection.rollback()
                return PlainTextResponse("Not found", status_code=404)
            except features.SwitchRefused as problem:
                connection.rollback()
                refusal = problem
            else:
                connection.commit()
        if refusal is not None:
            return _settings_page(request, gate, problem=str(refusal), status_code=409)
        # The switch says what it did: its colour, and On or Off (26-12-22).
        return RedirectResponse("/settings#features", status_code=303)

    # - Settings -> Users (§16.4 U4, B189) ----------------------------------
    #
    # Admin only, behind the same gate as the tab and the form's CSRF token.
    # The signed-in session is the proof: no second password (decided
    # 2026-09-27, reverses that part of B187). Refuses the admin's own
    # account - that is the account menu's - and leaves the last active admin
    # to the database, which refuses under a lock whichever path asks. The
    # verbs and audit names are `haprion-user`'s, with `via: web`.
    #

    def _account_row(request: Request, username: str) -> db.AccountRow | None:
        with request.app.state.pool.connection() as connection:
            return db.account_row(
                connection,
                username,
                window_minutes=config.throttle.window_minutes,
                max_failures=config.throttle.max_failures,
            )

    def _users_context(request: Request, session: AuthenticatedSession) -> dict[str, Any]:
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        return {
            "username": session.username,
            "role": session.role,
            "csrf_token": auth.csrf_token(token),
            "section": "settings",
            "management_writes": config.management_writes,
            "minimum_length": auth.MINIMUM_PASSWORD_LENGTH,
            "roles": users.ROLES,
        }

    def _user_page(
        request: Request,
        session: AuthenticatedSession,
        row: db.AccountRow,
        *,
        problem: str = "",
        done: str = "",
        ended: int = 0,
        status_code: int = 200,
    ) -> Response:
        said = users.DONE.get(done, "")
        if said and ended > 0 and done in users.BREAK_GLASS_DONE:
            #
            # Removing the mark under sign-in through the provider ends the
            # account's sessions (B402); the page says how many.
            #
            said += f" {labels.counted(ended, 'session')} of this account ended."
        return TEMPLATES.TemplateResponse(
            request,
            "settings-user.html",
            {
                **_users_context(request, session),
                "account": users.user_view(row, signed_in_as=session.username),
                "problem": problem,
                "done": said,
            },
            status_code=status_code,
        )

    def _new_user_page(
        request: Request,
        session: AuthenticatedSession,
        *,
        problem: str = "",
        form: Mapping[str, str] | None = None,
        status_code: int = 200,
    ) -> Response:
        return TEMPLATES.TemplateResponse(
            request,
            "settings-user-new.html",
            {
                **_users_context(request, session),
                "problem": problem,
                "form": {"username": "", "role": "reader", **(form or {})},
            },
            status_code=status_code,
        )

    # - Settings -> TLS profiles (B572, B579) --------------------------------

    def _tls_profile_rows(request: Request) -> list[tls_profiles.CardRow]:
        """The card's rows: what each cluster's next publish carries, and who names each."""

        clusters, rows = read_source(request, config, SETTINGS_SOURCE)
        _, network_rows = read_source(request, config, NETWORK_SOURCE)
        with request.app.state.pool.connection() as connection:
            read = tls_profiles.read_clusters(
                clusters,
                rows,
                lambda row: settled_changes(
                    connection, row.cluster, {"settings": reading_head(row)}
                ).get("settings"),
            )
            network_rows, _saved = saved_network_rows(connection, list(network_rows))
        return tls_profiles.card_rows(read, tls_profiles.usage(network_rows))

    # - Settings -> Logs & metrics (Fas 15, B209) ---------------------------

    def _cluster_settings_page(
        request: Request,
        session: AuthenticatedSession,
        cluster: str,
        *,
        head: str,
        form: cluster_settings_page.SettingsForm,
        saved: db.ClusterChange | None = None,
        problem: str = "",
        status_code: int = 200,
    ) -> Response:
        #
        # How each node's rsyslog is getting on with the receivers above,
        # where the attention list's forwarding rows lead (26-10-12).
        #
        _, status_rows = read_source(request, config, STATUS_SOURCE)
        status = next((row for row in status_rows if row.cluster == cluster), None)
        return TEMPLATES.TemplateResponse(
            request,
            "settings-cluster.html",
            {
                **_users_context(request, session),
                "delivery": cluster_settings_page.delivery(
                    status.result if status is not None else None, now=datetime.now(UTC)
                ),
                "cluster": cluster,
                "accent": cluster_identity.accent_index(cluster),
                "head": head,
                "form": form,
                "saved": saved,
                "problem": problem,
            },
            status_code=status_code,
        )

    def _saved_settings(request: Request, cluster: str, row: Any) -> db.ClusterChange | None:
        with request.app.state.pool.connection() as connection:
            return settled_changes(connection, cluster, {"settings": reading_head(row)}).get(
                "settings"
            )

    def _settings_reading(request: Request, cluster: str) -> Any:
        """This cluster's cached reading, or None when it is not listed or not read."""

        clusters, rows = read_source(request, config, SETTINGS_SOURCE)
        if cluster not in clusters:
            return None
        return next((row for row in rows if row.cluster == cluster and row.outcome == "done"), None)

    def _current_challenge(
        request: Request, cluster: str, row: Any
    ) -> cluster_settings_module.AcmeChallenge | None:
        """Where the challenge goes now: the saved draft's, else the published one."""

        saved = _saved_settings(request, cluster, row)
        if saved is not None:
            with contextlib.suppress(ConfigError):
                return cluster_settings_module.load_document(
                    saved.document.encode("utf-8")
                ).acme_challenge
        return http01_page.challenge_of(row.result)

    def _current_profiles(request: Request, cluster: str, row: Any) -> tuple[TlsProfile, ...]:
        """The cluster's TLS profiles now: the saved draft's, else the published ones (B579).

        Raises `ConfigError` when the published reading's cannot be read: a
        save that went on without them would remove every profile.
        """

        saved = _saved_settings(request, cluster, row)
        if saved is not None:
            with contextlib.suppress(ConfigError):
                return cluster_settings_module.load_document(
                    saved.document.encode("utf-8")
                ).tls_profiles
        return cluster_settings_module.profiles_from_result(row.result)

    @router.get("/settings/clusters/{cluster}", response_class=HTMLResponse)
    def cluster_settings_edit(request: Request, cluster: str) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        row = _settings_reading(request, cluster)
        if row is None:
            return PlainTextResponse("Not found", status_code=404)
        #
        # Saved settings are what the form shows and what the next publish
        # carries (B257); the published ones when there are none, or when the
        # saved document no longer parses.
        #
        saved = _saved_settings(request, cluster, row)
        result = row.result
        if saved is not None:
            with contextlib.suppress(ConfigError):
                result = {
                    **row.result,
                    **cluster_settings_module.document_result(
                        cluster_settings_module.load_document(saved.document.encode("utf-8"))
                    ),
                }
        return _cluster_settings_page(
            request,
            gate,
            cluster,
            head=str(row.result.get("head", "")),
            form=cluster_settings_page.form_from_result(result),
            saved=saved,
        )

    @router.post("/settings/clusters/{cluster}", response_class=HTMLResponse)
    def cluster_settings_save(
        request: Request,
        cluster: str,
        target_name: Sequence[str] = Form(default=()),
        target_address: Sequence[str] = Form(default=()),
        target_port: Sequence[str] = Form(default=()),
        target_disk: Sequence[str] = Form(default=()),
        target_tls: Sequence[str] = Form(default=()),
        not_logged_from: str = Form(default="", max_length=2048),
        metrics_on: str = Form(default="", max_length=4),
        metrics_port: str = Form(default="", max_length=8),
        metrics_sources: str = Form(default="", max_length=2048),
        peers_on: str = Form(default="", max_length=4),
        peers_port: str = Form(default="", max_length=8),
        expected_head: str = Form(default="", max_length=40),
        #
        # Save, or discard what was saved (B257); published from Versions.
        #
        settings_action: str = Form(default="save", max_length=8),
        saved_revision: str = Form(default="", max_length=16),
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
    ) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, csrf_token):
            return forbidden_page(request, config)
        reading_row = _settings_reading(request, cluster)
        if reading_row is None:
            return PlainTextResponse("Not found", status_code=404)
        revision = int(saved_revision) if is_digits(saved_revision) else None
        page = "/settings/clusters/" + cluster
        if settings_action == "discard":
            if revision is None:
                return PlainTextResponse("There is nothing to discard", status_code=400)
            with request.app.state.pool.connection() as connection:
                db.discard_cluster_change(
                    connection, cluster=cluster, kind="settings", expected_revision=revision
                )
                db.record_audit_event(
                    connection,
                    actor=gate.username,
                    action="discard_change",
                    cluster=cluster,
                    request_id=uuid4(),
                    detail={"kind": "settings"},
                )
                connection.commit()
            return RedirectResponse(page, status_code=303)
        if settings_action != "save":
            return PlainTextResponse("Unknown action", status_code=400)
        if not COMMIT_ID.fullmatch(expected_head):
            return PlainTextResponse("Invalid operation parameters", status_code=400)
        rows = max(len(target_name), len(target_address), len(target_port))
        if rows > cluster_settings_page.MAX_TARGETS:
            return PlainTextResponse("Too many log targets", status_code=400)

        def field(values: Sequence[str], index: int) -> str:
            # Bounded here rather than by the form parser, which cannot bound
            # the members of a repeated field.
            return values[index][:64] if index < len(values) else ""

        form = cluster_settings_page.SettingsForm(
            targets=tuple(
                cluster_settings_page.TargetRow(
                    name=field(target_name, index),
                    address=field(target_address, index),
                    port=field(target_port, index),
                    disk_mib=field(target_disk, index),
                    tls=field(target_tls, index) == "yes",
                )
                for index in range(cluster_settings_page.MAX_TARGETS)
            ),
            not_logged_from=not_logged_from,
            metrics_on=metrics_on == "on",
            metrics_port=metrics_port,
            metrics_sources=metrics_sources,
            peers_on=peers_on == "on",
            peers_port=peers_port,
        )
        try:
            settings = cluster_settings_page.settings_from_form(form)
        except cluster_settings_page.FormProblem as problem:
            return _cluster_settings_page(
                request,
                gate,
                cluster,
                head=expected_head,
                form=form,
                problem=str(problem),
                status_code=400,
            )
        #
        # Not a field of this form: the challenge goes on the HTTP-01 page, and
        # saving here keeps it as it was (PL17).
        #
        settings = http01_page.with_challenge(
            settings, _current_challenge(request, cluster, reading_row)
        )
        #
        # Nor are the TLS profiles, which have their own card: kept as they
        # are, or the save would remove them (B579).
        #
        try:
            profiles = _current_profiles(request, cluster, reading_row)
        except ConfigError as exc:
            return _cluster_settings_page(
                request,
                gate,
                cluster,
                head=expected_head,
                form=form,
                problem=cluster_settings_page.sentence(str(exc)),
                status_code=409,
            )
        settings = replace(settings, tls_profiles=profiles)
        #
        # The document is built here, from named fields, and in the engine's
        # canonical form; the helper parses it again and is the authority.
        #
        document = cluster_settings_module.dump_document(settings).decode("utf-8")
        #
        # Saved, and published with the next publish from Versions (B257).
        #
        conflicted: str | None = None
        with request.app.state.pool.connection() as connection:
            try:
                change = db.save_cluster_change(
                    connection,
                    cluster=cluster,
                    kind="settings",
                    document=document,
                    base_hash=expected_head,
                    updated_by=gate.username,
                    expected_revision=revision,
                )
            except db.DraftConflict as conflict:
                connection.rollback()
                conflicted = str(conflict)
            else:
                db.record_audit_event(
                    connection,
                    actor=gate.username,
                    action="save_change",
                    cluster=cluster,
                    request_id=uuid4(),
                    detail={"kind": "settings", "revision": change.revision},
                )
                connection.commit()
        if conflicted is not None:
            return _cluster_settings_page(
                request,
                gate,
                cluster,
                head=expected_head,
                form=form,
                problem=conflicted,
                status_code=409,
            )
        return RedirectResponse(page, status_code=303)

    # - Certificates -> HTTP-01 (PL17) ----------------------------------------
    #
    # Where each cluster sends Let's Encrypt's challenge: the `acme_challenge`
    # field of the cluster's settings, saved as a draft the way Logs & metrics
    # saves its own, with everything else in the settings kept.
    #

    def _http01_context(
        request: Request, session: AuthenticatedSession, **more: Any
    ) -> dict[str, Any]:
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        return {
            "username": session.username,
            "role": session.role,
            "csrf_token": auth.csrf_token(token),
            "section": "certificates",
            "management_writes": config.management_writes,
            "demo_fixture": config.demo_fixture,
            **more,
        }

    @router.get("/http01", response_class=HTMLResponse)
    def http01_list(request: Request) -> Response:
        gate = reading_gate(request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        clusters, readings = read_source(request, config, SETTINGS_SOURCE)
        readings = list(readings)
        #
        # What the next publish will send, and what is published and not yet
        # deployed: the Logs & metrics card says both, so this list does too.
        #
        saved: dict[str, db.ClusterChange] = {}
        with request.app.state.pool.connection() as connection:
            recent = db.recent_jobs(connection)
            for reading in readings:
                if reading.outcome != "done":
                    continue
                change = settled_changes(
                    connection, reading.cluster, {"settings": reading_head(reading)}
                ).get("settings")
                if change is not None:
                    saved[reading.cluster] = change
        return TEMPLATES.TemplateResponse(
            request,
            "http01.html",
            _http01_context(
                request,
                gate,
                rows=http01_page.rows(
                    clusters,
                    readings,
                    saved,
                    network.awaiting_deploy(
                        recent,
                        part="settings",
                        readings=read_source(request, config, STATUS_SOURCE)[1],
                    ),
                ),
                can_change=config.management_writes and gate.role == "admin",
            ),
        )

    def _http01_edit_page(
        request: Request,
        session: AuthenticatedSession,
        cluster: str,
        *,
        head: str,
        form: http01_page.Http01Form,
        saved: db.ClusterChange | None = None,
        problem: str = "",
        status_code: int = 200,
    ) -> Response:
        return TEMPLATES.TemplateResponse(
            request,
            "http01-cluster.html",
            _http01_context(
                request,
                session,
                cluster=cluster,
                head=head,
                form=form,
                saved=saved,
                problem=problem,
            ),
            status_code=status_code,
        )

    @router.get("/http01/{cluster}", response_class=HTMLResponse)
    def http01_edit(request: Request, cluster: str) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        row = _settings_reading(request, cluster)
        if row is None:
            return PlainTextResponse("Not found", status_code=404)
        return _http01_edit_page(
            request,
            gate,
            cluster,
            head=str(row.result.get("head", "")),
            form=http01_page.form_from(_current_challenge(request, cluster, row)),
            saved=_saved_settings(request, cluster, row),
        )

    @router.post("/http01/{cluster}", response_class=HTMLResponse)
    def http01_save(
        request: Request,
        cluster: str,
        acme_on: str = Form(default="", max_length=4),
        acme_address: str = Form(default="", max_length=64),
        acme_port: str = Form(default="", max_length=8),
        expected_head: str = Form(default="", max_length=40),
        saved_revision: str = Form(default="", max_length=16),
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
    ) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, csrf_token):
            return forbidden_page(request, config)
        row = _settings_reading(request, cluster)
        if row is None:
            return PlainTextResponse("Not found", status_code=404)
        if not COMMIT_ID.fullmatch(expected_head):
            return PlainTextResponse("Invalid operation parameters", status_code=400)
        revision = int(saved_revision) if is_digits(saved_revision) else None
        form = http01_page.Http01Form(on=acme_on == "on", address=acme_address, port=acme_port)
        try:
            challenge = http01_page.challenge_from(form)
        except cluster_settings_page.FormProblem as problem:
            return _http01_edit_page(
                request,
                gate,
                cluster,
                head=expected_head,
                form=form,
                saved=_saved_settings(request, cluster, row),
                problem=str(problem),
                status_code=400,
            )
        #
        # The settings as they stand - the saved draft, else the published
        # reading, read back through the Logs & metrics form's own path - with
        # only the challenge replaced.
        #
        saved = _saved_settings(request, cluster, row)
        try:
            current = http01_page.settings_in_effect(
                row.result, saved.document if saved is not None else None
            )
        except (ConfigError, cluster_settings_page.FormProblem):
            return _http01_edit_page(
                request,
                gate,
                cluster,
                head=expected_head,
                form=form,
                saved=saved,
                problem="The cluster's settings cannot be read, so nothing was saved.",
                status_code=409,
            )
        document = cluster_settings_module.dump_document(
            http01_page.with_challenge(current, challenge)
        ).decode("utf-8")
        conflicted: str | None = None
        with request.app.state.pool.connection() as connection:
            try:
                change = db.save_cluster_change(
                    connection,
                    cluster=cluster,
                    kind="settings",
                    document=document,
                    base_hash=expected_head,
                    updated_by=gate.username,
                    expected_revision=revision,
                )
            except db.DraftConflict as conflict:
                connection.rollback()
                conflicted = str(conflict)
            else:
                db.record_audit_event(
                    connection,
                    actor=gate.username,
                    action="save_change",
                    cluster=cluster,
                    request_id=uuid4(),
                    detail={"kind": "settings", "revision": change.revision},
                )
                connection.commit()
        if conflicted is not None:
            return _http01_edit_page(
                request,
                gate,
                cluster,
                head=expected_head,
                form=form,
                saved=saved,
                problem=conflicted,
                status_code=409,
            )
        return RedirectResponse("/http01", status_code=303)

    # - Settings -> Nodes (Fas 16, B211) ------------------------------------
    #
    # Which nodes each cluster has, and adding or removing one. The list is the
    # poller's status reading; a change is a `cluster_node` job for the root
    # helper, confirmed with the node's name, because both directions change
    # who can fetch the cluster's configuration and certificates.
    #

    def _nodes_page(
        request: Request,
        gate: AuthenticatedSession,
        cluster: str,
        *,
        addition: cluster_nodes.Addition | None = None,
        removal: str = "",
        moving: str = "",
        cluster_removal: bool = False,
        block: str = "",
        host: str = "",
        problem: str = "",
        joined: bool = False,
        status_code: int = 200,
    ) -> Response:
        _token, _registry, context = certificate_page_context(config, request, gate)
        with request.app.state.pool.connection() as connection:
            recent = db.recent_jobs(connection)
            hidden_at = db.getting_started_hidden_at(connection)
        listed = listed_clusters(request, config)
        status = read_status_row(config, request, cluster)
        rows = cluster_nodes.node_rows(status)
        return TEMPLATES.TemplateResponse(
            request,
            "settings-nodes.html",
            {
                **context,
                # Arrived from Create cluster: what was joined (finding 57).
                "joined": [row.name for row in rows] if joined else [],
                #
                # Nothing deployed yet: where to go next is the Dashboard, and
                # Getting started there when an admin still has it (finding 69).
                #
                "undeployed": dashboard.not_deployed(status),
                "getting_started_listed": gate.role == "admin" and hidden_at is None,
                "section": "settings",
                "cluster": cluster,
                "accent": cluster_identity.accent_index(cluster),
                "nodes": rows,
                #
                # The button follows the rule the removal is checked with, so
                # the two cannot disagree (Fas 18, 26-10-15: a count of two left
                # from before B302 hid it on every two-node cluster).
                #
                "removable_nodes": {
                    row.name for row in rows if cluster_nodes.removable(rows, row.name) is None
                },
                "running": jobs.in_flight(recent, writes=config.management_writes).get(cluster),
                "addition": addition,
                "removal": removal,
                "node_package": first_cluster.node_package_name(),
                "moving": moving,
                "cluster_removal": cluster_removal,
                "cluster_removable": cluster_nodes.cluster_removable(listed, cluster) is None,
                "block": block,
                "host": host,
                "problem": problem,
            },
            status_code=status_code,
        )

    @router.get("/settings/nodes/{cluster}", response_class=HTMLResponse)
    def cluster_nodes_page(request: Request, cluster: str) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        if cluster not in listed_clusters(request, config):
            return PlainTextResponse("Not found", status_code=404)
        return _nodes_page(request, gate, cluster, joined=request.query_params.get("joined") == "1")

    @router.post("/settings/nodes/{cluster}/add", response_class=HTMLResponse)
    def cluster_node_add(
        request: Request,
        cluster: str,
        block: str = Form(default="", max_length=8192),
        host: str = Form(default="", max_length=253),
        confirm: str = Form(default="", max_length=64),
        idempotency_key: str = Form(default="", max_length=64),
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
    ) -> Response:
        """Read the block and show what it says; with the node's name typed, queue it."""

        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, csrf_token):
            return forbidden_page(request, config)
        if cluster not in listed_clusters(request, config):
            return PlainTextResponse("Not found", status_code=404)
        rows = cluster_nodes.node_rows(read_status_row(config, request, cluster))
        try:
            addition = cluster_nodes.read_addition(
                block,
                cluster=cluster,
                host=host,
                count=len(rows),
                rows=rows,
            )
        except cluster_nodes.FormProblem as problem:
            return _nodes_page(
                request,
                gate,
                cluster,
                block=block,
                host=host,
                problem=str(problem),
                status_code=400,
            )
        if not confirm:
            return _nodes_page(request, gate, cluster, addition=addition)
        if confirm.strip() != addition.name:
            return _nodes_page(
                request,
                gate,
                cluster,
                addition=addition,
                problem=addition.confirm_sentence,
                status_code=400,
            )
        try:
            key = UUID(idempotency_key)
        except ValueError:
            return PlainTextResponse("A request key is required", status_code=400)
        try:
            stored, join_key = cluster_nodes.sealed_block(
                addition.block, cluster=cluster, public_key=read_dns_public_key(config)
            )
        except cluster_nodes.FormProblem as problem:
            return _nodes_page(
                request, gate, cluster, addition=addition, problem=str(problem), status_code=400
            )
        payload = addition.job_payload(stored, join_key)
        return queue_node_job(
            config,
            request,
            gate,
            cluster,
            payload,
            key,
            addition.name,
            lambda problem: _nodes_page(
                request, gate, cluster, addition=addition, problem=problem, status_code=409
            ),
        )

    @router.post("/settings/nodes/{cluster}/remove", response_class=HTMLResponse)
    def cluster_node_remove(
        request: Request,
        cluster: str,
        node: str = Form(default="", max_length=64),
        confirm: str = Form(default="", max_length=64),
        idempotency_key: str = Form(default="", max_length=64),
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
    ) -> Response:
        """Ask first; with the node's name typed, queue the removal."""

        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, csrf_token):
            return forbidden_page(request, config)
        if cluster not in listed_clusters(request, config):
            return PlainTextResponse("Not found", status_code=404)
        refused = cluster_nodes.removable(
            cluster_nodes.node_rows(read_status_row(config, request, cluster)), node
        )
        if refused is not None:
            return _nodes_page(request, gate, cluster, problem=refused, status_code=400)
        if not confirm:
            return _nodes_page(request, gate, cluster, removal=node)
        if confirm.strip() != node:
            return _nodes_page(
                request,
                gate,
                cluster,
                removal=node,
                problem=f"Type {node} to remove it.",
                status_code=400,
            )
        try:
            key = UUID(idempotency_key)
        except ValueError:
            return PlainTextResponse("A request key is required", status_code=400)
        return queue_node_job(
            config,
            request,
            gate,
            cluster,
            {"action": "remove", "node": node, "deploy": True},
            key,
            node,
            lambda problem: _nodes_page(
                request, gate, cluster, removal=node, problem=problem, status_code=409
            ),
        )

    @router.post("/settings/nodes/{cluster}/host", response_class=HTMLResponse)
    def cluster_node_host(
        request: Request,
        cluster: str,
        node: str = Form(default="", max_length=64),
        host: str = Form(default="", max_length=253),
        idempotency_key: str = Form(default="", max_length=64),
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
    ) -> Response:
        """The same node at another name (B295): ask for the host, then queue the change."""

        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, csrf_token):
            return forbidden_page(request, config)
        if cluster not in listed_clusters(request, config):
            return PlainTextResponse("Not found", status_code=404)
        rows = cluster_nodes.node_rows(read_status_row(config, request, cluster))
        if not any(row.name == node for row in rows):
            return PlainTextResponse("Not found", status_code=404)
        if not idempotency_key:
            current = next(row.host for row in rows if row.name == node)
            return _nodes_page(request, gate, cluster, moving=node, host=current)
        try:
            new_host = cluster_nodes.read_host_change(rows, node, host)
            key = UUID(idempotency_key)
        except cluster_nodes.FormProblem as problem:
            return _nodes_page(
                request,
                gate,
                cluster,
                moving=node,
                host=host,
                problem=str(problem),
                status_code=400,
            )
        except ValueError:
            return PlainTextResponse("A request key is required", status_code=400)
        return queue_node_job(
            config,
            request,
            gate,
            cluster,
            {"action": "host", "node": node, "host": new_host},
            key,
            node,
            lambda problem: _nodes_page(
                request,
                gate,
                cluster,
                moving=node,
                host=host,
                problem=problem,
                status_code=409,
            ),
        )

    @router.post("/settings/nodes/{cluster}/remove-cluster", response_class=HTMLResponse)
    def cluster_remove(
        request: Request,
        cluster: str,
        confirm: str = Form(default="", max_length=64),
        idempotency_key: str = Form(default="", max_length=64),
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
    ) -> Response:
        """Ask first; with the cluster's ID typed, queue its removal (B211)."""

        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, csrf_token):
            return forbidden_page(request, config)
        listed = listed_clusters(request, config)
        if cluster not in listed:
            return PlainTextResponse("Not found", status_code=404)
        with request.app.state.pool.connection() as connection:
            unpublished = _unpublished(connection, cluster)
        refused = cluster_nodes.cluster_removable(listed, cluster, unpublished)
        if refused is not None:
            return _nodes_page(request, gate, cluster, problem=refused, status_code=400)
        if not confirm:
            return _nodes_page(request, gate, cluster, cluster_removal=True)
        if confirm.strip() != cluster:
            return _nodes_page(
                request,
                gate,
                cluster,
                cluster_removal=True,
                problem=f"Type {cluster} to remove it.",
                status_code=400,
            )
        try:
            key = UUID(idempotency_key)
        except ValueError:
            return PlainTextResponse("A request key is required", status_code=400)
        return queue_node_job(
            config,
            request,
            gate,
            cluster,
            {"action": "remove"},
            key,
            None,
            lambda problem: _nodes_page(
                request, gate, cluster, cluster_removal=True, problem=problem, status_code=409
            ),
            operation="cluster_define",
            back="/settings#nodes",
        )

    def _new_cluster_page(
        request: Request,
        gate: AuthenticatedSession,
        *,
        form: Mapping[str, str] | None = None,
        creation: cluster_nodes.Creation | None = None,
        creating: cluster_nodes.Creating | None = None,
        problem: str = "",
        status_code: int = 200,
    ) -> Response:
        _token, registry, context = certificate_page_context(config, request, gate)
        return TEMPLATES.TemplateResponse(
            request,
            "settings-cluster-new.html",
            {
                **context,
                "creating": creating,
                "section": "settings",
                "form": {field: "" for field in cluster_nodes.CREATION_FIELDS} | dict(form or {}),
                "certificates": sorted(
                    entry.identifier for entry in (registry.certificates if registry else ())
                ),
                "creation": creation,
                "problem": problem,
                "node_package": first_cluster.node_package_name(),
            },
            status_code=status_code,
        )

    @router.get("/settings/new-cluster", response_class=HTMLResponse)
    def new_cluster_page(request: Request) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        #
        # Create cluster stays here while the cluster is made, as the guide's
        # first-node step does (Fas 18, finding 57), and goes on to the
        # cluster's own page once the list has it, where the next node is
        # added. A redraw that comes back redirected is reloaded, which
        # follows it.
        #
        creating = request.query_params.get("creating", "")
        if CLUSTER_ID.fullmatch(creating):
            if creating in listed_clusters(request, config):
                return RedirectResponse(
                    "/settings/nodes/" + creating + "?joined=1", status_code=303
                )
            with request.app.state.pool.connection() as connection:
                recent = db.recent_jobs(connection)
            shown = next(
                (row for row in cluster_creations(request, recent) if row.cluster == creating), None
            )
            if shown is not None:
                return _new_cluster_page(request, gate, creating=shown)
        return _new_cluster_page(request, gate)

    @router.post("/settings/new-cluster", response_class=HTMLResponse)
    def cluster_create(
        request: Request,
        cluster: str = Form(default="", max_length=64),
        display_name: str = Form(default="", max_length=64),
        vip: str = Form(default="", max_length=64),
        address_prefix: str = Form(default="", max_length=4),
        address_interface: str = Form(default="", max_length=64),
        node_path: str = Form(default="", max_length=64),
        default_certificate: str = Form(default="", max_length=253),
        block_1: str = Form(default="", max_length=8192),
        host_1: str = Form(default="", max_length=253),
        block_2: str = Form(default="", max_length=8192),
        host_2: str = Form(default="", max_length=253),
        confirm: str = Form(default="", max_length=64),
        idempotency_key: str = Form(default="", max_length=64),
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
    ) -> Response:
        """Read the form and both blocks and show them; with the ID typed, queue it (B211)."""

        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, csrf_token):
            return forbidden_page(request, config)
        form = {
            "cluster": cluster,
            "display_name": display_name,
            "vip": vip,
            "address_prefix": address_prefix,
            "address_interface": address_interface,
            "node_path": node_path,
            "default_certificate": default_certificate,
            "block_1": block_1,
            "host_1": host_1,
            "block_2": block_2,
            "host_2": host_2,
        }
        registry = registry_overview(config, request)
        try:
            creation = cluster_nodes.read_creation(
                form,
                listed=listed_clusters(request, config),
                certificates=(
                    entry.identifier for entry in (registry.certificates if registry else ())
                ),
            )
        except cluster_nodes.FormProblem as problem:
            return _new_cluster_page(
                request, gate, form=form, problem=str(problem), status_code=400
            )
        if not confirm:
            return _new_cluster_page(request, gate, form=form, creation=creation)
        if confirm.strip() != creation.cluster:
            return _new_cluster_page(
                request,
                gate,
                form=form,
                creation=creation,
                problem=f"Type {creation.cluster} to create it.",
                status_code=400,
            )
        try:
            key = UUID(idempotency_key)
        except ValueError:
            return PlainTextResponse("A request key is required", status_code=400)
        try:
            creation_payload = creation.payload(read_dns_public_key(config))
        except cluster_nodes.FormProblem as problem:
            return _new_cluster_page(
                request, gate, form=form, creation=creation, problem=str(problem), status_code=400
            )
        return queue_node_job(
            config,
            request,
            gate,
            creation.cluster,
            creation_payload,
            key,
            None,
            lambda problem: _new_cluster_page(
                request, gate, form=form, creation=creation, problem=problem, status_code=409
            ),
            operation="cluster_define",
            #
            # Back to this page, which shows the cluster being made until the
            # poller has read it and then goes on to the cluster's page; a
            # creation that failed says so here (review 2026-09-30 F3, Fas 18
            # findings 51 and 57).
            #
            back=f"/settings/new-cluster?creating={creation.cluster}",
        )

    @router.get("/settings/new-user", response_class=HTMLResponse)
    def new_user_page(request: Request) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        return _new_user_page(request, gate)

    @router.post("/settings/new-user", response_class=HTMLResponse)
    def create_user(
        request: Request,
        username: str = Form(default="", max_length=64),
        role: str = Form(default="", max_length=16),
        new_password: str = Form(default="", max_length=auth.MAX_PASSWORD_BYTES),
        repeat_password: str = Form(default="", max_length=auth.MAX_PASSWORD_BYTES),
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
    ) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, csrf_token):
            return forbidden_page(request, config)
        form = {"username": username, "role": role}
        if not username:
            problem = "Name the account."
        elif users.name_problem(username, creating=True) is not None:
            problem = users.NEW_NAME_PROBLEM
        elif role not in users.ROLES:
            problem = "Choose a role."
        else:
            problem = new_password_problem(new_password, repeat_password)
        if problem:
            return _new_user_page(request, gate, problem=problem, form=form, status_code=400)
        password_hash = hashed_password(new_password)
        if password_hash is None:
            return _new_user_page(request, gate, problem=HASHING_BUSY, form=form, status_code=503)

        with request.app.state.pool.connection() as connection:
            if not db.create_account(
                connection,
                username=username,
                password_hash=password_hash,
                role=role,
            ):
                connection.rollback()
                return _new_user_page(
                    request,
                    gate,
                    problem="An account with that name already exists.",
                    form=form,
                    status_code=409,
                )
            db.record_audit_event(
                connection,
                actor=gate.username,
                action="account_created",
                detail={"account": username, "role": role, "via": "web"},
            )
            connection.commit()
        # Back to the list the account now stands in, not to the account itself.
        return RedirectResponse("/settings#users", status_code=303)

    @router.get("/settings/users/{name}", response_class=HTMLResponse)
    def user_page(request: Request, name: str) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        row = _account_row(request, name)
        if row is None:
            return PlainTextResponse("Not found", status_code=404)
        counted = request.query_params.get("ended", "")
        return _user_page(
            request,
            gate,
            row,
            done=request.query_params.get("done", "")[:16],
            ended=int(counted[:6]) if is_digits(counted) else 0,
        )

    @router.post("/settings/users/{name}", response_class=HTMLResponse)
    def change_user(
        request: Request,
        name: str,
        action: str = Form(default="", max_length=16),
        role: str = Form(default="", max_length=16),
        new_password: str = Form(default="", max_length=auth.MAX_PASSWORD_BYTES),
        repeat_password: str = Form(default="", max_length=auth.MAX_PASSWORD_BYTES),
        break_glass: str = Form(default="", max_length=8),
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
    ) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, csrf_token):
            return forbidden_page(request, config)
        if action not in users.ACTIONS:
            return PlainTextResponse("Unknown action", status_code=400)
        row = _account_row(request, name)
        if row is None:
            return PlainTextResponse("Not found", status_code=404)

        def again(problem: str, status_code: int = 400) -> Response:
            return _user_page(request, gate, row, problem=problem, status_code=status_code)

        if row.username.lower() == gate.username.lower():
            return again("This is your own account. Change your password from the account menu.")
        provider = row.source == "oidc"
        if action == "save" and provider:
            return again("The provider sets this account's role, and it has no password here.")
        #
        # Save writes what differs from the account: the role when another
        # is chosen, the password when one is typed, the break-glass mark when
        # it is changed. All in one transaction, so a refused role leaves the
        # rest as it was too.
        #
        new_role = action == "save" and role != row.role
        new_secret = action == "save" and bool(new_password or repeat_password)
        new_break_glass = action == "save" and (break_glass == "on") != row.break_glass
        if action == "save" and role not in users.ROLES:
            return again("Choose a role.")
        if action == "save" and not (new_role or new_secret or new_break_glass):
            return again("Nothing to save: change the role, the password or break-glass.")
        if new_secret:
            problem = new_password_problem(new_password, repeat_password)
            if problem:
                return again(problem)
        if action == "disable" and row.disabled:
            return again("The account is already disabled.")
        if action == "enable" and not row.disabled:
            return again("The account is already enabled.")
        password_hash = hashed_password(new_password) if new_secret else None
        if new_secret and password_hash is None:
            return again(HASHING_BUSY, status_code=503)

        with request.app.state.pool.connection() as connection:
            changes: list[tuple[str, dict[str, object]]] = []
            glass_ended = 0

            def detail(**fields: object) -> dict[str, object]:
                return {"account": row.username, "via": "web", **fields}

            try:
                if new_role:
                    db.set_role(connection, user_id=row.id, role=role)
                    changes.append(("role_changed", detail(role=role, previous=row.role)))
                if password_hash is not None:
                    ended = db.renew_sign_in(
                        connection, user_id=row.id, password_hash=password_hash
                    )
                    changes.append(("password_reset", detail(sessions_revoked=ended)))
                if new_break_glass:
                    ended = glass_ended = db.set_break_glass(
                        connection,
                        user_id=row.id,
                        break_glass=not row.break_glass,
                        keep=auth.token_hash(token),
                    )
                    changes.append(
                        (
                            "break_glass_changed",
                            detail(break_glass=not row.break_glass, sessions_revoked=ended),
                        )
                    )
                if action == "delete":
                    if db.delete_account(connection, user_id=row.id):
                        changes.append(
                            ("account_deleted", detail(role=row.role, source=row.source))
                        )
                elif action == "disable":
                    ended = db.set_disabled(connection, user_id=row.id, disabled=True)
                    changes.append(("account_disabled", detail(sessions_revoked=ended)))
                elif action == "enable":
                    db.set_disabled(connection, user_id=row.id, disabled=False)
                    changes.append(("account_enabled", detail()))
                elif action == "revoke":
                    ended = db.revoke_sessions_for_user(connection, row.id)
                    changes.append(("sessions_revoked", detail(sessions_revoked=ended)))
                elif action == "unlock":
                    db.unlock_account(connection, username=row.username, actor=gate.username)
                    changes.append(("throttle_cleared", detail()))
            except db.NoBreakGlass:
                connection.rollback()
                return again(
                    "Sign-in through the provider is on and needs an active break-glass admin.",
                    409,
                )
            except db.LastAdmin:
                connection.rollback()
                return again("The last active admin cannot be demoted, disabled or deleted.", 409)
            for audit_action, audit_detail in changes:
                db.record_audit_event(
                    connection, actor=gate.username, action=audit_action, detail=audit_detail
                )
            connection.commit()
        if action == "delete":
            # The account's page is gone; back to the list it no longer stands in.
            return RedirectResponse("/settings#users", status_code=303)
        if action == "save":
            made = [new_role, new_secret, new_break_glass].count(True)
            if made > 1:
                done = "saved_password" if new_secret else "saved"
            else:
                done = "role" if new_role else "password" if new_secret else "break_glass"
        else:
            done = action
        if glass_ended and done in users.BREAK_GLASS_DONE:
            return RedirectResponse(
                users.href(row.username) + "?done=" + done + "&ended=" + str(glass_ended),
                status_code=303,
            )
        return RedirectResponse(users.href(row.username) + "?done=" + done, status_code=303)

    @router.get("/settings/oidc", response_class=HTMLResponse)
    def oidc_settings_page(request: Request) -> Response:
        """Settings -> Users -> OIDC configuration (B197)."""

        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        provider = current_oidc_provider(request)
        if provider is None:
            return PlainTextResponse("Not found", status_code=404)
        done = {
            "saved": "Saved.",
            "on": "Sign-in through the provider is on.",
            "off": "Sign-in through the provider is off.",
        }
        said = done.get(request.query_params.get("done", ""), "")
        ended = request.query_params.get("ended", "")
        shown = request.query_params.get("done")
        if said and shown in ("saved", "on", "off") and is_digits(ended) and int(ended[:6]) > 0:
            count = labels.counted(int(ended[:6]), "session")
            said += {
                "off": f" {count} signed in through it ended.",
                "saved": f" {count} ended.",
            }.get(shown, f" {count} of local accounts that are not break-glass ended.")
        return oidc_page(config, request, gate, provider, done=said)

    @router.post("/settings/oidc", response_class=HTMLResponse)
    def change_oidc_settings(request: Request) -> Response:
        """Save, Verify, and turn on or off. Each is audited; the secret never is."""

        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        posted = posted_form(request)
        form = {key: value for key, value in posted.items() if isinstance(value, str)}
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, form.get(auth.CSRF_FIELD, "")):
            return forbidden_page(request, config)
        provider = current_oidc_provider(request)
        if provider is None:
            return PlainTextResponse("Not found", status_code=404)
        action = form.get("action", "")
        redirect = oidc_web.redirect_uri(str(request.base_url))

        def again(
            problem: str,
            *,
            shown: Mapping[str, Any] | None = None,
            checks: list[dict[str, Any]] | None = None,
            status_code: int = 400,
        ) -> Response:
            return oidc_page(
                config,
                request,
                gate,
                provider,
                form=shown,
                problem=problem,
                checks=checks,
                status_code=status_code,
            )

        def verify(candidate: db.OidcProvider) -> tuple[bool, list[dict[str, Any]], str]:
            try:
                result = oidc_web.ask("verify", candidate, redirect=redirect)
            except oidc_web.OidcUnavailable as error:
                return False, [], str(error)
            except oidc_web.OidcRefused as error:
                return False, [], str(error)
            checks = [check for check in result.get("checks", []) if isinstance(check, dict)]
            return result.get("ok") is True, checks, ""

        if action == "save":
            shown = {
                key: (form.get(key) == "on" if key == "prompt_login" else form.get(key, ""))
                for key in db.OIDC_SETTINGS
                if key not in ("client_secret_sealed", "key_id")
            }
            parsed = oidc_web.parse(form, provider, public_key=config.oidc_public_key)
            if parsed.problem:
                return again(parsed.problem, shown=shown)
            #
            # Said here rather than left to the row: the trigger raises the
            # revision only when a setting changes, so an unchanged save while
            # on would be refused as unverified settings - which they are not.
            #
            if all(getattr(provider, name) == value for name, value in parsed.settings.items()):
                return again("Nothing to save: no setting was changed.", shown=shown)
            verified = False
            if provider.enabled:
                #
                # On, the row accepts only verified settings: these are
                # verified first, and saved as verified in one statement.
                #
                candidate = replace(provider, **parsed.settings)
                verified, checks, trouble = verify(candidate)
                if not verified:
                    return again(
                        trouble
                        or "Sign-in through the provider is on, and these settings did not pass Verify. Nothing was saved.",
                        shown=shown,
                        checks=checks,
                    )
            with request.app.state.pool.connection() as connection:
                try:
                    ended = db.save_oidc_provider(
                        connection,
                        settings=parsed.settings,
                        actor=gate.username,
                        verified=verified,
                        keep=auth.token_hash(token),
                        revision=provider.revision,
                    )
                except db.ProviderRefused as error:
                    connection.rollback()
                    return again(str(error), shown=shown, status_code=409)
                db.record_audit_event(
                    connection,
                    actor=gate.username,
                    action="oidc_configured",
                    detail={
                        "issuer": parsed.settings["issuer"],
                        "client_id": parsed.settings["client_id"],
                        "secret_replaced": "client_secret_sealed" in parsed.settings,
                        "sessions_ended": ended,
                        "via": "web",
                    },
                )
                connection.commit()
            return RedirectResponse(
                "/settings/oidc?done=saved&ended=" + str(ended), status_code=303
            )

        if action == "verify":
            ok, checks, trouble = verify(provider)
            if trouble:
                return again(trouble, status_code=409)
            with request.app.state.pool.connection() as connection:
                recorded = ok and db.record_oidc_verified(connection, revision=provider.revision)
                db.record_audit_event(
                    connection,
                    actor=gate.username,
                    action="oidc_verified",
                    detail={
                        "issuer": provider.issuer,
                        "ok": ok,
                        "revision": provider.revision,
                        "via": "web",
                    },
                )
                connection.commit()
            refreshed = current_oidc_provider(request) or provider
            return oidc_page(
                config,
                request,
                gate,
                refreshed,
                checks=checks,
                done="Verified." if recorded else "",
                problem="" if ok else "Verify found a problem.",
                status_code=200 if ok else 409,
            )

        if action == "test":
            #
            # A sign-in that creates no session and shows what came back,
            # bound to this admin's session rather than a pre-sign-in cookie.
            #
            try:
                return start_oidc(request, provider, mode="test", bound_to=token)
            except oidc_web.OidcProblem as error:
                return again(f"{UNAVAILABLE_PROVIDER}: {error}", status_code=409)

        if action in ("on", "off"):
            with request.app.state.pool.connection() as connection:
                try:
                    ended = db.set_oidc_enabled(
                        connection,
                        enabled=action == "on",
                        actor=gate.username,
                        keep=auth.token_hash(token),
                    )
                except db.ProviderRefused as error:
                    connection.rollback()
                    return again(str(error), status_code=409)
                detail: dict[str, Any] = {
                    "issuer": provider.issuer,
                    "sessions_ended": ended,
                    "via": "web",
                }
                db.record_audit_event(
                    connection,
                    actor=gate.username,
                    action="oidc_enabled" if action == "on" else "oidc_disabled",
                    detail=detail,
                )
                connection.commit()
            return RedirectResponse(
                "/settings/oidc?done=" + action + "&ended=" + str(ended), status_code=303
            )

        return PlainTextResponse("Unknown action", status_code=400)

    @router.get("/settings/users/{name}/delete", response_class=HTMLResponse)
    def delete_user_page(request: Request, name: str) -> Response:
        """The question before an account is removed for good (B197)."""

        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        row = _account_row(request, name)
        if row is None:
            return PlainTextResponse("Not found", status_code=404)
        if row.username.lower() == gate.username.lower():
            return RedirectResponse(users.href(row.username), status_code=303)
        return TEMPLATES.TemplateResponse(
            request,
            "settings-user-delete.html",
            {
                **_users_context(request, gate),
                "account": users.user_view(row, signed_in_as=gate.username),
            },
        )

    return router
