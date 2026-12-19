"""The certificate pages: the registry, issue, import, renew, retarget, delete and the receivers."""

from __future__ import annotations

import ipaddress
import secrets
from collections.abc import Mapping, Sequence
from dataclasses import replace
from typing import Annotated, Any
from uuid import UUID, uuid4

import anyio
from fastapi import APIRouter, Form, Request, Response, UploadFile
from fastapi.responses import (
    HTMLResponse,
    PlainTextResponse,
    RedirectResponse,
)
from haprion import (
    cert_export_socket,
    cert_receiver,
    http01_check_socket,
)
from haprion.cert_export import FORMATS as EXPORT_FORMATS
from haprion.cert_export import Export, ExportError
from haprion.config import CERTIFICATE_ID
from haprion.digits import is_digits
from haprion.http01_check import CheckError

from haprion_ui import (
    auth,
    certificate_delete,
    certificate_form,
    certificate_import_form,
    certificate_names,
    certificate_receivers,
    certificate_renew,
    certificate_retarget,
    certificates,
    db,
    features,
    http01_answer,
    jobs,
    operations,
    refusals,
)
from haprion_ui.access import admin_write_gate, current_session, forbidden_page, reading_gate
from haprion_ui.certificate_reading import certificate_choices, registry_views
from haprion_ui.certificates import REGISTRY_UNREADABLE, registry_unreadable
from haprion_ui.config import Config
from haprion_ui.db import AuthenticatedSession
from haprion_ui.reading import (
    CERTIFICATE_SOURCE,
    OBJECTS_SOURCE,
    listed_clusters,
    read_source,
)
from haprion_ui.refusals import refusal_page
from haprion_ui.saved_work import objects_reading_of, settled_drafts
from haprion_ui.templates import TEMPLATES
from haprion_ui.views import (
    UPLOADED_FILE,
    certificate_page_context,
    public_certificate_files,
    read_certificate_overview,
    read_dns_public_key,
    registry_overview,
    zip_response,
)

#
# The *Subject alternative names (SAN)* box (pass Ä): room for the most names
# a certificate covers at their longest, with a line break each.
#
NAMES_FIELD_BYTES = certificate_form.NAMES_FIELD_BYTES


def _names_a_host(value: str) -> bool:
    """A BMC's ID that is a name a certificate can be for, not an address."""

    try:
        ipaddress.ip_address(value)
    except ValueError:
        return bool(CERTIFICATE_ID.fullmatch(value))
    return False


def build_router(config: Config) -> APIRouter:
    router = APIRouter()

    @router.get("/certificates", response_class=HTMLResponse)
    def certificate_overview(request: Request) -> Response:
        session = current_session(request)
        if session is None:
            return RedirectResponse("/login", status_code=303)
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        overview, deleting, running = read_certificate_overview(config, request)
        refresh = any(
            deleting[entry.identifier].active
            and entry.state_label == deleting[entry.identifier].label
            for entry in (overview.registry.certificates if overview.registry else ())
            if entry.identifier in deleting
        )
        #
        # Which view and which expanded row, in the query string rather than in
        # script: the page is read-only, the two views are two renderings of
        # cached readings, and a link is something an operator can send to
        # somebody else. The registry is the default since 2026-09-15: it is
        # the complete list, and the one the certificate actions return to.
        #
        chosen = "clusters" if request.query_params.get("view") == "clusters" else "registry"
        #
        # With receivers switched off the registry is the one view (B193): the
        # complete list, where every certificate action lives.
        #
        if not features.is_on(features.CERT_RECEIVERS):
            chosen = "registry"
        if overview.registry is None:
            chosen = "clusters"
        sort, asked = certificates.TABLE.chosen(request)
        opened = request.query_params.get("open", "")
        response = TEMPLATES.TemplateResponse(
            request,
            "certificates.html",
            {
                "username": session.username,
                "role": session.role,
                "csrf_token": auth.csrf_token(token),
                "certificates": overview,
                "chosen_view": chosen,
                "refresh": refresh,
                "opened": opened,
                #
                # Which proxies name the opened certificate (B552), read
                # only for the row that is open: its details are the one place
                # it is drawn.
                #
                "named_by": _named_by(request, opened) if CERTIFICATE_ID.fullmatch(opened) else (),
                #
                # What this cluster is busy with, read the same way the
                # dashboard reads it. One job per cluster, so the buttons
                # below are replaced by it rather than left drawn to offer an
                # action the queue would refuse with a 409.
                #
                "in_flight": running,
                "management_writes": config.management_writes,
                "section": "certificates",
                "demo_fixture": config.demo_fixture,
                #
                # The same condition the issue form offers HTTP-01 on (PL17).
                #
                "http01": certificate_form.http01_offered(),
                "certificate_sort": sort,
                "certificate_sorts": {
                    view: certificates.TABLE.links(sort, {"view": view})
                    for view in ("registry", "clusters")
                },
            },
        )
        if asked:
            certificates.TABLE.remember(response, sort, secure=config.session.cookie_secure)
        return response

    def _named_by(request: Request, certificate: str) -> tuple[certificate_names.NamedBy, ...]:
        clusters, object_rows = read_source(request, config, OBJECTS_SOURCE)
        object_rows = list(object_rows)
        _, certificate_rows = read_source(request, config, CERTIFICATE_SOURCE)
        defaults = {
            row.cluster: result.get("default_certificate")
            for row in certificate_rows
            if isinstance(result := getattr(row, "result", None), Mapping)
        }
        rows_by_cluster = {row.cluster: row for row in object_rows}
        with request.app.state.pool.connection() as connection:
            work = {
                cluster: settled_drafts(
                    connection, cluster, objects_reading_of(rows_by_cluster.get(cluster))
                )
                for cluster in clusters
            }
        return certificate_names.named_by(certificate, clusters, object_rows, work, defaults)

    #
    # Phase 11's gate, as a page: a form, a button, a certificate. The page is
    # its own address rather than a panel on the listing for the reason the
    # object editor is - a refused submission has somewhere to be re-drawn
    # with what was typed still in place.
    #
    @router.get("/certificates/new", response_class=HTMLResponse)
    def new_certificate_form(request: Request) -> Response:
        if request.query_params.get("for") == "interface":
            #
            # The same form for the interface's own certificate (B188): the
            # name it is served on filled in, no targets.
            #
            manager = certificate_choices(request, config).manager or ""
            return _certificate_form_page(
                request,
                config,
                replace(certificate_form.EMPTY_FORM, domain=manager, interface=True),
            )
        #
        # The kind switch carries what is already filled in (2026-10-06) -
        # the names, the CA and its profile - so changing kind does not empty
        # the form. Only drawn into the fields; the submission checks them
        # like any other.
        #
        query = request.query_params
        typed = replace(
            certificate_form.EMPTY_FORM,
            domain=query.get("domain", "")[:255],
            names=certificate_form.names_from_text(query.get("names", "")[:NAMES_FIELD_BYTES]),
            method=query.get("method") or certificate_form.EMPTY_FORM.method,
            dns_profile=query.get("dns_profile", "")[:255],
            ndes_profile=query.get("ndes_profile", "")[:255],
            key_type=query.get("key_type", "")[:255],
        )
        #
        # From a BMC's page, Request its certificate (pass Å): the BMC ticked,
        # and its name as the certificate's when it is a name. Only drawn
        # into the fields; the submission is judged like any other.
        #
        bmc = query.get("bmc", "")[:253]
        if bmc and features.is_on(features.CERT_RECEIVERS):
            typed = replace(
                typed,
                receivers=(bmc,),
                domain=typed.domain or (bmc if _names_a_host(bmc) else ""),
            )
        if request.query_params.get("for") == "external" and features.is_on(
            features.CERT_RECEIVERS
        ):
            #
            # A certificate to take out and install by hand (B255): no wildcard
            # name, no target but the one BMC it is for, its key downloaded
            # from the row.
            #
            # No CSR here: the key must stay with the manager to be exported.
            method = certificate_form.EMPTY_FORM.method if typed.method == "csr" else typed.method
            return _certificate_form_page(
                request, config, replace(typed, method=method, key_type="", exportable=True)
            )
        return _certificate_form_page(request, config, typed)

    @router.post("/certificates/new", response_class=HTMLResponse)
    def new_certificate_submit(
        request: Request,
        domain: str = Form(default="", max_length=255),
        names: str = Form(default="", max_length=NAMES_FIELD_BYTES),
        method: str = Form(default="", max_length=16),
        cluster: Sequence[str] = Form(default=()),
        receiver: Sequence[str] = Form(default=()),
        format: Sequence[str] = Form(default=()),
        dns_profile: str = Form(default="", max_length=32),
        ndes_profile: str = Form(default="", max_length=32),
        key_type: str = Form(default="", max_length=16),
        interface: str = Form(default="", max_length=1),
        exportable: str = Form(default="", max_length=1),
        idempotency_key: str = Form(default="", max_length=64),
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
    ) -> Response:
        """Queue one certificate job - issue, enrollment or signing request - or say why not.

        The same four refusals `/operations` makes, in the same order, and
        then the form's own. Not routed through `/operations`: that route
        answers a refusal with a bare 400, and the one page in the interface
        whose whole purpose is to be filled in deserves to be re-drawn with
        the sentence on it.
        """

        form = certificate_form.IssueForm(
            domain=domain,
            names=certificate_form.names_from_text(names),
            method=method,
            dns_profile=dns_profile,
            ndes_profile=ndes_profile,
            clusters=tuple(cluster),
            receivers=tuple(receiver),
            formats=tuple(format),
            key_type=key_type,
            interface=interface == "1",
            exportable=exportable == "1",
        )
        session = current_session(request)
        if session is None:
            return RedirectResponse("/login", status_code=303)
        if not config.management_writes:
            return PlainTextResponse("Not found", status_code=404)
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, csrf_token):
            return forbidden_page(request, config)
        if session.role != "admin":
            return forbidden_page(request, config)
        try:
            key = UUID(idempotency_key)
        except ValueError:
            return PlainTextResponse("A request key is required", status_code=400)

        if form.exportable and not features.is_on(features.CERT_RECEIVERS):
            return PlainTextResponse("Not found", status_code=404)
        choices = certificate_choices(request, config)
        try:
            payload = certificate_form.payload_from_form(form, choices)
        except certificate_form.FormProblem as problem:
            return _certificate_form_page(request, config, form, problem=str(problem))

        operation = certificate_form.operation_of(form)
        try:
            operations.prepare(
                operation=operation, cluster=None, request_id=uuid4(), payload=payload
            )
        except operations.BadPayload:
            return PlainTextResponse("Invalid operation parameters", status_code=400)

        refusal: str | None = None
        with request.app.state.pool.connection() as connection:
            try:
                job = db.queue_job(
                    connection,
                    operation=operation,
                    cluster=None,
                    payload=payload,
                    idempotency_key=key,
                )
            except db.CertificateBusy as busy:
                connection.rollback()
                refusal = refusals.conflict_sentence(busy)
            else:
                db.record_audit_event(
                    connection,
                    actor=session.username,
                    action="queue_job",
                    cluster=None,
                    request_id=job.request_id,
                    detail={"operation": operation, "job": job.id},
                )
                connection.commit()
        if refusal is not None:
            return _certificate_form_page(request, config, form, problem=refusal)
        #
        # Back to the listing, where the request is the first row: it says
        # "Requesting" and refreshes until the CA has answered, and carries
        # the CA's own words if the answer is no. Not opened - the detail
        # under a row that has no material yet is empty. The jobs page keeps
        # the full record, but it is not where a person expects to land.
        # The interface's own certificate goes back to where it was asked for.
        #
        if form.interface:
            return RedirectResponse("/settings", status_code=303)
        return RedirectResponse("/certificates?view=registry", status_code=303)

    @router.post("/certificates/new/check-http01", response_class=HTMLResponse)
    def check_http01(
        request: Request,
        domain: str = Form(default="", max_length=255),
        names: str = Form(default="", max_length=NAMES_FIELD_BYTES),
        method: str = Form(default="", max_length=16),
        cluster: Sequence[str] = Form(default=()),
        receiver: Sequence[str] = Form(default=()),
        format: Sequence[str] = Form(default=()),
        dns_profile: str = Form(default="", max_length=32),
        ndes_profile: str = Form(default="", max_length=32),
        key_type: str = Form(default="", max_length=16),
        interface: str = Form(default="", max_length=1),
        exportable: str = Form(default="", max_length=1),
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
    ) -> Response:
        """Whether the challenge path reaches this manager for every name; the form is drawn again as it was.

        Nothing is queued and nothing is stored, and the form's request key is
        not used: the page that answers carries a new one. Not audited, as the
        NDES server fetch is not: a check changes nothing that stays.
        """

        session = current_session(request)
        if session is None:
            return RedirectResponse("/login", status_code=303)
        if not config.management_writes:
            return PlainTextResponse("Not found", status_code=404)
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, csrf_token):
            return forbidden_page(request, config)
        if session.role != "admin":
            return forbidden_page(request, config)
        if not certificate_choices(request, config).http01:
            return PlainTextResponse("Not found", status_code=404)
        form = certificate_form.normalise(
            certificate_form.IssueForm(
                domain=domain,
                names=certificate_form.names_from_text(names),
                method=method,
                dns_profile=dns_profile,
                ndes_profile=ndes_profile,
                clusters=tuple(cluster),
                receivers=tuple(receiver),
                formats=tuple(format),
                key_type=key_type,
                interface=interface == "1",
                exportable=exportable == "1",
            )
        )
        #
        # Every name the certificate is to cover (pass Ä): the CA asks for
        # each of them, the domain's and the SAN box's.
        #
        # Read as the issuing form reads them, so a count or a name it would
        # refuse is its own sentence here, not the helper's.
        #
        try:
            covered = (
                certificate_form.names_of(form)[1] if form.domain else (form.domain, *form.names)
            )
            answers = http01_answer.of_checks(http01_check_socket.ask(covered))
        except (CheckError, certificate_form.FormProblem) as error:
            answers = (http01_answer.of_error(error),)
        return _certificate_form_page(request, config, form, http01=answers)

    #
    # The signing request a waiting row exists to hand out (C9b). Served
    # from the same cached reading the page is drawn from, as a file the
    # browser saves: what a CA's form asks to be pasted or uploaded. The
    # CSR is public by construction - it holds the public key and the
    # names - and the row is on a page a viewer may read, so no role is
    # checked beyond the session.
    #
    @router.get("/certificates/{certificate_id}/csr")
    def certificate_signing_request(request: Request, certificate_id: str) -> Response:
        session = current_session(request)
        if session is None:
            return RedirectResponse("/login", status_code=303)
        if not CERTIFICATE_ID.fullmatch(certificate_id):
            return PlainTextResponse("Not found", status_code=404)
        registry = registry_views(request, config)
        row = registry.get(certificate_id)
        if row is None or row.csr_pem is None:
            return PlainTextResponse(
                REGISTRY_UNREADABLE
                if registry_unreadable(registry)
                else "No signing request is waiting for this name",
                status_code=503 if registry_unreadable(registry) else 404,
            )
        return PlainTextResponse(
            row.csr_pem,
            media_type="application/pkcs10",
            headers={"Content-Disposition": f'attachment; filename="{certificate_id}.csr"'},
        )

    #
    # An external certificate's public half (B255, as one zip 2026-10-07): the
    # chain as one file, the leaf alone and the issuers alone - the three a
    # device asks for. Drawn from the cached reading, as the CSR is. An admin
    # alone, like the key: a reader reads, and taking a certificate out to
    # install it somewhere is not reading (2026-10-07).
    #
    @router.post("/certificates/{certificate_id}/download")
    def certificate_download(
        request: Request,
        certificate_id: str,
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
    ) -> Response:
        gate = _external_certificate_gate(request, certificate_id, csrf_token)
        if not isinstance(gate, tuple):
            return gate
        session, row = gate
        #
        # Recorded like the export with its key (26-10-18): a renewed
        # certificate taken out without one still has its version taken out,
        # and the registry row reads which version that was.
        #
        with request.app.state.pool.connection() as connection:
            db.record_audit_event(
                connection,
                actor=session.username,
                action="certificate_download",
                cluster=None,
                request_id=uuid4(),
                detail={
                    "certificate": certificate_id,
                    "format": "zip",
                    "fingerprint_sha256": row.fingerprint,
                },
            )
            connection.commit()
        return zip_response(
            public_certificate_files(certificate_id, row.fullchain_pem or ""),
            f"{certificate_id}.zip",
        )

    #
    # The page behind *Export…* (B255): one external certificate, its public
    # files and its key, the way *Renew…* is one row and its renewal. The
    # export itself posts to the route below.
    #
    @router.post("/certificates/export", response_class=HTMLResponse)
    def certificate_export_review(
        request: Request,
        certificate: Sequence[str] = Form(default=()),
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
    ) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        if not features.is_on(features.CERT_RECEIVERS):
            return PlainTextResponse("Not found", status_code=404)
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, csrf_token):
            return forbidden_page(request, config)
        chosen = tuple(certificate)
        registry = registry_views(request, config)
        row = registry.get(chosen[0]) if len(chosen) == 1 else None
        problem = ""
        if len(chosen) != 1:
            problem = "Choose one certificate to export."
        elif registry_unreadable(registry):
            problem = REGISTRY_UNREADABLE
            row = None
        elif row is None or not row.exportable:
            problem = f"{chosen[0]} is not an external certificate."
            row = None
        return TEMPLATES.TemplateResponse(
            request,
            "certificate-export.html",
            {
                "username": gate.username,
                "role": gate.role,
                "csrf_token": auth.csrf_token(token),
                "row": row,
                "back": f"/certificates?view=registry&open={row.identifier}"
                if row is not None
                else "/certificates?view=registry",
                "problem": problem,
                "section": "certificates",
                "management_writes": config.management_writes,
                "demo_fixture": config.demo_fixture,
            },
        )

    #
    # An external certificate with its key (B255, as one zip 2026-10-07): the
    # public files, the key as PEM, and both PKCS#12 forms under one password
    # the manager draws and puts beside them, the way a receiver gets a `.pfx`
    # and a `.password`. The password guards nothing the zip does not already
    # hold unencrypted - it is there because devices will not take a bundle
    # without one. The guard is the admin, the click and the audit row.
    #
    # Every form comes from the export helper, which gives out the key of an
    # exportable entry and of no other, and each must be the certificate the
    # page was drawn from: a renewal between the reading and the click would
    # otherwise put a new key beside an old chain. Served without a copy kept.
    #
    @router.post("/certificates/{certificate_id}/export")
    def certificate_export(
        request: Request,
        certificate_id: str,
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
    ) -> Response:
        gate = _external_certificate_gate(request, certificate_id, csrf_token)
        if not isinstance(gate, tuple):
            return gate
        session, row = gate
        back = f"/certificates?view=registry&open={certificate_id}"
        password = secrets.token_urlsafe(18)
        exported: dict[str, Export] = {}
        try:
            for form in EXPORT_FORMATS:
                exported[form] = cert_export_socket.ask(
                    certificate_id,
                    form,
                    None if form == "pem-key" else password,
                    requested_by=session.username,
                )
        except ExportError as refusal:
            return refusal_page(request, config, f"{refusal} Nothing was exported.", back=back)
        if any(item.fingerprint != row.fingerprint for item in exported.values()):
            return refusal_page(
                request,
                config,
                f"{certificate_id} changed since the page was read. Open it again; "
                "nothing was exported.",
                back=back,
            )
        with request.app.state.pool.connection() as connection:
            db.record_audit_event(
                connection,
                actor=session.username,
                action="certificate_export",
                cluster=None,
                request_id=uuid4(),
                detail={
                    "certificate": certificate_id,
                    "format": "zip",
                    "forms": list(EXPORT_FORMATS),
                    "fingerprint_sha256": row.fingerprint,
                },
            )
            connection.commit()
        #
        # Named here, from the ID this route checked, rather than taken from
        # the helper's answer into a header or a member name.
        #
        files = [
            *public_certificate_files(certificate_id, row.fullchain_pem or ""),
            (f"{certificate_id}.key.pem", exported["pem-key"].content, True),
            (f"{certificate_id}.pfx", exported["pfx"].content, True),
            (f"{certificate_id}.compatible.pfx", exported["pfx-compatible"].content, True),
            (f"{certificate_id}.password", (password + "\n").encode("ascii"), True),
        ]
        return zip_response(files, f"{certificate_id}.with-key.zip")

    #
    # What both routes above check before they give anything out: an admin
    # where management writes are on, the form's own CSRF token, and a row of
    # the registry marked external with its chain read. The admin and the
    # row, or the answer that refuses.
    #
    def _external_certificate_gate(
        request: Request, certificate_id: str, csrf_token: str
    ) -> tuple[AuthenticatedSession, certificates.RegistryCertificateView] | Response:
        session = admin_write_gate(config, request)
        if not isinstance(session, AuthenticatedSession):
            return session
        if not features.is_on(features.CERT_RECEIVERS) or not CERTIFICATE_ID.fullmatch(
            certificate_id
        ):
            return PlainTextResponse("Not found", status_code=404)
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, csrf_token):
            return forbidden_page(request, config)
        registry = registry_views(request, config)
        row = registry.get(certificate_id)
        if row is None or not row.exportable or not row.fullchain_pem or not row.fingerprint:
            #
            # Said as the registry has it: a certificate it lists is named, one
            # it does not is not (O2-P3-1).
            #
            return refusal_page(
                request,
                config,
                REGISTRY_UNREADABLE
                if registry_unreadable(registry)
                else "That certificate is not in the registry."
                if row is None
                else f"{certificate_id} is not an external certificate that can be read.",
                back="/certificates?view=registry",
            )
        return session, row

    #
    # A certificate somebody already has (C9, B165): a file, a name, the
    # targets. Its own page and its own button, because "import" and "new"
    # are different questions - one is a thing that exists, the other a
    # thing to be made - and the same page with a different middle.
    #
    @router.get("/certificates/import", response_class=HTMLResponse)
    def import_certificate_form(request: Request) -> Response:
        if request.query_params.get("for") == "interface":
            choices = certificate_choices(request, config)
            name = (
                certificate_form.interface_id_for(choices.manager, choices.taken)
                if choices.manager
                else ""
            )
            return _certificate_import_page(
                request,
                config,
                replace(certificate_import_form.EMPTY_FORM, name=name, interface=True),
            )
        #
        # The name a switch between the two kinds carried over (B276).
        #
        carried = request.query_params.get("name", "")[:255]
        if request.query_params.get("kind") == "authority":
            return _certificate_import_page(
                request,
                config,
                replace(certificate_import_form.EMPTY_FORM, name=carried, kind="authority"),
            )
        return _certificate_import_page(
            request, config, replace(certificate_import_form.EMPTY_FORM, name=carried)
        )

    @router.post("/certificates/import", response_class=HTMLResponse)
    def import_certificate_submit(
        request: Request,
        name: str = Form(default="", max_length=255),
        password: str = Form(default="", max_length=256),
        cluster: Sequence[str] = Form(default=()),
        receiver: Sequence[str] = Form(default=()),
        format: Sequence[str] = Form(default=()),
        interface: str = Form(default="", max_length=1),
        kind: str = Form(default="certificate", max_length=16),
        source: str = Form(default="upload", max_length=16),
        idempotency_key: str = Form(default="", max_length=64),
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
        file: UploadFile | None = UPLOADED_FILE,
    ) -> Response:
        """Seal the file and queue one `cert_import` job, or draw the form again saying why not.

        The file is read once, bounded, into memory, sealed against the
        installation's public key, and dropped: the payload the job carries
        is the box. The same four refusals `/certificates/new` makes first.
        """

        data, filename = _uploaded_bytes(file)
        form = certificate_import_form.ImportForm(
            name=name,
            password=password,
            clusters=tuple(cluster),
            receivers=tuple(receiver),
            formats=tuple(format),
            filename=filename,
            data=data,
            interface=interface == "1",
            kind=kind,
            source=source,
        )
        session = current_session(request)
        if session is None:
            return RedirectResponse("/login", status_code=303)
        if not config.management_writes:
            return PlainTextResponse("Not found", status_code=404)
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, csrf_token):
            return forbidden_page(request, config)
        if session.role != "admin":
            return forbidden_page(request, config)
        try:
            key = UUID(idempotency_key)
        except ValueError:
            return PlainTextResponse("A request key is required", status_code=400)

        public_key = read_dns_public_key(config)
        choices = certificate_choices(request, config)
        try:
            payload = certificate_import_form.payload_from_form(
                certificate_import_form.normalise(form),
                choices,
                public_key,
                replaceable=choices.imported,
            )
        except certificate_form.FormProblem as problem:
            return _certificate_import_page(request, config, form, problem=str(problem))
        return _queue_import(
            request, session, key, payload, form=form, after="/settings" if form.interface else ""
        )

    @router.post("/certificates/{certificate_id}/upload")
    def upload_certificate(
        request: Request,
        certificate_id: str,
        csrf_token: Annotated[str, Form(max_length=128)],
        idempotency_key: Annotated[str, Form(max_length=64)],
        file: UploadFile | None = UPLOADED_FILE,
    ) -> Response:
        """A certificate for a row whose key the manager holds: a renewal, or a CSR's answer.

        Only the file. The name is the row's and the targets stay as they
        are; a key in the file is refused here and pointed at the import
        page, where replacing the key is the stated intent.
        """

        data, _filename = _uploaded_bytes(file)
        session = current_session(request)
        if session is None:
            return RedirectResponse("/login", status_code=303)
        if not config.management_writes:
            return PlainTextResponse("Not found", status_code=404)
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, csrf_token) or session.role != "admin":
            return forbidden_page(request, config)
        try:
            key = UUID(idempotency_key)
        except ValueError:
            return PlainTextResponse("A request key is required", status_code=400)

        registry = registry_views(request, config)
        row = registry.get(certificate_id)
        if row is None or row.placeholder:
            if registry_unreadable(registry):
                return PlainTextResponse(REGISTRY_UNREADABLE, status_code=503)
            return PlainTextResponse("Certificate is not in the registry", status_code=404)
        if row.source_kind != "import":
            return refusal_page(
                request,
                config,
                f"{certificate_id} is not an imported certificate; its material is not "
                "replaced by an upload.",
                back=f"/certificates?view=registry&open={certificate_id}",
            )
        public_key = read_dns_public_key(config)
        if public_key is None:
            return refusal_page(
                request,
                config,
                "The installation's sealing key is not configured, so a file cannot be "
                "uploaded. Import it with haprion-cert-import on the manager.",
                back=f"/certificates?view=registry&open={certificate_id}",
            )
        back = (
            "/settings" if row.interface else f"/certificates?view=registry&open={certificate_id}"
        )
        try:
            certificate_import_form.check_file(data, key_allowed=False)
            payload = certificate_import_form.sealed_payload(
                public_key,
                certificate_id=certificate_id,
                data=data,
                clusters=[t.name for t in row.targets if t.kind == "cluster"],
                receivers=[t.name for t in row.targets if t.kind == "receiver"],
                keep_key=True,
            )
        except certificate_form.FormProblem as problem:
            return refusal_page(request, config, str(problem), back=back)
        if row.interface:
            #
            # The interface's own certificate (B188), or the answer to the
            # request made for it: no targets, the mark carried.
            #
            payload["interface"] = True
            return _queue_import(request, session, key, payload, after="/settings")
        return _queue_import(request, session, key, payload, open_row=certificate_id)

    def _uploaded_bytes(file: UploadFile | None) -> tuple[bytes, str]:
        """The file's bytes, read once and bounded one byte past the limit.

        One byte past, so the form can say "too large" rather than silently
        judging a truncated file. Reading stops there; the rest of a large
        upload is never held.
        """

        if file is None:
            return b"", ""
        data = anyio.from_thread.run(file.read, certificate_import_form.MAX_UPLOAD_BYTES + 1)
        anyio.from_thread.run(file.close)
        return data, file.filename or ""

    def _queue_import(
        request: Request,
        session: AuthenticatedSession,
        key: UUID,
        payload: dict[str, Any],
        *,
        form: certificate_import_form.ImportForm | None = None,
        open_row: str = "",
        after: str = "",
    ) -> Response:
        """Queue the sealed upload; the same refusals the issue form makes, said the same way."""

        try:
            operations.prepare(
                operation="cert_import", cluster=None, request_id=uuid4(), payload=payload
            )
        except operations.BadPayload:
            return PlainTextResponse("Invalid operation parameters", status_code=400)
        refusal: str | None = None
        with request.app.state.pool.connection() as connection:
            try:
                job = db.queue_job(
                    connection,
                    operation="cert_import",
                    cluster=None,
                    payload=payload,
                    idempotency_key=key,
                )
            except (db.CertificateBusy, db.RequestConflict) as refused:
                connection.rollback()
                #
                # The file is sealed again on every submission, so a second
                # click is other bytes under the same key (review 26-10-24,
                # 02-06); its answer is the job the first click queued.
                #
                if db.job_for_key(connection, key, operation="cert_import", cluster=None) is None:
                    if isinstance(refused, db.RequestConflict):
                        raise refused
                    refusal = refusals.conflict_sentence(refused)
            else:
                db.record_audit_event(
                    connection,
                    actor=session.username,
                    action="queue_job",
                    cluster=None,
                    request_id=job.request_id,
                    detail={
                        "operation": "cert_import",
                        "job": job.id,
                        "certificate": payload["id"],
                    },
                )
                connection.commit()
        if refusal is not None:
            if form is not None:
                return _certificate_import_page(request, config, form, problem=refusal)
            return PlainTextResponse(refusal, status_code=409)
        if after:
            return RedirectResponse(after, status_code=303)
        if open_row:
            return RedirectResponse("/certificates?view=registry&open=" + open_row, status_code=303)
        return RedirectResponse("/certificates?view=registry", status_code=303)

    def _certificate_import_page(
        request: Request,
        config: Config,
        form: certificate_import_form.ImportForm,
        *,
        problem: str = "",
    ) -> Response:
        session = current_session(request)
        if session is None:
            return RedirectResponse("/login", status_code=303)
        if not config.management_writes:
            return PlainTextResponse("Not found", status_code=404)
        if session.role != "admin":
            return forbidden_page(request, config)
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        choices = certificate_choices(request, config)
        with request.app.state.pool.connection() as connection:
            recent = db.recent_jobs(connection)
        #
        # The file is never redrawn: a browser will not take a value for a
        # file input, and the bytes have no business in a page. The person
        # picks it again; everything typed is kept.
        #
        return TEMPLATES.TemplateResponse(
            request,
            "certificate-import.html",
            {
                "username": session.username,
                "role": session.role,
                "csrf_token": auth.csrf_token(token),
                "form": certificate_import_form.normalise(form),
                "choices": choices,
                "problem": problem,
                "accept": certificate_import_form.ACCEPT,
                "max_kb": certificate_import_form.MAX_UPLOAD_BYTES // 1024,
                "sealing_available": read_dns_public_key(config) is not None,
                "certificate_job": jobs.certificate_in_flight(
                    recent, writes=config.management_writes
                ),
                "section": "certificates",
                "management_writes": config.management_writes,
                "demo_fixture": config.demo_fixture,
            },
        )

    @router.post("/certificates/{certificate_id}/resume")
    def resume_enrollment(
        request: Request,
        certificate_id: str,
        csrf_token: Annotated[str, Form(max_length=128)],
        idempotency_key: Annotated[str, Form(max_length=64)],
    ) -> Response:
        """Queue the resume of an NDES request the CA was still holding.

        The request's root-only record holds everything else - profile,
        names, targets - so the job carries only the ID (C6).
        """

        session = current_session(request)
        if session is None:
            return RedirectResponse("/login", status_code=303)
        if not config.management_writes:
            return PlainTextResponse("Not found", status_code=404)
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, csrf_token) or session.role != "admin":
            return forbidden_page(request, config)
        try:
            key = UUID(idempotency_key)
        except ValueError:
            return PlainTextResponse("A request key is required", status_code=400)
        payload = {"id": certificate_id, "resume": True}
        try:
            operations.prepare(
                operation="cert_scep", cluster=None, request_id=uuid4(), payload=payload
            )
        except operations.BadPayload:
            return PlainTextResponse("Invalid operation parameters", status_code=400)
        with request.app.state.pool.connection() as connection:
            job = db.queue_job(
                connection,
                operation="cert_scep",
                cluster=None,
                payload=payload,
                idempotency_key=key,
            )
            db.record_audit_event(
                connection,
                actor=session.username,
                action="queue_job",
                cluster=None,
                request_id=job.request_id,
                detail={"operation": "cert_scep", "job": job.id, "resume": certificate_id},
            )
            connection.commit()
        # A fixed address, with the row still open: the listing's State cell
        # follows the job from there, on the row the button was pressed on.
        return RedirectResponse(
            "/certificates?view=registry&open=" + certificate_id, status_code=303
        )

    @router.post("/certificates/{certificate_id}/publish")
    def publish_certificate(
        request: Request,
        certificate_id: str,
        csrf_token: Annotated[str, Form(max_length=128)],
        idempotency_key: Annotated[str, Form(max_length=64)],
    ) -> Response:
        """Publish one registered certificate to the targets it already has."""

        session = current_session(request)
        if session is None:
            return RedirectResponse("/login", status_code=303)
        if not config.management_writes:
            return PlainTextResponse("Not found", status_code=404)
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, csrf_token) or session.role != "admin":
            return forbidden_page(request, config)
        try:
            key = UUID(idempotency_key)
        except ValueError:
            return PlainTextResponse("A request key is required", status_code=400)

        registry = registry_views(request, config)
        row = registry.get(certificate_id)
        if row is None:
            if registry_unreadable(registry):
                return PlainTextResponse(REGISTRY_UNREADABLE, status_code=503)
            return PlainTextResponse("Certificate is not in the registry", status_code=404)
        if not row.needs_publish:
            return PlainTextResponse("Certificate does not need publishing", status_code=409)

        payload = {"certificates": [certificate_id], "deploy": True}
        try:
            operations.prepare(
                operation="cert_publish", cluster=None, request_id=uuid4(), payload=payload
            )
        except operations.BadPayload:
            return PlainTextResponse("Invalid operation parameters", status_code=400)
        with request.app.state.pool.connection() as connection:
            job = db.queue_job(
                connection,
                operation="cert_publish",
                cluster=None,
                payload=payload,
                idempotency_key=key,
            )
            db.record_audit_event(
                connection,
                actor=session.username,
                action="queue_job",
                cluster=None,
                request_id=job.request_id,
                detail={
                    "operation": "cert_publish",
                    "job": job.id,
                    "certificate": certificate_id,
                },
            )
            connection.commit()
        return RedirectResponse(
            "/certificates?view=registry&open=" + certificate_id, status_code=303
        )

    def _certificate_form_page(
        request: Request,
        config: Config,
        form: certificate_form.IssueForm,
        *,
        problem: str = "",
        http01: tuple[http01_answer.Answer, ...] = (),
    ) -> Response:
        session = current_session(request)
        if session is None:
            return RedirectResponse("/login", status_code=303)
        if not config.management_writes:
            #
            # 404 and not 403, for the reason `/operations` gives: an
            # installation that does not do management writes has no such
            # form, and saying "forbidden" would announce one waiting to be
            # switched on.
            #
            return PlainTextResponse("Not found", status_code=404)
        if session.role != "admin":
            return forbidden_page(request, config)
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        choices = certificate_choices(request, config)
        with request.app.state.pool.connection() as connection:
            recent = db.recent_jobs(connection)
        return TEMPLATES.TemplateResponse(
            request,
            "certificate-new.html",
            {
                "username": session.username,
                "role": session.role,
                "csrf_token": auth.csrf_token(token),
                "form": certificate_form.normalise(form),
                "choices": choices,
                "key_types": certificate_form.KEY_TYPE_LABELS,
                "names_max_length": NAMES_FIELD_BYTES,
                "problem": problem,
                "http01_answers": http01,
                "certificate_job": jobs.certificate_in_flight(
                    recent, writes=config.management_writes
                ),
                "section": "certificates",
                "management_writes": config.management_writes,
                "demo_fixture": config.demo_fixture,
            },
        )

    # - Certificate cleanup (C5b, B139) ------------------------------------

    def _certificate_delete_page(
        request: Request,
        session: AuthenticatedSession,
        *,
        chosen: Sequence[str],
        problem: str = "",
    ) -> Response:
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        registry = registry_views(request, config)
        listed = listed_clusters(
            request, config
        )  # before the connection: a read holds one at a time
        with request.app.state.pool.connection() as connection:
            drafts = db.live_drafts(connection, listed)
            recent = db.recent_jobs(connection)
        picked: certificate_delete.Selection | None = None
        try:
            picked = certificate_delete.selection(chosen, registry, drafts)
        except certificate_delete.SelectionProblem as refused:
            problem = problem or str(refused)
        return TEMPLATES.TemplateResponse(
            request,
            "certificate-delete.html",
            {
                "username": session.username,
                "role": session.role,
                "csrf_token": auth.csrf_token(token),
                "selection": picked,
                "problem": problem,
                "certificate_job": jobs.certificate_in_flight(
                    recent, writes=config.management_writes
                ),
                "section": "certificates",
                "management_writes": config.management_writes,
                "demo_fixture": config.demo_fixture,
            },
        )

    # - Renew… (C9c) ------------------------------------------------------

    def _certificate_renew_page(
        request: Request,
        session: AuthenticatedSession,
        *,
        chosen: Sequence[str],
        problem: str = "",
    ) -> Response:
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        registry = registry_views(request, config)
        with request.app.state.pool.connection() as connection:
            recent = db.recent_jobs(connection)
        renewal: certificate_renew.Renewal | None = None
        try:
            renewal = certificate_renew.selection(chosen, registry)
        except certificate_renew.SelectionProblem as refused:
            problem = problem or str(refused)
        return TEMPLATES.TemplateResponse(
            request,
            "certificate-renew.html",
            {
                "username": session.username,
                "role": session.role,
                "csrf_token": auth.csrf_token(token),
                "renewal": renewal,
                "back": "/settings"
                if renewal is not None and renewal.row.interface
                else f"/certificates?view=registry&open={renewal.identifier}"
                if renewal is not None
                else "/certificates?view=registry",
                "problem": problem,
                "certificate_job": jobs.certificate_in_flight(
                    recent, writes=config.management_writes
                ),
                "section": "settings"
                if renewal is not None and renewal.row.interface
                else "certificates",
                "management_writes": config.management_writes,
                "demo_fixture": config.demo_fixture,
            },
        )

    @router.post("/certificates/request-again", response_class=HTMLResponse)
    def certificate_request_again(
        request: Request,
        failed: Sequence[str] = Form(default=(), alias="request"),
        certificate: Sequence[str] = Form(default=()),
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
    ) -> Response:
        """The page behind *Request again…*: *New certificate*, filled in from the failed request.

        One failed or refused request and nothing else ticked, as the button
        wakes; anything else is back on the registry, where the boxes are. The
        form is judged again when it is sent, like one typed by hand.
        """

        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, csrf_token):
            return forbidden_page(request, config)
        form = None
        if len(failed) == 1 and not certificate and is_digits(failed[0]):
            with request.app.state.pool.connection() as connection:
                job = db.job_by_id(connection, int(failed[0]))
            if job is not None and job.state in {"failed", "blocked"}:
                form = certificate_form.form_from_payload(job.operation, job.payload)
        if form is None:
            return RedirectResponse("/certificates?view=registry", status_code=303)
        return _certificate_form_page(request, config, form)

    @router.post("/certificates/renew", response_class=HTMLResponse)
    def certificate_renew_review(
        request: Request,
        certificate: Sequence[str] = Form(default=()),
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
    ) -> Response:
        """The page behind *Renew…*: one row, renewed the way its source is made."""

        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, csrf_token):
            return forbidden_page(request, config)
        return _certificate_renew_page(request, gate, chosen=tuple(certificate))

    @router.post("/certificates/renew/confirm", response_class=HTMLResponse)
    def certificate_renew_confirm(
        request: Request,
        certificate: Sequence[str] = Form(default=()),
        idempotency_key: str = Form(default="", max_length=64),
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
    ) -> Response:
        """Queue the certbot or NDES renewal the page offered; a file goes to the upload route."""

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
        registry = registry_views(request, config)
        try:
            renewal = certificate_renew.selection(tuple(certificate), registry)
            operation, payload = certificate_renew.payload(renewal)
        except certificate_renew.SelectionProblem as refused:
            return _certificate_renew_page(
                request, gate, chosen=tuple(certificate), problem=str(refused)
            )
        try:
            operations.prepare(
                operation=operation, cluster=None, request_id=uuid4(), payload=payload
            )
        except operations.BadPayload as refused:
            return _certificate_renew_page(
                request, gate, chosen=tuple(certificate), problem=str(refused)
            )
        refusal: str | None = None
        with request.app.state.pool.connection() as connection:
            try:
                job = db.queue_job(
                    connection,
                    operation=operation,
                    cluster=None,
                    payload=payload,
                    idempotency_key=key,
                )
            except db.CertificateBusy as busy:
                connection.rollback()
                refusal = refusals.conflict_sentence(busy)
            else:
                db.record_audit_event(
                    connection,
                    actor=gate.username,
                    action="queue_job",
                    cluster=None,
                    request_id=job.request_id,
                    detail={
                        "operation": operation,
                        "job": job.id,
                        "certificate": renewal.identifier,
                        "renew": True,
                    },
                )
                connection.commit()
        if refusal is not None:
            return _certificate_renew_page(
                request,
                gate,
                chosen=tuple(certificate),
                problem=refusal,
            )
        #
        # Back to the list, the row closed: its State cell says "Renewing"
        # from the table, and the detail was not asked for (2026-09-21).
        # The interface's own certificate is renewed from, and back to, Settings.
        #
        if renewal.row.interface:
            return RedirectResponse("/settings", status_code=303)
        return RedirectResponse("/certificates?view=registry", status_code=303)

    # - Abandon request… (B388) -------------------------------------------

    def _certificate_abandon_page(
        request: Request,
        session: AuthenticatedSession,
        *,
        chosen: Sequence[str],
        problem: str = "",
    ) -> Response:
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        row: certificates.RegistryCertificateView | None = None
        try:
            row = certificate_renew.waiting_selection(chosen, registry_views(request, config))
        except certificate_renew.SelectionProblem as refused:
            problem = problem or str(refused)
        with request.app.state.pool.connection() as connection:
            recent = db.recent_jobs(connection)
        return TEMPLATES.TemplateResponse(
            request,
            "certificate-abandon.html",
            {
                "username": session.username,
                "role": session.role,
                "csrf_token": auth.csrf_token(token),
                "row": row,
                "back": f"/certificates?view=registry&open={row.identifier}"
                if row is not None
                else "/certificates?view=registry",
                "problem": problem,
                "certificate_job": jobs.certificate_in_flight(
                    recent, writes=config.management_writes
                ),
                "section": "certificates",
                "management_writes": config.management_writes,
                "demo_fixture": config.demo_fixture,
            },
        )

    @router.post("/certificates/abandon", response_class=HTMLResponse)
    def certificate_abandon_review(
        request: Request,
        certificate: Sequence[str] = Form(default=()),
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
    ) -> Response:
        """The page behind *Abandon request…*: the one row, and what giving it up means."""

        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, csrf_token):
            return forbidden_page(request, config)
        return _certificate_abandon_page(request, gate, chosen=tuple(certificate))

    @router.post("/certificates/abandon/confirm", response_class=HTMLResponse)
    def certificate_abandon_confirm(
        request: Request,
        certificate: Sequence[str] = Form(default=()),
        idempotency_key: str = Form(default="", max_length=64),
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
    ) -> Response:
        """Queue `haprion-cert-scep --abandon` for the row, through the worker's helper."""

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
        try:
            row = certificate_renew.waiting_selection(
                tuple(certificate), registry_views(request, config)
            )
        except certificate_renew.SelectionProblem as refused:
            return _certificate_abandon_page(
                request, gate, chosen=tuple(certificate), problem=str(refused)
            )
        payload = {"id": row.identifier, "action": "abandon"}
        try:
            operations.prepare(
                operation="cert_scep", cluster=None, request_id=uuid4(), payload=payload
            )
        except operations.BadPayload:
            return PlainTextResponse("Invalid operation parameters", status_code=400)
        refusal: str | None = None
        with request.app.state.pool.connection() as connection:
            try:
                job = db.queue_job(
                    connection,
                    operation="cert_scep",
                    cluster=None,
                    payload=payload,
                    idempotency_key=key,
                )
            except db.CertificateBusy as busy:
                connection.rollback()
                refusal = refusals.conflict_sentence(busy)
            else:
                db.record_audit_event(
                    connection,
                    actor=gate.username,
                    action="queue_job",
                    cluster=None,
                    request_id=job.request_id,
                    detail={
                        "operation": "cert_scep",
                        "job": job.id,
                        "certificate": row.identifier,
                        "abandon": True,
                    },
                )
                connection.commit()
        if refusal is not None:
            return _certificate_abandon_page(
                request,
                gate,
                chosen=tuple(certificate),
                problem=refusal,
            )
        return RedirectResponse(
            "/certificates?view=registry&open=" + row.identifier, status_code=303
        )

    # - Publish to… / Remove from… (2026-09-15) ---------------------------

    def _certificate_retarget_page(
        request: Request,
        session: AuthenticatedSession,
        action: str,
        *,
        chosen: Sequence[str],
        problem: str = "",
    ) -> Response:
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        registry = registry_views(request, config)
        choices = certificate_choices(request, config)
        listed = listed_clusters(
            request, config
        )  # before the connection: a read holds one at a time
        with request.app.state.pool.connection() as connection:
            drafts = db.live_drafts(connection, listed)
            recent = db.recent_jobs(connection)
        picked: certificate_retarget.Selection | None = None
        try:
            picked = certificate_retarget.selection(
                action, chosen, registry, choices.clusters, choices.receivers, drafts
            )
        except certificate_retarget.SelectionProblem as refused:
            problem = problem or str(refused)
        return TEMPLATES.TemplateResponse(
            request,
            "certificate-retarget.html",
            {
                "receiver_transports": choices.receiver_transports,
                "username": session.username,
                "role": session.role,
                "csrf_token": auth.csrf_token(token),
                "selection": picked,
                "problem": problem,
                "certificate_job": jobs.certificate_in_flight(
                    recent, writes=config.management_writes
                ),
                "section": "certificates",
                "management_writes": config.management_writes,
                "demo_fixture": config.demo_fixture,
            },
        )

    @router.post("/certificates/targets/{action}", response_class=HTMLResponse)
    def certificate_retarget_review(
        request: Request,
        action: str,
        certificate: Sequence[str] = Form(default=()),
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
    ) -> Response:
        """The page that asks which targets: nothing is queued from here."""

        if action not in certificate_retarget.ACTIONS:
            return PlainTextResponse("Not found", status_code=404)
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, csrf_token):
            return forbidden_page(request, config)
        return _certificate_retarget_page(request, gate, action, chosen=tuple(certificate))

    @router.post("/certificates/targets/{action}/confirm", response_class=HTMLResponse)
    def certificate_retarget_confirm(
        request: Request,
        action: str,
        certificate: Sequence[str] = Form(default=()),
        cluster: Sequence[str] = Form(default=()),
        receiver: Sequence[str] = Form(default=()),
        format: Sequence[str] = Form(default=()),
        idempotency_key: str = Form(default="", max_length=64),
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
    ) -> Response:
        """Queue one `cert_target` job for the selection and the ticked targets.

        The selection and the offered targets are evaluated again here, not
        trusted from the previous page; a target that stopped being offered
        in between is simply not in the job, and a draft written in between
        is a refusal now.
        """

        if action not in certificate_retarget.ACTIONS:
            return PlainTextResponse("Not found", status_code=404)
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

        registry = registry_views(request, config)
        choices = certificate_choices(request, config)
        listed = listed_clusters(
            request, config
        )  # before the connection: a read holds one at a time
        with request.app.state.pool.connection() as connection:
            drafts = db.live_drafts(connection, listed)
        try:
            picked = certificate_retarget.selection(
                action, tuple(certificate), registry, choices.clusters, choices.receivers, drafts
            )
            payload = certificate_retarget.payload(
                picked, tuple(cluster), tuple(receiver), tuple(format)
            )
            operations.prepare(
                operation="cert_target",
                cluster=None,
                request_id=uuid4(),
                payload=payload,
                draft_references=lambda ids: certificate_delete.draft_references(drafts, ids),
            )
        except (certificate_retarget.SelectionProblem, operations.BadPayload) as refused:
            return _certificate_retarget_page(
                request, gate, action, chosen=tuple(certificate), problem=str(refused)
            )

        refusal: str | None = None
        with request.app.state.pool.connection() as connection:
            try:
                job = db.queue_job(
                    connection,
                    operation="cert_target",
                    cluster=None,
                    payload=payload,
                    idempotency_key=key,
                )
            except db.CertificateBusy as busy:
                connection.rollback()
                refusal = refusals.conflict_sentence(busy)
            else:
                db.record_audit_event(
                    connection,
                    actor=gate.username,
                    action="queue_job",
                    cluster=None,
                    request_id=job.request_id,
                    detail={"operation": "cert_target", "job": job.id, **payload},
                )
                connection.commit()
        if refusal is not None:
            return _certificate_retarget_page(
                request,
                gate,
                action,
                chosen=tuple(certificate),
                problem=refusal,
            )
        #
        # Back on the list as it was, also for one certificate: the change is
        # made from the selection, where no row was open, and the row's state
        # column follows the job (like a deletion or a renewal).
        #
        return RedirectResponse("/certificates?view=registry", status_code=303)

    # - Receivers (B142, 2026-09-18) ------------------------------------------

    def _receivers_page(
        request: Request,
        session: AuthenticatedSession,
        *,
        problem: str = "",
    ) -> Response:
        """The list: every receiver, its fetch commands, and the job on its row."""

        _token, registry, context = certificate_page_context(config, request, session)
        rows = registry.receiver_rows if registry else ()
        manager = registry.manager if registry else None
        with request.app.state.pool.connection() as connection:
            own = db.operation_jobs(connection, "cert_receiver", limit=5)
        on_rows, ghosts = certificate_receivers.on_the_rows(
            rows, certificate_receivers.recent_activity(own, writes=config.management_writes)
        )
        return TEMPLATES.TemplateResponse(
            request,
            "certificate-receivers.html",
            {
                **context,
                "rows": tuple(
                    (row, certificate_receivers.fetch_steps(row, manager)) for row in rows
                ),
                "manager": manager,
                "on_rows": on_rows,
                "ghosts": ghosts,
                "bmc_rows": registry.bmc_rows if registry else (),
                "problem": problem,
            },
        )

    def _receiver_password_page(
        request: Request, session: AuthenticatedSession, receiver: str, password: str
    ) -> Response:
        """An https receiver's new password, on the one answer that shows it (B306).

        It was made for this request, its hash went into the job, and nothing
        keeps it - not the database, not a cache.
        """

        _token, registry, context = certificate_page_context(config, request, session)
        manager = registry.manager if registry else None
        return TEMPLATES.TemplateResponse(
            request,
            "certificate-receiver-password.html",
            {
                **context,
                "receiver": receiver,
                "step": certificate_receivers.password_step(
                    receiver, manager or "<manager>", password
                ),
            },
            headers={"Cache-Control": "no-store"},
        )

    def _receiver_form_page(
        request: Request,
        session: AuthenticatedSession,
        *,
        problem: str = "",
        form: Mapping[str, str] | None = None,
    ) -> Response:
        """The form: what is needed before the job, and nothing from after it."""

        _token, _registry, context = certificate_page_context(config, request, session)
        entered = {"receiver": "", "transport": "sftp", "public_key": "", "allow": ""}
        if form:
            entered.update(form)
        return TEMPLATES.TemplateResponse(
            request,
            "certificate-receiver-new.html",
            {
                **context,
                "key_steps": certificate_receivers.key_steps(entered["receiver"]),
                "transports": certificate_receivers.TRANSPORT_HELP,
                "windows_transports": certificate_receivers.WINDOWS_TRANSPORTS,
                "windows": entered["transport"] in certificate_receivers.WINDOWS_TRANSPORTS,
                "form": entered,
                "problem": problem,
            },
        )

    @router.get("/certificates/receivers", response_class=HTMLResponse)
    def certificate_receivers_page(request: Request) -> Response:
        """Who fetches from this manager, and what each host runs to do it."""

        gate = reading_gate(request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        return _receivers_page(request, gate)

    @router.get("/certificates/receivers/new", response_class=HTMLResponse)
    def certificate_receiver_form(request: Request) -> Response:
        """Register a receiver: its own page, like a new certificate is."""

        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        if registry_overview(config, request) is None:
            return RedirectResponse("/certificates/receivers", status_code=303)
        return _receiver_form_page(request, gate)

    def _queue_receiver_job(
        request: Request,
        session: AuthenticatedSession,
        payload: Mapping[str, Any],
        key: UUID,
        *,
        form: Mapping[str, str] | None,
        password: str | None = None,
    ) -> Response:
        def again(problem: str) -> Response:
            if form is None:
                return _receivers_page(request, session, problem=problem)
            return _receiver_form_page(request, session, problem=problem, form=form)

        try:
            operations.prepare(
                operation="cert_receiver", cluster=None, request_id=uuid4(), payload=payload
            )
        except operations.BadPayload as refused:
            return again(str(refused))
        refusal: str | None = None
        with request.app.state.pool.connection() as connection:
            try:
                job = db.queue_job(
                    connection,
                    operation="cert_receiver",
                    cluster=None,
                    payload=payload,
                    idempotency_key=key,
                )
            except db.CertificateBusy as busy:
                connection.rollback()
                refusal = refusals.conflict_sentence(busy)
            else:
                #
                # The audit row names the receiver and the action, never the key:
                # a public key is not a secret, but the audit log is not where a
                # reader looks for one either.
                #
                db.record_audit_event(
                    connection,
                    actor=session.username,
                    action="queue_job",
                    cluster=None,
                    request_id=job.request_id,
                    detail={
                        "operation": "cert_receiver",
                        "job": job.id,
                        "receiver": payload["receiver"],
                        "action": payload["action"],
                    },
                )
                connection.commit()
        if refusal is not None:
            return again(refusal)
        if password is not None:
            #
            # Drawn here rather than after a redirect: a redirect's next page
            # would need the password from somewhere, and nothing holds it.
            #
            return _receiver_password_page(request, session, payload["receiver"], password)
        return RedirectResponse("/certificates/receivers", status_code=303)

    @router.post("/certificates/receivers/new", response_class=HTMLResponse)
    def certificate_receiver_add(
        request: Request,
        receiver: str = Form(default="", max_length=128),
        transport: str = Form(default="", max_length=16),
        public_key: str = Form(default="", max_length=8192),
        allow: str = Form(default="", max_length=2048),
        idempotency_key: str = Form(default="", max_length=64),
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
    ) -> Response:
        """Queue one `cert_receiver` add job, or draw the form again saying why not."""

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
        entered = {
            "receiver": receiver,
            "transport": transport,
            "public_key": public_key,
            "allow": allow,
        }
        registry = registry_overview(config, request)
        try:
            payload = certificate_receivers.payload(
                receiver, transport, public_key, allow, registry.receiver_rows if registry else ()
            )
        except certificate_receivers.ReceiverProblem as refused:
            return _receiver_form_page(request, gate, problem=str(refused), form=entered)
        password = None
        if payload.get("transport") == "https":
            password = cert_receiver.new_secret()
            payload = {**payload, "secret_hash": cert_receiver.secret_hash(password)}
        return _queue_receiver_job(request, gate, payload, key, form=entered, password=password)

    @router.post("/certificates/receivers/secret", response_class=HTMLResponse)
    def certificate_receiver_secret(
        request: Request,
        receiver: str = Form(default="", max_length=128),
        idempotency_key: str = Form(default="", max_length=64),
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
    ) -> Response:
        """Queue a new secret for an https receiver, and show its password once."""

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
        registry = registry_overview(config, request)
        rows = registry.receiver_rows if registry else ()
        if not any(row.identifier == receiver and row.transport == "https" for row in rows):
            return _receivers_page(request, gate, problem=f"{receiver} is not an https receiver.")
        password = cert_receiver.new_secret()
        payload = {
            "receiver": receiver,
            "action": "secret",
            "secret_hash": cert_receiver.secret_hash(password),
        }
        return _queue_receiver_job(request, gate, payload, key, form=None, password=password)

    #
    # A new public key for an rsync or sftp receiver (26-10-18): a host
    # installed again keeps its name, directory and certificates and has a new
    # key pair. Its own page, as registering is, for the key steps and the paste.
    #
    def _receiver_key_page(
        request: Request,
        session: AuthenticatedSession,
        receiver: str,
        transport: str,
        *,
        public_key: str = "",
        problem: str = "",
    ) -> Response:
        _token, _registry, context = certificate_page_context(config, request, session)
        return TEMPLATES.TemplateResponse(
            request,
            "certificate-receiver-key.html",
            {
                **context,
                "receiver": receiver,
                "key_steps": certificate_receivers.key_steps(receiver),
                "windows": transport in certificate_receivers.WINDOWS_TRANSPORTS,
                "public_key": public_key,
                "problem": problem,
            },
        )

    def _ssh_transport(request: Request, receiver: str) -> str | None:
        """The receiver's transport when it fetches over ssh, else None."""

        registry = registry_overview(config, request)
        rows = registry.receiver_rows if registry else ()
        return next(
            (
                row.transport
                for row in rows
                if row.identifier == receiver and row.transport != "https"
            ),
            None,
        )

    def _no_key_to_replace(request: Request, receiver: str) -> str:
        """Why there is no key to replace, naming a receiver only where the registry has it.

        The name comes in the address or a form; the page says it only as the
        registry spells it.
        """

        registry = registry_overview(config, request)
        if registry is None:
            return "The registry could not be read, so no SSH key can be looked up now."
        known = next(
            (row.identifier for row in registry.receiver_rows if row.identifier == receiver),
            None,
        )
        if known is None:
            return "That receiver is not registered, so there is no SSH key to replace."
        return f"{known} has no SSH key to replace."

    @router.get("/certificates/receivers/key", response_class=HTMLResponse)
    def certificate_receiver_key_form(request: Request) -> Response:
        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        receiver = request.query_params.get("receiver", "")
        transport = _ssh_transport(request, receiver)
        if transport is None:
            return _receivers_page(request, gate, problem=_no_key_to_replace(request, receiver))
        return _receiver_key_page(request, gate, receiver, transport)

    @router.post("/certificates/receivers/key", response_class=HTMLResponse)
    def certificate_receiver_key(
        request: Request,
        receiver: str = Form(default="", max_length=128),
        public_key: str = Form(default="", max_length=8192),
        idempotency_key: str = Form(default="", max_length=64),
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
    ) -> Response:
        """Queue a new key for an ssh receiver; its lock, directory and certificates stay."""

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
        transport = _ssh_transport(request, receiver)
        if transport is None:
            return _receivers_page(request, gate, problem=_no_key_to_replace(request, receiver))
        #
        # The helper's own shape check, here first, so a wrong paste is said
        # beside the field rather than as a failed job.
        #
        try:
            cert_receiver.parse_public_key(public_key, "The pasted text")
        except cert_receiver.ReceiverError as refused:
            return _receiver_key_page(
                request, gate, receiver, transport, public_key=public_key, problem=str(refused)
            )
        payload = {"receiver": receiver, "action": "key", "public_key": public_key}
        return _queue_receiver_job(request, gate, payload, key, form=None)

    @router.post("/certificates/receivers/remove", response_class=HTMLResponse)
    def certificate_receiver_remove(
        request: Request,
        receiver: str = Form(default="", max_length=128),
        idempotency_key: str = Form(default="", max_length=64),
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
    ) -> Response:
        """Queue one `cert_receiver` remove job for a receiver nothing publishes to."""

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
        registry = registry_overview(config, request)
        try:
            payload = certificate_receivers.removal(
                receiver, registry.receiver_rows if registry else ()
            )
        except certificate_receivers.ReceiverProblem as refused:
            return _receivers_page(request, gate, problem=str(refused))
        return _queue_receiver_job(request, gate, payload, key, form=None)

    @router.post("/certificates/delete", response_class=HTMLResponse)
    def certificate_delete_review(
        request: Request,
        certificate: Sequence[str] = Form(default=()),
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
    ) -> Response:
        """The confirmation page for a selection: nothing is queued from here.

        A POST rather than a GET with the IDs in the address, because the
        selection can be long and because the page it draws is a question
        about a change, not a view somebody should bookmark.
        """

        gate = admin_write_gate(config, request)
        if not isinstance(gate, AuthenticatedSession):
            return gate
        token = request.cookies.get(auth.SESSION_COOKIE, "")
        if not auth.csrf_token_is_valid(token, csrf_token):
            return forbidden_page(request, config)
        return _certificate_delete_page(request, gate, chosen=tuple(certificate))

    @router.post("/certificates/delete/confirm", response_class=HTMLResponse)
    def certificate_delete_confirm(
        request: Request,
        certificate: Sequence[str] = Form(default=()),
        idempotency_key: str = Form(default="", max_length=64),
        csrf_token: str = Form(default="", alias=auth.CSRF_FIELD),
    ) -> Response:
        """Queue one `cert_delete` job for what the confirmation page offered.

        The selection is evaluated again here, not trusted from the previous
        page: a draft written in between is a refusal now, and the question
        is asked again with it on the row rather than the job quietly
        carrying less than was confirmed. The helper's own refusals arrive
        on the job's rows.
        """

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

        registry = registry_views(request, config)
        listed = listed_clusters(
            request, config
        )  # before the connection: a read holds one at a time
        with request.app.state.pool.connection() as connection:
            drafts = db.live_drafts(connection, listed)
        try:
            picked = certificate_delete.selection(tuple(certificate), registry, drafts)
        except certificate_delete.SelectionProblem as refused:
            return _certificate_delete_page(
                request, gate, chosen=tuple(certificate), problem=str(refused)
            )
        if not picked.deletable:
            return _certificate_delete_page(
                request,
                gate,
                chosen=tuple(certificate),
                problem="Nothing in the selection can be deleted from here.",
            )
        if picked.refused:
            return _certificate_delete_page(
                request,
                gate,
                chosen=tuple(certificate),
                problem="Since you were asked, something changed for "
                + ", ".join(row.identifier for row in picked.refused)
                + "; nothing was queued. Read the rows and confirm again.",
            )
        payload = {"certificates": list(picked.deletable)}
        try:
            operations.prepare(
                operation="cert_delete",
                cluster=None,
                request_id=uuid4(),
                payload=payload,
                draft_references=lambda ids: certificate_delete.draft_references(drafts, ids),
            )
        except operations.BadPayload as refused:
            return _certificate_delete_page(
                request, gate, chosen=tuple(certificate), problem=str(refused)
            )

        refusal: str | None = None
        with request.app.state.pool.connection() as connection:
            try:
                job = db.queue_job(
                    connection,
                    operation="cert_delete",
                    cluster=None,
                    payload=payload,
                    idempotency_key=key,
                )
            except db.CertificateBusy as busy:
                connection.rollback()
                refusal = refusals.conflict_sentence(busy)
            else:
                db.record_audit_event(
                    connection,
                    actor=gate.username,
                    action="queue_job",
                    cluster=None,
                    request_id=job.request_id,
                    detail={
                        "operation": "cert_delete",
                        "job": job.id,
                        "certificates": list(picked.deletable),
                    },
                )
                connection.commit()
        if refusal is not None:
            return _certificate_delete_page(
                request,
                gate,
                chosen=tuple(certificate),
                problem=refusal,
            )
        return RedirectResponse("/certificates?view=registry", status_code=303)

    return router
