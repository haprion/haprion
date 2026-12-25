"""Changing objects: saved changes, publishing, and going back to a version (B416, release 3).

An object written through the API is the page's *Save*: a saved change that
waits for the next publish, written by the web as the editor writes it (same
validation, same revision rules, same pending-changes model), answered with
the change. Publishing and going back are jobs, as the pages queue them.

* **The body is the document.** An object as the engine reads it: JSON or
  YAML, which is the same thing to the engine, whatever the `Content-Type`.
* **Nothing is lost silently.** A change somebody saved in the interface is
  not overwritten by a create; a replace is held to the revision the caller
  names in `If-Match`, and to the draft nobody has finished (the editor's own
  rule: finish or discard it there). A removal is held to the same two, and to
  a change somebody else saved unless `If-Match` names its revision.
* **The switches are the page's.** *Advanced config* and *WAF engine* off:
  a document may not change the object's advanced text or start the engine on
  it, as the page's form and dialog do not offer either (review 26-11-01, a-P3-3).
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from haprion import digits, dnsdist_config, proxy_model, resolve_socket, rule_order
from haprion.proxy_model import ModelError
from haprion.version_history import comment_problem
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    ValidationError,
    model_serializer,
)

from haprion_ui import db, features, history, waf
from haprion_ui import editor as editor_module
from haprion_ui.api import contract, writing
from haprion_ui.api.answers import Refusal, answer
from haprion_ui.api.caller import Caller, in_scope, needs
from haprion_ui.editor_flow import (
    EditorState,
    editor_state,
    own_listener_servers,
    save_object_change,
    save_removal,
    shadowed_rules,
    state_reading,
    unresolved_servers,
)
from haprion_ui.pending import pending_package, publish_payload, regenerate_payload
from haprion_ui.preview import Preview
from haprion_ui.reading import (
    HISTORY_SOURCE,
    OBJECTS_SOURCE,
    STATUS_SOURCE,
    listed_clusters,
    read_source,
)
from haprion_ui.saved_work import ObjectWork, earlier_document, settled_work

router = APIRouter(tags=["changes"])

#
# What the engine reads of one object; a body longer than that is no object.
#
MAX_DOCUMENT = proxy_model.MAX_MODEL_BYTES

NOT_FOUND = Refusal(404, "not_found", "No such cluster or object.")

#
# What a version says when the caller gives no comment: the comment is the
# version's, and the page will not publish without one.
#
DEFAULT_COMMENT = "Published through the API."
DEFAULT_REGENERATE_COMMENT = "Regenerated with the installed version."


def _without_default(schema: dict[str, Any]) -> None:
    """A field that is left out, never sent as its default."""

    schema.pop("default", None)


class PublishBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    comment: str = Field(default="", max_length=4096)
    #
    # *Publish & deploy*, as the Proxies page's button queues it; false is the
    # Versions page's *Publish*, which leaves the deploy to a later call.
    #
    deploy: bool = Field(default=True, strict=True)
    #
    # Publish the generated layer made again with the installed product, and
    # nothing saved (the *Publish & deploy* of the regenerated page, 0.99.11).
    #
    regenerate: bool = Field(default=False, strict=True)
    #
    # Only if what is saved is still what `change_list` answered with this
    # value (B635): a publish takes everybody's changes, and neither `If-Match`
    # on an object nor the key says which ones the caller saw.
    #
    # Empty where none was sent, and never sent empty or as null: `change_list`
    # answers null where nothing is saved, and a caller that hands that on
    # would publish whatever somebody saved in between.
    #
    package: str = Field(
        default="",
        pattern=r"^[0-9a-f]{64}$",
        json_schema_extra=_without_default,
    )

    @model_serializer(mode="wrap")
    def _as_sent(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        """Without `package` where none was sent.

        The key is held to this (`writing.request_digest`), and a call made
        before the field existed is repeated after an upgrade as it was.
        """

        fields: dict[str, Any] = handler(self)
        if not self.package:
            del fields["package"]
        return fields


class RevertBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: int = Field(ge=1, strict=True)


def _json[T: BaseModel](body: bytes, model: type[T], *, empty_ok: bool = False) -> T:
    """A JSON body as `model`, whatever the `Content-Type` (curl's `-d` sends a form's).

    Which field, never the value, as the API's own handler says it.
    """

    if empty_ok and not body.strip():
        return model()
    try:
        return model.model_validate_json(body)
    except ValidationError as refused:
        fields = sorted(
            {".".join(str(part) for part in error["loc"]) or "body" for error in refused.errors()}
        )
        raise _bad(f"Not valid: {', '.join(fields)}.") from None


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat()


def _writes_on(request: Request) -> None:
    if not request.app.state.config.management_writes:
        raise writing.WRITES_OFF


async def document_body(
    request: Request,
    caller: Caller = Depends(needs("write")),  # noqa: B008
) -> bytes:
    """The request's body, read up to what an object may be, once the token is judged.

    The caller is a dependency of this one so that no route can read a body
    for a call without a valid token: that call is a `401`, not a `413`
    (review 26-11-01, b-P3-8).
    """

    del caller
    received = bytearray()
    async for chunk in request.stream():
        received += chunk
        if len(received) > MAX_DOCUMENT:
            raise Refusal(
                413,
                "too_large",
                f"An object is at most {MAX_DOCUMENT // 1024} KiB.",
            )
    return bytes(received)


def _once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """An object of the document, refused with a key twice as the engine refuses one in YAML."""

    held: dict[str, Any] = {}
    for key, value in pairs:
        if key in held:
            raise Refusal(400, "bad_input", f"The document has the key {key[:64]!r} twice.")
        held[key] = value
    return held


def document_text(body: bytes) -> str:
    """The body as the YAML text the engine reads; JSON is written out as YAML first.

    A body that is not JSON is left as it came, and the engine says what is
    wrong with it: flow-style YAML begins with a brace too.
    """

    try:
        text = body.decode("utf-8")
    except UnicodeError:
        raise Refusal(400, "bad_input", "The document is not UTF-8 text.") from None
    if text.lstrip().startswith("{"):
        try:
            loaded = json.loads(text, object_pairs_hook=_once)
        except ValueError:
            return text
        if isinstance(loaded, dict):
            return proxy_model.dump_document(loaded)
    return text


def _bad(message: str) -> Refusal:
    return Refusal(400, "bad_input", message)


def _usable_name(name: object) -> str:
    if not isinstance(name, str) or not proxy_model.NAME.fullmatch(name):
        said = (
            f"{name} is not a usable proxy name - {proxy_model.name_refusal(name)}; "
            if (isinstance(name, str))
            else "The document needs a name; "
        )
        raise _bad(f"{said}use {proxy_model.NAME_RULE}.")
    return name


def _protocol_of(text: str, name: str) -> str | None:
    try:
        data = proxy_model.read_document(name, text.encode())
    except ModelError:
        return None
    listen = data.get("listen")
    protocol = listen.get("protocol") if isinstance(listen, dict) else None
    return protocol if isinstance(protocol, str) else None


def _read(name: str, text: str | None) -> dict[str, Any]:
    if text is None:
        return {}
    try:
        return proxy_model.read_document(name, text.encode())
    except ModelError:
        return {}


def held_to_switches(
    request: Request,
    cluster: str,
    name: str,
    document: str,
    saved: str | None,
    stored: str | None,
) -> None:
    """A document the switches would not have the page write is a `400`, as it is on the page.

    The page offers neither the advanced text nor the WAF engine while its
    switch is off: what the object already has stays, and cannot be changed or
    started. The object as it stands is the saved change, else the published
    one; both are None for a new object, and either one inspecting means the
    object is not starting the engine.
    """

    base = saved if saved is not None else stored

    with request.app.state.pool.connection() as connection:
        features.read_in(db.feature_switches(connection))
    if not features.is_on(features.ADVANCED_CONFIG) and _read(name, document).get(
        "advanced"
    ) != _read(name, base).get("advanced"):
        raise _bad(
            "Advanced config is switched off on this installation, so an object's advanced "
            "config cannot be changed."
        )
    config = request.app.state.config
    refusal = waf.start_refusal(
        name,
        document,
        (saved, stored),
        waf.offered(
            cluster,
            read_source(request, config, OBJECTS_SOURCE)[1],
            read_source(request, config, STATUS_SOURCE)[1],
            engine_on=features.is_on(features.WAF_ENGINE),
            patching_on=features.is_on(features.VIRTUAL_PATCHING),
        ),
    )
    if refusal:
        raise _bad(refusal)


def checked_document(
    state: EditorState, name: str, text: str, work: ObjectWork | None = None
) -> tuple[str, Preview]:
    """The document as the editor would store it, and what the editor's check says of it.

    A document the engine cannot read as an object is refused, as the editor
    refuses to save it. One that does not fit the cluster is saved all the
    same, as a draft is, and the answer says why it does not fit. What the object
    already had is read under the name it had where its saved work renames it,
    as the editor reads it (B606).
    """

    before, before_name = earlier_document(state.stored, work, name)

    try:
        document = dnsdist_config.with_addresses(name, text, resolve_socket.lookup)
    except ModelError:
        # Not an object at all; the check says why.
        document = text
    except ValueError as refused:
        raise _bad(str(refused)) from None
    preview = editor_module.check_document(
        name,
        document,
        state.choices,
        stored=before,
        stored_name=before_name,
    )
    if preview.about_the_object:
        raise _bad(preview.problem or "The document is not an object.")
    return document, preview


def _check(state: EditorState, preview: Preview, name: str) -> dict[str, Any]:
    """What the answer says of how the object fits its cluster, and what is wrong with its servers."""

    warnings = []
    if _protocol_of(preview.document, name) != "dns":
        warnings = [
            *unresolved_servers(name, preview.document),
            *own_listener_servers(state.choices, name, preview.document),
            *(
                rule_order.sentence(*pair)
                for pair in shadowed_rules(name, preview.document).items()
            ),
        ]
    return {
        # None where the cluster is not described well enough to judge by.
        "fits": True if preview.beside_others else (False if preview.problem else None),
        "problem": preview.problem,
        # What could not be checked, and why; fits is then null.
        "unchecked": preview.unchecked or None,
        "warnings": warnings,
    }


def _saved(
    saved: db.ProxyDraft | None, name: str, *, changed: bool, removal: bool, check: Any
) -> dict[str, Any]:
    return {
        "object": name,
        "stage": "saved",
        "removal": removal,
        "changed": changed,
        "revision": saved.revision if saved is not None else None,
        "updated_by": saved.updated_by if saved is not None else None,
        "updated_at": _iso(saved.updated_at) if saved is not None else None,
        "check": check,
    }


def _state(request: Request, cluster: str) -> EditorState:
    try:
        state = editor_state(request, request.app.state.config, cluster)
    except HTTPException:
        # A cluster that is not listed, as every route says it.
        raise NOT_FOUND from None
    if state.commit is None:
        raise Refusal(
            409,
            "conflict",
            "The stored proxies have not been read yet, so there is no base to change them against.",
        )
    return state


def _written(
    request: Request,
    caller: Caller,
    cluster: str,
    name: str,
    *,
    state: EditorState,
    work: ObjectWork,
    save: Any,
    detail: dict[str, Any],
    action: str = "save_change",
) -> db.ProxyDraft:
    """Write one saved change and its audit row in one transaction; a lost race is a `409`."""

    with request.app.state.pool.connection() as connection:
        writing.still_valid(connection, request, caller)
        try:
            saved: db.ProxyDraft = save(connection)
        except db.DraftConflict as conflict:
            connection.rollback()
            raise Refusal(409, "conflict", f"{conflict}.") from None
        db.record_audit_event(
            connection,
            actor=caller.actor,
            action=action,
            cluster=cluster,
            request_id=uuid4(),
            detail={"object": name, "revision": saved.revision, "via": "api", **detail},
        )
        connection.commit()
    return saved


@router.post(
    "/clusters/{cluster}/objects",
    name="object_create",
    status_code=201,
    responses=contract.responses("object_create", status=201),
    openapi_extra=contract.request(body=contract.OBJECT),
)
def object_create(
    request: Request,
    cluster: str,
    caller: Caller = Depends(needs("write")),  # noqa: B008
    body: bytes = Depends(document_body),
) -> JSONResponse:
    """Save a new object from its document, for the next publish."""

    in_scope(caller, cluster)
    _writes_on(request)
    text = document_text(body)
    try:
        data = proxy_model.read_document("object", text.encode())
    except ModelError as refused:
        raise _bad(str(refused)) from None
    name = _usable_name(data.get("name"))
    in_scope(caller, cluster, name)
    state = _state(request, cluster)
    #
    # A name taken is the answer before what is wrong with the document: it is not
    # a document the object could be created from, however it reads.
    #
    if any(view.name == name for view in state.stored):
        raise Refusal(409, "conflict", "A proxy of that name already exists in this cluster.")
    #
    # Read before the check, as every path that saves reads what the object already
    # had: a retry of a creation whose saved change carries an exception is not new.
    #
    with request.app.state.pool.connection() as connection:
        work = settled_work(connection, cluster, name, state_reading(state))
    document, preview = checked_document(state, name, text, work)
    saved_here = work.saved
    #
    # The same document again is a retry whose answer was lost: nothing more to save,
    # and nothing for the switches to judge - it writes nothing. Any other document
    # under a name with work is a conflict, before the switches are asked about it.
    #
    if (
        work.draft is None
        and saved_here is not None
        and not saved_here.deleted
        and editor_module.unchanged(document, saved_here.yaml)
    ):
        response = answer(
            request,
            _saved(
                saved_here,
                name,
                changed=False,
                removal=False,
                check=_check(state, preview, name),
            ),
            cluster=cluster,
            status=201,
        )
        response.headers["Location"] = f"/api/v1/clusters/{cluster}/objects/{name}"
        return response
    if work.top is not None:
        raise Refusal(
            409,
            "conflict",
            f"{name} already has a draft or saved changes in this cluster; replace it instead.",
        )
    held_to_switches(request, cluster, name, document, None, None)
    saved = _written(
        request,
        caller,
        cluster,
        name,
        state=state,
        work=work,
        save=lambda connection: save_object_change(
            connection,
            state,
            cluster=cluster,
            object_id=name,
            document=document,
            updated_by=caller.stored_actor,
            saved_revision=None,
            draft_revision=None,
        ),
        detail={"stage": "saved"},
    )
    response = answer(
        request,
        _saved(saved, name, changed=True, removal=False, check=_check(state, preview, name)),
        cluster=cluster,
        status=201,
    )
    response.headers["Location"] = f"/api/v1/clusters/{cluster}/objects/{name}"
    return response


def _revision(request: Request) -> int | None:
    """The revision named in `If-Match` (quoted or not), or None without the header.

    0 says "nothing is saved yet": a revision starts at 1.
    """

    value = request.headers.get("If-Match", "").strip().removeprefix("W/").strip('"')
    if not request.headers.get("If-Match"):
        return None
    if not digits.is_digits(value):
        raise _bad(
            "If-Match holds the revision of the saved change, a whole number; 0 means nothing is saved."
        )
    return int(value)


def _not_at(name: str, held: int | None, saved: db.ProxyDraft | None) -> bool:
    """Whether `If-Match` names another revision than the saved change's (0 where none is saved)."""

    return held is not None and held != (saved.revision if saved is not None else 0)


@router.put(
    "/clusters/{cluster}/objects/{name}",
    name="object_replace",
    responses=contract.responses("object_replace"),
    openapi_extra=contract.request(body=contract.OBJECT, revision=True),
)
def object_replace(
    request: Request,
    cluster: str,
    name: str,
    caller: Caller = Depends(needs("write")),  # noqa: B008
    body: bytes = Depends(document_body),
) -> JSONResponse:
    """Replace an object's saved change, or save one over the object as published."""

    in_scope(caller, cluster, name)
    _writes_on(request)
    held = _revision(request)
    text = document_text(body)
    state = _state(request, cluster)
    stored = next((view for view in state.stored if view.name == name), None)
    with request.app.state.pool.connection() as connection:
        work = settled_work(connection, cluster, name, state_reading(state))
    if stored is None and work.saved is None:
        raise NOT_FOUND
    document, preview = checked_document(state, name, text, work)
    saved = work.saved
    held_to_switches(
        request,
        cluster,
        name,
        document,
        saved.yaml if saved is not None and not saved.deleted else None,
        stored.document if stored else None,
    )
    check = _check(state, preview, name)
    if work.draft is not None:
        raise Refusal(
            409,
            "conflict",
            f"{name} has a draft. Save or discard it in the editor first.",
        )
    if _not_at(name, held, saved):
        raise Refusal(
            409,
            "conflict",
            f"The saved changes to {name} are not at revision {held}; read them again.",
        )
    # Saying what is already there is nothing to save: a retry, or a pipeline run twice.
    if (
        saved is None and stored is not None and editor_module.unchanged(document, stored.document)
    ) or (
        saved is not None and not saved.deleted and editor_module.unchanged(document, saved.yaml)
    ):
        return answer(
            request,
            _saved(saved, name, changed=False, removal=False, check=check),
            cluster=cluster,
        )
    revision = saved.revision if saved is not None else None
    replaces = saved.replaces if saved is not None else None
    written = _written(
        request,
        caller,
        cluster,
        name,
        state=state,
        work=work,
        save=lambda connection: save_object_change(
            connection,
            state,
            cluster=cluster,
            object_id=name,
            document=document,
            updated_by=caller.stored_actor,
            replaces=replaces,
            saved_revision=revision,
            draft_revision=None,
        ),
        detail={"stage": "saved"},
    )
    return answer(
        request,
        _saved(written, name, changed=True, removal=False, check=check),
        cluster=cluster,
    )


@router.delete(
    "/clusters/{cluster}/objects/{name}",
    name="object_remove",
    responses=contract.responses("object_remove"),
    openapi_extra=contract.request(revision=True),
)
def object_remove(
    request: Request,
    cluster: str,
    name: str,
    caller: Caller = Depends(needs("write")),  # noqa: B008
) -> JSONResponse:
    """Save the removal of a published object, for the next publish.

    Held to what a replace is held to: a draft somebody is editing is not
    taken away, and neither is a change somebody else saved unless `If-Match`
    names its revision (review 26-11-01, a-P2-3).
    """

    in_scope(caller, cluster, name)
    _writes_on(request)
    held = _revision(request)
    state = _state(request, cluster)
    stored = next((view for view in state.stored if view.name == name), None)
    if stored is None:
        raise NOT_FOUND
    with request.app.state.pool.connection() as connection:
        work = settled_work(connection, cluster, name, state_reading(state))
    if work.draft is not None:
        raise Refusal(
            409,
            "conflict",
            f"{name} has a draft. Save or discard it in the editor first.",
        )
    if _not_at(name, held, work.saved):
        raise Refusal(
            409,
            "conflict",
            f"The saved changes to {name} are not at revision {held}; read them again.",
        )
    if work.saved is not None and held is None and work.saved.updated_by != caller.stored_actor:
        raise Refusal(
            409,
            "conflict",
            f"{name} has changes saved by {work.saved.updated_by}. Name their revision "
            f"({work.saved.revision}) in If-Match to remove it all the same.",
        )
    saved = _written(
        request,
        caller,
        cluster,
        name,
        state=state,
        work=work,
        save=lambda connection: save_removal(
            connection,
            state,
            stored,
            cluster=cluster,
            existing=work,
            updated_by=caller.stored_actor,
        ),
        detail={"removed": True},
    )
    return answer(
        request,
        _saved(saved, name, changed=True, removal=True, check=None),
        cluster=cluster,
    )


@router.get(
    "/clusters/{cluster}/changes",
    name="change_list",
    responses=contract.responses("change_list"),
)
def change_list(
    request: Request,
    cluster: str,
    caller: Caller = Depends(needs("read")),  # noqa: B008
) -> JSONResponse:
    """What is saved for the next publish, as *Pending changes* on Versions lists it (B635).

    `package` names exactly this list. A script that finds in it the changes it
    expects, and no others, sends the value with its publish.
    """

    in_scope(caller, cluster)
    config = request.app.state.config
    if cluster not in listed_clusters(request, config):
        raise NOT_FOUND
    package = pending_package(request, config, cluster)
    return answer(
        request,
        {
            "package": package.identity if package.rows else None,
            "version": package.head,
            "problem": package.problem or None if package.rows else None,
            "changes": [
                {
                    "kind": row.kind,
                    "object": row.name if row.kind == "object" else None,
                    "change": row.change,
                    "replaces": row.replaces,
                    "revision": row.revision,
                    "updated_by": row.updated_by,
                    "updated_at": _iso(row.updated_at),
                }
                for row in package.rows
            ],
        },
        cluster=cluster,
    )


@router.post(
    "/clusters/{cluster}/publish",
    name="cluster_publish",
    status_code=202,
    responses=contract.responses("cluster_publish", status=202),
    openapi_extra=contract.request(
        key=True, body=contract.of_model(PublishBody), body_required=False
    ),
)
def cluster_publish(
    request: Request,
    cluster: str,
    caller: Caller = Depends(needs("write")),  # noqa: B008
    body: bytes = Depends(document_body),
) -> JSONResponse:
    """Publish everything saved for the cluster as one version (Publish & deploy)."""

    in_scope(caller, cluster)
    _writes_on(request)
    writing.idempotency_key(request)
    asked = _json(body, PublishBody, empty_ok=True)
    if (again := writing.replayed(request, caller, asked)) is not None:
        return again
    config = request.app.state.config
    if cluster not in listed_clusters(request, config):
        raise NOT_FOUND
    comment = asked.comment.strip() or (
        DEFAULT_REGENERATE_COMMENT if asked.regenerate else DEFAULT_COMMENT
    )
    problem = comment_problem(comment)
    if problem:
        raise _bad(f"The comment {problem}.")
    if asked.regenerate and asked.package:
        raise _bad("package names saved changes, and regenerate publishes none.")
    if asked.regenerate:
        #
        # Not over saved changes, as the page refuses it (26-11-01): they would
        # be left "Saved against an older version" and have to be saved again.
        #
        if pending_package(request, config, cluster).rows:
            raise Refusal(
                409,
                "conflict",
                "Changes are saved for this cluster. Publishing them also makes the "
                "configuration again with the installed version.",
            )
        #
        # Not the saved package: the published version's layer, made again. The
        # head it is made on is the one this reading holds, which the helper
        # fences on.
        #
        clusters, history_rows = read_source(request, config, HISTORY_SOURCE)
        overview = history.build_history_overview(
            clusters, history_rows, stale_after=config.poller.stale_after
        )
        view = next((view for view in overview.clusters if view.cluster == cluster), None)
        if view is None or not view.head_commit:
            raise Refusal(409, "conflict", "The cluster's newest version is not known yet.")
        return writing.queue(
            request,
            caller,
            operation="changes_publish",
            cluster=cluster,
            payload=regenerate_payload(
                expected_head=view.head_commit,
                comment=comment,
                requested_by=caller.stored_actor,
                deploy=asked.deploy,
            ),
            detail={"regenerate": True},
            body=asked,
        )
    package = pending_package(request, config, cluster)
    if package.problem:
        raise Refusal(409, "conflict", package.problem)
    if not package.rows:
        raise Refusal(409, "nothing_to_publish", "Nothing is saved to publish.")
    #
    # Held against the package that is queued below, not a second reading of it.
    #
    if asked.package and asked.package != package.identity:
        raise Refusal(
            409,
            "conflict",
            "The saved changes are not the ones package names. Read them again before publishing.",
        )
    return writing.queue(
        request,
        caller,
        operation="changes_publish",
        cluster=cluster,
        payload=publish_payload(
            package, comment=comment, requested_by=caller.stored_actor, deploy=asked.deploy
        ),
        detail={"changes": [row.name for row in package.rows]},
        body=asked,
    )


@router.post(
    "/clusters/{cluster}/revert",
    name="cluster_revert",
    status_code=202,
    responses=contract.responses("cluster_revert", status=202),
    openapi_extra=contract.request(key=True, body=contract.of_model(RevertBody)),
)
def cluster_revert(
    request: Request,
    cluster: str,
    body: bytes = Depends(document_body),
    caller: Caller = Depends(needs("write")),  # noqa: B008
) -> JSONResponse:
    """Publish an earlier version again (the Versions page's *Publish this version*)."""

    in_scope(caller, cluster)
    _writes_on(request)
    writing.idempotency_key(request)
    asked = _json(body, RevertBody)
    if (again := writing.replayed(request, caller, asked)) is not None:
        return again
    config = request.app.state.config
    clusters, history_rows = read_source(request, config, HISTORY_SOURCE)
    if cluster not in clusters:
        raise NOT_FOUND
    overview = history.build_history_overview(
        clusters, history_rows, stale_after=config.poller.stale_after
    )
    view = next((view for view in overview.clusters if view.cluster == cluster), None)
    version = next(
        (version for version in view.versions if version.number == asked.version)
        if view is not None
        else iter(()),
        None,
    )
    if view is None or version is None:
        raise Refusal(404, "not_found", "No such version of this cluster.")
    if version.published:
        raise Refusal(409, "conflict", f"Version {version.number} is the one published.")
    return writing.queue(
        request,
        caller,
        operation="revert",
        cluster=cluster,
        payload=history.revert_payload(
            version=version.number,
            expected_commit=version.expected_commit,
            requested_by=caller.stored_actor,
            expected_head=view.head_commit,
        ),
        detail={"version": version.number},
        body=asked,
    )
