"""One change to a stored object, saved as finished work for the next publish (B257).

Made outside the editor: a WAF exception from a finding (B234), and a
blocklist added under *Denied* (B496, 13). Made on the object's saved change,
or on the stored object when it has none, and never on a draft somebody has
not finished - an object with one is said and left as it is. The change is
held to the model before it is kept, and the cluster's other saved changes
are held while it is written, as the editor's own save does.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

from fastapi import Request
from haprion import crs, waf_scope
from haprion.proxy_model import ModelError, load_written

from haprion_ui import db
from haprion_ui import editor as editor_module
from haprion_ui.db import AuthenticatedSession
from haprion_ui.editor_flow import EditorState, carried_base, hold_cluster_changes, state_reading
from haprion_ui.saved_work import earlier_document, settled_work


@dataclass(frozen=True)
class Applied:
    """What `apply` did: the problem that stopped it, and whether it saved anything."""

    problem: str | None
    changed: bool


def save(
    request: Request,
    session: AuthenticatedSession,
    state: EditorState,
    *,
    name: str,
    change: Callable[[str], str],
    detail: dict[str, Any],
    restore_published: bool = False,
) -> str | None:
    """Apply one change to the object's saved change or stored document; the problem, or None."""

    return apply(
        request,
        session,
        state,
        name=name,
        change=change,
        detail=detail,
        restore_published=restore_published,
    ).problem


def apply(
    request: Request,
    session: AuthenticatedSession,
    state: EditorState,
    *,
    name: str,
    change: Callable[[str], str],
    detail: dict[str, Any],
    restore_published: bool = False,
) -> Applied:
    """`save`, and whether it changed anything: a change the object already has saves nothing."""

    cluster = state.cluster
    stored = next((view for view in state.stored if view.name == name), None)
    with request.app.state.pool.connection() as connection:
        work = settled_work(connection, cluster, name, state_reading(state))
    if work.draft is not None:
        return Applied(f"{name} has a draft. Save or discard it in the editor first.", False)
    draft = work.saved
    if draft is not None and draft.deleted:
        return Applied(f"The saved changes remove {name}.", False)
    base = draft.yaml if draft is not None else (stored.document if stored is not None else "")
    if not base or state.commit is None:
        return Applied("The stored proxies have not been read yet.", False)
    try:
        document = change(base)
        restored = (
            restore_published
            and stored is not None
            and draft is not None
            and draft.replaces is None
            and editor_module.unchanged(document, stored.document)
        )
        if not restored:
            load_written(name, document.encode())
    except (ValueError, ModelError) as exc:
        return Applied(str(exc), False)
    #
    # A new exception on a part of the request its rule does not read lets
    # nothing through (B605): refused here as the editor and `haprion-objects
    # apply` refuse it. What the object already has is read as before.
    #
    before, before_name = earlier_document(state.stored, work, name)
    reads = crs.installed_reads()
    refused = waf_scope.unread_new_in(name, document, before, reads, before_name=before_name)
    if restore_published and stored is not None:
        # Undo can restore an unread exception that was already published.
        new = waf_scope.unread_new_in(
            name, document, stored.document, reads, before_name=stored.name
        )
        refused = [sentence for sentence in refused if sentence in new]
    if refused:
        return Applied(waf_scope.said_together(refused), False)
    if editor_module.unchanged(document, base):
        return Applied(None, False)
    with request.app.state.pool.connection() as connection:
        try:
            hold_cluster_changes(
                connection,
                state,
                cluster=cluster,
                key=name,
                target=name,
                replaces=draft.replaces if draft is not None else None,
            )
            if restored and draft is not None:
                # The last removal was undone, so there is no saved change left.
                db.discard_draft(
                    connection,
                    cluster=cluster,
                    object_id=name,
                    expected_revision=draft.revision,
                    stage=db.SAVED,
                )
                revision = draft.revision
            else:
                saved = db.save_change(
                    connection,
                    cluster=cluster,
                    object_id=name,
                    yaml=document,
                    base_version=state.base_version,
                    base_hash=state.commit,
                    updated_by=session.username,
                    base_document=carried_base(state, name, draft),
                    replaces=draft.replaces if draft is not None else None,
                    saved_revision=draft.revision if draft is not None else None,
                    draft_revision=None,
                )
                revision = saved.revision
        except db.DraftConflict as conflict:
            connection.rollback()
            return Applied(f"{conflict}. Reload the page and try again.", False)
        db.record_audit_event(
            connection,
            actor=session.username,
            action="discard_draft" if restored else "save_change",
            cluster=cluster,
            request_id=uuid4(),
            detail={"object": name, "revision": revision, **detail},
        )
        connection.commit()
    return Applied(None, True)
