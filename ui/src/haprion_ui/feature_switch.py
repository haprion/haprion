"""Turning a feature on or off: the one way both paths do it (B193, B231; Fas 23).

*Settings -> Features* and `haprion-settings apply` flip a switch through
this, so the refusals are the same sentences and the side effects the same
jobs: node backups off stops every running backup schedule through the
schedule job the backup page queues and remembers them, and on starts exactly
those again; the WAF engine is refused off while an object uses it, and so is
virtual patching, whose switch also tells the manager whether to fetch the
patches (`vpatch_form`).

What a flip needs to know besides the switch row - the backup
readings, the stored objects, whether a node restore is waiting - comes from
`Readings`, so the web reads it through its own sources and the terminal from
the same tables. The writes are in the caller's transaction; the caller
commits, or rolls back on a refusal.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from haprion_ui import (
    db,
    features,
    jobs,
    metrics,
    node_restores,
    operations,
    vpatch_form,
    waf,
)
from haprion_ui.blocklist_form import FormProblem


class UnknownFeature(Exception):
    """No switch by that name."""


@dataclass(frozen=True, slots=True)
class Readings:
    backup_overview: Callable[[], Any]
    objects: Callable[[], Iterable[Any]]
    restore_waiting: Callable[[], bool]


def restore_waiting(connection: Any) -> bool:
    """Whether a node restore is running or waiting for an answer."""

    rows = [
        job
        for operation in node_restores.OPERATIONS
        for job in db.operation_jobs(connection, operation, limit=100)
    ]
    runs = node_restores.recent_runs(rows, shown=metrics.shown, now=datetime.now(UTC), writes=True)
    waiting = {
        node_restores.STAGE_LABELS[stage][0]
        for stage in ("working", "held", "fingerprint", "confirm")
    }
    return any(run.label in waiting for listed in runs.values() for run in listed)


def switch(
    connection: Any,
    *,
    name: str,
    want: bool,
    actor: str,
    via: str,
    readings: Readings,
) -> tuple[db.Job, ...] | None:
    """Flip `name` to `want`, and the jobs that queued; None when it already was.

    Refusals raise `SwitchRefused`.
    """

    current = db.feature_switches(connection).get(name)
    if name not in features.BY_NAME or current is None:
        raise UnknownFeature(name)
    if current.enabled == want:
        return None
    #
    # A WAF the interface no longer shows still filters traffic (B231).
    #
    if name == features.WAF_ENGINE and not want:
        rows = list(readings.objects())
        using = waf.objects_using(
            rows, db.live_drafts(connection, sorted({row.cluster for row in rows}))
        )
        if using:
            shown = ", ".join(using[:3]) + (f" and {len(using) - 3} more" if len(using) > 3 else "")
            raise features.SwitchRefused(
                f"The WAF engine inspects {shown}. Turn it off there first."
            )

    if name == features.VIRTUAL_PATCHING and not want:
        held = vpatch_form.users(connection)
        if held:
            raise features.SwitchRefused(vpatch_form.in_use_sentence(held))

    #
    # What is kept with the switch: node backups' own is what off stopped, and
    # on forgets it; virtual patching's is its sources, whichever way it stands.
    #
    remembered: dict[str, Any] = (
        dict(current.remembered) if name == features.VIRTUAL_PATCHING else {}
    )
    schedules: dict[str, dict[str, Any]] = {}
    if name == features.NODE_BACKUPS and not want:
        if readings.restore_waiting():
            raise features.SwitchRefused(
                "A node restore is running or waiting. Finish or discard it first."
            )
        schedules = features.schedules_to_stop(readings.backup_overview())
        remembered = {"schedules": schedules}
    elif name == features.NODE_BACKUPS:
        schedules = features.remembered_schedules(current.remembered)
    asked = [
        (cluster, {**schedule, "enabled": want}) for cluster, schedule in sorted(schedules.items())
    ]
    try:
        for cluster, payload in asked:
            operations.prepare(
                operation="backup_schedule", cluster=cluster, request_id=uuid4(), payload=payload
            )
    except operations.BadPayload as error:
        raise features.SwitchRefused(
            "A remembered backup schedule could not be written back."
        ) from error

    if not db.set_feature_switch(
        connection, name=name, enabled=want, remembered=remembered, actor=actor
    ):
        return None
    try:
        queued = [
            db.queue_job(
                connection,
                operation="backup_schedule",
                cluster=cluster,
                payload=payload,
                idempotency_key=uuid4(),
            )
            for cluster, payload in asked
        ]
    except db.ClusterBusy as error:
        #
        # Said by the rule a busy queue is said by everywhere (review 26-10-29,
        # A3); merely busy, it names the clusters, since it queued on each.
        #
        raise features.SwitchRefused(
            jobs.not_finishing(error.active, datetime.now(UTC), writes=True)
            or "A job is running on one of the clusters. Try again when it has finished."
        ) from error
    db.record_audit_event(
        connection,
        actor=actor,
        action="feature_switched",
        detail={"feature": name, "enabled": want, "schedules": sorted(schedules), "via": via},
    )
    for job in queued:
        db.record_audit_event(
            connection,
            actor=actor,
            action="queue_job",
            cluster=job.cluster,
            request_id=job.request_id,
            detail={"operation": job.operation, "job": job.id},
        )
    if name == features.VIRTUAL_PATCHING:
        try:
            queued.append(
                vpatch_form.queue_settings(
                    connection,
                    enabled=want,
                    sources=vpatch_form.sources(current),
                    actor=actor,
                    via=via,
                    key=uuid4(),
                )
            )
        except FormProblem as problem:
            raise features.SwitchRefused(str(problem)) from None
    return tuple(queued)
