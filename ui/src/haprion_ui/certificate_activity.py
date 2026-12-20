"""What the queue is doing to a certificate, for the State column.

A deletion is a job, and until 2026-09-15 the page after confirming one was
the jobs page: the listing had no way to say "being deleted" about a row
that the registry still held. Now it does. The newest `cert_delete` job that
names a certificate decides what its State cell says while the row is still
listed: the job is running, it is done and the poller has not yet re-read
the registry, or it ended badly and the row is still here for a reason the
cell can give.

A request is a job too, and the same day the page after asking for one was
also the jobs page - "jobs is where you look when something failed or takes
long", not where a person expects to land after pressing a button. So a
`cert_issue` or `cert_scep` in flight is a row here before the registry has
one: the name typed, the targets chosen, and "Requesting" where the state
goes; when it fails, the CA's own words in the same cell for an hour.

Read from the same recent jobs the dashboard reads; nothing is queried for
this. The listing itself is a cached reading, so a certificate the helper
removed stays in the table until the next poll - which is why "Deleted" is
a state here at all, and why the page refreshes itself while any of these
states is in effect.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any

from haprion.cert_issue import IssueError, parse_names

from haprion_ui import jobs as queue
from haprion_ui.certificate_form import form_from_payload
from haprion_ui.db import Job
from haprion_ui.diagnostics import redact

#
# How long a finished deletion's verdict stays in the cell. A failure from
# last week is history, and the jobs page keeps it; the State column is for
# what the operator just did.
#
VERDICT_LIFETIME = timedelta(hours=1)


@dataclass(frozen=True, slots=True)
class Placeholder:
    """A row for a certificate the registry does not list yet.

    Drawn from the request's own payload, because that is all there is: the
    listing is a cached reading and the material does not exist until the
    CA answers.
    """

    source_label: str
    lifecycle: str
    wildcard: bool
    sans: tuple[str, ...]
    clusters: tuple[str, ...]
    receivers: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class DeletionState:
    label: str
    detail: str
    tone: str
    #
    # Whether the page should refresh itself: the state is going to change
    # without anybody pressing anything.
    #
    active: bool
    #
    # What to draw when no registry row carries this identifier. A request
    # that has not been answered has no row of its own; a deletion always
    # had one.
    #
    placeholder: Placeholder | None = None
    #
    # True for a state that only fills a gap: once the registry lists the
    # certificate, the row's own reading is the truth and this overlay is
    # not drawn over it. A finished request is one; a running one is not,
    # since a re-request of an existing name is the row being replaced.
    #
    placeholder_only: bool = False
    #
    # A successful target change stays visible only until the cached registry
    # shows the same answer. These fields let the view recognise that moment;
    # failures and work still in flight leave them empty.
    #
    target_action: str | None = None
    target_names: tuple[str, ...] = ()
    #
    # A new certificate's request that failed or was refused: the job whose
    # payload *Request again…* fills the form back in from (26-11-15). None
    # for a renewal, an outcome nobody knows and everything still running.
    #
    retry: int | None = None
    failed_job: int | None = None


#
# What the State cell says of a job that does not finish by itself, in the
# words the restore run's page uses (review 26-10-29).
#
NOT_FINISHING = {
    "warning": "Held until an admin answers on Events → Jobs",
    "critical": "No worker holds this job; see Events → Jobs",
}


def _in_flight(
    job: Job,
    now: datetime,
    label: str,
    detail: str,
    placeholder: Placeholder | None = None,
    *,
    writes: bool,
) -> DeletionState:
    """A pending or running job's overlay, by the rule every busy badge follows.

    Each overlay said its verb with a spinner and kept the page refreshing
    for a job held after a restart or one no worker holds, which ends only
    when an admin answers it (review 26-10-29). Those say *Held* or *No
    worker* in their tone, and the page waits for nothing.
    """

    state = queue.busy_with(job, now, writes=writes)
    if state.working:
        return DeletionState(label, detail, "info", True, placeholder)
    return DeletionState(state.label, NOT_FINISHING[state.tone], state.tone, False, placeholder)


def deletion_states(
    jobs: Iterable[Job], *, writes: bool, now: datetime | None = None
) -> dict[str, DeletionState]:
    """Per certificate, what its newest `cert_delete` job says, if it says anything."""

    moment = now or datetime.now(UTC)
    states: dict[str, DeletionState] = {}
    #
    # Newest first, and the newest finished job about a certificate is its
    # last word even when it has nothing to draw: a Publish to… that went
    # through must end an older failure's hour, not leave it standing.
    #
    settled: set[str] = set()

    def consider(identifier: str, state: DeletionState | None) -> None:
        if identifier in states or identifier in settled:
            return
        if state is not None:
            states[identifier] = state
        elif job.state not in {"pending", "running"}:
            settled.add(identifier)

    for job in jobs:
        if job.operation == "cert_scep":
            identifier = job.payload.get("id")
            if isinstance(identifier, str):
                consider(identifier, _enrollment_state_of(job, moment, writes=writes))
            continue
        if job.operation == "cert_import":
            identifier = job.payload.get("id")
            if isinstance(identifier, str):
                consider(identifier, _import_state_of(job, moment, writes=writes))
            continue
        if job.operation == "cert_request":
            identifier = job.payload.get("id")
            if isinstance(identifier, str):
                consider(identifier, _request_state_of(job, moment, writes=writes))
            continue
        if job.operation == "cert_issue":
            requested = _issue_placeholder(job.payload)
            if requested is not None:
                if job.payload.get("renew") is True:
                    consider(requested[0], _renewal_state_of(job, moment, writes=writes))
                else:
                    consider(
                        requested[0], _issue_state_of(job, moment, requested[1], writes=writes)
                    )
            continue
        if job.operation == "cert_target":
            named = job.payload.get("certificates")
            for identifier in named if isinstance(named, list) else []:
                if isinstance(identifier, str):
                    consider(identifier, _target_state_of(job, identifier, moment, writes=writes))
            continue
        if job.operation == "cert_publish":
            named = job.payload.get("certificates")
            for identifier in named if isinstance(named, list) else []:
                if isinstance(identifier, str):
                    consider(identifier, _publish_state_of(job, identifier, moment, writes=writes))
            continue
        if job.operation == "bmc_install":
            #
            # On the row of the certificate the BMC carries (B538); a job
            # queued before B538 named the certificate as its `id`.
            #
            identifier = job.payload.get("certificate", job.payload.get("id"))
            if isinstance(identifier, str):
                consider(identifier, _bmc_install_state_of(job, moment, writes=writes))
            continue
        if job.operation != "cert_delete":
            continue
        named = job.payload.get("certificates")
        if not isinstance(named, list):
            continue
        for identifier in named:
            if isinstance(identifier, str):
                consider(identifier, _state_of(job, identifier, moment, writes=writes))
    return states


def _enrollment_state_of(job: Job, now: datetime, *, writes: bool) -> DeletionState | None:
    """An NDES enrollment in flight or just failed; the listing says the rest.

    A pending request and an issued certificate are both facts the listing
    helper reads from the manager itself (`request_state`, the material), so
    only the running job and a fresh failure are overlays here - drawn on a
    placeholder row until the pending request is listed.
    """

    if job.payload.get("action") == "abandon":
        return _abandon_state_of(job, now, writes=writes)
    placeholder = _scep_placeholder(job.payload)
    if job.state in {"pending", "running"}:
        return _in_flight(
            job,
            now,
            "Enrolling",
            "The CA is being asked for the certificate",
            placeholder,
            writes=writes,
        )
    if job.finished_at is not None and now - job.finished_at > VERDICT_LIFETIME:
        return None
    if job.state == "partial":
        #
        # The request waits for the CA's approval: the listing helper reads
        # that from the manager, and the job has nothing to add.
        #
        return None
    if job.state == "done":
        #
        # As a finished ACME request does: the gap until the poller reads the
        # material, which a reading taken mid-job showed as "Unreadable" in
        # red for a few seconds (prod 26-10-28, F32).
        #
        return DeletionState(
            "Enrolled",
            "Enrolled; the listing reads it at the next poll",
            "info",
            True,
            placeholder,
            placeholder_only=True,
        )
    return _retryable(job, _verdict(job, "Enrollment", "The enrollment job failed", placeholder))


def _abandon_state_of(job: Job, now: datetime, *, writes: bool) -> DeletionState | None:
    """A request being given up, or just given up: until the listing reads it gone (B388)."""

    if job.state in {"pending", "running"}:
        return _in_flight(job, now, "Abandoning", "The request is being given up", writes=writes)
    if job.finished_at is not None and now - job.finished_at > VERDICT_LIFETIME:
        return None
    if job.state == "done":
        if job.finished_at is not None and now - job.finished_at > FOLLOW_UP:
            return None
        return DeletionState(
            "Abandoned", "Given up; the listing reads it at the next poll", "info", True
        )
    return _verdict(job, "Abandon", "The abandon job failed")


def _import_state_of(job: Job, now: datetime, *, writes: bool) -> DeletionState | None:
    """An uploaded file being imported, just imported, or just refused (B165).

    The payload names the certificate and nothing the page can draw - the
    file is sealed - so the placeholder carries the ID as its one name and
    the targets chosen; the row's own reading replaces it at the next poll.
    """

    identifier = job.payload.get("id")
    placeholder = Placeholder(
        "Imported",
        "import",
        False,
        (identifier,) if isinstance(identifier, str) else (),
        _names(job.payload, "clusters"),
        _names(job.payload, "receivers"),
    )
    if job.state in {"pending", "running"}:
        return _in_flight(
            job, now, "Importing", "The uploaded file is being imported", placeholder, writes=writes
        )
    if job.finished_at is not None and now - job.finished_at > VERDICT_LIFETIME:
        return None
    if job.state == "done":
        return DeletionState(
            "Imported",
            "Imported; the listing lists it at the next poll",
            "info",
            True,
            placeholder,
            placeholder_only=True,
        )
    return _verdict(job, "Import", "The import job failed", placeholder)


def _request_state_of(job: Job, now: datetime, *, writes: bool) -> DeletionState | None:
    """A signing request being made, just made, or just refused (C9b).

    Making a key takes a moment; the listing then shows the request as
    pending, from the manager itself, at the next poll. Until then the
    placeholder stands in with the names and targets the form named.
    """

    domains = _names(job.payload, "domains")
    placeholder = Placeholder(
        "Imported",
        "import",
        any(name.startswith("*.") for name in domains),
        domains,
        _names(job.payload, "clusters"),
        _names(job.payload, "receivers"),
    )
    if job.state in {"pending", "running"}:
        return _in_flight(
            job,
            now,
            "Making request",
            "The key and the signing request are being made",
            placeholder,
            writes=writes,
        )
    if job.finished_at is not None and now - job.finished_at > VERDICT_LIFETIME:
        return None
    if job.state == "done":
        return DeletionState(
            "Request made",
            "The signing request is ready; the row shows it at the next poll",
            "info",
            True,
            placeholder,
            placeholder_only=True,
        )
    return _retryable(job, _verdict(job, "Request", "The signing request job failed", placeholder))


def _renewal_state_of(job: Job, now: datetime, *, writes: bool) -> DeletionState | None:
    """A forced renewal of a lineage the row already shows (C9c): overlay, no placeholder.

    The row exists and its material is the old certificate until certbot
    is through; the cell says so meanwhile, and says certbot's words if it
    refused. A finished renewal gives way to the row's own reading, which
    the poller refreshes.
    """

    if job.state in {"pending", "running"}:
        return _in_flight(
            job, now, "Renewing", "certbot is asked for the certificate again", writes=writes
        )
    if job.finished_at is not None and now - job.finished_at > VERDICT_LIFETIME:
        return None
    return _verdict(job, "Renewal", "The renewal job failed")


def _issue_state_of(
    job: Job, now: datetime, placeholder: Placeholder, *, writes: bool
) -> DeletionState | None:
    """An ACME request in flight, just answered, or just refused.

    Certbot's own words on failure, in the cell: the reason a person used to
    be sent to the jobs page. A finished request stays a placeholder until
    the poller lists the certificate, and never overrides the row once it
    does.
    """

    if job.state in {"pending", "running"}:
        return _in_flight(
            job,
            now,
            "Requesting",
            "The CA is being asked for the certificate",
            placeholder,
            writes=writes,
        )
    if job.finished_at is not None and now - job.finished_at > VERDICT_LIFETIME:
        return None
    if job.state == "done":
        return DeletionState(
            "Issued",
            "Issued; the listing lists it at the next poll",
            "info",
            True,
            placeholder,
            placeholder_only=True,
        )
    return _retryable(job, _verdict(job, "Request", "The request job failed", placeholder))


def _retryable(job: Job, state: DeletionState | None) -> DeletionState | None:
    """A failed or refused new request, marked for *Request again…*; anything else as it was."""

    if (
        state is None
        or job.state not in {"failed", "blocked"}
        or form_from_payload(job.operation, job.payload) is None
    ):
        return state
    return replace(state, retry=job.id)


#
# What certbot ends its output with whatever went wrong; neither says why.
#
_CERTBOT_BOILERPLATE = ("ask for help", "see the logfile", "some challenges have failed")
_REASON_LIMIT = 240


def _certbot_reason(error: Mapping[str, Any]) -> str:
    """certbot's own sentence from the engine's `certbot_failed` answer, or "".

    The message says only that certbot exited; the output is under
    `details.diagnostics` (26-11-05, C01). The sentence after `Detail:` when
    certbot gave one, else its last line that is not its standard closing.
    Redacted like every diagnostic, and one line.
    """

    if error.get("code") != "certbot_failed":
        return ""
    details = error.get("details")
    diagnostics = details.get("diagnostics") if isinstance(details, Mapping) else None
    if not isinstance(diagnostics, str):
        return ""
    lines = [line.strip() for line in redact(diagnostics).splitlines() if line.strip()]
    for line in lines:
        if line.lower().startswith("detail:"):
            return " ".join(line[len("detail:") :].split())[:_REASON_LIMIT]
    kept = [line for line in lines if not line.lower().startswith(_CERTBOT_BOILERPLATE)]
    return " ".join(kept[-1].split())[:_REASON_LIMIT] if kept else ""


def _failure(job: Job, fallback: str) -> str:
    """The helper's own words: the error, or a partial outcome's first warning."""

    result = job.result if isinstance(job.result, Mapping) else {}
    error = result.get("error")
    warnings = result.get("warnings")
    said = error if isinstance(error, Mapping) else None
    if said is None and isinstance(warnings, list) and warnings:
        said = warnings[0] if isinstance(warnings[0], Mapping) else None
    message = said.get("message") if said is not None else None
    if not isinstance(message, str) or not message:
        return fallback
    reason = _certbot_reason(said) if said is not None else ""
    return f"{message}: {reason}" if reason else message


UNANSWERED = (
    "The job gave no answer, so it may have taken effect; the listing shows it at the next poll"
)


def _verdict(
    job: Job, noun: str, fallback: str, placeholder: Placeholder | None = None
) -> DeletionState | None:
    """A job that ended badly, the same way in every overlay; None for one that did not.

    Each overlay asked only for `failed`, so a refused deploy read "Done on
    alpha; waiting for the nodes…" and a refused or unanswered request
    vanished from the page (review 2026-10-22, 1B-5). The words are the jobs
    page's: refused, incomplete, outcome unknown. A job that answered per
    certificate is read by its rows first; this is what is left to say.
    """

    if job.state == "failed":
        return DeletionState(
            f"{noun} failed",
            _failure(job, fallback),
            "critical",
            False,
            placeholder,
            failed_job=job.id if job.operation == "cert_issue" else None,
        )
    if job.state == "blocked":
        return DeletionState(
            f"{noun} refused", _failure(job, fallback), "warning", False, placeholder
        )
    if job.state == "partial":
        return DeletionState(
            f"{noun} incomplete", _failure(job, fallback), "warning", False, placeholder
        )
    if job.state == "unknown":
        return DeletionState("Outcome unknown", UNANSWERED, "critical", False, placeholder)
    return None


def _names(payload: Mapping[str, Any], key: str) -> tuple[str, ...]:
    value = payload.get(key)
    if not isinstance(value, list):
        return ()
    return tuple(item for item in value if isinstance(item, str))


def _issue_placeholder(payload: Mapping[str, Any]) -> tuple[str, Placeholder] | None:
    """The certificate a `cert_issue` payload asks for, named the engine's way."""

    domain = payload.get("domain")
    if not isinstance(domain, str):
        return None
    try:
        identifier, domains, wildcard = parse_names(domain, _names(payload, "names"))
    except IssueError:
        return None
    return identifier, Placeholder(
        "Certbot",
        "acme",
        wildcard,
        domains,
        _names(payload, "clusters"),
        _names(payload, "receivers"),
    )


def _scep_placeholder(payload: Mapping[str, Any]) -> Placeholder:
    domains = _names(payload, "domains")
    return Placeholder(
        "NDES",
        "import",
        any(name.startswith("*.") for name in domains),
        domains,
        _names(payload, "clusters"),
        _names(payload, "receivers"),
    )


def _state_of(job: Job, identifier: str, now: datetime, *, writes: bool) -> DeletionState | None:
    if job.state in {"pending", "running"}:
        return _in_flight(job, now, "Deleting", "A deletion job is running", writes=writes)
    if job.finished_at is not None and now - job.finished_at > VERDICT_LIFETIME:
        return None
    result = job.result if isinstance(job.result, Mapping) else {}
    row = _row(result, identifier)
    outcome = row.get("state") if row else None
    if outcome == "removed":
        if job.finished_at is not None and now - job.finished_at > FOLLOW_UP:
            return None
        return DeletionState(
            "Deleted", "Removed; the listing drops it at the next poll", "info", True
        )
    if outcome == "refused":
        return DeletionState("Delete refused", _reason(row), "critical", False)
    if outcome == "incomplete":
        return DeletionState("Delete incomplete", _reason(row), "warning", False)
    return _verdict(job, "Delete", "The deletion job failed")


#
# How long a finished job that *succeeded* stays on the row: the "Used by"
# column and the State column follow the poller's next read of the registry,
# not the job, and this covers that gap. Then the measured state has the row
# back - "On all 4 nodes" is worth more than "Published to lb-01" an hour
# later (2026-09-19). A failure keeps VERDICT_LIFETIME: it has to be seen.
#
FOLLOW_UP = timedelta(seconds=90)


def _publish_state_of(
    job: Job, identifier: str, now: datetime, *, writes: bool
) -> DeletionState | None:
    """A direct Publish now job, until the poller measures its result."""

    if job.state in {"pending", "running"}:
        return _in_flight(job, now, "Publishing", "A publish job is running", writes=writes)
    if job.finished_at is None:
        return None
    age = now - job.finished_at
    if age > VERDICT_LIFETIME:
        return None
    result = job.result if isinstance(job.result, Mapping) else {}
    row = _publish_row(result, identifier)
    status = row.get("status") if row else None
    if status in {"published", "unchanged"}:
        if age > FOLLOW_UP:
            return None
        #
        # `target_action="publish"` lets the listing drop this overlay as
        # soon as the cached registry shows every copy current - the next
        # poll, not the whole follow-up window (maintainer, 2026-09-20).
        #
        return DeletionState(
            "Publishing",
            "Done; waiting for the copies to be read again",
            "info",
            True,
            target_action="publish",
        )
    error = row.get("error") if row else None
    message = error.get("message") if isinstance(error, Mapping) else None
    if status == "skipped":
        return DeletionState(
            "Publish skipped",
            message
            if isinstance(message, str) and message
            else "The certificate was not published",
            "warning",
            False,
        )
    if status == "failed":
        return DeletionState(
            "Publish failed",
            message
            if isinstance(message, str) and message
            else "The certificate was not published",
            "critical",
            False,
        )
    return _verdict(job, "Publish", "The publish job failed")


def _bmc_install_state_of(job: Job, now: datetime, *, writes: bool) -> DeletionState | None:
    """*Install now*, or a save's install, on the certificate's row (B526, B536).

    The row's own BMC state is the timer's file as the poller last listed it,
    so a finished install is said until that listing shows the BMC serving the
    certificate (`target_action`). A failure is said in the BMC's words for an
    hour, as the row will say it too once the listing is read again.
    """

    if job.state in {"pending", "running"}:
        return _in_flight(
            job, now, "Installing", "The certificate is being installed on its BMC", writes=writes
        )
    if job.finished_at is None:
        return None
    age = now - job.finished_at
    if age > VERDICT_LIFETIME:
        return None
    if job.state == "done":
        if age > FOLLOW_UP:
            return None
        return DeletionState(
            "Installed",
            "The BMC serves this certificate; the listing follows at the next poll",
            "info",
            True,
            target_action="bmc_install",
        )
    return _verdict(job, "Install", "The install job failed")


def _target_state_of(
    job: Job, identifier: str, now: datetime, *, writes: bool
) -> DeletionState | None:
    """A Publish to… / Remove from… job, on each certificate it names."""

    adding = job.payload.get("action") == "add"
    verb = "Publishing" if adding else "Removing from targets"
    if job.state in {"pending", "running"}:
        return _in_flight(job, now, verb, "A target change job is running", writes=writes)
    if job.finished_at is None:
        return None
    age = now - job.finished_at
    if age > VERDICT_LIFETIME:
        return None
    result = job.result if isinstance(job.result, Mapping) else {}
    row = _row(result, identifier)
    outcome = row.get("state") if row else None
    moved = ", ".join(
        str(n) for n in ((row or {}).get("added") or (row or {}).get("abandoned") or [])
    )
    if outcome == "changed":
        if age > FOLLOW_UP:
            return None
        return DeletionState(
            "Published to " + moved if adding else "Removed from " + moved,
            "The listing follows at the next poll",
            "info",
            True,
            target_action="add" if adding else "remove",
            target_names=tuple(
                str(name)
                for name in ((row or {}).get("added") or (row or {}).get("abandoned") or [])
            ),
        )
    if outcome == "refused":
        return DeletionState("Target change refused", _reason(row), "critical", False)
    if outcome == "incomplete":
        return DeletionState("Copy kept", _reason(row), "warning", False)
    return _verdict(job, "Target change", "The target change job failed")


def _row(result: Mapping[str, Any], identifier: str) -> Mapping[str, Any] | None:
    """The certificate's row in a job's stored answer.

    The worker stores the whole envelope, so the rows sit under `result`;
    a bare result document (what the fixtures once passed) is read too.
    Reading the envelope's top level only, as this did until 2026-09-19,
    found no row for any finished job - a successful Publish to… never
    reached the State cell, and an older failure stood there instead.
    """

    inner = result.get("result")
    body: Mapping[str, Any] = inner if isinstance(inner, Mapping) else result
    rows = body.get("certificates")
    if not isinstance(rows, list):
        return None
    for row in rows:
        if isinstance(row, Mapping) and row.get("certificate") == identifier:
            return row
    return None


def _publish_row(result: Mapping[str, Any], identifier: str) -> Mapping[str, Any] | None:
    """The named row in a cert_publish result, whose identifier key is `id`."""

    inner = result.get("result")
    body: Mapping[str, Any] = inner if isinstance(inner, Mapping) else result
    rows = body.get("certificates")
    if not isinstance(rows, list):
        return None
    for row in rows:
        if isinstance(row, Mapping) and row.get("id") == identifier:
            return row
    return None


def _reason(row: Mapping[str, Any] | None) -> str:
    reason = row.get("reason") if row else None
    return reason if isinstance(reason, str) and reason else "See the jobs page"


def deploy_states(
    rows: Iterable[Any], jobs: Iterable[Job], *, writes: bool, now: datetime | None = None
) -> dict[str, DeletionState]:
    """Rows whose behind clusters a deploy was asked for, said from the newest deploy job.

    Only the rows a deploy will change - those measuring an older copy on the
    job's cluster - are overlaid; the rest of the cluster's rows are being
    re-checked too, but nothing about them will change, and a page where
    every row spins says less than one where the pressed row does.

    A finished deploy keeps its word until the poller has measured the nodes
    again, the way a finished publish does: the reading the page holds was
    taken before the deploy, so the row would otherwise say "older copy" and
    offer the button a second time (the maintainer pressed it twice,
    2026-09-20). The overlay is drawn only while the reading still shows the
    older copy, so it leaves by itself the moment the measurement catches up,
    and after the follow-up window at the latest.
    """

    moment = now or datetime.now(UTC)
    newest: dict[str, Job] = {}
    for job in jobs:
        if job.operation == "cert_deploy" and job.cluster and job.cluster not in newest:
            newest[job.cluster] = job

    states: dict[str, DeletionState] = {}
    for row in rows:
        for cluster in getattr(row, "older_copy_clusters", ()):
            latest = newest.get(cluster)
            if latest is None:
                continue
            state = _deploy_state_of(latest, cluster, moment, writes=writes)
            if state is not None:
                states[row.identifier] = state
                break
    return states


def _deploy_state_of(
    job: Job, cluster: str, now: datetime, *, writes: bool
) -> DeletionState | None:
    if job.state in {"pending", "running"}:
        return _in_flight(
            job, now, "Deploying", f"Deploying certificates to {cluster}", writes=writes
        )
    if job.finished_at is None:
        return None
    age = now - job.finished_at
    if job.state != "done":
        if age > VERDICT_LIFETIME:
            return None
        return _verdict(job, "Deploy", f"The deploy to {cluster} failed")
    if age > FOLLOW_UP:
        return None
    #
    # Still "Deploying", not "Deployed": to the person watching, the action is
    # over when the row shows the measured state, and a spinner beside a past
    # tense contradicts itself (maintainer, 2026-09-20).
    #
    return DeletionState(
        "Deploying", f"Done on {cluster}; waiting for the nodes to be read again", "info", True
    )
