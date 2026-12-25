"""The safe, reader-visible projection of queued management jobs.

The job table is an operation record, not a way to control an operation.  It
deliberately leaves out claim tokens, idempotency keys and payload internals:
none answers the question a reader has after pressing a button, and several
would make an implementation detail into part of the UI contract.

Two things a failure needs are here, and both were missing until 2026-08-31.

The **error code** is the stable, environment-independent string the helper
blamed. The worker already keeps it in the audit trail because it is the one
part of a failure a person can act on months later - it simply never reached a
page, so `failed / exit 65` was the whole of what a reader was told, and a
locked cluster, a moved target and a refused validation looked identical.

The **diagnostics** are the operation's redacted stderr, and they are shown to
every signed-in role, as the helper's own **sentences** - an error's and a
warning's - are. Hiding them was a habit rather than a decision, and the cost
of that habit fell on the one person who had to open an SSH session at every
failure. See B44.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from haprion import exit_codes, held_ports, node_enrollment, server_names
from haprion.cert_issue import IssueError, parse_domain
from haprion.deploy_run import (
    CERTIFICATES_NOT_DEPLOYED,
    TRAFFIC_STREAM_NEXT_COMMAND,
    TRAFFIC_STREAM_NOT_PREPARED,
)
from haprion.restore_agent import RUN_ID

from haprion_ui import diagnostics, moments
from haprion_ui.answers import version_number
from haprion_ui.dashboard import relative_age
from haprion_ui.db import ClusterStatus, Job

type Tone = Literal["healthy", "warning", "critical", "info", "unknown"]


@dataclass(frozen=True, slots=True)
class JobView:
    id: int
    operation: str
    cluster: str
    state: str
    state_label: str
    tone: Tone
    requested: str
    requested_iso: str
    requested_at: str
    started: str
    finished: str
    exit_code: str
    exit_meaning: str
    #
    # What is still owed after a job that succeeded. A revert publishes but does
    # not roll out, so a job that reads `Completed` can leave the nodes on the
    # previous version - which is the one case where the state column alone is
    # actively misleading. The helper answers this in its result; until it was
    # projected here it was answered to nobody.
    #
    follow_up: str | None = None
    next_command: str | None = None
    #
    # True where nothing on the page does what the command does, so that every
    # reader is told it (a refusal no button can fix), not only one who cannot
    # press a button.
    #
    command_for_all: bool = False
    #
    # Who queued it (B275), from the `queue_job` row beside it; empty for a
    # job nobody queued from the interface.
    #
    by: str = ""
    #
    # Verbatim, never translated. A table mapping codes to friendlier sentences
    # would be a second place that has to stay in step with the contract - the
    # drift the exit column's own table had until it read the engine's - and
    # the code says more to somebody with proxy experience than a paraphrase
    # would.
    #
    error_code: str | None = None
    #
    # The helper's own sentence beside the code, for every role. Without it a
    # `publish_failed` whose sentence said "the certificate expires in
    # 3 days" is a word nobody could act on, and the diagnostics panel is
    # no help - a refusal written as an envelope prints nothing on stderr.
    # Bounded by the contract (2048).
    #
    error_message: str | None = None
    #
    # A partial run's reason, and what a deploy that completed warned about
    # (review 26-10-24, 02-03): a partial deploy names its reason among the
    # warnings rather than as an error, and a deploy that left the VIP unowned
    # read as a clean `Completed`. The codes for everybody, the sentences on
    # the same terms as `error_message`.
    #
    warning_codes: str = ""
    warning_message: str | None = None
    #
    # Admin only, and empty for everyone else. Not merely hidden in the
    # template: the projection never carries it, so a role that may not see it
    # cannot be shown it by a later change to a page.
    #
    diagnostics: str | None = None
    #
    # What a batch operation did, row by row, in one line: a certificate
    # deletion's removed, refused and incomplete IDs with the reason beside
    # each refused one. Shown when a row did not go - a `partial` is the
    # normal shape of a cleanup with one refusal in it, and the person wants
    # to know which - and not for a `done`, where the job's own row says it.
    #
    note: str | None = None
    #
    # Held after a restart or a restore, and waiting for an admin's Run or
    # Discard (0082). The worker takes nothing held until then.
    #
    held: bool = False
    #
    # Where the job belongs, when that is a page of its own: a node restore's
    # three jobs are steps of one run, and the run's page is the only place
    # its next step can be taken. Without this nothing led back to it.
    #
    link: str | None = None


RESTORE_OPERATIONS = frozenset(
    {
        "node_restore_prepare",
        "node_restore_preview",
        "node_restore",
        "node_restore_discard",
        "node_restore_status",
    }
)


def _link(job: Job) -> str | None:
    """The run's page for a node restore job, when its payload names a usable run."""

    run = job.payload.get("run") if job.operation in RESTORE_OPERATIONS else None
    if isinstance(run, str) and RUN_ID.fullmatch(run):
        return f"/backups/restore/{run}"
    return None


@dataclass(frozen=True, slots=True)
class JobOverview:
    jobs: tuple[JobView, ...]
    active_count: int
    attention_count: int
    completed_count: int


def _stamp(moment: datetime | None, now: datetime) -> str:
    return "—" if moment is None else relative_age(moment, now)


def _state(state: str) -> tuple[str, Tone]:
    """Turn database state into the small vocabulary the screen promises."""

    labels: dict[str, tuple[str, Tone]] = {
        "pending": ("Queued", "info"),
        "running": ("Running", "info"),
        "done": ("Completed", "healthy"),
        "partial": ("Completed with gaps", "warning"),
        "blocked": ("Blocked", "warning"),
        "failed": ("Failed", "critical"),
        "unknown": ("Outcome unknown", "critical"),
    }
    return labels.get(state, ("Unknown", "unknown"))


#
# Every operation the worker runs has a name here; the fallback turned the
# rest into "Cert scep" and "Dns profile apply" (review 2026-10-22, 2-2). A
# test holds this to `operations.OPERATIONS`.
#
OPERATION_LABELS = {
    "deploy": "Deploy configuration",
    "cert_deploy": "Deploy certificates",
    "revert": "Publish reverted version",
    "changes_publish": "Publish saved changes",
    "cert_issue": "Issue certificate",
    "cert_scep": "Enroll certificate",
    "cert_import": "Import certificate",
    "cert_request": "Request certificate",
    "cert_publish": "Publish certificates",
    "cert_target": "Change certificate targets",
    "cert_delete": "Delete certificates",
    "cert_receiver": "Change certificate receiver",
    "dns_profile_apply": "Apply DNS profile",
    "blocklist_apply": "Apply blocklist",
    "vpatch_apply": "Apply virtual patching settings",
    "bmc_install": "Install certificate on BMC",
    "path_list_apply": "Apply path list",
    "ndes_profile_apply": "Apply NDES profile",
    "cluster_node": "Change cluster nodes",
    "cluster_define": "Create or remove cluster",
    "server_state": "Set server state",
    "dynamic_unblock": "Unblock addresses",
    "backup_run": "Back up cluster nodes",
    "backup_schedule": "Change backup schedule",
    "node_restore_prepare": "Prepare node restore",
    "node_restore_preview": "Preview node restore",
    "node_restore": "Restore node",
    "node_restore_discard": "Discard node restore",
    "node_restore_status": "Ask node restore outcome",
}


#
# Operations the queue no longer takes whose jobs stay in the history (B419, 26-11-01):
# named for the jobs page, never judged by Needs attention - nothing can run them
# again to settle a failure. Kept apart from OPERATION_LABELS, which is the set the
# worker runs and the API's enumeration.
#
RETIRED_OPERATIONS = {"block_client": "External blocking client (removed)"}


def _operation(value: str) -> str:
    return OPERATION_LABELS.get(value) or RETIRED_OPERATIONS.get(
        value, value.replace("_", " ").capitalize()
    )


def deploys(job: Job) -> bool:
    """Whether this job was asked to deploy a cluster's configuration.

    A deploy, and the *Publish & deploy* that runs one after its publish in the
    same job (B257). What a job that has not ended is called; whether one that
    has did deploy is `deployed`.
    """

    if job.operation == "deploy":
        return True
    payload = job.payload if isinstance(job.payload, dict) else {}
    return job.operation == "changes_publish" and payload.get("deploy") is True


def publish_answer(result: object) -> Mapping[str, Any] | None:
    """The publish's own answer inside a publish job's stored result.

    Every reader asks this, so a change in where the worker keeps it is made
    once (review 26-10-24, 07-11):

    - a *Publish & deploy* (B257) keeps it under `publish`, beside the
      deploy's answer the job ended with;
    - an answer whose process exited against it is kept under `answer`, beside
      `exit_mismatch`. It is no account of what took effect, so it is not
      read: nothing is taken from it, as nothing was before;
    - otherwise the result is the publish's answer itself.

    The queries that find a cluster's publishes (`db.draft_publishes`,
    `db.change_publishes`) ask the first and the last in SQL.
    """

    if not isinstance(result, Mapping):
        return None
    embedded = result.get("publish")
    if isinstance(embedded, Mapping):
        return embedded
    if "answer" in result:
        return None
    return result


def published(job: Job) -> bool:
    """Whether a publish job recorded its version.

    A finished job, or the publish half of a *Publish & deploy* whose deploy
    did not finish: the job then ends as the deploy ended and keeps the
    publish's own answer beside it (B257). Asked only of a publish; read
    defensively, as every stored helper document is.
    """

    if job.state == "done":
        return True
    answer = publish_answer(job.result)
    return answer is not None and answer.get("outcome") == "done"


def own_answer(job: Job) -> Mapping[str, Any] | None:
    """The job's own step's answer, beside a later step's or alone (`publish_answer`)."""

    result = job.result
    if not isinstance(result, Mapping) or job.operation not in _OWN_ANSWER:
        return publish_answer(result)
    embedded = result.get(_OWN_ANSWER[job.operation])
    return embedded if isinstance(embedded, Mapping) else publish_answer(result)


#
# Where a job that runs a second helper after its own keeps its own answer:
# a Publish & deploy (B257) under `publish`, a node change deployed in the
# same job (B321) under `node`.
#
_OWN_ANSWER = {"changes_publish": "publish", "cluster_node": "node"}
_LATER_STEPS = frozenset({"deploy", "cert_deploy"})


def ending_step(job: Job) -> str:
    """The operation whose run the job's state is the outcome of.

    The job's own, unless a second helper ran after it: then the job ended as
    that run ended, and its own step - the publish, the node change - stands.
    Every page that names a job's failure or groups it asks this, so the
    dashboard, Needs attention and the jobs page cannot tell one job three ways
    (review 2026-10-22, 1B-2). The worker names the later step under `step`;
    a job finished before it did is read by its answer's operation: the
    envelope's own `cert_deploy`, never the request's `cert_deploy_cluster`
    (review 26-10-24, 07-06).
    """

    result = job.result if isinstance(job.result, dict) else {}
    payload = job.payload if isinstance(job.payload, dict) else {}
    key = _OWN_ANSWER.get(job.operation)
    if key is None or payload.get("deploy") is not True or not isinstance(result.get(key), dict):
        return job.operation
    step = result.get("step")
    if step in _LATER_STEPS:
        return str(step)
    return "cert_deploy" if result.get("operation") == "cert_deploy" else "deploy"


def deployed(job: Job) -> bool:
    """Whether this job ended with the cluster's configuration on every node.

    Read by the step it ended in, not by what it was asked for: a *Publish &
    deploy* whose deploy an admin discarded after a restart is done and
    deployed nothing, and a node change that ran a deploy after it did
    (review 26-12-23, A2).
    """

    return job.state == "done" and ending_step(job) == "deploy"


#
# The payload field that names what an operation acted on inside its cluster.
# Listed per operation rather than read from any payload that has the field:
# an operation left out is about the cluster itself, so a field a future
# operation adds for another purpose cannot keep its failures from settling.
#
SUBJECT_FIELDS = {
    "cert_issue": "domain",
    "cert_scep": "id",
    "cert_import": "id",
    "cert_request": "id",
    "cert_receiver": "receiver",
    "cert_publish": "certificates",
    "cert_target": "certificates",
    "cert_delete": "certificates",
    "server_state": "object",
    "dynamic_unblock": "object",
    "dns_profile_apply": "profile",
    "ndes_profile_apply": "profile",
    "blocklist_apply": "name",
    "bmc_install": "id",
    "path_list_apply": "name",
}

#
# The operations that act on a list of certificates, and the lists in their
# answer that name the certificates it did not finish.
#
_UNFINISHED = {
    "cert_delete": ("refused", "incomplete"),
    "cert_target": ("refused", "incomplete"),
}


def _certificate_id(domain: str) -> str:
    """The certificate an issue is for: `*.example.com` and `example.com` are one, as a renewal's ID is.

    The raw text when it cannot be read as a domain, so a payload nobody
    validated still has a subject. The evidence the retention keeps (0091) is
    keyed on the raw domain, finer than this, so it keeps every row this reads.
    """

    try:
        return parse_domain(domain)[0]
    except IssueError:
        return domain


def subjects(job: Job) -> tuple[str, ...]:
    """What a job acted on inside its cluster, each on its own; ("",) for the cluster itself.

    Two certificate issues for two names are two questions, and so are two
    servers' states on two objects: keyed on the cluster and the operation
    alone, a later success for one ended the other's failure (review 26-10-24,
    02-02). A list is one question per certificate: keyed on the whole list, a
    deletion of a, b and c that c refused stayed failed after c alone was
    deleted, since no later job could name the same three (review 26-10-25,
    2-02). Certificate jobs have no cluster at all.
    """

    field = SUBJECT_FIELDS.get(job.operation)
    payload = job.payload if isinstance(job.payload, dict) else {}
    value = payload.get(field) if field else None
    if isinstance(value, str):
        return (_certificate_id(value) if job.operation == "cert_issue" else value,)
    if isinstance(value, list) and value and all(isinstance(item, str) for item in value):
        return tuple(sorted(set(value)))
    return ("",)


def _unfinished(job: Job) -> frozenset[str] | None:
    """The certificates a list operation's answer says it did not finish; None when it says none."""

    envelope = job.result if isinstance(job.result, dict) else {}
    body = envelope.get("result")
    if not isinstance(body, dict):
        return None
    named: set[str] = set()
    if job.operation == "cert_publish":
        for entry in body.get("certificates") or ():
            if isinstance(entry, dict) and entry.get("status") == "failed":
                named.add(str(entry.get("id")))
    for key in _UNFINISHED.get(job.operation, ()):
        listed = body.get(key)
        if isinstance(listed, list):
            named.update(item for item in listed if isinstance(item, str))
    return frozenset(named) or None


def keyed_states(job: Job) -> tuple[tuple[str, str, str], ...]:
    """(step, subject, state) for each thing a finished run settled or left unsettled.

    Needs attention keys a job's failure on these, and the evidence the
    pruning keeps (0091) names the newest job per step and subject. A list
    operation that did not finish says which certificates it left; the rest of
    its list worked. When it names none, the whole list stands as it ended - a
    deploy after it that failed is not one certificate's.
    """

    keyed = []
    for operation, state in step_states(job):
        left = (
            _unfinished(job)
            if operation == job.operation and state != "done" and len(subjects(job)) > 1
            else None
        )
        for name in subjects(job):
            keyed.append((operation, name, state if left is None or name in left else "done"))
    return tuple(keyed)


def step_states(job: Job) -> tuple[tuple[str, str], ...]:
    """Each step the job ran and how it ended: its own, then the one after it, if any."""

    step = ending_step(job)
    if step == job.operation:
        return ((job.operation, job.state),)
    return ((job.operation, "done"), (step, job.state))


_STEP_NOUNS = {"deploy": "deploy", "cert_deploy": "certificate deploy"}
_STEP_ENDINGS = {
    "failed": "failed",
    "blocked": "was refused",
    "partial": "reached only some nodes",
    "unknown": "gave no answer",
}


def step_note(job: Job) -> str | None:
    """What stands when the step after the job's own ended it badly, or None.

    "Publish saved changes · Failed" said nothing of the version the publish
    recorded, and a node added before its deploy failed read as a node that
    was never added (review 2026-10-22, 1B-2). The CLI says the same:
    "Published as version N; deploying it now".
    """

    step = ending_step(job)
    if step == job.operation or job.state not in _STEP_ENDINGS:
        return None
    result = job.result if isinstance(job.result, dict) else {}
    if job.operation == "changes_publish":
        envelope = publish_answer(result)
        body = envelope.get("result") if envelope is not None else None
        version = version_number(body.get("version")) if isinstance(body, dict) else None
        stands = f"Published as version {version}" if version is not None else "Published"
    else:
        action = job.payload.get("action") if isinstance(job.payload, dict) else None
        stands = "The node was added" if action == "add" else "The node was removed"
    return f"{stands}; the {_STEP_NOUNS[step]} {_STEP_ENDINGS[job.state]}."


#
# Where an issue's or import's answer keeps its certificate's publish report:
# the engine's `cert_publish.Report`, not a publish of saved changes, whose
# answer `publish_answer` alone reads.
#
_CERTIFICATE_REPORT = "publish"


@dataclass(frozen=True, slots=True)
class Undistributed:
    """What an issued or imported certificate's distribution left undone."""

    certificate: str
    #
    # A target whose file was not written: a publish writes it again, a
    # rollout of the cluster does not.
    #
    unwritten: bool
    #
    # The clusters whose rollout did not answer 0.
    #
    clusters: frozenset[str]


def undistributed(job: Job) -> Undistributed | None:
    """An issue or import that registered its certificate and did not distribute it; else None.

    The helper's own sentence for it is `publish_failed`: issued and
    registered, not fully published (`cert_issue.result_envelope`). Read
    defensively, as every stored helper document is.
    """

    if job.operation not in DISTRIBUTION_LABELS or job.state != "failed":
        return None
    if error_code(job) != "publish_failed":
        return None
    envelope = job.result if isinstance(job.result, dict) else {}
    body = envelope.get("result")
    body = body if isinstance(body, dict) else {}
    payload = job.payload if isinstance(job.payload, dict) else {}
    certificate = body.get("id") if job.operation == "cert_issue" else payload.get("id")
    if not isinstance(certificate, str) or not certificate:
        return None
    report = body.get(_CERTIFICATE_REPORT)
    report = report if isinstance(report, dict) else {}
    entries = report.get("certificates")
    deployments = report.get("deployments")
    return Undistributed(
        certificate=certificate,
        unwritten=any(
            isinstance(entry, dict) and entry.get("status") == "failed"
            for entry in (entries if isinstance(entries, list) else ())
        ),
        clusters=frozenset(
            str(entry["cluster"])
            for entry in (deployments if isinstance(deployments, list) else ())
            if isinstance(entry, dict)
            and isinstance(entry.get("cluster"), str)
            and entry.get("exit_code") != 0
        ),
    )


def distribution_note(job: Job) -> str | None:
    """What stands when an issued or imported certificate was not distributed, or None."""

    if undistributed(job) is None:
        return None
    return "The certificate is registered; publish or deploy it from Certificates."


def awaiting_deployment(statuses: list[ClusterStatus]) -> frozenset[str]:
    """Clusters whose newest reading says they are not on their target.

    Read defensively, like everything else that comes out of a stored helper
    document: a reading that is missing, malformed or simply unknown is not
    evidence that a cluster is behind, and a job should not be captioned on a
    guess.
    """

    pending = set()
    for status in statuses:
        result = status.result if isinstance(status.result, dict) else {}
        summary = result.get("summary")
        state = summary.get("release_state") if isinstance(summary, dict) else None
        #
        # `behind`, or `incomplete` with a node that answered and is off the
        # target. `unknown` and an `incomplete` whose answering nodes are all
        # current say nothing about a deploy being owed (review 26-10-24, 02-07).
        #
        nodes = result.get("nodes")
        if state == "behind" or (
            state == "incomplete"
            and isinstance(nodes, list)
            and any(isinstance(node, dict) and node.get("current") is False for node in nodes)
        ):
            pending.add(status.cluster)
    return frozenset(pending)


def _owes_deployment(job: Job) -> tuple[bool, str | None]:
    """Whether this job recorded that a deploy was still owed when it ran.

    Read defensively. The document is written by a privileged helper and stored
    as it arrived, so this asks it questions rather than assuming its shape.

    A certificate deploy that finished owes one too, by the plan's own order:
    the preflight sends somebody to `cert-deploy` "followed by a new deploy",
    and nothing chains the second step on. Its envelope does not say so - the
    reconcile result has no `deployment_required` - so the answer is given
    here, and the caller still checks that the cluster is actually behind.
    """

    if job.operation == "cert_deploy" and job.state == "done" and job.cluster:
        return True, f"haprion-deploy -c {job.cluster}"

    envelope = job.result
    if not isinstance(envelope, dict):
        return False, None
    body = envelope.get("result")
    if not isinstance(body, dict) or body.get("deployment_required") is not True:
        return False, None

    command = body.get("next_command")
    return True, command if isinstance(command, str) and command else None


def _owed_sentence(job: Job) -> str:
    if job.operation == "cert_deploy":
        return (
            f"Certificates deployed, configuration not. The nodes still run the previous "
            f"configuration until {job.cluster} is deployed."
        )
    body = node_answer(job)
    if body is not None and body.get("action") == "keys_updated":
        return (
            f"Keys updated, nothing published. {body.get('node')} still runs an older "
            f"version until {job.cluster} is deployed."
        )
    return (
        f"Published, not deployed. The nodes still run the previous version "
        f"until {job.cluster} is deployed."
    )


@dataclass(frozen=True, slots=True)
class NodeGap:
    """One node the engine named, and the certificate and CA IDs it is behind on."""

    node: str
    missing: tuple[str, ...]
    stale: tuple[str, ...]
    missing_authorities: tuple[str, ...] = ()
    stale_authorities: tuple[str, ...] = ()
    missing_blocklists: tuple[str, ...] = ()
    missing_vpatch_rules: bool = False

    @property
    def behind(self) -> bool:
        return bool(
            self.missing
            or self.stale
            or self.missing_authorities
            or self.stale_authorities
            or self.missing_blocklists
            or self.missing_vpatch_rules
        )

    def describe(self) -> str:
        parts = []
        if self.missing:
            parts.append(f"is missing {', '.join(self.missing)}")
        if self.stale:
            parts.append(f"carries an older {', '.join(self.stale)}")
        if self.missing_authorities:
            parts.append(f"is missing the CA {', '.join(self.missing_authorities)}")
        if self.stale_authorities:
            parts.append(f"carries an older CA {', '.join(self.stale_authorities)}")
        if self.missing_blocklists:
            parts.append(f"is missing the blocklist {', '.join(self.missing_blocklists)}")
        if self.missing_vpatch_rules:
            parts.append("is missing the virtual patches")
        return f"{self.node} {' and '.join(parts)}"


@dataclass(frozen=True, slots=True)
class CertificateBlock:
    """A configuration deploy the engine refused because a node lacks a certificate.

    This is the one refusal the interface can offer to fix with a button: the
    engine's preflight names `cert-deploy`, and `cert-deploy` is an operation
    the queue already takes. So the standing "deploy certificates" button went
    away and this took its place - offered where the block happened and only
    while it is the newest thing known about the cluster.
    """

    cluster: str
    job_id: int
    #
    # The nodes as the engine reported them, in its order, each with what it
    # lacks. Empty when the details were not the expected shape: the code
    # alone is enough to offer the button, and a malformed detail block should
    # cost the sentence, not the offer.
    #
    gaps: tuple[NodeGap, ...]
    next_command: str

    @property
    def headline(self) -> str:
        """What is wrong, node by node, in one line.

        Node by node rather than as one merged list, because a merged list
        would say things the engine did not: two nodes missing different
        certificates would read as both missing both.
        """

        if not self.gaps:
            return "Deploy blocked: a node does not carry every certificate the version references"
        return "Deploy blocked: " + "; ".join(gap.describe() for gap in self.gaps)

    @property
    def sentence(self) -> str:
        """The headline and what to do about it, for the jobs page."""

        return (
            f"{self.headline}. Deploy the certificates first, then deploy the configuration again."
        )


def _ids(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    return tuple(item for item in value if isinstance(item, str) and item)


def _gaps(value: object) -> tuple[NodeGap, ...]:
    """The engine's per-node detail, with anything half-described left out."""

    gaps = []
    if isinstance(value, list):
        for entry in value:
            if not isinstance(entry, dict):
                continue
            node = entry.get("node")
            gap = NodeGap(
                node=node if isinstance(node, str) else "",
                missing=_ids(entry.get("missing")),
                stale=_ids(entry.get("stale")),
                missing_authorities=_ids(entry.get("missing_authorities")),
                stale_authorities=_ids(entry.get("stale_authorities")),
                missing_blocklists=_ids(entry.get("missing_blocklists")),
                missing_vpatch_rules=entry.get("missing_vpatch_rules") is True,
            )
            if gap.node and gap.behind:
                gaps.append(gap)
    return tuple(gaps)


def certificate_block(job: Job) -> CertificateBlock | None:
    """The certificate block this job ended in, or nothing.

    Read defensively for the same reason `error_code` is: the document was
    written by a privileged helper and stored as it arrived.
    """

    if ending_step(job) != "deploy" or job.state != "blocked" or not job.cluster:
        return None
    if error_code(job) != CERTIFICATES_NOT_DEPLOYED:
        return None

    details: object = None
    if isinstance(job.result, dict):
        error = job.result.get("error")
        if isinstance(error, dict):
            details = error.get("details")
    nodes: object = details.get("nodes") if isinstance(details, dict) else None
    command = details.get("next_command") if isinstance(details, dict) else None
    return CertificateBlock(
        cluster=job.cluster,
        job_id=job.id,
        gaps=_gaps(nodes),
        next_command=(
            command
            if isinstance(command, str) and command
            else f"haprion-cert-deploy -c {job.cluster}"
        ),
    )


def _newest_finished(rows: Iterable[Job]) -> dict[str, int]:
    """The id of each cluster's newest finished job. Rows arrive newest first."""

    newest: dict[str, int] = {}
    for job in rows:
        if job.cluster is None or job.cluster in newest or not ran(job):
            continue
        newest[job.cluster] = job.id
    return newest


#
# The deploy refusals that are fixed with a command on the node, and the
# command each falls back on when the job's details do not carry one. A node
# below the HAProxy floor is a warning, not one of these (B548).
#
NODE_COMMAND_BLOCKS = {
    TRAFFIC_STREAM_NOT_PREPARED: TRAFFIC_STREAM_NEXT_COMMAND,
}


def node_command_block(job: Job) -> tuple[str, str] | None:
    """The sentence and the command of a deploy refused for something fixed on the node.

    A node that cannot hold the traffic socket. Nothing on the page fixes it -
    the command is run on the node - so, unlike the certificate block, every
    reader is given both, whether or not they have diagnostics. Read
    defensively like `certificate_block`.
    """

    if ending_step(job) != "deploy" or job.state != "blocked":
        return None
    fallback = NODE_COMMAND_BLOCKS.get(error_code(job) or "")
    if fallback is None:
        return None
    message = error_message(job)
    if message is None:
        return None
    details: object = None
    if isinstance(job.result, dict):
        error = job.result.get("error")
        if isinstance(error, dict):
            details = error.get("details")
    command = details.get("next_command") if isinstance(details, dict) else None
    return (
        message[:1].upper() + message[1:].rstrip(".") + ".",
        command if isinstance(command, str) and command else fallback,
    )


def certificate_blocks(rows: list[Job]) -> dict[str, CertificateBlock]:
    """Clusters whose newest finished job is a deploy the preflight blocked.

    Newest, for the same reason `last_failure` reads only the newest: a block
    that a later certificate deploy cleared is history, and offering to fix it
    again would send somebody after a problem that is already gone. The next
    attempt - whichever way it ends - replaces the verdict.
    """

    newest = _newest_finished(rows)
    blocks: dict[str, CertificateBlock] = {}
    for job in rows:
        if job.cluster is None or newest.get(job.cluster) != job.id:
            continue
        block = certificate_block(job)
        if block is not None:
            blocks[job.cluster] = block
    return blocks


#
# The states that mean "this did not work". Both the follow-up row under a job
# and the "Need review" tally read it, so the two cannot drift into disagreeing
# about what counts as a bad ending.
#
ATTENTION = frozenset({"partial", "blocked", "failed", "unknown"})
#
# Warning codes that end a job `partial` while it waits on something outside
# it, rather than because it went wrong (review 26-10-24, 02-08): a request the
# CA has yet to approve, and an import whose material has not arrived.
# `source_missing` among a publish's warnings is only ever that skipped import;
# material that is there and cannot be read fails the certificate instead.
#
WAITING = {
    "request_pending": "Certificate enrollment waits for the CA",
    "source_missing": "Certificate distribution waits for imported material",
}
#
# A held job an admin chose not to run (0082). Nothing more of it ran, so it
# neither fails nor ends an earlier failure.
#
DISCARDED = "held_discarded"


def ran(job: Job) -> bool:
    """Whether a job finished a run: not queued, not running, not held and discarded."""

    if job.state in {"pending", "running"}:
        return False
    return not (job.state == "blocked" and error_code(job) == DISCARDED)


#
# The warnings the worker adds to a job's result, about the job rather than
# about what its helper found: ended on an answer its helper gave before
# (`answer_kept`), and a removed profile, blocklist or path list whose row was
# kept (`profile_row_changed`, `blocklist_row_changed`, `path_list_row_changed`).
#
WORKER_WARNINGS = frozenset(
    {"answer_kept", "profile_row_changed", "blocklist_row_changed", "path_list_row_changed"}
)
WARNED_WHEN_DONE = frozenset(
    {
        "deploy",
        "cert_deploy",
        "backup_run",
        "revert",
        "blocklist_apply",
        "path_list_apply",
        "vpatch_apply",
    }
)


def warnings_of(job: Job) -> tuple[tuple[str, str], ...]:
    """The code and sentence of each warning the job's result carries, in order."""

    envelope = job.result if isinstance(job.result, dict) else {}
    listed = envelope.get("warnings")
    found = []
    for entry in listed if isinstance(listed, list) else ():
        code = entry.get("code") if isinstance(entry, dict) else None
        if isinstance(code, str) and code:
            message = entry.get("message")
            found.append((code, message.strip() if isinstance(message, str) else ""))
    return tuple(found)


def unreconciled_nodes(job: Job) -> tuple[str, ...]:
    """The nodes a partial deploy's answer reports an error for, in the order it lists them.

    Read from the per-node lines (`result.nodes[].error.node`), not from any
    sentence: the warning says only that the cluster was not fully reconciled,
    and the person reading it needs to know where to look (26-11-02).
    """

    if job.state != "partial" or ending_step(job) not in {"deploy", "cert_deploy"}:
        return ()
    envelope = job.result if isinstance(job.result, dict) else {}
    body = envelope.get("result")
    lines = body.get("nodes") if isinstance(body, dict) else None
    named: list[str] = []
    for line in lines if isinstance(lines, list) else ():
        error = line.get("error") if isinstance(line, dict) else None
        node = error.get("node") if isinstance(error, dict) else None
        if isinstance(node, str) and node and node not in named:
            named.append(node)
    return tuple(named)


def waiting_for(job: Job) -> str | None:
    """What a `partial` job waits on, when every warning it carries is a wait."""

    codes = {code for code, _ in warnings_of(job)}
    if job.state != "partial" or not codes or not codes <= WAITING.keys():
        return None
    return "; ".join(WAITING[code] for code in sorted(codes))


def error_code(job: Job) -> str | None:
    """The stable code this job's result blamed, or nothing.

    Public because the proxies listing asks the same question about a publish
    that ended badly. Two readings of one envelope would be two chances to
    disagree about why something failed.

    Read defensively for the same reason `_owes_deployment` is: the document
    was written by a privileged helper and stored as it arrived, so this asks
    it questions rather than assuming its shape.
    """

    envelope = job.result
    if not isinstance(envelope, dict):
        return None
    error = envelope.get("error")
    if not isinstance(error, dict):
        return None
    code = error.get("code")
    return code if isinstance(code, str) and code else None


def error_message(job: Job) -> str | None:
    """The sentence the envelope's error carries, read as defensively as its code."""

    envelope = job.result
    if not isinstance(envelope, dict):
        return None
    error = envelope.get("error")
    if not isinstance(error, dict):
        return None
    message = error.get("message")
    return message.strip() if isinstance(message, str) and message.strip() else None


def web_error_message(job: Job) -> str | None:
    """`error_message` as a person at the dashboard should read it (26-11-02).

    The engine's sentence for a deploy blocked by certificates tells the
    terminal to run `haprion-cert-deploy`; here the button for that is on the
    dashboard. Chosen by the machine code, never by the text.
    """

    if error_code(job) == CERTIFICATES_NOT_DEPLOYED:
        return (
            "referenced certificates are not on every node; "
            "press Deploy certificates on the dashboard, then deploy again"
        )
    return error_message(job)


def diagnostics_of(job: Job) -> str | None:
    """What the operation said about why, at its most useful.

    A refusal carries its evidence in the envelope: `candidate_invalid` puts
    the whole `haproxy -c` output under `error.details.diagnostics`, which
    names the file and the line HAProxy would not accept. Until this read it,
    the page showed `stderr_excerpt` instead - and for a clean refusal that is
    the one line the helper prints, `ERROR: [code] message`. So the most
    important failure in the system, "this configuration does not compile",
    arrived without the compiler's answer, and somebody was left to guess which
    line was wrong.

    The excerpt stays as the fallback. A failure that is not a refusal - a
    helper that died, a timeout - has no envelope to read, and its stderr is
    then the only account there is.

    Read defensively for the same reason `error_code` is: the document was
    written by a privileged helper and stored as it arrived.
    """

    envelope = job.result
    if isinstance(envelope, dict):
        error = envelope.get("error")
        if isinstance(error, dict):
            details = error.get("details")
            if isinstance(details, dict):
                text = details.get("diagnostics")
                if isinstance(text, str) and text.strip():
                    #
                    # Again on the way out: a row stored before the worker
                    # redacted this field is shown masked all the same.
                    #
                    return diagnostics.redact(text)
    return job.stderr_excerpt or None


def publication_note(job: Job) -> str | None:
    """An unpublished node list (B318) or a removed node still running (B319), in the helper's words.

    The change itself stands, so the job is done; what it did not do is said
    here, or the cluster's release would quietly lack the node.
    """

    if job.operation not in {"cluster_node", "cluster_define"} or not isinstance(job.result, dict):
        return None
    #
    # A node change deployed in the same job (B321) ends as the deploy ended,
    # with its own answer beside it under `node`.
    #
    body = node_answer(job)
    publication = body.get("publication") if isinstance(body, dict) else None
    error = publication.get("error") if isinstance(publication, dict) else None
    message = error.get("message") if isinstance(error, dict) else None
    #
    # A removed node that did not stop (B319): it takes the cluster's
    # addresses if it is started again, which is what the job must say.
    #
    step_down = body.get("step_down") if isinstance(body, dict) else None
    left = step_down.get("message") if isinstance(step_down, dict) else None
    notes = []
    if isinstance(message, str) and message.strip():
        notes.append(f"The node list was not published: {message.strip()}")
    if isinstance(left, str) and left.strip():
        notes.append(left.strip())
    #
    # A cloned machine (fynd 43, B335): the addition stands, and this says why
    # it should not stay that way. A creation carries it among its warnings.
    #
    answer: dict[str, Any] = body if isinstance(body, dict) else {}
    #
    # Keys updated and no deploy owed (B594, A-3, B599): nothing else on the page says
    # what happened to the node's keys; with a deploy owed, `_owed_sentence` says it.
    #
    if answer.get("action") == "keys_updated" and answer.get("deployment_required") is not True:
        notes.append(
            f"The keys of {answer.get('node')} are updated; the node list is unchanged and "
            "nothing was published."
        )
    shared = answer.get("shares_host_key_with")
    if isinstance(shared, list) and shared:
        names = [str(name) for name in shared]
        notes.append(node_enrollment.shared_key_warning(str(answer.get("node", "")), names) + ".")
    warnings = answer.get("warnings")
    if isinstance(warnings, list):
        notes += [f"{text.strip()}." for text in warnings if isinstance(text, str) and text.strip()]
    return " ".join(notes) or None


def unresolved_note(job: Job) -> str | None:
    """A published server name the manager cannot resolve (finding 72), in the engine's words.

    The publish stands; a node that cannot resolve the name either stops the
    deploy, and this says so before somebody presses it. A *Publish & deploy*
    keeps the publish's own answer under `publish` (B257).
    """

    if job.operation != "changes_publish" or not isinstance(job.result, dict):
        return None
    envelope = publish_answer(job.result)
    body = envelope.get("result") if envelope is not None else None
    names = body.get("unresolved_servers") if isinstance(body, dict) else None
    if not isinstance(names, list):
        return None
    said = server_names.warnings([name for name in names if isinstance(name, str) and name])
    #
    # And the names the publish's time for lookups ran out before (B483).
    #
    unasked = body.get("unasked_servers") if isinstance(body, dict) else None
    if isinstance(unasked, list) and (
        reached := [name for name in unasked if isinstance(name, str) and name]
    ):
        said.append(server_names.unasked_warning(reached))
    #
    # And the servers that are the proxy's own listener, whole sentences.
    #
    own = body.get("own_listener_servers") if isinstance(body, dict) else None
    if isinstance(own, list):
        said += [sentence for sentence in own if isinstance(sentence, str) and sentence]
    return ". ".join(said) + "." if said else None


def fragment_note(job: Job) -> str | None:
    """What `haprion-publish` says of manual/reservations.yaml after a publish of hand-written files (B530, H04).

    An observation, not a refusal, in the terminal's words: two frontends on
    one address split the traffic between them without HAProxy saying so, and
    the reservations file is what prevents it.
    """

    if job.operation != "changes_publish" or not isinstance(job.result, dict):
        return None
    envelope = publish_answer(job.result)
    body = envelope.get("result") if envelope is not None else None
    review = body.get("fragment_review") if isinstance(body, dict) else None
    if not isinstance(review, dict):
        return None
    said = [
        f"{words}: {', '.join(str(path) for path in paths)}"
        for key, words in (
            ("unreviewed", "not written down at all"),
            ("changed", "changed since somebody read them"),
            ("vanished", "written down but no longer present"),
        )
        if isinstance(paths := review.get(key), list) and paths
    ]
    if not said:
        return None
    return (
        "manual/reservations.yaml is not current with the handwritten configuration - "
        + "; ".join(said)
        + ". If any of those bind an address or a hostname, write it down there."
    )


def not_remade_note(job: Job) -> str | None:
    """Why a publish of handwritten files left the generated configuration as it was (26-12-24)."""

    if job.operation != "changes_publish" or not isinstance(job.result, dict):
        return None
    envelope = publish_answer(job.result)
    body = envelope.get("result") if envelope is not None else None
    why = body.get("regeneration_refused") if isinstance(body, dict) else None
    if not isinstance(why, str) or not why:
        return None
    return f"Published without the update: {why.rstrip('.')}."


def unchecked_note(job: Job) -> str | None:
    """Nodes the publish could not ask about what an object now needs (W05), in the engine's words."""

    if job.operation != "changes_publish" or not isinstance(job.result, dict):
        return None
    envelope = publish_answer(job.result)
    body = envelope.get("result") if envelope is not None else None
    if not isinstance(body, dict):
        return None
    nodes, features = body.get("unchecked_nodes"), body.get("unchecked_features")
    if not isinstance(nodes, list) or not isinstance(features, list) or not nodes:
        return None
    return (
        held_ports.unchecked_warning(
            [str(name) for name in nodes], [str(f) for f in features], body.get("unchecked_reason")
        )
        + "."
    )


#
# What to look at before trying again, for a job whose outcome is unknown
# (review 2026-10-20, V1). The answer never came, so the operation may have
# taken effect; the sentence points at where that shows. No Retry button: a
# second certificate request issues a second certificate, and a second deploy
# is a different question from the first.
#
_DEPLOYED = (
    "It may have run on some nodes. Check the cluster on the Dashboard before deploying again."
)
_CERTIFICATE = (
    "It may have taken effect. Check the certificate under Certificates before trying again."
)
_ISSUED = (
    "A certificate may have been issued. Check Certificates before asking again:"
    " a second request issues a second certificate."
)
_RESTORE = "Check the restore's page for where the run stands before acting on it again."
UNKNOWN_NEXT: dict[str, str] = {
    "deploy": _DEPLOYED,
    "cert_deploy": _DEPLOYED,
    "changes_publish": "It may have been published. Check Versions before publishing again.",
    "revert": "It may have been published. Check Versions before publishing again.",
    "cluster_define": "It may have changed the cluster list. Check Settings before trying again.",
    "cluster_node": "It may have changed the cluster's nodes. Check Settings before trying again.",
    "server_state": "It may have taken effect. Check the server's state on its proxy before setting it again.",
    "dynamic_unblock": "It may have taken effect. Check the proxy's blocked addresses before unblocking again.",
    "backup_run": "An archive may have been taken. Check Node backups before running it again.",
    "backup_schedule": "Check the schedule on Node backups before changing it again.",
    "cert_issue": _ISSUED,
    "cert_request": _ISSUED,
    "cert_scep": _ISSUED,
    "cert_import": "It may have been imported. Check Certificates before importing again.",
    "cert_publish": _CERTIFICATE,
    "cert_delete": _CERTIFICATE,
    "cert_target": _CERTIFICATE,
    "cert_receiver": "It may have taken effect. Check the receiver under Certificates before trying again.",
    "dns_profile_apply": "Check the profile under Certificates → DNS profiles before applying it again.",
    "blocklist_apply": "Check the list under Settings → Blocklists before saving it again.",
    "vpatch_apply": "Check Settings → Virtual patching before saving it again.",
    "bmc_install": "It may have been installed. Check the BMC under Receivers before installing again.",
    "path_list_apply": "Check the list under Settings → Path lists before saving it again.",
    "ndes_profile_apply": "Check the profile under Certificates → NDES profiles before applying it again.",
    "node_restore_prepare": _RESTORE,
    "node_restore_preview": _RESTORE,
    "node_restore": _RESTORE,
    "node_restore_discard": _RESTORE,
    "node_restore_status": _RESTORE,
}


def unknown_note(job: Job) -> str | None:
    if job.state != "unknown":
        return None
    #
    # Asked of the step that gave no answer: a Publish & deploy whose publish
    # never answered points at Versions, not at the nodes (1B-2).
    #
    if action_names(job) == ACTION_NAMES[("cert_scep", "abandon")]:
        return _CERTIFICATE
    if job.operation in RETIRED_OPERATIONS:
        return "Blocking over ssh was removed; there is nothing to check."
    return UNKNOWN_NEXT.get(
        ending_step(job), "It may have taken effect. Check what it changes before trying again."
    )


def deletion_note(job: Job) -> str | None:
    """One sentence per state for a `cert_delete` or `cert_target` result, or None.

    The two share a row shape - one certificate, one state, layers and node
    copies where something was removed - and so share the sentence.
    """

    if job.operation not in {"cert_delete", "cert_target"} or not isinstance(job.result, dict):
        return None
    body = job.result.get("result")
    if not isinstance(body, dict) or not isinstance(body.get("certificates"), list):
        return None
    removed: list[str] = []
    refused: list[str] = []
    incomplete: list[str] = []
    deleting = job.operation == "cert_delete"
    done_word = "Deleted" if deleting else "Changed"
    for entry in body["certificates"]:
        if not isinstance(entry, dict) or not isinstance(entry.get("certificate"), str):
            continue
        identifier = entry["certificate"]
        state = entry.get("state")
        if state in {"removed", "changed"}:
            removed.append(identifier)
        elif state == "refused":
            refused.append(_with_reason(identifier, entry))
        elif state == "incomplete":
            kept = [
                f"{layer.get('layer')} {layer.get('state')}"
                for layer in entry.get("layers") or []
                if isinstance(layer, dict) and layer.get("state") in {"kept", "failed"}
            ]
            kept += [
                f"{node.get('node')} {node.get('state')}"
                for node in entry.get("nodes") or []
                if isinstance(node, dict) and node.get("state") != "removed"
            ]
            #
            # A deletion that stopped half-way says what it left standing; a
            # target change that stopped half-way has registered the target
            # and not published to it, and the helper's reason says why. The
            # reason is the useful half: the operator saw the state already.
            #
            if kept:
                incomplete.append(f"{identifier} ({', '.join(kept)})")
            else:
                incomplete.append(_with_reason(identifier, entry))
    if not refused and not incomplete:
        return None
    parts = []
    if removed:
        parts.append(f"{done_word}: " + ", ".join(removed))
    if refused:
        parts.append("Refused: " + "; ".join(refused))
    if incomplete:
        lead = (
            "Left; delete them again to finish: "
            if deleting
            else "Registered but not published; publish again once the cause is fixed: "
        )
        parts.append(lead + "; ".join(incomplete))
    return ". ".join(parts) + "."


def _with_reason(identifier: str, entry: dict[str, Any]) -> str:
    """`<id> (<code>) - <reason>`, with whichever halves the row carries.

    The code alone was what the page showed first, and an operator reading
    `https_receiver_isolated` beside a refused job had to go to the database
    for the sentence that explains it. The helper wrote that sentence for
    exactly this reader; it is shown as written.
    """

    code = entry.get("code")
    reason = entry.get("reason")
    text = f"{identifier} ({code})" if isinstance(code, str) and code else identifier
    if isinstance(reason, str) and reason.strip():
        text += " - " + reason.strip().rstrip(".")
    return text


def _view(
    job: Job,
    now: datetime,
    *,
    follow_up: str | None,
    next_command: str | None,
    diagnostics: bool,
    sentences: bool,
    writes: bool,
    command_for_all: bool = False,
) -> JobView:
    label, tone = _state(job.state)
    held = job.waits_for_decision
    if held:
        label, tone = "Held", "warning"
    elif no_worker(job, now, writes=writes):
        label, tone = NO_WORKER, "critical"
    ended_badly = job.state in ATTENTION
    #
    # Every warning of a partial run; of a completed one only a deploy's, whose
    # warnings are each about the cluster (deploy_run), a backup's, whose one
    # is that the old archives could not be pruned, a blocklist's, which is that
    # the refresh did not start, and a revert's, which is not
    # refused for the core's checks and so says them here (B443). Other helpers' warnings
    # on success are not measured, and a note under every green row would bury
    # the ones that mean something, as the diagnostics comment below says. What
    # the worker says of the job itself is shown whatever the step (review
    # 26-10-29, B3 and O08).
    #
    warned = (
        warnings_of(job)
        if job.state == "partial" or (job.state == "done" and ending_step(job) in WARNED_WHEN_DONE)
        else tuple(entry for entry in warnings_of(job) if entry[0] in WORKER_WARNINGS)
    )
    spoken = [message for _, message in warned if message]
    #
    # The nodes that did not answer, in the engine's words since 0.99.12; an
    # older job's warning names none, so they are added where it does not.
    #
    unreconciled = unreconciled_nodes(job)
    said = set(re.findall(r"[A-Za-z0-9_.-]+", " ".join(spoken)))
    if unreconciled and not all(node in said for node in unreconciled):
        spoken.append("no answer from " + ", ".join(unreconciled))
    return JobView(
        id=job.id,
        operation=named[0] if (named := action_names(job)) else _operation(job.operation),
        #
        # The same dash the other unknown cells use. A certificate job has no
        # cluster - its scope is the registry - and the column has to say that
        # rather than borrow a cluster name from somewhere to fill itself.
        #
        cluster=job.cluster or NO_CLUSTER,
        state=job.state,
        state_label=label,
        tone=tone,
        requested=_stamp(job.created_at, now),
        requested_iso=job.created_at.astimezone(UTC).isoformat(),
        requested_at=moments.moment(job.created_at),
        started=_stamp(job.started_at, now),
        finished=_stamp(job.finished_at, now),
        exit_code="—" if job.exit_code is None else str(job.exit_code),
        exit_meaning=_exit_meaning(job.exit_code),
        follow_up=follow_up,
        next_command=next_command,
        command_for_all=command_for_all,
        link=_link(job),
        error_code=error_code(job) if ended_badly else None,
        #
        # Not again under the code when the follow-up line says it.
        #
        error_message=(
            web_error_message(job) if sentences and ended_badly and not command_for_all else None
        ),
        warning_codes=", ".join(dict.fromkeys(code for code, _ in warned)),
        warning_message="; ".join(spoken) or None if sentences else None,
        #
        # Only for a job that ended badly. A successful operation's stderr is
        # progress output, and putting a diagnostics panel under every green
        # row would bury the ones that mean something.
        #
        diagnostics=diagnostics_of(job) if diagnostics and ended_badly else None,
        held=held,
        note=" ".join(
            text
            for text in (
                step_note(job),
                unknown_note(job)
                or deletion_note(job)
                or publication_note(job)
                or " ".join(
                    note
                    for note in (
                        unresolved_note(job),
                        unchecked_note(job),
                        not_remade_note(job),
                        fragment_note(job),
                    )
                    if note
                )
                or distribution_note(job),
            )
            if text
        )
        or None,
    )


#
# What the number in the exit column means. It is shown because a maintainer
# reading a bad job wants the precise code, and explained because everyone else
# is being shown an implementation detail of a command they did not run. The
# words are the engine's table (review 2026-10-22, 4-1): this page kept its own,
# and 68 was "no usable status" for a certificate deploy refused for a missing
# certificate.
#
def _exit_meaning(code: int | None) -> str:
    if code is None:
        return "The job recorded no exit code."
    if code < 0:
        return f"Stopped by signal {-code}."
    return exit_codes.MEANINGS.get(code, f"The command exited with {code}.")


def _unresolved(rows: list[Job]) -> int:
    """Clusters with a job that Needs attention lists.

    Not a tally of every bad outcome in the list. That number only ever grows,
    cannot be cleared, and answers no question a reader can act on - a failure
    from yesterday that a later run replaced is history, not work. Asked on the
    page as "what needs review?", the honest answer is the clusters where
    something done did not work and nothing since has settled it.

    Counted by Needs attention's own reading (`attention.from_jobs`), by step
    and subject: read by the cluster's newest job alone, a failed deploy
    followed by a backup that worked counted nothing while Needs attention
    listed the deploy (review 26-10-29, O05). A queued or running job settles
    nothing there either. Certificate jobs have no cluster and are not counted.
    """

    #
    # Imported here: `attention` imports this module.
    #
    from haprion_ui import attention

    return len({item.cluster for item in attention.from_jobs(rows) if item.cluster is not None})


def build_job_overview(
    rows: list[Job],
    *,
    now: datetime | None = None,
    awaiting: frozenset[str] = frozenset(),
    diagnostics: bool = False,
    sentences: bool = False,
    judged: list[Job] | None = None,
    writes: bool,
) -> JobOverview:
    """Build one bounded, newest-first operation history from database rows.

    `awaiting` is what keeps the follow-up line honest. A job's result records
    what was still owed **when it ran**, which for anything but the newest such
    job is a statement about a moment that has passed - job 15 published, job 16
    deployed it, and captioning job 15 with "the nodes still run the previous
    version" was wrong within the hour. Found on 2026-08-31 by a reader looking
    at the page rather than at the row.

    So two things have to hold: the cluster has to be behind its target now, and
    this has to be the newest job that left it that way. Anything older is
    history, and history does not need a caption telling the reader to act.

    `diagnostics` says whether the caller is given the operations' redacted stderr
    and `sentences` whether it is given the helpers' error and warning
    sentences. Both default to false, so a page that forgets to ask the
    question gets the narrow projection rather than the wide one.

    `judged` is what *Need review* counts: the jobs Needs attention judges
    (`views.attention_jobs`), not only the ones listed (review 26-10-29, C02).
    """

    current = now or datetime.now(UTC)
    captioned: set[str] = set()
    blocks = certificate_blocks(rows)
    views = []
    for job in rows:
        owes, command = _owes_deployment(job)
        #
        # The follow-up line names a cluster somebody has to deploy, so a job
        # without one can never carry it. Stated rather than left to the
        # membership test below, which would be false anyway but for a reason a
        # reader would have to work out.
        #
        cluster = job.cluster
        show = owes and cluster is not None and cluster in awaiting and cluster not in captioned
        if show and cluster is not None:
            captioned.add(cluster)
        #
        # A deploy the preflight refused is captioned on its own terms: the
        # cluster need not be behind its target for the block to be real, and
        # the button it gets queues the other operation. Only the job that is
        # the cluster's newest verdict carries it, which `certificate_blocks`
        # already decided.
        #
        block = blocks.get(cluster) if cluster is not None else None
        blocked = block is not None and block.job_id == job.id
        if blocked and cluster is not None:
            captioned.add(cluster)
        on_node = node_command_block(job)
        views.append(
            _view(
                job,
                current,
                command_for_all=on_node is not None,
                follow_up=(
                    block.sentence
                    if blocked and block is not None
                    else on_node[0]
                    if on_node is not None
                    else _owed_sentence(job)
                    if show
                    else None
                ),
                next_command=(
                    block.next_command
                    if blocked and block is not None
                    else on_node[1]
                    if on_node is not None
                    else command
                    if show
                    else None
                ),
                diagnostics=diagnostics,
                sentences=sentences,
                writes=writes,
            )
        )
    jobs = tuple(views)
    return JobOverview(
        jobs=jobs,
        active_count=sum(job.state in {"pending", "running"} for job in jobs),
        attention_count=_unresolved(rows if judged is None else judged),
        completed_count=sum(job.state == "done" for job in jobs),
    )


#
# What each operation is called while it is happening. Present tense and short,
# because it is read inside a badge beside a spinner - and named here rather
# than in the template so the dashboard, the listing and anything built later
# say the same word for the same job.
#
# What the cluster column shows for an operation that has no cluster.
NO_CLUSTER = "—"

#
# One operation, several things a person did (Fas 18, 26-10-15): a node
# added, removed or moved, a cluster created or removed. Named by the action
# the job carries - the list, the running badge and the failure in the same
# words - and by the operation's own name when the payload has no action.
#
UPDATING_KEYS = ("Update node keys", "Updating node keys", "Updating the node's keys failed")
ACTION_NAMES: dict[tuple[str, str], tuple[str, str, str]] = {
    ("cluster_node", "add"): ("Add node", "Adding node", "Adding the node failed"),
    ("cluster_node", "remove"): ("Remove node", "Removing node", "Removing the node failed"),
    ("cluster_node", "host"): ("Change node host", "Changing node host", "Host change failed"),
    ("cluster_define", "add"): (
        "Create cluster",
        "Creating cluster",
        "Creating the cluster failed",
    ),
    ("cluster_define", "remove"): (
        "Remove cluster",
        "Removing cluster",
        "Removing the cluster failed",
    ),
    ("cert_scep", "abandon"): (
        "Abandon NDES request",
        "Abandoning request",
        "Abandoning the request failed",
    ),
    #
    # A publish named after what it carries (B530, H10): saved changes keep
    # the operation's own name.
    #
    ("changes_publish", "handwritten"): (
        "Publish handwritten changes",
        "Publishing handwritten changes",
        "Publishing the handwritten changes failed",
    ),
    ("changes_publish", "regenerate"): (
        "Publish regenerated configuration",
        "Publishing regenerated configuration",
        "Publishing the regenerated configuration failed",
    ),
}


def action_names(job: Job) -> tuple[str, str, str] | None:
    """The job's name, running label and failure label by its action, if it has one."""

    payload = job.payload if isinstance(job.payload, dict) else {}
    action = payload.get("action")
    if job.operation == "changes_publish":
        action = (
            "handwritten"
            if payload.get("handwritten")
            else "regenerate"
            if payload.get("regenerate") is True
            else None
        )
    if job.operation == "cluster_node" and action == "add":
        #
        # A block for a node the cluster has is an update of its keys, before the helper
        # answers and after (B599). Only an answer of another kind (`added`: the page's
        # reading was stale) names the job as it names any other. The answer is the node's,
        # also when a deploy followed in the same job (K6-2).
        #
        answered = (node_answer(job) or {}).get("action")
        if answered == "keys_updated" or (
            payload.get("known_node") is True and not isinstance(answered, str)
        ):
            return UPDATING_KEYS
    return ACTION_NAMES.get((job.operation, action)) if isinstance(action, str) else None


def node_answer(job: Job) -> dict[str, Any] | None:
    """The node helper's own answer, also when a deploy in the same job carries it under `node`."""

    result = job.result
    if not isinstance(result, dict):
        return None
    embedded = result.get("node")
    envelope = embedded if isinstance(embedded, dict) else result
    body = envelope.get("result")
    return body if isinstance(body, dict) else None


def failure_label(job: Job, operation: str | None = None, state: str | None = None) -> str:
    """What a job that did not work is called: by the step that ended it, or by `operation`.

    `state` is how that step ended, the job's own state when left out.
    """

    operation = operation or ending_step(job)
    state = state or job.state
    if operation == job.operation and (named := action_names(job)):
        label = named[2]
    elif operation == job.operation and state == "failed" and undistributed(job) is not None:
        return DISTRIBUTION_LABELS[operation]
    elif state == "partial" and operation in PARTIAL_LABELS:
        return PARTIAL_LABELS[operation]
    else:
        label = FAILURE_LABELS.get(operation) or RETIRED_OPERATIONS.get(operation, operation)
    # Not failed: it may have worked (R2, F19 - a backup that was taken read *Backup failed*).
    if state == "unknown" and label.endswith(" failed"):
        return f"{label.removesuffix(' failed')}: outcome unknown"
    if state == "blocked" and label.endswith(" failed"):
        ending = "was not run" if error_code(job) in NOT_RUN else "was refused"
        return f"{label.removesuffix(' failed')} {ending}"
    return label


RUNNING_LABELS = {
    "backup_run": "Backing up nodes",
    "backup_schedule": "Changing backup schedule",
    "node_restore_prepare": "Preparing restore",
    "node_restore_preview": "Previewing restore",
    "node_restore": "Restoring node",
    "node_restore_discard": "Discarding restore",
    "node_restore_status": "Asking for the outcome",
    "deploy": "Deploying",
    "cert_deploy": "Deploying certificates",
    "revert": "Reverting",
    "changes_publish": "Publishing",
    "cert_issue": "Issuing certificate",
    "cert_import": "Importing certificate",
    "cert_request": "Making signing request",
    "dns_profile_apply": "Applying DNS profile",
    "blocklist_apply": "Applying blocklist",
    "vpatch_apply": "Applying virtual patching settings",
    "bmc_install": "Installing certificate on BMC",
    "path_list_apply": "Applying path list",
    "ndes_profile_apply": "Applying NDES profile",
    "cert_scep": "Enrolling certificate",
    "cert_delete": "Deleting certificates",
    "cert_publish": "Distributing certificates",
    "cert_target": "Changing certificate targets",
    "cert_receiver": "Changing receivers",
    "cluster_node": "Changing nodes",
    "cluster_define": "Changing clusters",
    "server_state": "Setting server state",
    "dynamic_unblock": "Unblocking addresses",
}


#
# What the follow-up button says, by the operation it queues. `{cluster}` is
# the cluster the job belongs to.
#


#
# What to call an operation that did not work. Past tense and short, beside the
# cluster it happened to. Named here with the running labels, so the badge that
# says a job is running and the badge that says it failed cannot come to use
# different words for the same operation.
#
#
# A run across the nodes that ended `partial` reached some of them, which is
# not what "failed" says (review 26-10-24, 02-03).
#
#
# A certificate issued or imported and registered whose publish or rollout did
# not finish (`publish_failed`). It exists, so "issue failed" sent somebody to
# issue it a second time (review 26-10-29, O02).
#
DISTRIBUTION_LABELS = {
    "cert_issue": "Certificate issued; distribution failed",
    "cert_import": "Certificate imported; distribution failed",
}
PARTIAL_LABELS = {
    "backup_run": "Backup reached only some nodes",
    "deploy": "Deploy reached only some nodes",
    "cert_deploy": "Certificate deploy reached only some nodes",
    "server_state": "Server state reached only some nodes",
    "dynamic_unblock": "Unblock reached only some nodes",
    "cert_scep": "Certificate enrollment waits for the CA",
    "cert_delete": "Some certificates were not deleted",
    "cert_publish": "Some certificates were not distributed",
    "cert_target": "Some certificate targets were not changed",
    "cert_receiver": "Receiver removed; its account or directory is left",
}
#
# A refusal changed nothing (review 26-10-29, O04), and a request that waited
# too long never ran.
#
NOT_RUN = frozenset({"request_expired"})
FAILURE_LABELS = {
    "backup_run": "Backup failed",
    "backup_schedule": "Schedule change failed",
    "node_restore_prepare": "Restore preparation failed",
    "node_restore_preview": "Restore preview failed",
    "node_restore": "Restore failed",
    "node_restore_discard": "Discarding the restore failed",
    "node_restore_status": "Asking for the outcome failed",
    "deploy": "Deploy failed",
    "cert_deploy": "Certificate deploy failed",
    "revert": "Revert failed",
    "cluster_node": "Node change failed",
    "cluster_define": "Cluster change failed",
    "server_state": "Server state change failed",
    "dynamic_unblock": "Unblock failed",
    "changes_publish": "Publish failed",
    "cert_issue": "Certificate issue failed",
    "cert_import": "Certificate import failed",
    "cert_request": "Signing request failed",
    "dns_profile_apply": "DNS profile apply failed",
    "blocklist_apply": "Blocklist apply failed",
    "vpatch_apply": "Virtual patching settings failed",
    "bmc_install": "BMC install failed",
    "path_list_apply": "Path list apply failed",
    "ndes_profile_apply": "NDES profile apply failed",
    "cert_scep": "Certificate enrollment failed",
    "cert_delete": "Certificate deletion failed",
    "cert_publish": "Certificate distribution failed",
    "cert_target": "Certificate target change failed",
    "cert_receiver": "Receiver change failed",
}


#
# The steps that publish or roll out a cluster's configuration.
#
CONFIGURATION_STEPS = frozenset({"deploy", "cert_deploy", "changes_publish", "revert"})


@dataclass(frozen=True, slots=True)
class Failure:
    """A cluster's newest job, when it ended badly."""

    label: str
    code: str | None


def last_failure(jobs: Iterable[Job]) -> dict[str, Failure]:
    """Clusters whose newest finished job failed, and what it blamed.

    The one thing a page describing the *machine* cannot read from the machine.
    A refused job changes nothing - the configuration is as it was, the nodes
    are content, and everything looks well precisely because nothing happened.
    So the failure is read from the jobs and it stays until a newer job for
    that cluster replaces it, which is what makes it correct itself.

    Newest first, one verdict per cluster: an older failure that the next
    attempt fixed is history, and showing it would send somebody after a
    problem that is already gone.

    Only a step that publishes or rolls out the configuration sets or ends
    the verdict: it is the deploy cell's, and a backup after a failed deploy
    ended it while Needs attention still listed the deploy, and a failed
    server state stood as the cluster's deployment (review 26-10-29, O05). A
    node restore's jobs carry the cluster only to hold its lock.
    """

    verdicts: dict[str, Failure] = {}
    for job in jobs:
        if job.cluster is None or job.cluster in verdicts or not ran(job):
            continue
        if ending_step(job) not in CONFIGURATION_STEPS:
            continue
        #
        # A Publish & deploy whose publish recorded its version and whose
        # deploy did not finish is a deploy that failed (review 26-10-08, F2):
        # the version is there, and publishing again finds nothing saved. A
        # node change deployed in its job likewise (1B-2).
        #
        verdicts[job.cluster] = (
            Failure(
                label=failure_label(job),
                code=error_code(job),
            )
            if job.state in ATTENTION
            else Failure("", None)
        )
    return {cluster: verdict for cluster, verdict in verdicts.items() if verdict.label}


@dataclass(frozen=True, slots=True)
class InFlight:
    """The job that holds a queue's place, as a badge or a form says it.

    `not_finishing` is the sentence for one that does not finish by itself,
    which a form says in place of "is in progress" (review 26-10-29, A3).
    """

    label: str
    not_finishing: str | None = None
    tone: Tone = "info"
    #
    # The job, for a link to it on Events → Jobs; not part of what is said.
    #
    job: int | None = field(default=None, compare=False)

    @property
    def working(self) -> bool:
        """Whether it finishes by itself: what a spinner says (review 26-10-29).

        A held job and one no worker holds were drawn with the spinner on
        every page but Events → Jobs, which says them in the warning and the
        critical tone.
        """

        return self.not_finishing is None


def busy_with(job: Job, now: datetime | None = None, *, writes: bool) -> InFlight:
    """What a pending or running job is called and how it is drawn, by one rule."""

    moment = now or datetime.now(UTC)
    sentence = not_finishing(job, moment, writes=writes)
    tone: Tone = "info" if sentence is None else "warning" if job.waits_for_decision else "critical"
    return InFlight(running_label(job, moment, writes=writes), sentence, tone, job.id)


def certificate_in_flight(jobs: Iterable[Job], *, writes: bool) -> InFlight | None:
    """What the one certificate slot is busy with, if anything.

    The counterpart of `in_flight` for jobs that belong to no cluster. The
    queue holds one active certificate job at a time, so this is a single
    job or nothing - and the form that would queue another can say so
    before the queue refuses it.
    """

    for job in jobs:
        if job.cluster is None and job.state in {"pending", "running"}:
            return busy_with(job, writes=writes)
    return None


def in_flight(
    jobs: Iterable[Job], operations: Collection[str] | None = None, *, writes: bool
) -> dict[str, InFlight]:
    """What each cluster is busy with, by cluster - or only with these operations.

    One entry at most per cluster, because the queue permits one pending job per
    cluster - which is what lets a page draw this as a single state rather than
    a list, and why the buttons can be replaced by it instead of sitting there
    offering an action the queue would refuse.

    An operation with no label still counts as busy. Falling back to the plain
    name is better than a cluster that looks idle while it is not.
    """

    now = datetime.now(UTC)
    busy: dict[str, InFlight] = {}
    for job in jobs:
        if job.cluster is None:
            #
            # A certificate job does not make a cluster busy, and the queue
            # agrees: it holds no cluster's active-job slot, so a deploy for any
            # cluster may still be queued beside it. Marking one busy here would
            # grey out a button the queue would have accepted.
            #
            continue
        if job.state not in {"pending", "running"} or job.cluster in busy:
            continue
        if operations is not None and job.operation not in operations:
            continue
        busy[job.cluster] = busy_with(job, now, writes=writes)
    return busy


#
# A Publish & deploy is one job that publishes and then deploys (B257). The
# worker records no phase in between, so the badge names both for the whole
# job rather than saying "Publishing" while the nodes are being deployed.
#
PUBLISH_AND_DEPLOY = "Publishing and deploying"


HELD = "Held"

#
# A job that holds a queue and does not finish by itself (review 26-10-29,
# Q07/R05, A3): "try again when it has finished" sent somebody to wait for
# nothing. Said by every route and form a busy queue meets.
#
HELD_BUSY = (
    "A job held after a restart or a restore holds the queue here."
    " It waits for an admin's Run or Discard on Events → Jobs."
)
NO_WORKER_BUSY = "The job that holds the queue here has no worker; see Events → Jobs."

#
# How long a running job's lease may have run out before it is said to have
# no worker (review 26-10-29, Q01/R01). A living worker settles a lease run
# out on its next turn. What it waits for longer is a helper behind its socket
# whose client gave up - or evidence it cannot read. Such a helper works on
# for its longest run, from its start: a worker stopped under it takes its
# client with it (one control group) and lets the lease run out at once, while
# the helper works on in its own unit and a node restore's four sessions of
# ten minutes, a rollback's wait and a cluster read take about 45 minutes
# (review 26-10-29, B5/C03). systemd bounds only a helper's start. Past this
# the worker is gone, or waits for what will not come by itself.
# `test_operations` holds it to every such helper's longest run.
#
NO_WORKER_AFTER = timedelta(minutes=50)
NO_WORKER = "No worker"


def no_worker(job: Job, now: datetime, *, writes: bool) -> bool:
    """Running, not held, and no worker has held its lease for `NO_WORKER_AFTER`.

    Nor any other job meanwhile: a worker that runs one under a living lease is
    alive, and settles this one when that one ends (review 26-10-29, A2). Nor
    with writes off, when no job moves on purpose and the worker judges none
    (D2): a job that was running when they were switched off stands still.
    """

    return (
        writes
        and job.state == "running"
        and not job.waits_for_decision
        and not job.worker_busy
        and job.lease_lapsed_since is not None
        and now - job.lease_lapsed_since > NO_WORKER_AFTER
    )


#
# How long a queued job may wait before it is said that no worker takes it
# (Needs attention's row of the worker, and a node restore's page).
#
WORKER_WAITING = timedelta(minutes=10)
NOT_TAKEN = "No worker has taken this job; see Events → Jobs."


def not_taken(job: Job, now: datetime, *, writes: bool, pause: object | None) -> bool:
    """Queued, not held, and no worker has taken it for `WORKER_WAITING`.

    Not while a living worker runs another job (`worker_busy`), with writes off,
    or while a release pauses the claims: the worker then does as it should.
    The queue holds one active job per cluster, so a waiting job is only ever
    behind other clusters' jobs.
    """

    return (
        writes
        and pause is None
        and job.state == "pending"
        and not job.waits_for_decision
        and not job.worker_busy
        and now - job.created_at > WORKER_WAITING
    )


def not_finishing(job: Job | None, now: datetime, *, writes: bool) -> str | None:
    """The sentence for a queue's job that does not finish by itself, or None."""

    if job is None:
        return None
    if job.waits_for_decision:
        return HELD_BUSY
    if no_worker(job, now, writes=writes):
        return NO_WORKER_BUSY
    return None


def running_label(job: Job, now: datetime | None = None, *, writes: bool) -> str:
    """What a cluster's job is called while it is pending or running.

    A job held after a restart waits for an administrator's Run or Discard, and
    is not doing what its operation says; it was drawn as "Deploying" with a
    spinner for as long as nobody answered (review 2026-10-22, 1B-4). Nor is
    one no worker holds (review 26-10-29, A3).
    """

    if job.waits_for_decision:
        return HELD
    if no_worker(job, now or datetime.now(UTC), writes=writes):
        return NO_WORKER
    if job.operation == "changes_publish" and deploys(job):
        return PUBLISH_AND_DEPLOY
    if named := action_names(job):
        return named[1]
    return RUNNING_LABELS.get(job.operation, job.operation)
