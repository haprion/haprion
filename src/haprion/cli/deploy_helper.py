"""The privileged half of `haprion-deploy` - the whole reconcile loop.

Takes no arguments; the cluster and the two options arrive as a structured
request on stdin. Same form and same reason as the other helpers: PRIVILEGE.md
forbids wildcards in argument matching, so a rule naming a cluster is not
available, and one no-argument rule covers every cluster.

Why the WHOLE loop is inside the boundary
-----------------------------------------
Publishing splits cleanly: the caller previews, root writes once. Deploy does
not. It is privileged read, decide, privileged mutate, privileged read, decide
again - and the decisions depend on readings only root can take. Split per step,
the caller would cross the boundary four or five times in one rollout, and an
operator would be asked for a password in the middle of it. The tempting fix for
that is a blanket NOPASSWD rule, which would be a real loss: this is the command
that reaches the nodes.

So the loop runs here, once, and streams its progress to stdout as it goes. The
caller inherits that stream and adds nothing to it.

What it still does not trust
----------------------------
The cluster name is validated here, the target is resolved here from the
published tree rather than accepted from the caller, and the status is collected
by the existing status helper rather than passed in. Nothing the unprivileged
half looked up is used as the basis for what happens to a node.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import BinaryIO, TextIO, cast

from haprion import exit_codes, file_state, node_ssh
from haprion.certificates import (
    BLOCKLIST_DIRECTORY,
    VPATCH_DIRECTORY,
    CertificateError,
    target_for,
)
from haprion.cluster_lock import DEFAULT_LOCK_ROOT, LockBusy, hold
from haprion.cluster_status import ClusterStatus, NodeStatus, parse_status
from haprion.config import (
    DEFAULT_POLICY_PATH,
    Cluster,
    ConfigError,
    DeployIdentity,
    load_policy,
    load_runtime_config,
)
from haprion.deploy_plan import Outcome, ReleaseTarget
from haprion.deploy_run import OPERATION as DEPLOY_OPERATION
from haprion.deploy_run import Budget, CertificatePreflight, DeployRun, ReadStatus, TriggerNode, run
from haprion.envelope import failure, new_request_id
from haprion.helper_protocol import (
    HelperProtocolError,
    JsonValue,
    Lifeline,
    config_error_code,
    read_helper_request,
    require_no_arguments,
    write_document,
)
from haprion.labels import counted
from haprion.release_install import prune_releases
from haprion.status_collect import (
    STATUS_TIMEOUT_SECONDS,
    ask_node,
    collect,
    read_references_published,
    read_target,
    read_traffic_published,
    read_vpatch_published,
)

OPERATION = "deploy_cluster"
PARAMETERS = frozenset({"allow_vip_unknown", "json", "expected_version"})
FLAGS = ("allow_vip_unknown", "json")


#
# How long one node may take to pull, validate, start its WAF engine and
# reload (review 2026-10-03, I3). The lifeline is read between nodes, so a call
# that never returned held the worker - and the cluster lock - for ever. A node
# measured at a few seconds; five minutes is a stop, not a schedule.
#
TRIGGER_TIMEOUT_SECONDS = 300
#
# The run's whole time (review 2026-10-22, 6-9): the worker gives a deploy job
# 900 s, and 60 s of that is left for the last reading and the answer. A node
# is started only with its trigger and the reading after it still inside.
#
RUN_BUDGET_SECONDS = 840.0
BUDGET = Budget(
    seconds=RUN_BUDGET_SECONDS,
    node_step=TRIGGER_TIMEOUT_SECONDS + STATUS_TIMEOUT_SECONDS,
    reading=STATUS_TIMEOUT_SECONDS,
)


def _validate(parameters: Mapping[str, JsonValue]) -> None:
    for key in FLAGS:
        value = parameters.get(key, False)
        if not isinstance(value, bool):
            raise HelperProtocolError(f"{key} must be a boolean")
    expected = parameters.get("expected_version")
    if expected is not None and (
        not isinstance(expected, int) or isinstance(expected, bool) or expected < 1
    ):
        raise HelperProtocolError("expected_version must be a positive integer")


def read_status(cluster: Cluster, identity: DeployIdentity) -> ClusterStatus:
    """Collected by the same code the status command uses, in this process.

    This used to shell out to the standalone `haproxy-status-root` script, back
    when that script was the only implementation. Now that collecting a cluster
    lives in the package, calling it directly is what keeps the guarantee the
    subprocess was there to provide: the status command and the deploy command
    read one pair through one collector, so they cannot come to different
    conclusions about it.

    The target is left out here. What this needs is the reading; which release
    the nodes ought to be on is decided once by the caller below and passed to
    the loop, so a rollout cannot be measured against a target that changed
    underneath it mid-run.
    """

    report = collect(
        cluster.nodes, lambda node: ask_node(node, identity), target=None, vip=cluster.vip
    )
    return parse_status(report.as_envelope(cluster.cluster_id, request_id=new_request_id()))


def prune_published_releases(
    cluster: Cluster, outcome: DeployRun, target: ReleaseTarget, stream: TextIO
) -> None:
    """Clean up the manager's published releases after the run (D5).

    Which releases may go depends on what the nodes run. The run's last reading
    says it when the rollout finished: every node then carries the target. A
    reading of its own would fall in the 60 s the budget keeps for the answer
    (review 26-10-30, E4), so any other outcome removes none of the finished
    releases - one of the nodes may run any of them. Stages an interrupted
    install left go regardless. Never a reason to fail a deploy that has
    already finished.
    """

    running = {target.hash} if outcome.report.outcome is Outcome.DONE else None
    try:
        removed = prune_releases(Path(cluster.publish_path), running=running)
    except OSError as exc:
        stream.write(f"Old releases were not cleaned up: {exc}\n")
        return
    if removed:
        stream.write(f"Removed {counted(len(removed), 'old published release')}.\n")


def trigger_node(node: NodeStatus, identity: DeployIdentity, writer: TextIO) -> int:
    """Ask one node to pull and reload. Its output is the operator's.

    The account and the key come from the runtime policy. Neither is compiled
    in: both identify a real installation, and this repository is meant to be
    public.
    """

    return run_trigger(
        node_ssh.ssh_argv(identity.key, identity.user, node.mgmt_host), node.name, writer
    )


#
# A terminal acts on control characters - an escape sequence can move the
# cursor, rewrite what is shown or set the window's title - and the node's
# words are the node's: written to an operator's terminal as they came, a
# compromised node could make a failed step read as a passed one (review
# 2026-10-22, 5-15). Line breaks and tabs stay; every other C0 and C1 control
# is shown as its escape.
#
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _shown(text: str) -> str:
    return _CONTROL.sub(lambda found: f"\\x{ord(found.group()):02x}", text)


def run_trigger(argv: list[str], node: str, writer: TextIO) -> int:
    """Run one node's forced command within its time; the node's own words go to `writer`.

    A call that runs out of time is a failed step, never a success: what the
    node did is read back from its status afterwards, as after any failed step,
    and its activation marker (F2) keeps a half-finished change visible there.
    """

    try:
        completed = node_ssh.run_bounded(argv, timeout=TRIGGER_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired as expired:
        for part in (expired.stdout, expired.stderr):
            if part:
                text = part.decode(errors="replace") if isinstance(part, bytes) else part
                writer.write(_shown(text.rstrip()) + "\n")
        writer.write(
            f"{node} gave no answer within {TRIGGER_TIMEOUT_SECONDS} seconds; "
            "its status decides what it runs\n"
        )
        return exit_codes.TIMED_OUT
    if completed.stdout:
        writer.write(_shown(completed.stdout.rstrip()) + "\n")
    if completed.stderr:
        writer.write(_shown(completed.stderr.rstrip()) + "\n")
    return completed.returncode


def main(
    argv: list[str] | None = None,
    *,
    policy_path: Path = DEFAULT_POLICY_PATH,
    input_stream: BinaryIO | None = None,
    output_stream: TextIO | None = None,
    error_stream: TextIO | None = None,
    require_secure: bool = True,
    require_root: bool = True,
    lock_root: Path = DEFAULT_LOCK_ROOT,
    status_reader: ReadStatus | None = None,
    node_trigger: TriggerNode | None = None,
) -> int:
    argv = sys.argv[1:] if argv is None else argv
    writer: TextIO = output_stream or sys.stdout
    errors: TextIO = error_stream or sys.stderr

    try:
        require_no_arguments(argv)
        if require_root and os.geteuid() != 0:
            raise HelperProtocolError(
                "haprion-deploy-helper must run as root", exit_code=exit_codes.NOT_ROOT
            )
        request = read_helper_request(
            input_stream or sys.stdin.buffer,
            expected_operation=OPERATION,
            allowed_parameter_keys=PARAMETERS,
            lifeline=True,
        )
    except HelperProtocolError as exc:
        #
        # Deliberately stderr only. JSON mode is a parameter of the request, and
        # so are the operation, cluster and request ID an envelope would have to
        # be bound to; a request that failed to parse supplies none of them. An
        # envelope invented here could not be bound to the caller's job and would
        # be rejected as somebody else's answer - correctly - so there is nothing
        # honest to write on stdout.
        #
        errors.write(f"ERROR: {exc}\n")
        return exc.exit_code

    allow_vip_unknown = bool(request.parameters.get("allow_vip_unknown", False))
    #
    # Exactly true: JSON mode is itself one of the parameters checked below.
    #
    json_mode = request.parameters.get("json") is True
    expected_version = request.parameters.get("expected_version")

    def refuse(code: str, message: str, exit_code: int) -> int:
        """End the run with a result, not just an exit code.

        Everything below this point knows which job it belongs to, so every exit
        can carry the envelope the contract promises on every path. Without it a
        worker sees an unparseable answer and stores `unknown` - "this may have
        taken effect" - for a refusal that provably changed nothing.
        """

        #
        # The code beside the message, not instead of it. The terminal, the jobs
        # page and the audit trail then name the same string for the same
        # failure, so "what my window said" and "what the page says" can be put
        # side by side without guessing. Added 2026-08-31 as F1b.
        #
        errors.write(f"ERROR: [{code}] {message}\n")
        if json_mode:
            write_document(
                writer,
                failure(
                    operation=DEPLOY_OPERATION,
                    cluster=request.cluster,
                    request_id=request.request_id,
                    code=code,
                    message=message,
                    exit_code=exit_code,
                ),
                exit_code,
            )
        return exit_code

    try:
        _validate(request.parameters)
    except HelperProtocolError as exc:
        return refuse("bad_input", str(exc), exit_codes.USAGE)

    try:
        policy = load_policy(policy_path, require_secure=require_secure)
        cluster = load_runtime_config(policy, require_secure=require_secure).cluster(
            request.cluster
        )
    except ConfigError as exc:
        return refuse(
            config_error_code(exc.exit_code),
            str(exc),
            exc.exit_code,
        )

    identity = policy.deploy_identity
    if identity is None and node_trigger is None:
        #
        # Named rather than guessed. There is no default account here: a wrong
        # guess would reach a node as the wrong identity, and a compiled-in right
        # one would put a real account name in a repository meant to be public.
        #
        return refuse(
            "dependency_unavailable",
            "no deploy identity is configured. Add deploy_identity with "
            "'user' and 'key' to the runtime policy.",
            exit_codes.CONFIG,
        )

    #
    # The certificates, CA files and blocklists the release references: what
    # §6.4 calls the deploy preflight. The loop compares each readable node
    # against these bytes and blocks, naming `cert-deploy`, when a node is
    # behind. The comparison uses the same reader `cert-deploy` reconciles
    # with, so the two commands cannot disagree about what a node should
    # carry. Which files, and their bytes, are read under the lock below,
    # with the release (code review 26-12-12, A2): one moment, not two, when a
    # certificate is renewed while the deploy starts.
    #
    # Without a certificate root the check cannot be made and is not made,
    # which matches the publish-time coverage check - but unlike that one it
    # says so, in the rollout text and in the result's warnings.
    #
    preflight: CertificatePreflight | None = None
    referenced = (*cluster.certificate_ids, *cluster.authority_ids)
    next_command = f"haprion-cert-deploy -c {request.cluster}"
    directory = policy.certificate_directory(cluster.cluster_id)
    #
    # The blocklists the timer wrote for the cluster (B500) are checked the
    # same way, and so are the virtual patches (B628), so a cluster with
    # either and no certificate is checked too.
    #
    checked = bool(
        cluster.certificate_ids
        or cluster.authority_ids
        or (
            directory is not None
            and any(
                file_state.is_dir(directory / name)
                for name in (BLOCKLIST_DIRECTORY, VPATCH_DIRECTORY)
            )
        )
    )
    if checked and directory is None:
        preflight = CertificatePreflight(
            target=None, referenced=referenced, next_command=next_command
        )

    #
    # In JSON mode the human-readable stream goes to stderr rather than being
    # interleaved with the result: a reader parsing stdout must not have to skip
    # past progress lines to find the document. It used to be thrown away, and a
    # node that refused a release was then only `deploy_failed` on the jobs page
    # while its own sentence - why it rolled back - was lost (26-10-03). On
    # stderr it is the job's diagnostics.
    #
    stream: TextIO = errors if json_mode else writer

    status_identity = policy.status_identity
    if status_identity is None and status_reader is None:
        #
        # Not defaulted to the deploy identity, however convenient that would
        # be here. Reading a node and changing one are separate identities on
        # purpose, and quietly reading with the identity that can act would
        # dissolve that separation at exactly the moment nobody is looking.
        #
        return refuse(
            "dependency_unavailable",
            "no status identity is configured. Add status_identity with "
            "'user' and 'key' to the runtime policy.",
            exit_codes.CONFIG,
        )

    read: ReadStatus = status_reader or (
        lambda: read_status(cluster, cast(DeployIdentity, status_identity))
    )

    def default_trigger(node: NodeStatus) -> int:
        assert identity is not None  # noqa: S101 - guarded above, stated for the reader
        return trigger_node(node, identity, stream)

    trigger: TriggerNode = node_trigger or default_trigger

    #
    # Watched only if the caller said it is holding the stream. A caller that
    # said nothing has already closed it, and watching that would read the
    # closure as "let go" and stop before the first node.
    #
    lifeline = Lifeline.take(input_stream or sys.stdin.buffer) if request.lifeline else None
    if lifeline is not None:
        lifeline.watch()

    try:
        with hold(request.cluster, operation="deploy", root=lock_root):
            #
            # Read here, under the lock, and never taken from the caller: root
            # decides what is published. The caller's version is a condition on
            # that reading, not a description of it - so a job queued while the
            # version was A cannot roll out B that somebody published since.
            #
            target = read_target(Path(cluster.publish_path), cluster.node_path)
            #
            # Nothing published is nothing to roll out (Fas 18, finding 60): a
            # node asked to fetch a release that does not exist failed with
            # rsync's words, after the first node had been touched. Said here,
            # before any node is asked anything.
            #
            if target is None:
                return refuse(
                    "nothing_published",
                    f"nothing is published for {request.cluster} yet. No node was touched; "
                    "publish a change first.",
                    exit_codes.BLOCKED,
                )
            if expected_version is not None and (target.version != expected_version):
                now = f"v{target.version}"
                return refuse(
                    "expected_target_changed",
                    f"the published version is now {now}, not v{expected_version}, which this "
                    "deploy was started for. No node was touched; look at the new version and "
                    "deploy again.",
                    exit_codes.BLOCKED,
                )
            #
            # Only what the published release names is asked of the nodes: a
            # CA or a list nothing uses yet blocks nothing, and a certificate
            # renewed since the publish is checked as it is now. A release
            # that cannot be read keeps everything the cluster carries in the
            # check, as does one whose certificates its text does not tell.
            #
            # A certificate the manager itself does not have is refused here
            # with the code `cert-deploy` uses for the same fault, because
            # that command would fail identically and sending somebody to it
            # would be a loop.
            #
            if checked and directory is not None:
                named = read_references_published(Path(cluster.publish_path), cluster.node_path)
                try:
                    preflight = CertificatePreflight(
                        target=target_for(
                            cluster,
                            directory,
                            certificates=None if named is None else named.certificates,
                            authorities=None if named is None else named.authorities,
                            blocklists=None if named is None else named.blocklists,
                            vpatch=read_vpatch_published(
                                Path(cluster.publish_path), cluster.node_path
                            )
                            is not False,
                        ),
                        referenced=referenced,
                        next_command=next_command,
                    )
                except CertificateError as exc:
                    return refuse("certificate_missing", str(exc), exit_codes.BLOCKED)
            outcome = run(
                read,
                trigger,
                stream,
                target=target,
                allow_vip_unknown=allow_vip_unknown,
                lifeline=lifeline,
                preflight=preflight,
                logs_traffic_stream=(
                    read_traffic_published(Path(cluster.publish_path), cluster.node_path) is True
                ),
                budget=BUDGET,
            )
            prune_published_releases(cluster, outcome, target, stream)
    except LockBusy as exc:
        return refuse("operation_locked", str(exc), exc.exit_code)

    if json_mode:
        write_document(
            writer,
            outcome.report.as_envelope(request.cluster, request_id=request.request_id),
            outcome.exit_code,
        )
    return outcome.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
