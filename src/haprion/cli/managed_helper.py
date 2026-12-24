"""The publishing loop behind the helper that replaces part of ``managed/``.

The application-owned layer - the network description, the cluster's settings
and the proxy objects - is written by one helper since B257, the one that
publishes saved changes. Until then three helpers wrote it, one document each,
and what they did with a document once it was read lived here once, so a fix
was a fix to all three (Fas 15's review, F3). The loop stays apart from the
helper for the same reason it was written: the dirty worktree, the head the
request was built on, the retry that finds its own version, the sandbox, the
TLS defaults, the commit and the release are decided here, and a helper says
only which words its refusals use, how its parameters are read, and what it
puts into ``managed/``.
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, BinaryIO, TextIO

from haprion import advanced, exit_codes, file_state, handwritten, labels, release_checks
from haprion.candidate_validation import (
    DERIVED_LIMITS,
    VALIDATION_CERTIFICATE,
    SandboxValidator,
    candidate_from_files,
    prepare_run_root,
    read_validation_certificate,
    validate_candidate,
)
from haprion.cli import publish_helper
from haprion.cli.helper_guard import guarded
from haprion.cli.publish_helper import not_written_out
from haprion.cluster_lock import hold
from haprion.config import Cluster, ConfigError, PathPolicy, load_policy, load_runtime_config
from haprion.envelope import envelope, failure
from haprion.git_command import GitError
from haprion.helper_protocol import (
    MAX_REQUEST_BYTES,
    HelperProtocolError,
    HelperRequest,
    JsonValue,
    config_error_code,
    read_helper_request,
    require_no_arguments,
    write_document,
)
from haprion.managed_network import location as network_location
from haprion.managed_publish import GENERATED_PREFIX, MANAGED_PREFIX
from haprion.release_install import (
    DEPLOYMENT_REQUIRED_AFTER_INSTALL,
    ChangeOwner,
    install_release,
)
from haprion.release_layout import (
    ReleaseMetadata,
    build_node_artifact,
    build_release_index,
)
from haprion.repo_health import unsaved_paths
from haprion.repo_snapshot import (
    build_candidate_tree,
    commit_and_swap,
    committed_snapshot,
    first_parent,
    read_tree_files,
    resolve_head,
)
from haprion.status_collect import read_target
from haprion.version_history import (
    MAX_COMMENT_BYTES,
    comment_problem,
    count_versions,
    managed_left_behind,
    recorded_on,
    request_names,
    stopped_before_the_files,
    version_message,
    write_managed_out,
    write_out,
)

COMMIT_ID = re.compile(r"^[0-9a-f]{40}$")
TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
SUDO = "/usr/bin/sudo"


@dataclass(frozen=True, slots=True)
class Words:
    """What one helper is called, and how its refusals read.

    Kept per helper because the sentence is what the person reads on the page
    they published from: "these objects were loaded" on the objects page, "this
    network page was read" on the network page.
    """

    operation: str
    #
    # The version's subject, before the comment.
    #
    message: str
    #
    # "helper must run as root" is prefixed with this.
    #
    helper: str
    #
    # Completes "Publish or discard them before ...".
    #
    doing: str
    moved: str
    invalid: str


class Refusal(Exception):
    """An answer about the document itself, raised while it is applied."""

    def __init__(self, code: str, message: str, exit_code: int):
        super().__init__(message)
        self.code = code
        self.exit_code = exit_code


@dataclass(frozen=True, slots=True)
class Change:
    """One request, read: what it is fenced on, and what it does to ``managed/``.

    `apply` takes the committed base's files and returns the complete managed
    snapshot, or raises `Refusal`. It is not called on a retry: the request's
    own version already holds what it asked for, and asking again is not always
    a no-op - a removal asked twice is a removal of something that is gone.
    For a publish of handwritten files it is `publish_helper.Remake`: given the
    tree with the new files, None when its generated configuration is current.

    `named` is added to the result, for a helper whose version is worth naming
    in more words than a hash. `on_retry` adds what `apply` would have named
    that can be said without applying anything, so a retry's result is not
    quieter than the first run's.
    """

    expected_head: str
    comment: str
    apply: Callable[[Mapping[str, bytes]], Mapping[str, bytes] | None]
    named: Mapping[str, Any] = field(default_factory=dict)
    on_retry: Callable[[], Mapping[str, Any]] | None = None
    check: bool = False
    """Ask everything and write nothing: the answer says whether it would publish (K05)."""
    handwritten: str | None = None
    """The fingerprint of the draft's `core/` and `manual/` to publish, and nothing else (B529)."""


class Refuse:
    """Write the one valid failure envelope once the request is known."""

    def __init__(self, operation: str, request: HelperRequest, output: TextIO, errors: TextIO):
        self.operation = operation
        self.request = request
        self.output = output
        self.errors = errors

    def __call__(
        self, code: str, message: str, exit_code: int, details: dict[str, Any] | None = None
    ) -> int:
        self.errors.write(f"ERROR: [{code}] {message}\n")
        return write_document(
            self.output,
            failure(
                operation=self.operation,
                cluster=self.request.cluster,
                request_id=self.request.request_id,
                code=code,
                message=message,
                exit_code=exit_code,
                details=details,
            ),
            exit_code,
        )


def text(parameters: Mapping[str, JsonValue], key: str, *, limit: int) -> str:
    value = parameters.get(key)
    if not isinstance(value, str) or not value:
        raise HelperProtocolError(
            f"parameters.{key} must be a non-empty string", exit_code=exit_codes.REFUSED
        )
    if len(value.encode("utf-8")) > limit:
        raise HelperProtocolError(f"parameters.{key} is too long", exit_code=exit_codes.REFUSED)
    return value


def flag(parameters: Mapping[str, JsonValue], key: str) -> bool:
    """An override somebody had to ask for, absent by default.

    Only a real boolean. A string "false" arriving as true is exactly how an
    override turns itself on without anybody deciding to.
    """

    value = parameters.get(key, False)
    if not isinstance(value, bool):
        raise HelperProtocolError(
            f"parameters.{key} must be true or false", exit_code=exit_codes.REFUSED
        )
    return value


def fence(parameters: Mapping[str, JsonValue]) -> tuple[str, str]:
    """The head the request was built on, and the comment its version carries."""

    expected_head = text(parameters, "expected_head", limit=40)
    if not COMMIT_ID.fullmatch(expected_head):
        raise HelperProtocolError(
            "parameters.expected_head must be a full commit ID", exit_code=exit_codes.REFUSED
        )
    comment = text(parameters, "comment", limit=MAX_COMMENT_BYTES)
    problem = comment_problem(comment)
    if problem:
        raise HelperProtocolError(f"parameters.comment {problem}", exit_code=exit_codes.REFUSED)
    return expected_head, comment


def _only_managed(paths: tuple[str, ...]) -> bool:
    """Whether every path is the application's own layer."""

    return bool(paths) and all(path.startswith(MANAGED_PREFIX) for path in paths)


def handwritten_waiting(cluster: str, found: tuple[handwritten.Pending, ...], *, doing: str) -> str:
    """The refusal of a publish while files written by hand are not published (B529).

    Worded for both readers - the interface's page and the terminal - with the
    files named as the reader names them (B530), so the person knows what is
    waiting and where it is published.
    """

    one = len(found) == 1
    return (
        f"{labels.noun(len(found), 'file').capitalize()} in core/ or manual/ changed by hand "
        f"{'is' if one else 'are'} not published: {handwritten.listed_paths(found)}. Publish "
        f"{'it' if one else 'them'} first, on the page Handwritten changes or with "
        f'haprion-publish -c {cluster} "<comment>", before {doing}.'
    )


def outside_layers(repo: Path) -> tuple[str, ...]:
    """What `git status` names outside `core/` and `manual/`, which the reader answers for."""

    return unsaved_paths(repo, *handwritten.LAYERS)


def handwritten_refusal(
    repo: Path, head: str, cluster: str, *, doing: str
) -> tuple[str, str, int] | None:
    """Why a publish waits for the files written by hand, or None when nothing does (B530).

    The reader's answer, the one the page, *Needs attention* and
    `haprion-config-status` give: git's own view of `core/` and `manual/` -
    a mode, an index staged by hand - is not work waiting, and refusing on it
    left a refusal nobody could act on (H02).
    """

    try:
        draft, _ = handwritten.read_draft(repo, head)
    except handwritten.HandwrittenUnreadable as exc:
        return "handwritten_unavailable", str(exc), exc.exit_code
    except handwritten.HandwrittenError as exc:
        return (
            "handwritten_invalid",
            f"core/ or manual/ holds something no publish can take: {exc} Fix it before {doing}.",
            exit_codes.BLOCKED,
        )
    if draft.pending:
        return (
            "dirty_worktree",
            handwritten_waiting(cluster, draft.pending, doing=doing),
            exit_codes.BLOCKED,
        )
    return None


def network_of(base_files: Mapping[str, bytes], *, doing: str) -> bytes:
    """The committed network description, carried through untouched.

    Its absence is not something another helper may paper over with a default:
    the generated layer would be rebuilt against invented addresses.
    """

    document = base_files.get(network_location())
    if document is None:
        raise Refusal(
            "network_missing",
            f"this cluster has no network description yet. Publish one before {doing}.",
            exit_codes.BLOCKED,
        )
    return document


def _result(
    *,
    cluster: str,
    changed: bool,
    version: int,
    commit: str,
    published_at: str | None,
    comment: str,
    release: str,
    already_current: bool,
    named: Mapping[str, Any],
) -> dict[str, Any]:
    return {
        "changed": changed,
        "version": version,
        "hash": commit,
        "published_at": published_at,
        "comment": comment,
        "deployment_required": DEPLOYMENT_REQUIRED_AFTER_INSTALL,
        "next_command": f"haprion-deploy -c {cluster}",
        "release": release,
        "already_current": already_current,
        **named,
    }


def _checked(
    words: Words,
    request: HelperRequest,
    repo: Path,
    head: str,
    change: Change,
    named: Mapping[str, Any],
    *,
    changed: bool,
    output: TextIO,
) -> int:
    """The answer to a `check`: what the publish would do, with nothing done.

    The version and hash are the head the change was checked against; no
    version or release exists for it, and the result says so.
    """

    return write_document(
        output,
        envelope(
            operation=words.operation,
            outcome="done",
            cluster=request.cluster,
            request_id=request.request_id,
            result={
                **_result(
                    cluster=request.cluster,
                    changed=changed,
                    version=count_versions(repo, head),
                    commit=head,
                    published_at=None,
                    comment=change.comment,
                    release="not installed: checked only",
                    already_current=False,
                    named=named,
                ),
                "deployment_required": False,
                "checked_only": True,
            },
        ),
        0,
    )


CHECK_OBJECTS = "haprion-check-objects-"
STALE_CHECK_OBJECTS_SECONDS = 3600


def _sweep_stale_check_objects() -> None:
    """Remove object directories a killed check left behind (KILL cannot be caught).

    Only this account's, only older than an hour: a check of another cluster
    holds its own lock and may be using a fresh one.
    """

    root = Path(tempfile.gettempdir())
    now = time.time()
    try:
        candidates = list(file_state.glob(root, CHECK_OBJECTS + "*"))
    except OSError:
        return
    for path in candidates:
        try:
            info = path.lstat()
            if (
                file_state.is_symlink(path)
                or not file_state.is_dir(path)
                or info.st_uid != os.geteuid()
                or now - info.st_mtime < STALE_CHECK_OBJECTS_SECONDS
            ):
                continue
        except OSError:
            continue
        shutil.rmtree(path, ignore_errors=True)


def _terminated(signum: int, _frame: object) -> None:
    raise SystemExit(128 + signum)


@contextmanager
def _check_objects(check: bool) -> Iterator[Path | None]:
    """A check builds the candidate's tree in a directory of its own, so the repository keeps no objects for a version that was never made (W06).

    TERM, which a timeout sends, ends the process through the cleanup instead of
    leaving the directory (Z03).
    """

    if not check:
        yield None
        return
    _sweep_stale_check_objects()
    scratch: Path | None = None
    on_main_thread = threading.current_thread() is threading.main_thread()
    if on_main_thread:
        # `None` is what a handler Python did not install is reported as; the default is what it is then.
        installed = signal.getsignal(signal.SIGTERM)
        previous = signal.SIG_DFL if installed is None else installed
        signal.signal(signal.SIGTERM, _terminated)
    try:
        scratch = Path(tempfile.mkdtemp(prefix=CHECK_OBJECTS))
        yield scratch
    finally:
        if on_main_thread:
            signal.signal(signal.SIGTERM, previous)
        if scratch is not None:
            shutil.rmtree(scratch, ignore_errors=True)


def _publish(
    *,
    words: Words,
    request: HelperRequest,
    names: tuple[str, str],
    cluster: Cluster,
    change: Change,
    output: TextIO,
    run_root: Path,
    require_secure: bool,
    validator: SandboxValidator,
    group: str,
    change_owner: ChangeOwner,
    clock: Callable[[], datetime],
    refuse: Refuse,
) -> int:
    if change.handwritten is not None:
        return _publish_handwritten(
            words=words,
            request=request,
            names=names,
            cluster=cluster,
            change=change,
            output=output,
            run_root=run_root,
            require_secure=require_secure,
            validator=validator,
            group=group,
            change_owner=change_owner,
            clock=clock,
            refuse=refuse,
        )
    repo = cluster.config_path
    branch, head = resolve_head(repo)
    #
    # Moved by this request's own version is not moved: that is a run which
    # committed and stopped before its release was installed, retried. It takes
    # the unchanged path with nothing applied again.
    #
    retry = head != change.expected_head and recorded_on(
        repo, head, base=change.expected_head, request_id=request.request_id
    )
    dirty = outside_layers(repo)
    #
    # A stopped version is asked whatever the files show: one that changed
    # core/ would otherwise read as a hand edit to the reader (B530).
    #
    of_handwritten = bool(dirty) and managed_left_behind(repo, head)
    if (
        of_handwritten
        or (dirty and retry and _only_managed(dirty))
        or (unsaved_paths(repo) and stopped_before_the_files(repo, head))
    ):
        #
        # The run stopped between its commit and writing the worktree out, so
        # the application's own layer still shows the version before. Written
        # out now, as that run would have; anything a person changed is
        # outside managed/ and still refuses (review 26-10-24, 01-03). The same
        # for a version some other request recorded and stopped on, when the
        # draft is exactly the version before it (review 26-10-30, E5).
        #
        if change.check:
            #
            # A check changes nothing, and writing the files out is a change: it
            # says what the publish would do first (W06).
            #
            return refuse(
                "dirty_worktree",
                "an earlier publish stopped before it wrote its files out. A publish writes them "
                "out and goes on; a check leaves them as they are. Run the same request without the check first.",
                exit_codes.BLOCKED,
            )
        #
        # Only what that version changed is written out, so a file changed by
        # hand meanwhile stays as it is (B530, H03). One that cannot be merged
        # leaves the refusal below.
        #
        parent = first_parent(repo, head)
        if of_handwritten:
            #
            # A publish of handwritten files has them in the draft already;
            # only its managed/ was left (26-12-24).
            #
            write_managed_out(repo, head)
        elif parent is not None:
            try:
                write_out(repo, parent, head)
            except GitError as exc:
                return refuse(
                    "publish_incomplete", not_written_out(repo, head, exc), exit_codes.BLOCKED
                )
        dirty = outside_layers(repo)
    if dirty:
        return refuse(
            "dirty_worktree",
            f"there are unsaved changes in the cluster worktree outside core/ and manual/: "
            f"{handwritten.named_paths(dirty)}. Publish or discard them before {words.doing}.",
            exit_codes.BLOCKED,
        )
    waiting = handwritten_refusal(repo, head, request.cluster, doing=words.doing)
    if waiting is not None:
        return refuse(*waiting)
    if not change.check:
        handwritten.settle_index(repo, head)
    if head != change.expected_head and not retry:
        return refuse("expected_target_changed", words.moved, exit_codes.BLOCKED)

    #
    # A check builds the candidate's tree in a directory of its own, so the
    # repository keeps no objects for a version that was never made (W06).
    #
    with _check_objects(change.check) as scratch:
        if retry:
            snapshot = committed_snapshot(repo, head)
            named: Mapping[str, Any] = {
                **change.named,
                **(change.on_retry() if change.on_retry else {}),
            }
        else:
            try:
                managed = change.apply(read_tree_files(repo, head))
            except Refusal as exc:
                return refuse(exc.code, str(exc), exc.exit_code)
            named = dict(change.named)
            if managed is None:
                raise AssertionError("only a publish of handwritten files may have nothing to make")
            snapshot = build_candidate_tree(
                repo, head, managed, prefixes=(MANAGED_PREFIX,), objects=scratch
            )
        published_files = read_tree_files(repo, snapshot.tree, objects=scratch)
    artifact = build_node_artifact(published_files)
    index = build_release_index(published_files)

    #
    # Checked on the bytes about to be published, so a refusal describes what
    # would have gone out. On the unchanged path because an unchanged tree is how
    # a retry arrives, and it must not install what the first attempt refused;
    # on a change after the sandbox, deliberately - a `core/haproxy.cfg` can be
    # both stale and syntactically broken, and the broken half is the one that
    # stops HAProxy from starting, so reporting the cipher list first would hide
    # it behind the smaller problem. And before the commit, so a refusal leaves
    # no version behind that a retry would then find unchanged and publish
    # without asking again.
    #
    def stale() -> release_checks.Problem | None:
        return release_checks.after_the_sandbox(
            published_files, cluster=request.cluster, config_path=str(cluster.config_path)
        )

    #
    # Before the sandbox, where HAProxy would refuse the same release in words
    # that name neither the file nor the line, and where it would start and
    # serve while every traffic record went nowhere (`release_checks`).
    #
    early = release_checks.before_the_sandbox(
        published_files, cluster=request.cluster, config_path=str(cluster.config_path)
    )
    if early is not None:
        return refuse(early.code, early.message, exit_codes.BLOCKED)

    def invalid() -> int | None:
        """The sandbox's verdict on the artifact, as a refusal; None when it passes."""

        certificate = read_validation_certificate(
            cluster.validation_certs / VALIDATION_CERTIFICATE, require_secure=require_secure
        )
        prepare_run_root(run_root, require_secure=require_secure)
        validation = validate_candidate(
            candidate_from_files(artifact, limits=DERIVED_LIMITS),
            run_root=run_root,
            certificate_ids=cluster.certificate_ids,
            authority_ids=cluster.authority_ids,
            validation_certificate=certificate,
            request_id=request.request_id,
            validator=validator,
        )
        #
        # `haproxy -c` names a generated file and a line; a line that came from
        # an object's advanced config is said again as that object's line, so
        # the person who pasted it can find it. The generated files carry the
        # mapping themselves (`advanced.block`).
        #
        generated = {
            path.removeprefix(GENERATED_PREFIX): content.decode("utf-8", "replace")
            for path, content in published_files.items()
            if path.startswith(GENERATED_PREFIX)
        }
        diagnostics, ignored = advanced.annotate(validation.diagnostics, generated)
        if not validation.valid:
            return refuse(
                "candidate_invalid", words.invalid, exit_codes.REFUSED, {"diagnostics": diagnostics}
            )
        if ignored:
            #
            # Valid, and still refused: a warning on a pasted line is HAProxy
            # saying it will ignore that line, and `-c` passes it. Publishing
            # would promise something the configuration does not do (B218).
            # Only here, where the text is published - a revert or a publish of
            # the core files is not the place to refuse an earlier text.
            #
            return refuse(
                "advanced_ignored",
                "HAProxy would ignore a line of an object's advanced config: "
                + ignored[0].split("parsing ", 1)[-1][:1500],
                exit_codes.REFUSED,
                {"diagnostics": diagnostics},
            )
        return None

    if snapshot.unchanged:
        #
        # A version whose release was never installed has never been checked
        # either: a new cluster's first version is committed when the cluster
        # is made and published after (B318, 26-10-16). Checked here before it
        # goes out; a retry of a version that was already checked and
        # installed is not checked again.
        #
        published = read_target(cluster.publish_path, cluster.node_path)
        if published is None or published.hash != head:
            refused = invalid()
            if refused is not None:
                return refused
        problem = stale()
        if problem is not None:
            return refuse(problem.code, problem.message, exit_codes.BLOCKED)
        if change.check:
            return _checked(words, request, repo, head, change, named, changed=False, output=output)
        metadata = ReleaseMetadata(
            cluster=request.cluster,
            version=count_versions(repo, head),
            commit=head,
            timestamp=clock().strftime(TIMESTAMP_FORMAT),
        )
        published_at = None
    else:
        refused = invalid()
        if refused is not None:
            return refused
        problem = stale()
        if problem is not None:
            return refuse(problem.code, problem.message, exit_codes.BLOCKED)
        if change.check:
            return _checked(words, request, repo, head, change, named, changed=True, output=output)

        commit = commit_and_swap(
            repo,
            branch=branch,
            tree=snapshot.tree,
            parent=head,
            message=version_message(
                f"{words.message}: {change.comment}", request.request_id, names
            ),
        )
        #
        # Written out, or the next publish reads this version's own files as an
        # unrelated dirty change - but only what the commit changed: the check
        # above was made before the sandbox, and a `sudoedit` since then is a
        # person's work, which a hard reset erased (B530, H03).
        #
        try:
            write_out(repo, head, commit)
        except GitError as exc:
            return refuse(
                "publish_incomplete", not_written_out(repo, commit, exc), exit_codes.BLOCKED
            )
        metadata = ReleaseMetadata(
            cluster=request.cluster,
            version=count_versions(repo, commit),
            commit=commit,
            timestamp=clock().strftime(TIMESTAMP_FORMAT),
        )
        published_at = metadata.timestamp

    installed = install_release(
        cluster.publish_path,
        node_path=cluster.node_path,
        artifact=artifact,
        index=index,
        metadata=metadata,
        group=group,
        change_owner=change_owner,
    )
    return write_document(
        output,
        envelope(
            operation=words.operation,
            outcome="done",
            cluster=request.cluster,
            request_id=request.request_id,
            result=_result(
                cluster=request.cluster,
                changed=not snapshot.unchanged,
                version=metadata.version,
                commit=metadata.commit,
                published_at=published_at,
                comment=change.comment,
                release=str(installed.release),
                already_current=installed.already_current,
                named=named,
            ),
        ),
        0,
    )


def _publish_handwritten(
    *,
    words: Words,
    request: HelperRequest,
    names: tuple[str, str],
    cluster: Cluster,
    change: Change,
    output: TextIO,
    run_root: Path,
    require_secure: bool,
    validator: SandboxValidator,
    group: str,
    change_owner: ChangeOwner,
    clock: Callable[[], datetime],
    refuse: Refuse,
) -> int:
    """The draft's `core/` and `manual/`, published as `haprion-publish` publishes them (B529).

    Read here, as root, with the reader the terminal's command uses, and taken
    only while they are still the files the page showed (`change.handwritten`).
    From there it is the terminal's publish itself (`publish_helper._publish`):
    the generated configuration made again for these files (`change.apply`) or
    carried over as it was, the same sandbox and checks, and afterwards only
    `managed/` written out - a file written again during the publish stays in
    the draft area as a change of its own, never erased.
    """

    repo = cluster.config_path
    _, head = resolve_head(repo)
    retry = head != change.expected_head and recorded_on(
        repo, head, base=change.expected_head, request_id=request.request_id
    )
    if head != change.expected_head and not retry:
        return refuse("expected_target_changed", words.moved, exit_codes.BLOCKED)
    if managed_left_behind(repo, head, own=retry):
        write_managed_out(repo, head)
    dirty = outside_layers(repo)
    if dirty:
        return refuse(
            "dirty_worktree",
            f"there are unsaved changes outside core/ and manual/: {handwritten.named_paths(dirty)}. "
            "Publish or discard them before publishing the files changed by hand.",
            exit_codes.BLOCKED,
        )
    if retry:
        #
        # This request's version is recorded and its release is not yet
        # installed. Finished with the version's own files, which is what the
        # first run published; anything changed by hand since stays in the
        # draft area as waiting (B530, H05). The index is pointed at the
        # version, which the first run did not get to (H02).
        #
        files = handwritten.published_layers(repo, head)
        handwritten.settle_index(repo, head)
        found = handwritten.pending(handwritten.published_layers(repo, change.expected_head), files)
    else:
        try:
            files = handwritten.read_layers(repo)
        except handwritten.HandwrittenUnreadable as exc:
            return refuse("handwritten_unavailable", str(exc), exc.exit_code)
        except handwritten.HandwrittenError as exc:
            return refuse("handwritten_invalid", str(exc), exc.exit_code)
        if handwritten.fingerprint(files) != change.handwritten:
            return refuse(
                "handwritten_changed",
                "the files in core/ or manual/ changed after the page was drawn. "
                "Nothing was published; read the page again before publishing.",
                exit_codes.BLOCKED,
            )
        found = handwritten.pending(handwritten.published_layers(repo, head), files)
    if not files:
        return refuse(
            "handwritten_invalid",
            "core/ and manual/ are empty; there is nothing to publish.",
            exit_codes.REFUSED,
        )
    return publish_helper._publish(
        request=request,
        names=names,
        cluster=cluster,
        files=dict(files),
        expected_head=head,
        comment=change.comment,
        output=output,
        run_root=run_root,
        require_secure=require_secure,
        validator=validator,
        group=group,
        change_owner=change_owner,
        clock=clock,
        refuse=refuse,
        remake=change.apply,
        operation=words.operation,
        named={
            **change.named,
            "handwritten": [{"path": item.path, "kind": item.kind} for item in found],
        },
    )


type Reader = Callable[[Mapping[str, JsonValue]], Callable[[PathPolicy, Cluster], Change]]


def run(
    words: Words,
    read: Reader,
    *,
    parameters: frozenset[str],
    max_request_bytes: int = MAX_REQUEST_BYTES,
    argv: list[str] | None,
    policy_path: Path,
    run_root: Path,
    input_stream: BinaryIO | None,
    output_stream: TextIO | None,
    error_stream: TextIO | None,
    require_secure: bool,
    require_root: bool,
    lock_root: Path,
    validator: SandboxValidator,
    group: str,
    change_owner: ChangeOwner,
    now: Callable[[], datetime] | None,
) -> int:
    """A helper's `main`, from its words and its reader.

    `read` is called on the request's parameters before anything else is
    opened, so a malformed request is refused as that and not as whatever the
    policy or the cluster said first. It returns what builds the `Change` once
    the policy and the cluster are known - the helpers that ask whether a
    certificate answers for a name need both - and that is called under the
    cluster's lock.
    """

    output = output_stream or sys.stdout
    errors = error_stream or sys.stderr
    arguments = sys.argv[1:] if argv is None else argv
    try:
        require_no_arguments(arguments)
        if require_root and os.geteuid() != 0:
            raise HelperProtocolError(
                f"{words.helper} helper must run as root", exit_code=exit_codes.NOT_ROOT
            )
        request = read_helper_request(
            input_stream or sys.stdin.buffer,
            expected_operation=words.operation,
            allowed_parameter_keys=parameters,
            max_bytes=max_request_bytes,
        )
    except HelperProtocolError as exc:
        errors.write(f"ERROR: {exc}\n")
        return exc.exit_code

    refuse = Refuse(words.operation, request, output, errors)
    try:
        build = read(request.parameters)
        policy = load_policy(policy_path, require_secure=require_secure)
        names = request_names(request.parameters, interface_account=policy.interface_account)
        cluster = load_runtime_config(policy, require_secure=require_secure).cluster(
            request.cluster
        )
    except HelperProtocolError as exc:
        return refuse("bad_input", str(exc), exc.exit_code)
    except ConfigError as exc:
        return refuse(
            config_error_code(exc.exit_code),
            str(exc),
            exc.exit_code,
        )

    def under_the_lock() -> int:
        with hold(request.cluster, operation=words.operation, root=lock_root):
            #
            # Built under the lock, where the certificate inventory it may read
            # describes the same moment the publish does.
            #
            change = build(policy, cluster)
            return _publish(
                words=words,
                request=request,
                names=names,
                cluster=cluster,
                change=change,
                output=output,
                run_root=run_root,
                require_secure=require_secure,
                validator=validator,
                group=group,
                change_owner=change_owner,
                clock=now or (lambda: datetime.now(UTC)),
                refuse=refuse,
            )

    return guarded(refuse, under_the_lock, moved_code="expected_target_changed")
