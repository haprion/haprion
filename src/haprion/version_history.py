"""Reading a cluster's version history.

The version number is not stored anywhere. It is the depth of a commit in the
first-parent history, counted out every time it is needed - which is why
starting over requires a new history rather than setting a counter, and why two
commands that disagree about how to count would disagree about what "version 7"
means.

So it is counted in exactly one place. Publishing writes the number into
RELEASE, reverting resolves a number the human typed back to a commit, and both
read it from here.
"""

from __future__ import annotations

import os
import pwd
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from haprion import exit_codes, unseen
from haprion.git_command import git as _git
from haprion.helper_protocol import HelperProtocolError

#
# The format the revert preview shows. Kept identical to the shell command's,
# which an operator has been reading for months.
#
DATE_FORMAT = "format:%Y-%m-%d %H:%M"

#
# The same instant in the frozen JSON contract's form. Kept beside the display
# format rather than derived from it: parsing a minute-resolution local string
# back into a timestamp would invent a zone and lose the seconds.
#
ISO_FORMAT = "%aI"

#
# How many versions a listing shows. The shell command showed ten, and an
# operator reads the number of rows as "the recent ones", not as "all of them".
#
LIST_LIMIT = 10

#
# The trailer that ties a recorded version to the request that asked for it.
# A trailer rather than a line in the subject, because the subject is what an
# operator reads in the version list and a UUID there would be noise. Everything
# that reads the list uses `%s`, so the binding is invisible to a person and
# exact to a program.
#
REQUEST_TRAILER = "Request-Id"

#
# Who asked for a version, in two trailers because there are two different
# facts (B207, 2026-09-29). `Run-By` is the account sudo says ran the
# helper, which the helper can prove: the interface's worker for anything done
# in the browser, the operator's own account at the terminal. `Requested-By`
# is the person - the signed-in user the interface names in the job, or the
# same account as `Run-By` when nobody names anyone else. The listing shows
# the person; the proven account stays for whoever has to check the claim.
#
# A name is taken from the request only when the account sudo proves is the
# interface's own worker, named in the runtime policy (2026-09-29). Anyone
# else who may run a helper - an operator at the terminal - is recorded as
# themselves whatever the request says, so the column can be trusted.
#
REQUESTED_BY_TRAILER = "Requested-By"
RUN_BY_TRAILER = "Run-By"

#
# The longest listing a caller may ask for. The interface pages through what it
# gets in the browser; `haprion-list` keeps its ten.
#
MAX_LIST_LIMIT = 250

#
# As long as an account name may be in the interface's database. Anything that
# is not printable is refused rather than cleaned: a newline in a trailer value
# would start a trailer of its own, and a forged `Request-Id` is exactly what
# the restart evidence must never read.
#
MAX_NAME_LENGTH = 64


class UnfitName(ValueError):
    """A name that cannot stand in a commit trailer."""


def trailer_name(value: object) -> str:
    """A person's or account's name, fit to stand in a trailer, or UnfitName."""

    if not isinstance(value, str) or not value.strip():
        raise UnfitName("must be a non-empty string")
    if len(value) > MAX_NAME_LENGTH:
        raise UnfitName(f"must be at most {MAX_NAME_LENGTH} characters")
    found = unseen.unprintable(value)
    if value != value.strip() or found:
        raise UnfitName("may not contain control characters or line breaks" + unseen.suffix(found))
    return value


#
# A version's comment, in UTF-8 bytes: the helpers' limit, which a form counting
# characters would otherwise pass for a comment of two-byte letters.
#
MAX_COMMENT_BYTES = 4096


def comment_problem(comment: str) -> str | None:
    """Why a version's comment cannot be committed, or None.

    A tab and a newline are a commit message's own; any other control
    character, and the line and paragraph separators, are refused. `splitlines`
    splits on U+2028, U+2029 and U+0085 too, so a comment holding one broke
    the version listing, the poller's reading of it and revert, until the
    commit left the window (review 2026-10-22, 1A-4). One rule, for every
    helper that takes a comment.
    """

    if len(comment.encode("utf-8")) > MAX_COMMENT_BYTES:
        return f"is longer than {MAX_COMMENT_BYTES} bytes"
    for character in comment:
        if character in "\t\n":
            continue
        if unseen.comment_control(character):
            return f"may not contain control characters or line separators ({unseen.code_point(character)})"
    return None


def caller_account(environ: Mapping[str, str] | None = None) -> str:
    """The account the helper runs for: the one sudo names, else its own.

    Root running a helper directly - a DR shell, a test - is recorded as root.
    """

    named = (os.environ if environ is None else environ).get("SUDO_USER", "")
    try:
        return trailer_name(named)
    except UnfitName:
        return pwd.getpwuid(os.getuid()).pw_name


@dataclass(frozen=True, slots=True)
class VersionSummary:
    version: int
    commit: str
    date: str
    created_at: str
    comment: str
    #
    # The request that produced this version, when it carries the trailer.
    # None for every version recorded before the binding existed, and for
    # anything committed by hand.
    #
    request_id: str | None = None
    #
    # The person who asked for it, from the `Requested-By` trailer. None for
    # every version recorded before the trailer existed.
    #
    requested_by: str | None = None


def count_versions(repo: Path, commit: str = "HEAD") -> int:
    """The version number of `commit`: its depth in the first-parent history."""

    return int(_git(repo, "rev-list", "--first-parent", "--count", commit).decode().strip())


def version_numbers(repo: Path) -> dict[str, int]:
    """Every version's number by its commit, counted as `count_versions` counts them."""

    listing = _git(repo, "rev-list", "--first-parent", "--reverse", "HEAD").decode().split()
    return {commit: number for number, commit in enumerate(listing, start=1)}


def version_commit(repo: Path, version: int) -> str | None:
    """The commit a version number names, or None when there is no such version.

    Counted from the oldest version forward, so version 1 is the first commit -
    the same direction `count_versions` counts in, and the same direction an
    operator reads a version list in.
    """

    if version < 1:
        return None
    listing = _git(repo, "rev-list", "--first-parent", "--reverse", "HEAD").decode().split()
    if version > len(listing):
        return None
    return listing[version - 1]


def current_version(repo: Path) -> VersionSummary:
    """The most recently saved version - the one a publish would build on.

    HEAD is read with `rev-parse` rather than through `resolve_head`, which
    refuses a detached HEAD because publishing has a branch to move. Reporting
    has nothing to move, and a repository in an odd state is exactly when its
    status has to still answer.
    """

    commit = _git(repo, "rev-parse", "HEAD").decode().strip()
    return version_summary(repo, count_versions(repo), commit)


def version_summary(repo: Path, version: int, commit: str) -> VersionSummary:
    """What the operator is shown before approving a revert."""

    shown = _git(
        repo,
        "show",
        "-s",
        f"--date={DATE_FORMAT}",
        f"--format=%ad%n{ISO_FORMAT}%n%s",
        commit,
    ).decode()
    date, _, rest = shown.partition("\n")
    created_at, _, comment = rest.partition("\n")
    return VersionSummary(
        version=version,
        commit=commit,
        date=date.strip(),
        created_at=created_at.strip(),
        comment=comment.strip(),
    )


def write_out(repo: Path, base: str, commit: str) -> None:
    """Write out what `commit` changed from `base`, and nothing else (B530, H03).

    A two-tree merge, as `git checkout` does it: the index and the files that
    differ between the two versions move to `commit`; a file the two do not
    differ in is left as it is, a person's unpublished edit included. Refused
    by git, as `GitError`, when one of the files that do differ was changed
    on disk too - nothing is overwritten then.
    """

    if _is_bare(repo):
        return
    _git(repo, "read-tree", "-m", "-u", base, commit)


def restore_worktree(repo: Path, commit: str) -> None:
    """Make the draft area show the version that now applies.

    A hard reset, unlike the index-only refresh publishing does: reverting
    changes what the configuration IS, so the files a person opens next must be
    the reverted ones. Safe only because the draft was checked for unsaved work
    twice - once by the caller and once inside the privilege boundary.
    """

    if _git(repo, "rev-parse", "--is-bare-repository").decode().strip() == "true":
        return
    _git(repo, "reset", "--quiet", "--hard", commit)


def _is_bare(repo: Path) -> bool:
    return _git(repo, "rev-parse", "--is-bare-repository").decode().strip() == "true"


def _nothing_untracked(repo: Path) -> bool:
    return not _git(repo, "ls-files", "--others", "--exclude-standard").strip()


def left_at_parent(repo: Path, head: str) -> bool:
    """Whether the draft area still shows the version before `head`, exactly.

    The state a revert leaves when it stops between moving the branch and the
    hard reset: the index and every tracked file are the parent's, and nothing
    else is there. A person's unsaved work makes this False, so a repair
    based on it can never overwrite any (review 26-10-30, D3).
    """

    if _is_bare(repo):
        return False
    parents = _git(repo, "rev-list", "--parents", "-n", "1", head).decode().split()
    if len(parents) != 2:
        return False
    parent = parents[1]
    return (
        not _git(repo, "diff", "--name-only", parent).strip()
        and not _git(repo, "diff", "--cached", "--name-only", parent).strip()
        and _nothing_untracked(repo)
    )


def stopped_before_the_files(repo: Path, head: str) -> bool:
    """Whether a helper recorded `head` and stopped before it wrote the files out.

    A version carrying a request trailer, with the draft area still exactly the
    version before it. Whose request it was does not matter: the parent is in
    the history, so writing `head` out can lose nothing, and a command that
    takes a new request id on every run (E5) finds the same state as a retry.
    """

    return request_id_of(repo, head) is not None and left_at_parent(repo, head)


def _differs(repo: Path, commit: str) -> set[str]:
    """The draft area's files that are not `commit`'s: changed, gone or added, whatever the index says.

    Read through an index of our own: git compares files with a version by way
    of the index, and the one in the repository is what a stopped run leaves
    behind.
    """

    with tempfile.TemporaryDirectory(prefix="haproxy-draft-index-") as work:
        env = {
            **{name: value for name, value in os.environ.items() if not name.startswith("GIT_")},
            "GIT_INDEX_FILE": str(Path(work) / "index"),
        }
        _git(repo, "read-tree", commit, env=env)
        #
        # Compared by content; it exits non-zero when a file differs, which is
        # what is read below.
        #
        _git(repo, "update-index", "-q", "--refresh", env=env, allow_failure=True)
        found = _git(repo, "diff-files", "-z", "--name-only", env=env)
        found += _git(repo, "ls-files", "-z", "--others", "--exclude-standard", env=env)
    return {path for path in found.decode("utf-8", "surrogateescape").split("\0") if path}


def managed_left_behind(repo: Path, head: str, *, own: bool = False) -> bool:
    """Whether a publish of handwritten files recorded `head` and stopped before managed/.

    Such a version carries the generated configuration made again (26-12-24):
    `core/` and `manual/` were in the draft area already, and managed/ is
    written out last. Each file there is then the version before's or
    `head`'s, so writing `head`'s out can lose nothing. The other layers have
    to be `head`'s: a version that changed them and was not written out at all
    is `stopped_before_the_files`. With `own` the caller knows `head` as the
    handwritten publish it is finishing, and a file changed by hand since is
    left for its own publish.

    The index is asked as the files are: something staged in managed/ is
    somebody's too, also when the file on disk has been put back.
    """

    if (
        _is_bare(repo)
        or not _git(repo, "status", "--porcelain", "--", "managed").strip()
        or request_id_of(repo, head) is None
    ):
        return False
    parents = _git(repo, "rev-list", "--parents", "-n", "1", head).decode().split()
    if len(parents) != 2:
        return False
    if _staged(repo, head) & _staged(repo, parents[1]):
        return False
    differs = _differs(repo, head)
    managed = {path for path in differs if path.startswith("managed/")}
    return (own or managed == differs) and not managed & _differs(repo, parents[1])


def _staged(repo: Path, commit: str) -> set[bytes]:
    """The files of managed/ whose entry in the repository's index is not `commit`'s."""

    found = _git(
        repo, "diff", "--cached", "--no-renames", "-z", "--name-only", commit, "--", "managed"
    )
    return {path for path in found.split(b"\0") if path}


def write_managed_out(repo: Path, head: str) -> None:
    """The draft's managed/ as `head` has it, for `managed_left_behind`, and the index with it."""

    _git(repo, "restore", f"--source={head}", "--staged", "--worktree", "--", "managed")
    _git(repo, "reset", "--quiet", "--mixed", head)


def write_managed_beside_the_draft(repo: Path, carried: str, commit: str) -> None:
    """Write managed/ out from `commit`, with the draft's other layers left as they are.

    `carried` is the tree `commit` was made from: the same `core/` and
    `manual/`, and the version before's managed/. The index is pointed at it
    first, so the two differ in managed/ alone and `write_out` touches nothing
    else - a handwritten file changed during the publish stays as a change of
    its own. The refresh lets git see that the files are the index's.
    """

    if _is_bare(repo):
        return
    _git(repo, "read-tree", carried)
    _git(repo, "update-index", "-q", "--refresh", allow_failure=True)
    write_out(repo, carried, commit)


def index_left_behind(repo: Path, head: str) -> bool:
    """Whether the files are `head` and only the index still describes an older version.

    The state a core publication leaves when it stops between moving the
    branch and `reset --mixed`: the files were the candidate, so they match
    the new version already. Moving the index writes no file.
    """

    if _is_bare(repo):
        return False
    return (
        not _git(repo, "diff", "--name-only", head).strip()
        and bool(_git(repo, "diff", "--cached", "--name-only", head).strip())
        and _nothing_untracked(repo)
    )


def recent_versions(repo: Path, limit: int = LIST_LIMIT) -> tuple[VersionSummary, ...]:
    """The newest versions, newest first, numbered the way the operator counts.

    The numbers are not read from the commits - there is nothing in a commit
    that holds one. The newest commit's number is the depth of the history, and
    each older first-parent commit is one less, which is the same arithmetic
    `version_commit` does in the other direction.

    Fields are separated by NUL rather than by a printable character, so a
    comment cannot forge a field boundary. A subject holds no newline, so one
    line is one version.
    """

    #
    # A branch with no commit on it yet. `rev-list` fails outright there, so
    # the state is recognised before it is counted rather than read out of a
    # git error message.
    #
    if not _git(repo, "rev-parse", "--verify", "--quiet", "HEAD", allow_failure=True).strip():
        return ()

    total = count_versions(repo)
    shown = _git(
        repo,
        "log",
        f"-{limit}",
        "--first-parent",
        f"--date={DATE_FORMAT}",
        #
        # The trailer is last and uses an explicit separator: git's trailer
        # placeholder ends the block with a newline of its own unless one is
        # given, and a newline here would split one version across two lines.
        #
        f"--pretty=tformat:%H%x00%ad%x00{ISO_FORMAT}%x00%s%x00"
        f"%(trailers:key={REQUEST_TRAILER},valueonly,separator=%x2C)%x00"
        f"%(trailers:key={REQUESTED_BY_TRAILER},valueonly,separator=%x2C)",
    ).decode()

    summaries: list[VersionSummary] = []
    #
    # On `\n` alone: git ends each record with one, and a subject committed
    # before `comment_problem` existed may hold a character `splitlines`
    # would also split on.
    #
    records = [line for line in shown.split("\n") if line]
    for offset, line in enumerate(records):
        commit, date, created_at, comment, request_id, requested_by = line.split("\0")
        summaries.append(
            VersionSummary(
                version=total - offset,
                commit=commit,
                date=date.strip(),
                created_at=created_at.strip(),
                comment=comment,
                request_id=request_id.strip() or None,
                requested_by=requested_by.strip() or None,
            )
        )
    return tuple(summaries)


def with_request_trailer(
    message: str,
    request_id: str,
    *,
    requested_by: str | None = None,
    run_by: str | None = None,
) -> str:
    """The commit message a mutation records, bound to the request that asked.

    This is half of the completion evidence a restart needs. After a crash the
    question is whether an operation took effect, and a version's own content
    cannot answer it: the same configuration can be published twice for two
    different reasons. The trailer says which request produced this commit, so a
    retry can recognise its own earlier work instead of doing it again.

    The names, when given, have passed `trailer_name`; they are checked again
    here because a line break in one would forge the trailer above.
    """

    trailers = [f"{REQUEST_TRAILER}: {request_id}"]
    if requested_by is not None:
        trailers.append(f"{REQUESTED_BY_TRAILER}: {trailer_name(requested_by)}")
    if run_by is not None:
        trailers.append(f"{RUN_BY_TRAILER}: {trailer_name(run_by)}")
    return f"{message}\n\n" + "\n".join(trailers) + "\n"


def requester(
    parameters: Mapping[str, object],
    environ: Mapping[str, str] | None = None,
    *,
    interface_account: str | None = None,
) -> tuple[str, str]:
    """(requested_by, run_by) for a version this helper records.

    `requested_by` is the parameter of that name when the interface's worker -
    `interface_account`, from the runtime policy - gives one for its signed-in
    user, and the proven account otherwise: when nobody is named, when the
    policy names no worker, and when someone else names somebody. Raises
    UnfitName for a name that cannot stand in a trailer, whoever sent it.
    """

    run_by = caller_account(environ)
    named = parameters.get("requested_by")
    if named is None:
        return run_by, run_by
    person = trailer_name(named)
    return (
        person if interface_account is not None and run_by == interface_account else run_by
    ), run_by


def request_id_of(repo: Path, commit: str) -> str | None:
    """The request a commit was recorded for, or None if it carries no trailer.

    None is the normal answer for every version published before this existed,
    and for anything committed by hand. It means "this commit cannot confirm a
    request", never "the request did not happen" - the difference matters,
    because only the first is safe to treat as no evidence either way.
    """

    value = (
        _git(
            repo,
            "log",
            "-1",
            f"--format=%(trailers:key={REQUEST_TRAILER},valueonly)",
            commit,
        )
        .decode()
        .strip()
    )
    return value or None


def recorded_on(repo: Path, head: str, *, base: str, request_id: str) -> bool:
    """Whether `head` is the version this request recorded directly on `base`.

    The shape a retry takes when the first attempt committed and then stopped
    before its release was installed: the repository has moved, but only by the
    request's own version. The trailer says the version is this request's; the
    parent says nothing else was recorded between the base the request was built
    on and it. A helper fenced on `expected_head` may treat that as its own
    unchanged path, and nothing short of both as anything but a moved target.
    """

    parents = _git(repo, "rev-list", "--parents", "-n", "1", head).decode().split()
    return parents[1:] == [base] and request_id_of(repo, head) == request_id


def request_names(
    parameters: Mapping[str, object],
    environ: Mapping[str, str] | None = None,
    *,
    interface_account: str | None = None,
) -> tuple[str, str]:
    """`requester` for a helper: a name that cannot stand is the caller's bad input."""

    try:
        return requester(parameters, environ, interface_account=interface_account)
    except UnfitName as exc:
        raise HelperProtocolError(
            f"parameters.requested_by {exc}", exit_code=exit_codes.REFUSED
        ) from exc


def version_message(message: str, request_id: str, names: tuple[str, str]) -> str:
    """A version's commit message: the request and who asked, from `request_names`."""

    requested_by, run_by = names
    return with_request_trailer(message, request_id, requested_by=requested_by, run_by=run_by)
