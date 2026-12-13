"""Put a validated artifact where the nodes can fetch it.

A release is immutable. It is named by the commit it was built from, written
once, and never edited afterwards - so republishing the same commit reuses what
is already there rather than rewriting it, and the only mutable thing in the
tree is the `current` link, which is replaced atomically.

Ownership is not incidental. The nodes fetch releases over SSH as the identity
`_haprion-pull`, which is deliberately NOT a member of `haprion`: that
identity is reachable from the nodes, and the membership would also have given
it read access to the source repositories and to the cluster definitions. The
published tree is therefore `root:_haprion-pull` 750, mirroring the certificate
path. Releases used to be written `root:root` 755, which made the tree world
readable and undid the tightening on every publish; deployment broke on
2026-08-24 when the last world readability was removed.
"""

from __future__ import annotations

import grp
import os
import shutil
import tempfile
import time
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass
from pathlib import Path

from haprion import accounts, atomic_file, exit_codes, file_state
from haprion.release_layout import (
    NODE_DIRECTORIES,
    ReleaseMetadata,
    parse_release_file,
    render_release_file,
)

#
# The group the nodes' fetch account reads a release through.
# test_release_install.py holds it to `_haprion-pull`, the account the nodes
# are installed to fetch as.
#
PUBLISH_GROUP = accounts.PULL

DIRECTORY_MODE = 0o750
FILE_MODE = 0o640

#
# Ownership is applied through an injected call so a test can assert exactly
# which paths were given which owner - the property that actually matters here -
# without the test itself having to run as root.
#
type ChangeOwner = Callable[[Path, int, int], None]


def _write_new(target: Path, content: bytes) -> None:
    """One file of a release being built, written and on disk before it is needed."""

    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, FILE_MODE)
    with os.fdopen(descriptor, "wb") as output:
        output.write(content)
        output.flush()
        os.fsync(output.fileno())


def default_change_owner(path: Path, uid: int, gid: int) -> None:
    os.chown(path, uid, gid, follow_symlinks=False)


class InstallError(Exception):
    def __init__(self, message: str, *, exit_code: int = exit_codes.REFUSED):
        super().__init__(message)
        self.exit_code = exit_code


#
# `deployment_required` for every writer that installs a release: publish,
# revert, the managed layer, objects. A run killed after the install cannot be
# told from a repeat, and the repository does not say whether anybody was ever
# told to deploy; nodes are not read here. True costs a deploy that reports
# `skip`; False once left both nodes a version behind (measured 26-08-31), and
# does so also for a publish repeated after one nobody deployed (review
# 26-10-30, D4).
#
DEPLOYMENT_REQUIRED_AFTER_INSTALL = True


@dataclass(frozen=True, slots=True)
class InstallResult:
    release: Path
    created: bool
    already_current: bool


def _group_id(name: str = PUBLISH_GROUP) -> int:
    """Fail closed when the group is missing.

    Without it the release would be written with a group that does not exist and
    the nodes would lose read access without the publish saying anything.
    """

    try:
        return grp.getgrnam(name).gr_gid
    except KeyError as exc:
        raise InstallError(
            f"the group '{name}' does not exist. The nodes read releases as that "
            "identity, so publishing would silently break deployment.",
            exit_code=exit_codes.CONFIG,
        ) from exc


def _own(path: Path, gid: int, *, mode: int, change_owner: ChangeOwner) -> None:
    change_owner(path, 0, gid)
    os.chmod(path, mode)


#
# A node asks for `<cluster>/current/<node path>/` (install/node-lib.sh), a path
# under the publish root. Its fetch key reads its own cluster's directory alone
# (B358), and this link makes the same path name the same files under that
# narrower root: `<cluster>` inside the cluster's directory is the directory
# itself. rrsync refuses a path whose real location is outside its root, and
# this one never is - the old path, the new one, another cluster's, `..` and an
# absolute path were measured against rrsync 3.4.1 on 26-10-23. No node had to
# change, and none fetches between a manager and a node upgrade.
#
def ensure_pull_link(
    publish_path: Path, gid: int | None = None, *, change_owner: ChangeOwner = default_change_owner
) -> bool:
    """The cluster's link to itself, made if it is not there; True when it was made."""

    link = publish_path / publish_path.name
    if file_state.is_symlink(link) and os.readlink(link) == ".":
        return False
    if file_state.is_symlink(link) or file_state.exists(link):
        raise InstallError(f"{link} exists and is not the cluster's link to itself.")
    staged = publish_path / f"{publish_path.name}.new"
    staged.unlink(missing_ok=True)
    staged.symlink_to(".")
    change_owner(staged, 0, _group_id() if gid is None else gid)
    atomic_file.move(staged, link)
    return True


#
# What a release IS. The timestamp is not part of it: it records when a release
# was written, and two writes of the same commit are the same release written
# twice - which is exactly the case a repair after a crash has to be able to
# reach. Comparing the whole stamp made that case an error, so an interrupted
# publish could never be completed idempotently from its own commit; it could
# only be refused.
#
IDENTIFYING_FIELDS = ("schema", "cluster", "version", "hash")


def _verify_existing(release: Path, node_path: str, metadata: ReleaseMetadata) -> None:
    """A release that already exists must be the one this commit describes.

    Reached when the same commit is published twice - by an operator repeating
    themselves, or by a recovery finishing a run that was interrupted between
    the commit and the install. A mismatch in what identifies the release means
    the tree holds something other than what its name claims, and overwriting it
    would destroy the evidence. A different timestamp means only that this is
    the second write.
    """

    stamp = release / node_path / "RELEASE"
    try:
        existing = stamp.read_bytes()
    except OSError as exc:
        raise InstallError(
            f"existing release {metadata.commit} has no readable metadata: {exc}"
        ) from exc

    try:
        found = parse_release_file(existing.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise InstallError(f"existing release {metadata.commit} has unreadable metadata.") from exc

    expected = parse_release_file(render_release_file(metadata).decode("utf-8"))
    differing = [field for field in IDENTIFYING_FIELDS if found.get(field) != expected.get(field)]
    if differing:
        raise InstallError(
            f"existing release {metadata.commit} has incorrect metadata: {', '.join(differing)}."
        )


#
# How many releases the manager keeps beyond the ones that must stay: the same
# count a node keeps.
#
KEEP_RELEASES = 10
STALE_STAGE_SECONDS = 3600


def prune_releases(
    publish_path: Path,
    *,
    running: Collection[str] | None,
    keep: int = KEEP_RELEASES,
    now: float | None = None,
) -> list[str]:
    """Remove what the manager no longer needs under `releases/`; the names removed.

    A release is a full copy of the configuration, its maps and the WAF rule
    set, and nothing took it away (review 26-10-30, D5). What stays: the
    newest `keep`; the one `current` names, which is also the manifest the
    per-object comparison reads; and every release a node reports it runs,
    since the comparison reads that release's manifest too. `running` is the
    hashes the nodes reported; None means the nodes were not read, and then no
    release is removed, because one of them may run it.

    The stages an interrupted install leaves (`.<commit>.*`; a kill skips the
    cleanup) go once they are an hour old, whatever `running` says: no node
    can run what was never renamed into place.
    """

    releases = publish_path / "releases"
    moment = time.time() if now is None else now
    removed: list[str] = []
    try:
        entries = list(releases.iterdir())
    except OSError:
        return removed

    for entry in entries:
        if (
            not entry.name.startswith(".")
            or not file_state.is_dir(entry)
            or file_state.is_symlink(entry)
        ):
            continue
        try:
            age = moment - entry.stat().st_mtime
        except OSError:
            continue
        if age > STALE_STAGE_SECONDS:
            shutil.rmtree(entry, ignore_errors=True)
            removed.append(entry.name)

    if running is None:
        return removed

    finished = [
        entry
        for entry in entries
        if not entry.name.startswith(".")
        and file_state.is_dir(entry)
        and not file_state.is_symlink(entry)
    ]
    newest = sorted(finished, key=lambda entry: (entry.stat().st_mtime, entry.name), reverse=True)
    protected = set(running)
    current = publish_path / "current"
    if file_state.is_symlink(current):
        protected.add(Path(os.path.realpath(current)).name)
    for entry in newest[keep:]:
        if entry.name not in protected:
            shutil.rmtree(entry, ignore_errors=True)
            removed.append(entry.name)
    return removed


def install_release(
    publish_path: Path,
    *,
    node_path: str,
    artifact: Mapping[str, bytes],
    index: Mapping[str, bytes],
    metadata: ReleaseMetadata,
    group: str = PUBLISH_GROUP,
    change_owner: ChangeOwner = default_change_owner,
) -> InstallResult:
    """Write the release and point `current` at it.

    `artifact` is node relative - `haproxy.cfg`, `conf.d/...`, `maps/...` - and
    is placed under the level the node actually pulls. RELEASE is added here
    rather than being carried in the artifact, because it carries a timestamp
    and would otherwise make two derivations of the same commit differ.

    `index` is release relative, one level above that, and is what the manager
    keeps about a release without handing it to the nodes: the object manifest.
    Required rather than defaulted, so that a call site which forgets it fails
    to type check instead of writing a release whose objects can never be
    compared. A tree that carries no manifest passes an empty mapping, which is
    the same thing every release published before it looks like.
    """

    gid = _group_id(group)
    releases = publish_path / "releases"
    releases.mkdir(parents=True, exist_ok=True)

    #
    # The parents are what a node traverses. Created with root's umask they
    # would be 755 root:root, so they are corrected rather than assumed.
    #
    for directory in (publish_path, releases):
        _own(directory, gid, mode=DIRECTORY_MODE, change_owner=change_owner)
    ensure_pull_link(publish_path, gid, change_owner=change_owner)

    release = releases / metadata.commit
    created = False

    if file_state.exists(release):
        _verify_existing(release, node_path, metadata)
    else:
        #
        # Staged inside `releases` so the final move is a rename on the same
        # filesystem: a node can never observe a half written release.
        #
        stage = Path(tempfile.mkdtemp(dir=releases, prefix=f".{metadata.commit}."))
        try:
            node_root = stage / node_path
            #
            # Created before the files, and unconditionally: a cluster with no
            # map files still ships an empty maps/, exactly as the shell path's
            # `mkdir -p` did.
            #
            for node_directory in NODE_DIRECTORIES:
                (node_root / node_directory).mkdir(parents=True, exist_ok=True)

            files = dict(artifact)
            files["RELEASE"] = render_release_file(metadata)
            for relative in sorted(files):
                target = node_root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                _write_new(target, files[relative])

            #
            # Beside `node_path`, not inside it. What a node pulls is that
            # directory whole, and the manager's own index is neither
            # configuration the node loads nor something an rsync of the node's
            # view should be able to delete.
            #
            for relative in sorted(index):
                _write_new(stage / relative, index[relative])

            for path in (stage, *sorted(file_state.rglob(stage))):
                _own(
                    path,
                    gid,
                    mode=DIRECTORY_MODE if file_state.is_dir(path) else FILE_MODE,
                    change_owner=change_owner,
                )

            #
            # Every file and directory on disk before the rename makes the
            # release visible: after a power cut the rename could otherwise
            # survive and the files come back empty - an empty RELEASE refuses
            # every retry, an empty haproxy.cfg every deploy (review 26-10-24,
            # 01-05).
            #
            for directory in sorted(
                path for path in (stage, *file_state.rglob(stage)) if file_state.is_dir(path)
            ):
                atomic_file.sync_directory(directory)
            atomic_file.move(stage, release)
            created = True
        except BaseException:
            shutil.rmtree(stage, ignore_errors=True)
            raise

    current = publish_path / "current"
    if file_state.is_symlink(current) and os.path.realpath(current) == str(release.resolve()):
        return InstallResult(release=release, created=created, already_current=True)

    #
    # Atomic swap. The link is relative so the tree can be moved or mirrored
    # without every release pointing back at this machine's absolute paths.
    #
    staged_link = publish_path / "current.new"
    staged_link.unlink(missing_ok=True)
    staged_link.symlink_to(Path("releases") / metadata.commit)
    change_owner(staged_link, 0, gid)
    atomic_file.move(staged_link, current)

    return InstallResult(release=release, created=created, already_current=False)
