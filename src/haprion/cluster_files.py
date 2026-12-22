"""The files a refresh timer writes for a cluster's nodes, beside its certificates.

The blocklists (B500) and the virtual patches (B628) go to the nodes the way the
certificates do, with the same key, from a directory of their own under the
cluster's:

    <certificate root>/<cluster>/<directory>/<name>

A file is written only when it differs, and the clusters whose files changed are
what the caller deploys.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from haprion import atomic_file, file_state


class ClusterFileError(OSError):
    """The cluster's directory is not one a file can be written in."""


@dataclass(frozen=True)
class ClusterTarget:
    """One cluster's certificate directory, and what a file in it belongs to."""

    cluster: str
    directory: Path
    uid: int
    gid: int
    mode: int


def not_written(exc: OSError) -> str:
    """Why a pass leaves one cluster out and goes on with the others (review 2026-12-22, V02)."""

    return f"its files could not be written: {exc}"


def _subdirectory(target: ClusterTarget, name: str) -> Path:
    """`<cluster>/<name>`, made like the cluster's directory; a link refused."""

    directory = target.directory / name
    if not file_state.exists(directory):
        parent = target.directory.lstat()
        directory.mkdir(mode=0o700)
        os.chmod(directory, stat.S_IMODE(parent.st_mode) & 0o750)
        if os.geteuid() == 0:
            os.chown(directory, parent.st_uid, parent.st_gid)
    found = directory.lstat()
    if not stat.S_ISDIR(found.st_mode) or stat.S_ISLNK(found.st_mode):
        raise ClusterFileError(f"{directory} is not a directory")
    return directory


def write(
    target: ClusterTarget,
    directory: str,
    name: str,
    content: bytes,
    *,
    before_change: Callable[[str], None] | None = None,
) -> bool:
    """Write one file for the cluster's nodes; whether it differed.

    `before_change` is told the cluster just before its file is replaced, so a
    pass that dies after the write has already remembered that the nodes were
    not sent the file (review 2026-11-13, BL08).
    """

    path = _subdirectory(target, directory) / name
    try:
        if path.read_bytes() == content:
            return False
    except FileNotFoundError:
        pass
    if before_change is not None:
        before_change(target.cluster)
    owned = os.geteuid() == 0
    atomic_file.write(
        path,
        content,
        mode=target.mode,
        uid=target.uid if owned else None,
        gid=target.gid if owned else None,
    )
    return True
