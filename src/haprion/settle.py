"""A pass run again while what it reads changed under it, a bounded number of times.

systemd drops a start request for a oneshot service that is already running:
the service is `activating` throughout, and the request joins that run instead
of queuing another (measured 26-11-29 on systemd 259). A pass that read its
input before a write and runs past it then finishes with the old input, and
the new one waits for the timer. The BMC sweep met it with the registry
(review 26-11-29, ÅR01), the blocklist refresh with its definitions (review
26-12-01, A1); both pass through here, so the two cannot drift apart.

`stamp` says what the input looks like - a file's inode, time and size, say -
and is read before and after each pass. A pass whose own writes change the
stamp gets one more, which finds nothing to do.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Hashable
from pathlib import Path

PASSES = 3


def until_settled[T](
    stamp: Callable[[], Hashable], one_pass: Callable[[], T], *, passes: int = PASSES
) -> list[T]:
    """Each pass's result, oldest first: one, or more while the stamp moved, at most `passes`."""

    results: list[T] = []
    for _ in range(passes):
        before = stamp()
        results.append(one_pass())
        if stamp() == before:
            break
    return results


def file_stamp(path: Path) -> tuple[int, int, int, int] | None:
    """A file's device, inode, change time and size; None while it does not exist."""

    try:
        seen = os.stat(path)
    except FileNotFoundError:
        return None
    return (seen.st_dev, seen.st_ino, seen.st_mtime_ns, seen.st_size)


def directory_stamp(path: Path) -> tuple[tuple[str, tuple[int, int, int, int] | None], ...]:
    """Every entry's name and `file_stamp`; empty while the directory does not exist."""

    try:
        names = sorted(entry.name for entry in os.scandir(path))
    except FileNotFoundError:
        return ()
    return tuple((name, file_stamp(path / name)) for name in names)
