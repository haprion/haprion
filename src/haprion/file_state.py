"""Whether a path is there, answered as Python 3.13's `pathlib.Path` answers it, on every Python.

From Python 3.14 on, `Path.exists`, `is_file`, `is_dir` and `is_symlink` answer
False for every `OSError`. Up to 3.13 they answered False only where the path is
not there (`ENOENT`, `ENOTDIR`, `EBADF`, `ELOOP`, and a `ValueError` for a name
the system cannot take) and raised every other fault: a directory that cannot be
read, an I/O error. The code is written and tested on the oldest Python it
supports, so on 3.14 a file that cannot be read would quietly be taken for one
that is not there. These answer as 3.13 does, on both, and the product asks
through them only (`tests/test_file_state_use.py`). `os.path.exists` and its
siblings answer False for every fault on every Python; they are not used either.

A file that runs with the standard library alone (a node's script, an installer
that runs before the package is there) keeps a copy of the five questions as the
class `file_state`, so that a question reads the same everywhere; the test holds
each copy to these.
"""

from __future__ import annotations

import errno
import os
import stat
from pathlib import Path

StrPath = str | os.PathLike[str]


def exists(path: StrPath) -> bool:
    """`Path.exists`: something is there, a link followed."""

    try:
        os.stat(path)
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP):
            return False
        raise
    except ValueError:
        return False
    return True


def lexists(path: StrPath) -> bool:
    """`os.path.lexists` as a question that raises: something is there, a link not followed."""

    try:
        os.lstat(path)
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP):
            return False
        raise
    except ValueError:
        return False
    return True


def is_file(path: StrPath) -> bool:
    """`Path.is_file`: a regular file, a link followed."""

    try:
        return stat.S_ISREG(os.stat(path).st_mode)
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP):
            return False
        raise
    except ValueError:
        return False


def is_dir(path: StrPath) -> bool:
    """`Path.is_dir`: a directory, a link followed."""

    try:
        return stat.S_ISDIR(os.stat(path).st_mode)
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP):
            return False
        raise
    except ValueError:
        return False


def is_symlink(path: StrPath) -> bool:
    """`Path.is_symlink`."""

    try:
        return stat.S_ISLNK(os.lstat(path).st_mode)
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP):
            return False
        raise
    except ValueError:
        return False


def read_text_or_none(path: StrPath, encoding: str = "ascii") -> str | None:
    """The file's text, or None where it is not there; an `OSError` where it cannot be read."""

    try:
        return Path(path).read_text(encoding=encoding)
    except (FileNotFoundError, NotADirectoryError):
        return None


def read_bytes_or_none(path: StrPath) -> bytes | None:
    """The file's bytes, or None where it is not there; an `OSError` where it cannot be read."""

    try:
        return Path(path).read_bytes()
    except (FileNotFoundError, NotADirectoryError):
        return None


def files_under(directory: StrPath) -> list[Path]:
    """Every regular file below a directory, in path order; none where it is not there.

    `Path.glob` and `Path.rglob` pass over a directory they cannot read without
    a word, on 3.13 and 3.14 alike (measured 26-12-13): a release whose conf.d
    could not be listed read as one that names nothing. This raises the
    `OSError` instead. Links to directories are not followed, as `rglob` does
    not follow them.
    """

    if not is_dir(directory):
        return []

    def fail(error: OSError) -> None:
        raise error

    found: list[Path] = []
    for base, directories, files in os.walk(directory, onerror=fail):
        directories.sort()
        found.extend(path for name in sorted(files) if is_file(path := Path(base) / name))
    return sorted(found)
