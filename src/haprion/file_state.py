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


#
# The listings (B590). `Path.glob` and `Path.rglob` pass over a directory they
# cannot read without a word, on 3.13 and 3.14 alike (measured 26-12-13): a
# release whose conf.d could not be listed read as one that names nothing.
# These raise the `OSError` instead. A directory that is not there - at the
# top, or along a pattern - is none, as for `Path.glob`. A link to a
# directory is listed and not entered, as `Path.rglob` does. Each is
# self-contained and has a one-line docstring, so a copy is the same words.
#


def glob(directory: StrPath, pattern: str) -> list[Path]:
    """`Path.glob` for plain segments (no `**`), in path order; an unreadable directory raised."""

    import fnmatch

    found = [Path(directory)]
    for part in pattern.split("/"):
        if part in ("", ".", "..") or "**" in part:
            raise ValueError(f"not a pattern of plain segments: {pattern!r}")
        matched: list[Path] = []
        for base in found:
            try:
                with os.scandir(base) as entries:
                    names = [entry.name for entry in entries]
            except (FileNotFoundError, NotADirectoryError):
                continue
            matched.extend(base / name for name in names if fnmatch.fnmatchcase(name, part))
        found = matched
    return sorted(found)


def rglob(directory: StrPath, pattern: str = "*") -> list[Path]:
    """`Path.rglob`, in path order; an unreadable directory raised, a link to one not entered."""

    import fnmatch

    top = os.fspath(directory)

    def fail(error: OSError) -> None:
        if error.filename == top and isinstance(error, (FileNotFoundError, NotADirectoryError)):
            return
        raise error

    found: list[Path] = []
    for base, directories, files in os.walk(top, onerror=fail):
        found.extend(
            Path(base) / name
            for name in (*directories, *files)
            if fnmatch.fnmatchcase(name, pattern)
        )
    return sorted(found)


def files_under(directory: StrPath) -> list[Path]:
    """Every regular file below a directory, in path order; `rglob`'s faults raised."""

    return [path for path in rglob(directory) if is_file(path)]
