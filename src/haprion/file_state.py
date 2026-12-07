"""Whether a path is there, where a path that cannot be told about is not taken for one that is not.

`Path.is_file`, `is_dir` and `exists` answer False for every `OSError` from Python 3.14
on; before it, some of them (`EACCES`, `EIO`, `ESTALE`) were raised. The two Pythons
the product runs on would then disagree on an unreadable marker, state file or
directory: one names it, the other takes it for nothing. These answer False for a path
that is not there (`FileNotFoundError`, or `NotADirectoryError` where a parent is not a
directory) and raise the `OSError` for every other fault, on both.
"""

from __future__ import annotations

import stat
from pathlib import Path


def _mode(path: Path, *, follow: bool) -> int | None:
    try:
        return (path.stat() if follow else path.lstat()).st_mode
    except (FileNotFoundError, NotADirectoryError):
        return None


def exists(path: Path) -> bool:
    """`Path.exists`: something is there, a link followed; an `OSError` where it cannot be told."""

    return _mode(path, follow=True) is not None


def lexists(path: Path | str) -> bool:
    """`os.path.lexists`: something is there, a link not followed (a dangling one is); `OSError` as above."""

    return _mode(Path(path), follow=False) is not None


def is_file(path: Path) -> bool:
    """`Path.is_file`: a regular file, a link followed; an `OSError` where it cannot be told."""

    mode = _mode(path, follow=True)
    return mode is not None and stat.S_ISREG(mode)


def is_dir(path: Path) -> bool:
    """`Path.is_dir`: a directory, a link followed; an `OSError` where it cannot be told."""

    mode = _mode(path, follow=True)
    return mode is not None and stat.S_ISDIR(mode)


def is_symlink(path: Path) -> bool:
    """`Path.is_symlink`; an `OSError` where it cannot be told."""

    mode = _mode(path, follow=False)
    return mode is not None and stat.S_ISLNK(mode)


def read_text_or_none(path: Path, encoding: str = "ascii") -> str | None:
    """The file's text, or None where it is not there; an `OSError` where it cannot be read."""

    try:
        return path.read_text(encoding=encoding)
    except (FileNotFoundError, NotADirectoryError):
        return None


def read_bytes_or_none(path: Path) -> bytes | None:
    """The file's bytes, or None where it is not there; an `OSError` where it cannot be read."""

    try:
        return path.read_bytes()
    except (FileNotFoundError, NotADirectoryError):
        return None
