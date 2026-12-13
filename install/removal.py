"""What the two removal commands share (B372): the machine, a step, and how a run is said.

`remove-manager` (haprion-setup --remove) and `node-remove` (haprion-node-prepare
--remove) each list what an installation made as steps; without --yes they print
them and change nothing, with --yes each step's action takes its part away and
names what it could not.
"""

from __future__ import annotations

import errno
import os
import pwd
import shutil
import stat
import subprocess
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path


class file_state:
    """`haprion.file_state`'s five questions, which this file cannot import: Python 3.13's answers on every
    Python. A copy, held to the module by `tests/test_file_state_use.py`."""

    @staticmethod
    def exists(path: str | os.PathLike[str]) -> bool:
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

    @staticmethod
    def lexists(path: str | os.PathLike[str]) -> bool:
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

    @staticmethod
    def is_file(path: str | os.PathLike[str]) -> bool:
        """`Path.is_file`: a regular file, a link followed."""

        try:
            return stat.S_ISREG(os.stat(path).st_mode)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP):
                return False
            raise
        except ValueError:
            return False

    @staticmethod
    def is_dir(path: str | os.PathLike[str]) -> bool:
        """`Path.is_dir`: a directory, a link followed."""

        try:
            return stat.S_ISDIR(os.stat(path).st_mode)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP):
                return False
            raise
        except ValueError:
            return False

    @staticmethod
    def is_symlink(path: str | os.PathLike[str]) -> bool:
        """`Path.is_symlink`."""

        try:
            return stat.S_ISLNK(os.lstat(path).st_mode)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP):
                return False
            raise
        except ValueError:
            return False

    @staticmethod
    def glob(directory: str | os.PathLike[str], pattern: str) -> list[Path]:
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

    @staticmethod
    def rglob(directory: str | os.PathLike[str], pattern: str = "*") -> list[Path]:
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


class Host:
    """The machine: its files under `root`, its commands. A test gives another one."""

    def __init__(self, root: str = "/") -> None:
        self.root = Path(root)

    def path(self, name: str) -> Path:
        return self.root / name.lstrip("/")

    def run(
        self, argv: list[str], *, input_text: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 - fixed commands with arguments read from the installation
            argv, input=input_text, capture_output=True, text=True, check=False
        )

    def users(self) -> list[pwd.struct_passwd]:
        return list(pwd.getpwall())

    def group_exists(self, name: str) -> bool:
        return self.run(["/usr/bin/getent", "group", name]).returncode == 0

    def is_mount(self, path: Path) -> bool:
        return os.path.ismount(path)


@dataclass
class Step:
    """One part of the removal: what it found, and how it takes it away."""

    title: str
    found: list[str] = field(default_factory=list)
    action: Callable[[], list[str]] | None = None


def public_key(line: str) -> str:
    """The key on an authorized_keys line, without the options before it or a comment after."""

    fields = line.split()
    for index, word in enumerate(fields[:-1]):
        if word.startswith(("ssh-", "ecdsa-", "sk-")):
            return f"{word} {fields[index + 1]}"
    return ""


def with_copies(host: Host, name: str) -> list[Path]:
    """A file and the `.replaced-*` copies install_file kept beside it."""

    path = host.path(name)
    found = [path] if file_state.lexists(path) else []
    if file_state.is_dir(path.parent):
        found += sorted(file_state.glob(path.parent, path.name + ".replaced-*"))
    return found


def size_of(path: Path) -> str:
    if file_state.is_symlink(path) or not file_state.is_dir(path):
        return ""
    total = 0
    for item in file_state.rglob(path):
        try:
            if file_state.is_file(item) and not file_state.is_symlink(item):
                total += item.stat().st_size
        except OSError:
            continue
    return f"  ({total / 1_000_000:.1f} MB)" if total >= 1_000_000 else f"  ({total} bytes)"


def remove(paths: Iterable[Path]) -> list[str]:
    failed = []
    for path in paths:
        try:
            if file_state.is_dir(path) and not file_state.is_symlink(path):
                shutil.rmtree(path)
            else:
                path.unlink(missing_ok=True)
        except OSError as exc:
            failed.append(f"{path}: {exc}")
    return failed


def ran(host: Host, argv: list[str], what: str, failed: list[str]) -> bool:
    try:
        done = host.run(argv)
    except OSError as exc:  # the command did not start: a missing binary, fork refused
        failed.append(f"{what}: {exc}")
        return False
    if done.returncode != 0:
        failed.append(f"{what}: {(done.stderr or done.stdout).strip() or done.returncode}")
    return done.returncode == 0


def tidy_root_ssh(host: Host) -> None:
    """known_hosts and root's .ssh, when Haprion's lines were all they held.

    Step 3 (and step 4) made them; the operator's own lines or keys keep them.
    """

    ssh = host.path("/root/.ssh")
    known = ssh / "known_hosts"
    if file_state.is_file(known) and not known.read_text(encoding="utf-8").strip():
        known.unlink()
    if file_state.is_dir(ssh) and not any(ssh.iterdir()):
        ssh.rmdir()


#
# Directories a step makes when it puts the first file in, which the
# distribution does not ship: removed when Haprion's files were all they held.
#
EMPTY_DIRS = (
    "/etc/sysusers.d",
    # The traffic log's AppArmor rule, on a node without AppArmor (Debian).
    "/etc/apparmor.d/rsyslog.d",
    "/etc/apparmor.d",
)


def tidy_empty(host: Host) -> None:
    for name in EMPTY_DIRS:
        path = host.path(name)
        if file_state.is_dir(path) and not any(path.iterdir()):
            path.rmdir()


def report(steps: list[Step], closing: list[str], *, yes: bool, subject: str, command: str) -> int:
    """Print the steps; with `yes`, carry each out. The exit code says whether all of it went."""

    if not steps:
        print(f"Nothing of a Haprion {subject} installation was found here.")
        return 0
    print(
        f"Removing Haprion from this {subject}:" if yes else f"What `{command} --yes` would remove:"
    )
    failed: list[str] = []
    for step in steps:
        print(f"\n== {step.title}")
        for line in step.found:
            print(f"  {line}")
        if yes and step.action is not None:
            failed += step.action()
    print()
    for line in closing:
        print(line)
    if not yes:
        print("\nNothing was changed. Run it again with --yes to remove what is listed.")
        return 0
    if failed:
        print("\nThese could not be removed:")
        for line in failed:
            print(f"  {line}")
        return 1
    print("\nDone.")
    return 0
