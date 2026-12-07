"""Write one cluster's bounded backup schedule and verify systemd readback."""

from __future__ import annotations

import os
import stat
import subprocess
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from haprion import atomic_file, backup_retention, file_state
from haprion.backup_schedule import (
    Schedule,
    ScheduleError,
    TimerState,
    parse_schedule,
    schedule_result,
    timer_state,
)
from haprion.config import CLUSTER_ID

SYSTEMCTL = "/usr/bin/systemctl"
UNIT_ROOT = Path("/etc/systemd/system")


class ScheduleWriteError(RuntimeError):
    """The requested schedule was invalid or could not be committed."""


@dataclass(frozen=True, slots=True)
class Result:
    cluster: str
    requested: Schedule
    enabled: bool
    schedule: dict[str, object]

    @property
    def time(self) -> str:
        return self.requested.time

    def as_dict(self) -> dict[str, object]:
        return {
            "cluster": self.cluster,
            **self.requested.as_dict(),
            "enabled": self.enabled,
            "schedule": self.schedule,
        }


type Run = Callable[[tuple[str, ...]], int]
type Read = Callable[[str], dict[str, object] | None]
type State = Callable[[str], TimerState]


def timer_unit(cluster_id: str) -> str:
    if not CLUSTER_ID.fullmatch(cluster_id):
        raise ScheduleWriteError("cluster is not a valid cluster ID")
    return f"haprion-state-backup@{cluster_id}.timer"


def schedule(parameters: Mapping[str, object]) -> Schedule:
    """The bounded request, refused as a write error so callers see one kind."""

    try:
        return parse_schedule(parameters)
    except ScheduleError as exc:
        raise ScheduleWriteError(str(exc)) from exc


def _run(command: tuple[str, ...]) -> int:
    completed = subprocess.run(command, check=False)  # noqa: S603 - fixed systemctl argv
    return completed.returncode


def _read(unit: str) -> dict[str, object] | None:
    return schedule_result(unit)


def _private_directory(path: Path) -> bool:
    try:
        details = path.lstat()
    except OSError:
        return False
    return (
        stat.S_ISDIR(details.st_mode)
        and not file_state.is_symlink(path)
        and details.st_uid == 0
        and stat.S_IMODE(details.st_mode) & 0o022 == 0
    )


def _write(path: Path, content: bytes) -> None:
    #
    # World-readable: readers other than root - systemd's loader, an
    # operator's `cat` - want the file, and nothing in it is secret.
    #
    atomic_file.write(path, content, mode=0o644)


def _command(run: Run, *arguments: str) -> None:
    if run((SYSTEMCTL, *arguments)) != 0:
        raise ScheduleWriteError(f"systemctl {arguments[0]} failed")


def _state(unit: str) -> TimerState:
    return timer_state(unit)


@dataclass(frozen=True, slots=True)
class _Found:
    """What a change starts from: everything it reads, read before it writes."""

    path: Path
    previous: bytes | None
    before: TimerState


def _prepare(unit: str, unit_root: Path, state: State) -> _Found:
    """Check and read everything a change needs, before anything is written.

    A failure here has changed nothing that matters: at most an empty drop-in
    directory, which systemd reads as no drop-in at all. Everything after the
    retention write is rolled back; this is the part that must not need it
    (review 26-12-01, K1).
    """

    dropin = unit_root / f"{unit}.d"
    dropin.mkdir(mode=0o755, exist_ok=True)
    if not _private_directory(dropin):
        raise ScheduleWriteError("the timer drop-in directory is not root-owned and private")
    #
    # Explicitly, and after the ownership check: the helper runs under
    # `UMask=0077` and `mkdir`'s mode is filtered through it. systemd reads a
    # 0700 drop-in directory fine and says so in the journal on every load,
    # which is noise an operator will go looking for the cause of.
    #
    os.chmod(dropin, 0o755)  # noqa: S103 - root-owned unit drop-in, like its siblings
    path = dropin / "schedule.conf"
    if file_state.is_symlink(path):
        raise ScheduleWriteError("the timer schedule is a symlink")
    previous = file_state.read_bytes_or_none(path)
    return _Found(path, previous, state(unit))


def apply(
    cluster_id: str,
    requested: Schedule,
    enabled: bool,
    *,
    unit_root: Path = UNIT_ROOT,
    retention_root: Path = backup_retention.RETENTION_ROOT,
    run: Run = _run,
    read: Read = _read,
    state: State = _state,
) -> Result:
    """Commit a schedule on the manager's clock, rolling every file and the enablement back on any error."""

    expression = requested.calendar()
    unit = timer_unit(cluster_id)
    try:
        found = _prepare(unit, unit_root, state)
    except (OSError, ScheduleError, ScheduleWriteError) as exc:
        raise ScheduleWriteError(f"{exc}; nothing was changed") from exc
    #
    # The retention count is written first and rolled back last: it has no
    # readback of its own, so it is only ever left in place when systemd has
    # confirmed the schedule it was asked for alongside.
    #
    try:
        previous_retention = backup_retention.write(
            cluster_id, requested.retention, root=retention_root
        )
    except (OSError, backup_retention.RetentionError) as exc:
        raise ScheduleWriteError(str(exc)) from exc
    try:
        return _apply_timer(
            cluster_id, requested, enabled, expression, unit, found, run, read, state
        )
    except (OSError, ScheduleError, ScheduleWriteError) as exc:
        try:
            backup_retention.restore(
                backup_retention.path(cluster_id, root=retention_root), previous_retention
            )
        except (OSError, backup_retention.RetentionError) as rollback:
            raise ScheduleWriteError(f"{exc}; retention rollback failed: {rollback}") from exc
        raise ScheduleWriteError(str(exc)) from exc


def _apply_timer(
    cluster_id: str,
    requested: Schedule,
    enabled: bool,
    expression: str,
    unit: str,
    found: _Found,
    run: Run,
    read: Read,
    state: State,
) -> Result:
    content = f"[Timer]\nOnCalendar=\nOnCalendar={expression}\n".encode()
    try:
        _write(found.path, content)
        _command(run, "daemon-reload")
        if enabled:
            _command(run, "enable", "--now", unit)
            _command(run, "restart", unit)
        else:
            _command(run, "disable", "--now", unit)
        observed = read(unit) or {}
        if observed.get("known") is not True:
            raise ScheduleWriteError("systemd did not load the cluster timer")
        if observed.get("enabled") is not enabled or observed.get("active") is not enabled:
            raise ScheduleWriteError("systemd did not enter the requested timer state")
        if observed.get("calendar") != expression:
            raise ScheduleWriteError("systemd did not read back the requested calendar")
        return Result(cluster_id, requested, enabled, observed)
    except (OSError, ScheduleError, ScheduleWriteError) as exc:
        _roll_back(exc, unit, found, run, state)
        raise ScheduleWriteError(str(exc)) from exc


def _roll_back(failure: Exception, unit: str, found: _Found, run: Run, state: State) -> None:
    """Put the drop-in and both halves of the timer's state back, and check that they are.

    Enablement and running are separate facts: a timer can be enabled for the
    next boot and stopped now, and putting it back running would be a change
    nobody asked for. `restart` rather than `start`, so a timer that was
    running picks up the calendar just put back.
    """

    before = found.before
    try:
        if found.previous is None:
            found.path.unlink(missing_ok=True)
        else:
            _write(found.path, found.previous)
        _command(run, "daemon-reload")
        if not before.loaded:
            _command(run, "disable", "--now", unit)
            return
        _command(run, "enable" if before.enabled else "disable", unit)
        _command(run, "restart" if before.active else "stop", unit)
        after = state(unit)
    except (OSError, ScheduleError, ScheduleWriteError) as rollback:
        raise ScheduleWriteError(f"{failure}; rollback failed: {rollback}") from failure
    if (after.enabled, after.active) != (before.enabled, before.active):
        raise ScheduleWriteError(
            f"{failure}; the rollback left the timer enabled={_word(after.enabled)}, "
            f"active={_word(after.active)}, not enabled={_word(before.enabled)}, "
            f"active={_word(before.active)} as before"
        ) from failure


def _word(value: bool) -> str:
    return "yes" if value else "no"
