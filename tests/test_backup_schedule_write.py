from __future__ import annotations

import os
import tempfile
import unittest
from collections.abc import Callable
from contextlib import ExitStack
from pathlib import Path
from unittest import mock

from haprion import backup_retention, backup_schedule_write
from haprion.backup_schedule import Schedule, ScheduleError, TimerState


def recording(commands: list[tuple[str, ...]]) -> Callable[[tuple[str, ...]], int]:
    """A `run` that keeps each command and reports success."""

    def run(command: tuple[str, ...]) -> int:
        commands.append(command)
        return 0

    return run


class BackupScheduleWriteTests(unittest.TestCase):
    def test_a_daily_schedule_is_written_enabled_and_read_back(self) -> None:
        previous_umask = os.umask(0o077)  # as the socket helper runs
        self.addCleanup(os.umask, previous_umask)
        commands: list[tuple[str, ...]] = []
        states: list[dict[str, object]] = [
            {
                "known": True,
                "enabled": True,
                "active": True,
                "calendar": "*-*-* 04:30:00",
            },
        ]
        readings = iter(states)
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            with (
                mock.patch.object(backup_schedule_write, "_private_directory", return_value=True),
                mock.patch.object(backup_retention, "_private_directory", return_value=True),
            ):
                result = backup_schedule_write.apply(
                    "alpha",
                    Schedule("04:30", retention=30),
                    True,
                    unit_root=root,
                    retention_root=root / "retention",
                    run=recording(commands),
                    read=lambda unit: next(readings),
                    state=lambda unit: TimerState(loaded=True, enabled=False, active=False),
                )
            dropin = root / "haprion-state-backup@alpha.timer.d"
            content = (dropin / "schedule.conf").read_text()
            kept = backup_retention.read("alpha", root=root / "retention")
            # World-readable whatever umask the helper runs under: systemd's
            # loader complains about anything else on every query.
            self.assertEqual(oct(os.stat(dropin).st_mode & 0o777), "0o755")
            self.assertEqual(oct(os.stat(dropin / "schedule.conf").st_mode & 0o777), "0o644")

        self.assertEqual(result.time, "04:30")
        self.assertEqual(result.as_dict()["retention"], 30)
        self.assertEqual(kept, 30)
        self.assertIn("OnCalendar=*-*-* 04:30:00", content)
        self.assertEqual(
            [command[1] for command in commands], ["daemon-reload", "enable", "restart"]
        )

    def test_a_failed_readback_restores_the_previous_schedule_and_state(self) -> None:
        commands: list[tuple[str, ...]] = []
        before = {
            "known": True,
            "enabled": True,
            "active": True,
            "calendar": "*-*-* 05:00:00",
        }
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            dropin = root / "haprion-state-backup@alpha.timer.d"
            dropin.mkdir()
            path = dropin / "schedule.conf"
            old = b"[Timer]\nOnCalendar=\nOnCalendar=*-*-* 05:00:00\n"
            path.write_bytes(old)
            retention_root = root / "retention"
            retention_root.mkdir()
            (retention_root / "alpha.json").write_bytes(b'{"retention":21}\n')
            with (
                mock.patch.object(backup_schedule_write, "_private_directory", return_value=True),
                mock.patch.object(backup_retention, "_private_directory", return_value=True),
                self.assertRaisesRegex(
                    backup_schedule_write.ScheduleWriteError, "requested timer state"
                ),
            ):
                backup_schedule_write.apply(
                    "alpha",
                    Schedule("06:15", retention=60),
                    False,
                    unit_root=root,
                    retention_root=retention_root,
                    run=recording(commands),
                    read=lambda unit: before,
                    state=lambda unit: TimerState(loaded=True, enabled=True, active=True),
                )

            self.assertEqual(path.read_bytes(), old)
            self.assertEqual(backup_retention.read("alpha", root=retention_root), 21)
        self.assertEqual([command[1] for command in commands].count("daemon-reload"), 2)
        self.assertEqual(commands[-2][1], "enable")
        self.assertEqual(commands[-1][1], "restart")

    def test_weekly_and_monthly_shapes_reach_the_drop_in(self) -> None:
        for requested, expected in (
            (
                Schedule("22:00", "weekly", ("Mon", "Wed", "Fri")),
                "OnCalendar=Mon,Wed,Fri *-*-* 22:00:00",
            ),
            (Schedule("01:15", "monthly", (), 28), "OnCalendar=*-*-28 01:15:00"),
        ):
            with self.subTest(expected=expected):
                content = self._apply(requested, expected.removeprefix("OnCalendar="))
                self.assertIn(expected, content)

    def _apply(self, requested: Schedule, observed: str) -> str:
        states: list[dict[str, object]] = [
            {"known": True, "enabled": True, "active": True, "calendar": observed},
        ]
        readings = iter(states)
        with (
            tempfile.TemporaryDirectory() as raw,
            mock.patch.object(backup_schedule_write, "_private_directory", return_value=True),
            mock.patch.object(backup_retention, "_private_directory", return_value=True),
        ):
            root = Path(raw)
            backup_schedule_write.apply(
                "alpha",
                requested,
                True,
                unit_root=root,
                retention_root=root / "retention",
                run=lambda command: 0,
                read=lambda unit: next(readings),
                state=lambda unit: TimerState(loaded=True, enabled=False, active=False),
            )
            return (root / "haprion-state-backup@alpha.timer.d/schedule.conf").read_text()

    def test_only_a_bounded_schedule_and_cluster_id_are_accepted(self) -> None:
        for parameters in (
            {"time": "5:00"},
            {"time": "24:00"},
            {"time": "05:60"},
            {"time": "daily"},
            {"time": "05:00; reboot"},
            {"time": "05:00", "frequency": "hourly"},
            {"time": "05:00", "frequency": "weekly"},
            {"time": "05:00", "frequency": "weekly", "weekdays": ["Mon..Fri"]},
            {"time": "05:00", "frequency": "monthly", "day_of_month": 31},
            {"time": "05:00", "frequency": "monthly", "day_of_month": "7"},
            {"time": "05:00", "retention": 0},
            {"time": "05:00", "retention": 366},
            {"time": "05:00", "retention": True},
        ):
            with (
                self.subTest(parameters=parameters),
                self.assertRaises(backup_schedule_write.ScheduleWriteError),
            ):
                backup_schedule_write.schedule(parameters)
        with self.assertRaises(backup_schedule_write.ScheduleWriteError):
            backup_schedule_write.timer_unit("../alpha")

    def test_the_fields_the_frequency_does_not_use_are_dropped(self) -> None:
        daily = backup_schedule_write.schedule(
            {"time": "05:00", "frequency": "daily", "weekdays": ["Mon"], "day_of_month": 3}
        )
        self.assertEqual((daily.weekdays, daily.day_of_month), ((), None))
        weekly = backup_schedule_write.schedule(
            {"time": "05:00", "frequency": "weekly", "weekdays": ["Fri", "Mon", "Fri"]}
        )
        self.assertEqual(weekly.weekdays, ("Mon", "Fri"))
        self.assertEqual(weekly.calendar(), "Mon,Fri *-*-* 05:00:00")


class FakeSystemd:
    """One timer as systemd keeps it: enablement and running apart, as they are.

    `fail` names the verbs that fail, and how many times each; `answers`
    False is a systemd that cannot be asked at all; `sticky` is a timer that
    `stop` does not stop, for a rollback that does not take.
    """

    def __init__(
        self,
        *,
        enabled: bool,
        active: bool,
        loaded: bool = True,
        fail: dict[str, int] | None = None,
        answers: bool = True,
        sticky: bool = False,
    ) -> None:
        self.enabled, self.active, self.loaded = enabled, active, loaded
        self.fail = dict(fail or {})
        self.answers = answers
        self.sticky = sticky
        self.commands: list[tuple[str, ...]] = []
        self.calendar: str | None = None

    def run(self, command: tuple[str, ...]) -> int:
        verb, rest = command[1], command[2:]
        self.commands.append(command[1:])
        if self.fail.get(verb, 0) > 0:
            self.fail[verb] -= 1
            return 1
        now = "--now" in rest
        if verb == "enable":
            self.enabled = True
            self.active = self.active or now
        elif verb == "disable":
            self.enabled = False
            if now and not self.sticky:
                self.active = False
        elif verb in ("start", "restart"):
            self.active = True
        elif verb == "stop":
            self.active = self.active and self.sticky
        return 0

    def state(self, unit: str) -> TimerState:
        if not self.answers:
            raise ScheduleError("systemd did not say what state the backup timer is in")
        return TimerState(loaded=self.loaded, enabled=self.enabled, active=self.active)

    def read(self, unit: str) -> dict[str, object]:
        return {
            "known": self.loaded,
            "enabled": self.enabled,
            "active": self.active,
            "calendar": self.calendar,
        }


OLD_DROPIN = b"[Timer]\nOnCalendar=\nOnCalendar=*-*-* 05:00:00\n"
OLD_RETENTION = b'{"retention":21}\n'
UNIT = "haprion-state-backup@alpha.timer"


class FailedChangesPutEverythingBack(unittest.TestCase):
    """A schedule change that fails leaves the retention, the drop-in and the timer as it found them.

    Review 26-12-01: K1, an error outside the rollback left a lowered
    retention on disk for the next backup to prune by; K2, a systemd that did
    not answer read as "switched off", and the rollback disabled a timer that
    ran every night.
    """

    def setUp(self) -> None:
        for patch in (
            mock.patch.object(backup_schedule_write, "_private_directory", return_value=True),
            mock.patch.object(backup_retention, "_private_directory", return_value=True),
        ):
            patch.start()
            self.addCleanup(patch.stop)
        self._fresh()

    def _fresh(self) -> None:
        raw = tempfile.TemporaryDirectory()
        self.addCleanup(raw.cleanup)
        self.root = Path(raw.name)
        self.unit_root = self.root / "system"
        self.unit_root.mkdir()
        self.retention_root = self.root / "retention"
        self.retention_root.mkdir()
        self.dropin = self.unit_root / f"{UNIT}.d"
        self.schedule = self.dropin / "schedule.conf"
        self.retention = self.retention_root / "alpha.json"

    def _lay_out(self, *, retention: bool, dropin: bool) -> None:
        if retention:
            self.retention.write_bytes(OLD_RETENTION)
        if dropin:
            self.dropin.mkdir()
            self.schedule.write_bytes(OLD_DROPIN)

    def _apply(
        self, systemd: FakeSystemd, *, enabled: bool = True, unit_root: Path | None = None
    ) -> backup_schedule_write.Result:
        requested = Schedule("06:15", retention=3)
        systemd.calendar = requested.calendar()
        return backup_schedule_write.apply(
            "alpha",
            requested,
            enabled,
            unit_root=self.unit_root if unit_root is None else unit_root,
            retention_root=self.retention_root,
            run=systemd.run,
            read=systemd.read,
            state=systemd.state,
        )

    def _assert_retention_as_found(self, existed: bool) -> None:
        if existed:
            self.assertEqual(self.retention.read_bytes(), OLD_RETENTION)
        else:
            self.assertFalse(self.retention.exists())

    def test_a_failure_before_the_first_write_changes_nothing(self) -> None:
        def missing_unit_root(stack: ExitStack) -> Path:
            return self.root / "missing" / "system"

        def not_private(stack: ExitStack) -> Path:
            stack.enter_context(
                mock.patch.object(backup_schedule_write, "_private_directory", return_value=False)
            )
            return self.unit_root

        def a_symlink(stack: ExitStack) -> Path:
            self.dropin.mkdir(exist_ok=True)
            self.schedule.unlink(missing_ok=True)
            self.schedule.symlink_to(self.root / "elsewhere")
            return self.unit_root

        def unreadable(stack: ExitStack) -> Path:
            self.dropin.mkdir(exist_ok=True)
            self.schedule.unlink(missing_ok=True)
            self.schedule.mkdir()  # read_bytes() is an OSError
            return self.unit_root

        for existed in (True, False):
            for name, fault in (
                ("unit directory missing", missing_unit_root),
                ("drop-in not private", not_private),
                ("drop-in a symlink", a_symlink),
                ("drop-in unreadable", unreadable),
            ):
                with self.subTest(fault=name, retention_existed=existed), ExitStack() as stack:
                    self._fresh()
                    self._lay_out(retention=existed, dropin=False)
                    unit_root = fault(stack)
                    systemd = FakeSystemd(enabled=True, active=True)
                    with self.assertRaisesRegex(
                        backup_schedule_write.ScheduleWriteError, "nothing was changed"
                    ):
                        self._apply(systemd, unit_root=unit_root)
                    self._assert_retention_as_found(existed)
                    self.assertEqual(systemd.commands, [])

    def test_a_failure_after_the_first_write_puts_everything_back(self) -> None:
        real_write = backup_schedule_write._write
        for existed in (True, False):
            for name, systemd, write in (
                (
                    "drop-in write",
                    FakeSystemd(enabled=True, active=True),
                    [OSError("No space left on device"), real_write],
                ),
                (
                    "daemon-reload",
                    FakeSystemd(enabled=True, active=True, fail={"daemon-reload": 1}),
                    None,
                ),
                ("restart", FakeSystemd(enabled=True, active=True, fail={"restart": 1}), None),
            ):
                with self.subTest(fault=name, retention_existed=existed):
                    self._fresh()
                    self._lay_out(retention=existed, dropin=True)
                    patch = mock.patch.object(
                        backup_schedule_write,
                        "_write",
                        side_effect=write if write is not None else real_write,
                    )
                    with (
                        patch,
                        self.assertRaises(backup_schedule_write.ScheduleWriteError) as caught,
                    ):
                        self._apply(systemd)
                    self.assertNotIn("rollback", str(caught.exception))
                    self._assert_retention_as_found(existed)
                    self.assertEqual(self.schedule.read_bytes(), OLD_DROPIN)
                    self.assertEqual((systemd.enabled, systemd.active), (True, True))

    def test_a_timer_enabled_but_stopped_is_put_back_stopped(self) -> None:
        self._lay_out(retention=True, dropin=True)
        systemd = FakeSystemd(enabled=True, active=False, fail={"restart": 1})
        with self.assertRaises(backup_schedule_write.ScheduleWriteError) as caught:
            self._apply(systemd)
        self.assertNotIn("rollback", str(caught.exception))
        self.assertEqual((systemd.enabled, systemd.active), (True, False))
        self._assert_retention_as_found(True)

    def test_a_timer_switched_off_is_put_back_off(self) -> None:
        self._lay_out(retention=True, dropin=True)
        systemd = FakeSystemd(enabled=False, active=False, fail={"restart": 1})
        with self.assertRaises(backup_schedule_write.ScheduleWriteError):
            self._apply(systemd)
        self.assertEqual((systemd.enabled, systemd.active), (False, False))

    def test_a_systemd_that_does_not_answer_is_refused_before_anything_is_written(self) -> None:
        self._lay_out(retention=True, dropin=True)
        systemd = FakeSystemd(enabled=True, active=True, answers=False)
        with self.assertRaisesRegex(
            backup_schedule_write.ScheduleWriteError, "did not say.*nothing was changed"
        ):
            self._apply(systemd)
        self.assertEqual(systemd.commands, [])
        self.assertEqual((systemd.enabled, systemd.active), (True, True))
        self.assertEqual(self.schedule.read_bytes(), OLD_DROPIN)
        self._assert_retention_as_found(True)

    def test_a_rollback_that_does_not_take_says_where_the_timer_was_left(self) -> None:
        self._lay_out(retention=True, dropin=True)
        systemd = FakeSystemd(enabled=False, active=False, fail={"restart": 1}, sticky=True)
        with self.assertRaisesRegex(
            backup_schedule_write.ScheduleWriteError,
            "the rollback left the timer enabled=no, active=yes, not enabled=no, active=no",
        ):
            self._apply(systemd)
        self._assert_retention_as_found(True)

    def test_a_timer_systemd_does_not_have_is_disabled_on_rollback(self) -> None:
        self._lay_out(retention=False, dropin=False)
        systemd = FakeSystemd(enabled=False, active=False, loaded=False, fail={"enable": 1})
        with self.assertRaises(backup_schedule_write.ScheduleWriteError):
            self._apply(systemd)
        self.assertFalse(self.schedule.exists())
        self.assertEqual(systemd.commands[-1], ("disable", "--now", UNIT))
        self._assert_retention_as_found(False)


if __name__ == "__main__":
    unittest.main()
