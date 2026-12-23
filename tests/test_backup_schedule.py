"""Reading the backup timer from systemd, without ever changing it.

The listing beside this cannot tell a directory that is still being filled from
one a broken timer stopped adding to, so the timer is read as well. These tests
use systemd's real `systemctl show` output shapes, including the ones that only
appear when something is wrong.
"""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from typing import Any
from unittest import mock

from haprion import backup_schedule
from haprion.backup_schedule import (
    SYSTEMCTL,
    ScheduleError,
    _run,
    database_jobs,
    schedule_result,
)

TIMER = "haprion-state-backup@alpha.timer"

#
# Copied from a real `systemctl show --timestamp=unix` on a manager, with the
# unit renamed. A hand-written approximation would test the parser against
# itself.
#
LOADED = {
    "LoadState": "loaded",
    "UnitFileState": "enabled",
    "ActiveState": "active",
    "TimersCalendar": "{ OnCalendar=*-*-* 05:00:00 ; next_elapse=Sun 2026-08-30 05:00:00 CEST }",
    "NextElapseUSecRealtime": "@1788058800",
    "LastTriggerUSec": "@1787972440",
    "Unit": "haprion-state-backup@alpha.service",
    "DropInPaths": "",
}


def reader(
    timer: dict[str, str], service: dict[str, str] | None = None
) -> tuple[Callable[[str, tuple[str, ...]], dict[str, str]], list[tuple[str, tuple[str, ...]]]]:
    asked: list[tuple[str, tuple[str, ...]]] = []

    def show(unit: str, properties: tuple[str, ...]) -> dict[str, str]:
        asked.append((unit, properties))
        return timer if unit.endswith(".timer") else (service or {})

    return show, asked


class DatabaseJobTests(unittest.TestCase):
    """B400: how the last dump and restore check ended, from the same `systemctl show`."""

    def test_a_failed_dump_and_a_unit_that_is_not_installed(self) -> None:
        def show(unit: str, properties: tuple[str, ...]) -> dict[str, str]:
            if unit == "haprion-backup.service":
                return {
                    "LoadState": "loaded",
                    "Result": "exit-code",
                    "ExecMainExitTimestamp": "@1787972440",
                }
            return {"LoadState": "not-found"}

        jobs = database_jobs(show=show)

        assert jobs["dump"] is not None
        self.assertEqual(jobs["dump"]["last_result"], "exit-code")
        self.assertEqual(jobs["dump"]["last_run"], "2026-08-29T03:00:40Z")
        self.assertIsNone(jobs["restore_check"])


class AFailedRunSurvivesARestart(unittest.TestCase):
    """B407: systemd's Result is `success` for a unit that has not run since the machine started."""

    @staticmethod
    def after_a_restart(unit: str, properties: tuple[str, ...]) -> dict[str, str]:
        return {"LoadState": "loaded", "Result": "success", "ExecMainExitTimestamp": "@0"}

    def test_the_marker_a_failed_run_left_says_it_failed(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            Path(raw, ".failed-restore-check").write_text("2026-10-26T04:00:03Z\nexit 1\n")
            jobs = database_jobs(show=self.after_a_restart, directory=Path(raw))

        assert jobs["restore_check"] is not None and jobs["dump"] is not None
        self.assertEqual(jobs["restore_check"]["last_result"], "exit-code")
        self.assertEqual(jobs["restore_check"]["last_run"], "2026-10-26T04:00:03Z")
        self.assertEqual(jobs["dump"]["last_result"], "success")

    def test_without_a_marker_systemd_s_word_stands(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            jobs = database_jobs(show=self.after_a_restart, directory=Path(raw))

        assert jobs["dump"] is not None
        self.assertEqual(jobs["dump"]["last_result"], "success")

    def test_a_marker_does_not_make_a_unit_that_is_not_installed_a_job(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            Path(raw, ".failed-dump").write_text("2026-10-26T04:00:03Z\n")
            jobs = database_jobs(
                show=lambda unit, properties: {"LoadState": "not-found"}, directory=Path(raw)
            )

        self.assertEqual(jobs, {"dump": None, "restore_check": None})


class ScheduleTests(unittest.TestCase):
    def test_an_installation_without_a_timer_answers_null_rather_than_failing(self) -> None:
        #
        # Not every deployment backs up on a schedule. A command that failed
        # because a key it does not need is absent would be worse than one that
        # says nothing about it.
        #
        show, asked = reader({})

        self.assertIsNone(schedule_result(None, show=show))
        self.assertEqual(asked, [])

    def test_a_running_timer_reports_its_calendar_and_both_ends_of_its_run(self) -> None:
        show, _ = reader(LOADED, {"Result": "success"})
        schedule = schedule_result(TIMER, show=show)
        assert schedule is not None

        self.assertTrue(schedule["known"])
        self.assertTrue(schedule["enabled"])
        self.assertTrue(schedule["active"])
        self.assertEqual(schedule["calendar"], "*-*-* 05:00:00")
        self.assertEqual(schedule["last_run"], "2026-08-29T03:00:40Z")
        self.assertEqual(schedule["next_run"], "2026-08-30T03:00:00Z")
        self.assertEqual(schedule["last_result"], "success")

    def test_the_run_that_failed_is_read_from_the_service_not_the_timer(self) -> None:
        #
        # A timer that fires every night into a service that fails every night
        # is the state this exists to make visible, and the timer alone looks
        # perfectly healthy in it.
        #
        show, _ = reader(LOADED, {"Result": "exit-code"})
        schedule = schedule_result(TIMER, show=show)
        assert schedule is not None

        self.assertTrue(schedule["active"])
        self.assertEqual(schedule["last_result"], "exit-code")

    def test_a_timer_systemd_does_not_know_is_an_answer_not_an_error(self) -> None:
        show, _ = reader({"LoadState": "not-found"})
        schedule = schedule_result(TIMER, show=show)
        assert schedule is not None

        self.assertFalse(schedule["known"])
        self.assertFalse(schedule["enabled"])
        self.assertIsNone(schedule["calendar"])
        self.assertIsNone(schedule["last_run"])

    def test_a_disabled_timer_is_reported_as_disabled_rather_than_absent(self) -> None:
        show, _ = reader({**LOADED, "UnitFileState": "disabled", "ActiveState": "inactive"})
        schedule = schedule_result(TIMER, show=show)
        assert schedule is not None

        self.assertTrue(schedule["known"])
        self.assertFalse(schedule["enabled"])
        self.assertFalse(schedule["active"])
        self.assertEqual(schedule["calendar"], "*-*-* 05:00:00")

    def test_a_timer_that_has_never_fired_reports_no_last_run(self) -> None:
        # systemd reports an event that has not happened as epoch zero.
        show, _ = reader({**LOADED, "LastTriggerUSec": "@0"})
        schedule = schedule_result(TIMER, show=show)
        assert schedule is not None

        self.assertIsNone(schedule["last_run"])
        self.assertEqual(schedule["next_run"], "2026-08-30T03:00:00Z")

    def test_a_cluster_instance_is_read_in_exactly_the_shape_it_is_derived_in(self) -> None:
        #
        # Found on the first policy with `backup_identity` (2026-09-21): the
        # listing derived `haprion-state-backup@alpha.timer` and its own
        # name check, written for the policy's plain timer, refused it.
        #
        show, asked = reader(LOADED)
        schedule = schedule_result("haprion-state-backup@alpha.timer", show=show)
        assert schedule is not None

        self.assertEqual(schedule["unit"], "haprion-state-backup@alpha.timer")
        self.assertEqual(asked[0][0], "haprion-state-backup@alpha.timer")

    def test_an_instance_is_scheduled_only_once_its_drop_in_exists(self) -> None:
        #
        # The template gives every instance a default calendar so systemd will
        # load it; what says an administrator chose a time is the drop-in the
        # schedule helper writes. Without it the card says "Not scheduled".
        #
        unit = "haprion-state-backup@alpha.timer"
        show, _ = reader({**LOADED, "UnitFileState": "disabled", "ActiveState": "inactive"})
        fresh = schedule_result(unit, show=show)
        show, _ = reader({**LOADED, "DropInPaths": f"/etc/systemd/system/{unit}.d/schedule.conf"})
        chosen = schedule_result(unit, show=show)
        assert fresh is not None and chosen is not None

        self.assertFalse(fresh["scheduled"])
        self.assertTrue(chosen["scheduled"])

    def test_a_name_that_is_not_a_unit_name_never_reaches_an_argv(self) -> None:
        for unit in (
            "haprion-state-backup.service",
            "haprion-state-backup.timer",
            "other@alpha.timer",
            "haprion-state-backup@Alpha.timer",
            "haprion-state-backup@../alpha.timer",
            "haprion-state-backup@.timer",
            "../../etc/passwd.timer",
            "backup.timer; rm -rf /",
            "backup timer.timer",
            "",
        ):
            with self.subTest(unit=unit):
                show, asked = reader(LOADED)
                with self.assertRaises(ScheduleError):
                    schedule_result(unit, show=show)
                self.assertEqual(asked, [])


class CommandShapeTests(unittest.TestCase):
    def test_systemd_is_asked_for_properties_and_nothing_else(self) -> None:
        #
        # `show` reports and changes nothing. This is the whole reason the read
        # is allowed to live in a root helper, so the shape of the command is
        # pinned rather than left to a later edit.
        #
        captured: dict[str, Any] = {}

        def fake_run(command: list[str], **kwargs: Any) -> Any:
            captured["command"] = command
            captured["kwargs"] = kwargs
            return type("Completed", (), {"stdout": "LoadState=loaded\n", "returncode": 0})

        with mock.patch.object(subprocess, "run", fake_run):
            values = _run(TIMER, ("LoadState",))

        self.assertEqual(values, {"LoadState": "loaded"})
        self.assertEqual(
            captured["command"],
            [SYSTEMCTL, "show", TIMER, "--timestamp=unix", "--property=LoadState"],
        )
        self.assertIn("timeout", captured["kwargs"])

    def test_a_systemctl_that_cannot_be_run_is_an_empty_reading(self) -> None:
        def fake_run(command: list[str], **kwargs: Any) -> Any:
            raise OSError("no such binary")

        with mock.patch.object(subprocess, "run", fake_run):
            values = _run(TIMER, ("LoadState",))

        self.assertEqual(values, {})
        # An empty reading is "systemd does not know this unit", which is the
        # honest answer when the query itself could not be made.
        self.assertFalse(schedule_result(TIMER, show=lambda *_: {})["known"])  # type: ignore[index]


class ScheduleShapeTests(unittest.TestCase):
    def test_every_shape_the_form_can_say_reads_back_as_itself(self) -> None:
        for parameters in (
            {"time": "05:00"},
            {"time": "23:45", "frequency": "weekly", "weekdays": ["Sun", "Mon", "Thu"]},
            {"time": "05:00", "frequency": "weekly", "weekdays": ["Mon", "Tue", "Wed", "Fri"]},
            {"time": "05:00", "frequency": "weekly", "weekdays": list(backup_schedule.WEEKDAYS)},
            {"time": "00:00", "frequency": "monthly", "day_of_month": 28, "retention": 90},
        ):
            with self.subTest(parameters=parameters):
                requested = backup_schedule.parse_schedule(parameters)
                read = backup_schedule.describe(requested.calendar(), retention=requested.retention)
                self.assertEqual(read, requested)

    def test_weekdays_are_written_as_systemd_writes_them_back(self) -> None:
        """Review 26-12-23, R27. The right-hand side is `systemd-analyze calendar`'s."""

        for days, normal in (
            ("Mon", "Mon *-*-*"),
            ("Mon,Tue", "Mon,Tue *-*-*"),
            ("Mon,Tue,Wed", "Mon..Wed *-*-*"),
            ("Mon,Wed,Thu,Fri", "Mon,Wed..Fri *-*-*"),
            ("Mon,Tue,Wed,Sat,Sun", "Mon..Wed,Sat,Sun *-*-*"),
            ("Mon,Tue,Wed,Fri,Sat,Sun", "Mon..Wed,Fri..Sun *-*-*"),
            ("Mon,Tue,Wed,Thu,Fri,Sat,Sun", "*-*-*"),
        ):
            with self.subTest(days=days):
                asked = backup_schedule.parse_schedule(
                    {"time": "05:00", "frequency": "weekly", "weekdays": days.split(",")}
                )
                self.assertEqual(asked.calendar(), f"{normal} 05:00:00")
                self.assertEqual(backup_schedule.describe(asked.calendar()), asked)

    def test_a_calendar_the_form_cannot_say_is_not_described(self) -> None:
        for calendar in (
            None,
            "",
            "Fri..Mon *-*-* 05:00:00",
            "Mon..Fry *-*-* 05:00:00",
            "Mon...Fri *-*-* 05:00:00",
            "*-*-* 05:00:00 UTC",
            "*-*-31 05:00:00",
            "*-*-* *:00:00",
            "hourly",
        ):
            with self.subTest(calendar=calendar):
                self.assertIsNone(backup_schedule.describe(calendar))

    def test_the_longest_gap_is_the_longest_wait_between_two_runs(self) -> None:
        for calendar, days in (
            ("*-*-* 05:00:00", 1),
            ("Mon *-*-* 05:00:00", 7),
            ("Mon,Thu *-*-* 05:00:00", 4),
            ("Mon,Tue,Wed,Thu,Fri *-*-* 05:00:00", 3),
            ("Sun *-*-* 05:00:00", 7),
            ("*-*-28 05:00:00", 31),
        ):
            with self.subTest(calendar=calendar):
                shape = backup_schedule.describe(calendar)
                assert shape is not None
                self.assertEqual(shape.longest_gap(), timedelta(days=days))


def answering(said: dict[str, str]) -> Callable[[str, tuple[str, ...]], dict[str, str]]:
    return lambda unit, properties: said


class TimerStateTests(unittest.TestCase):
    """What a schedule change starts from: no answer is not "switched off" (review 26-12-01, K2)."""

    def test_no_load_state_is_no_answer(self) -> None:
        nothing: dict[str, str] = {}
        for said in (nothing, {"UnitFileState": "enabled", "ActiveState": "active"}):
            with self.subTest(said=said), self.assertRaises(backup_schedule.ScheduleError):
                backup_schedule.timer_state(TIMER, show=answering(said))

    def test_a_unit_systemd_does_not_have_is_not_loaded(self) -> None:
        state = backup_schedule.timer_state(
            TIMER, show=lambda unit, properties: {"LoadState": "not-found"}
        )
        self.assertEqual(
            state, backup_schedule.TimerState(loaded=False, enabled=False, active=False)
        )

    def test_enabled_and_running_are_read_apart(self) -> None:
        for file_state, active_state, expected in (
            ("enabled", "active", (True, True)),
            ("enabled", "inactive", (True, False)),
            ("disabled", "active", (False, True)),
            ("disabled", "inactive", (False, False)),
            ("static", "inactive", (True, False)),
        ):
            said = {"LoadState": "loaded", "UnitFileState": file_state, "ActiveState": active_state}
            with self.subTest(said=said):
                state = backup_schedule.timer_state(TIMER, show=answering(said))
                self.assertEqual((state.loaded, state.enabled, state.active), (True, *expected))

    def test_only_a_cluster_timer_is_asked_about(self) -> None:
        with self.assertRaises(backup_schedule.ScheduleError):
            backup_schedule.timer_state("ssh.service", show=lambda unit, properties: {})


if __name__ == "__main__":
    unittest.main()
