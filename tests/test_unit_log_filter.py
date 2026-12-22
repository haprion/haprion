"""The sudo lines the worker and the poller drop from their journal (review 26-10-13, 26-12-22).

A unit that runs sudo (NoNewPrivileges=no) behind ProtectProc=invisible makes
sudo-rs warn on every call that it cannot read its parent's start time. The
units drop that exact line with LogFilterPatterns and nothing else, so the
filter cannot quietly grow into one that hides what sudo refuses.

The poller also drops what sudo says of its own four reads when they are
allowed: some 100 000 lines a day, four fifths of a manager's journal. The
worker's calls change things, and every one is kept.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

EXAMPLES = Path(__file__).resolve().parents[1] / "install" / "platform" / "examples"
FILTER = "LogFilterPatterns=~^Could not get parent process starting time$"
WARNING = "Could not get parent process starting time"
POLLER = "haprion-poller.service.example"
SUDOERS = EXAMPLES / "haprion-poller.sudoers.example"


def directives(text: str, name: str) -> list[str]:
    return [line for line in text.splitlines() if line.startswith(f"{name}=")]


class TheSudoWarningIsDroppedAndNothingElse(unittest.TestCase):
    def units(self) -> dict[str, str]:
        return {path.name: path.read_text() for path in sorted(EXAMPLES.glob("*.service.example"))}

    def test_every_unit_that_runs_sudo_behind_hidden_processes_drops_the_line(self) -> None:
        callers = [
            name
            for name, text in self.units().items()
            if "NoNewPrivileges=no" in directives(text, "NoNewPrivileges")
            and "ProtectProc=invisible" in directives(text, "ProtectProc")
        ]
        self.assertEqual(
            callers, ["haprion-poller.service.example", "haprion-worker.service.example"]
        )
        for name in callers:
            with self.subTest(unit=name):
                filters = directives(self.units()[name], "LogFilterPatterns")
                self.assertEqual(filters[0], FILTER)
                self.assertEqual(len(filters), 3 if name == POLLER else 1)

    def test_no_other_unit_filters_its_journal(self) -> None:
        for name, text in self.units().items():
            if name in ("haprion-poller.service.example", "haprion-worker.service.example"):
                continue
            with self.subTest(unit=name):
                self.assertEqual(directives(text, "LogFilterPatterns"), [])

    def test_the_pattern_matches_the_warning_and_not_its_neighbours(self) -> None:
        pattern = re.compile(FILTER.split("=~", 1)[1])
        self.assertTrue(pattern.search(WARNING))
        for other in (
            "Could not get terminal foreground process starting time",
            "Could not get parent process starting time: and something else",
            "authentication failure; Could not get parent process starting time",
            "_haprion-poller : command not allowed",
        ):
            with self.subTest(message=other):
                self.assertIsNone(pattern.search(other))

    def dropped(self, message: str) -> bool:
        filters = directives(self.units()[POLLER], "LogFilterPatterns")
        return any(re.search(line.split("=~", 1)[1], message) for line in filters)

    def test_the_poller_drops_its_own_allowed_calls(self) -> None:
        helpers = re.findall(r"NOPASSWD: /opt/haprion/current/bin/(\S+)", SUDOERS.read_text())
        self.assertEqual(len(helpers), 4)
        for helper in helpers:
            for path in ("current", "releases/1.4.1-a1fb28e55f60"):
                # sudo-rs writes two spaces after the colon, Debian's sudo one.
                for space in (" ", "  "):
                    message = (
                        f"_haprion-poller :{space}PWD=/ ; USER=root ; "
                        f"COMMAND=/opt/haprion/{path}/bin/{helper}"
                    )
                    with self.subTest(message=message):
                        self.assertTrue(self.dropped(message))
        for message in (
            "pam_unix(sudo:session): session opened for user root(uid=0) by (uid=976)",
            "pam_unix(sudo:session): session opened for user root(uid=0) by root(uid=976)",
            "pam_unix(sudo:session): session closed for user root",
        ):
            with self.subTest(message=message):
                self.assertTrue(self.dropped(message))

    def test_the_poller_keeps_everything_else_sudo_says(self) -> None:
        run = "PWD=/ ; USER=root ; COMMAND=/opt/haprion/current/bin"
        for message in (
            f"_haprion-poller : command not allowed ; {run}/haprion-status-helper",
            f"_haprion-poller : a password is required ; {run}/haprion-status-helper",
            f"_haprion-poller : {run}/haprion-deploy-helper",
            f"_haprion-poller : {run}/haprion-status-helper --argument",
            "_haprion-poller : PWD=/ ; USER=root ; COMMAND=/tmp/bin/haprion-status-helper",
            "_haprion-poller : PWD=/ ; USER=root ; "
            "COMMAND=/opt/haprion/releases/../../tmp/bin/haprion-status-helper",
            f"_haprion-worker : {run}/haprion-status-helper",
            "pam_unix(sudo:auth): authentication failure; logname= uid=976 euid=0",
            "pam_unix(sudo:session): session opened for user postgres(uid=110) by (uid=976)",
            "pam_unix(su:session): session opened for user root(uid=0) by (uid=976)",
        ):
            with self.subTest(message=message):
                self.assertFalse(self.dropped(message))

    def test_no_pattern_holds_a_backslash_which_systemd_would_read_as_an_escape(self) -> None:
        for name, text in self.units().items():
            for line in directives(text, "LogFilterPatterns"):
                with self.subTest(unit=name):
                    self.assertNotIn("\\", line)


if __name__ == "__main__":
    unittest.main()
