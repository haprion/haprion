"""The node's log forwarding step when a file cannot be written (review 2026-12-22, V01).

The functions are extracted from `install/node/haprion-pull-deploy` verbatim and
run as the deploy runs them - in a condition, where `set -e` does not reach -
with `rsyslogd`, `systemctl` and `install` replaced by recording stubs.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "install" / "node" / "haprion-pull-deploy"
FUNCTIONS = (
    "replace_file",
    "validate_rsyslog_candidate",
    "reread_rsyslog",
    "sync_rsyslog_forward",
)
STUB = '#!/bin/sh\necho "$(basename "$0") $*" >> "$RECORD"\n'
INSTALL = """install() {
    if [[ -n "${INSTALL_FAILS:-}" ]]; then echo half > "${@: -1}"; return 1; fi
    cp "${@: -2:1}" "${@: -1}"
}"""


class TheForwardingStep(unittest.TestCase):
    def setUp(self) -> None:
        text = SCRIPT.read_text()
        self.functions = ""
        for name in FUNCTIONS:
            found = re.search(rf"^{name}\(\) \{{.*?^\}}$", text, re.DOTALL | re.MULTILINE)
            assert found, f"{name} is no longer where the test extracts it from"
            self.functions += found.group(0) + "\n"
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        for name in ("bin", "etc", "release/rsyslog"):
            (self.root / name).mkdir(parents=True)
        for name in ("rsyslogd", "systemctl"):
            (self.root / "bin" / name).write_text(STUB)
            (self.root / "bin" / name).chmod(0o755)
        (self.root / "rule.conf").touch()
        self.published = self.root / "release/rsyslog/forward.conf"
        self.published.write_text("new\n")
        self.installed = self.root / "etc" / "forward.conf"
        self.installed.write_text("old\n")
        self.record = self.root / "record"
        self.record.touch()

    def run_step(self, call: str, **environment: str) -> tuple[int, str]:
        root = self.root
        finished = subprocess.run(
            [
                "/bin/bash",
                "-c",
                "set -Eeuo pipefail\n"
                'log() { echo "$*"; }\n'
                f'CURRENT="{root}/release"\n'
                f'RSYSLOGD="{root}/bin/rsyslogd"\n'
                'RSYSLOG_UNIT="rsyslog.service"\n'
                f'RSYSLOG_FORWARD_RULE="{root}/rule.conf"\n'
                f'RSYSLOG_FORWARD_DIR="{root}/etc"\n'
                f'RSYSLOG_FORWARD="{root}/etc/forward.conf"\n'
                'HAD_INCOMPLETE="${HAD_INCOMPLETE:-0}"\n'
                f"{INSTALL}\n{self.functions}\n{call} || exit 1\n",
            ],
            capture_output=True,
            text=True,
            env={
                "PATH": f"{root}/bin:/usr/bin:/bin",
                "RECORD": str(self.record),
                **environment,
            },
            check=False,
            timeout=30,
        )
        return finished.returncode, finished.stdout

    def files(self) -> list[str]:
        return [path.name for path in self.installed.parent.iterdir()]

    def test_new_receivers_are_checked_and_rsyslog_restarted(self) -> None:
        code, output = self.run_step("sync_rsyslog_forward")

        self.assertEqual(code, 0, output)
        self.assertEqual(self.installed.read_text(), "new\n")
        self.assertIn("systemctl restart rsyslog.service", self.record.read_text())
        self.assertEqual(self.files(), ["forward.conf"])

    def test_receivers_that_could_not_be_written_never_replace_the_file(self) -> None:
        code, output = self.run_step("sync_rsyslog_forward", INSTALL_FAILS="1")

        self.assertEqual(code, 1)
        self.assertIn("could not be written", output)
        self.assertEqual(self.installed.read_text(), "old\n")
        self.assertEqual(self.record.read_text(), "")
        self.assertEqual(self.files(), ["forward.conf"])

    def test_a_directory_in_the_file_s_place_is_a_failure(self) -> None:
        self.installed.unlink()
        self.installed.mkdir()

        code, output = self.run_step("sync_rsyslog_forward")

        self.assertEqual(code, 1)
        self.assertIn("could not be written", output)
        self.assertEqual(list(self.installed.iterdir()), [])
        self.assertEqual(self.record.read_text(), "")

    def test_a_candidate_that_could_not_be_written_is_not_called_valid(self) -> None:
        call = f'validate_rsyslog_candidate "{self.root}/release"'

        self.assertEqual(self.run_step(call)[0], 0)
        self.record.write_text("")
        code, output = self.run_step(call, INSTALL_FAILS="1")

        self.assertEqual(code, 1)
        self.assertNotIn("OK", output)
        self.assertEqual(self.record.read_text(), "")
        self.assertEqual(self.files(), ["forward.conf"])

    def test_after_a_run_that_did_not_finish_an_unchanged_file_is_read_again(self) -> None:
        """Review 26-12-23, R05: stopped after the file was written, before the restart."""

        for name in ("the release's file", "no file"):
            with self.subTest(name):
                self.installed.write_text("new\n")
                if name == "no file":
                    self.installed.unlink()
                    self.published.unlink()
                self.record.write_text("")
                self.assertEqual(self.run_step("sync_rsyslog_forward")[0], 0)
                self.assertEqual(self.record.read_text(), "")
                self.assertEqual(self.run_step("sync_rsyslog_forward", HAD_INCOMPLETE="1")[0], 0)
                self.assertIn("systemctl restart rsyslog.service", self.record.read_text())


if __name__ == "__main__":
    unittest.main()
