"""The certbot environments a manager keeps, run as the shell it is.

`prune_releases` is extracted from `install/platform/14-platform-certbot`
verbatim and run against a scratch directory. What it must never remove is the
environment that renews, or the one to go back to.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

STEP = Path(__file__).resolve().parents[1] / "install" / "platform" / "14-platform-certbot"
OLDEST, OLDER, PREVIOUS, CURRENT = (
    "5.8.0-06f277f22377",
    "5.9.0-3a3ad39f17da",
    "5.11.0-873303fdef90",
    "5.12.1-e8cb66e144a2",
)


class AManagerKeepsTheCurrentAndThePreviousEnvironment(unittest.TestCase):
    def setUp(self) -> None:
        found = re.search(r"^prune_releases\(\) \{.*?^\}$", STEP.read_text(), re.S | re.M)
        assert found, "the function is no longer where the test extracts it from"
        self.function = found.group(0)
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        self.policy = self.root / "policy.yaml"
        self.policy.write_text("acme:\n  certbot: /opt/haprion-certbot/current/venv/bin/certbot\n")
        for name in (OLDEST, OLDER, PREVIOUS, CURRENT):
            (self.root / "releases" / name / "venv" / "bin").mkdir(parents=True)

    def prune(self, previous: str) -> str:
        finished = subprocess.run(
            [
                "/bin/bash",
                "-c",
                'set -Eeuo pipefail\nlog() { echo "$*"; }\nstep() { echo "== $*"; }\n'
                'warn() { echo "WARNING: $*"; }\n'
                f'TARGET="{self.root}"\nPOLICY="{self.policy}"\n'
                f'release="releases/{CURRENT}"\nprevious="{previous}"\n'
                f"{self.function}\nprune_releases\n",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        return finished.stdout

    def left(self) -> set[str]:
        return {path.name for path in (self.root / "releases").iterdir()}

    def test_the_ones_before_the_replaced_one_go(self) -> None:
        output = self.prune(f"releases/{PREVIOUS}")

        self.assertEqual(self.left(), {PREVIOUS, CURRENT})
        self.assertEqual(output.count("  removed  "), 2)

    def test_the_replaced_one_stays_also_when_it_is_the_oldest(self) -> None:
        self.prune(f"releases/{OLDEST}")

        self.assertEqual(self.left(), {OLDEST, CURRENT})

    def test_a_run_that_replaced_nothing_removes_nothing_and_says_nothing(self) -> None:
        for previous in ("", f"releases/{CURRENT}"):
            with self.subTest(previous=previous):
                self.assertEqual(self.prune(previous), "")
                self.assertEqual(len(self.left()), 4)

    def test_one_the_policy_names_stays(self) -> None:
        named = self.root / "releases" / OLDER / "venv" / "bin" / "certbot"
        self.policy.write_text(f"acme:\n  certbot: {named}\n")

        self.assertIn(OLDER, self.prune(f"releases/{PREVIOUS}"))

        self.assertEqual(self.left(), {OLDER, PREVIOUS, CURRENT})

    def test_it_runs_after_the_dry_run_and_the_timer(self) -> None:
        text = STEP.read_text()
        call = re.search(r"^prune_releases$", text, re.M)
        assert call
        self.assertGreater(call.start(), text.index("--dry-run --run-deploy-hooks"))
        self.assertGreater(
            call.start(), text.index('systemctl enable --now --quiet "${UNIT}.timer"')
        )


if __name__ == "__main__":
    unittest.main()
