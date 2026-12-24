"""A deploy that completes lets HAProxy's repository follow the branch (26-12-25).

`haprion-pull-deploy` calls the package's `follow_haproxy_branch` on every way
out that says the node has the published release, and a failure there is a
warning: HAProxy serves the release whatever apt reads.
"""

from __future__ import annotations

import re
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "install" / "node" / "haprion-pull-deploy"


class TheDeployLetsTheRepositoryFollow(unittest.TestCase):
    def setUp(self) -> None:
        self.text = SCRIPT.read_text()

    def call(self, library: str | None) -> tuple[int, str]:
        found = re.search(
            r"^let_repository_follow\(\) \{.*?^\}$", self.text, re.DOTALL | re.MULTILINE
        )
        assert found, "let_repository_follow is no longer where the test extracts it from"
        with tempfile.TemporaryDirectory() as raw:
            if library is not None:
                (Path(raw) / "node-lib.sh").write_text(library)
            done = subprocess.run(  # fixed interpreter, the repository's own function
                [
                    "/bin/bash",
                    "-c",
                    'set -Eeuo pipefail; log() { echo "$*"; }; NODE_INSTALL="$1"\n'
                    f"{found.group(0)}\nlet_repository_follow\necho went on",
                    "-",
                    raw,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        return done.returncode, done.stdout + done.stderr

    def test_it_asks_the_packages_library_for_a_node(self) -> None:
        library = 'follow_haproxy_branch() { echo "asked for a $1 in $PWD"; }\n'
        code, output = self.call(library)
        self.assertEqual(code, 0, output)
        self.assertIn("asked for a node in ", output)
        self.assertTrue(output.endswith("went on\n"), output)

    def test_a_failure_is_a_warning(self) -> None:
        code, output = self.call("set -Eeuo pipefail\nfollow_haproxy_branch() { return 1; }\n")
        self.assertEqual(code, 0, output)
        self.assertIn("WARNING: HAProxy's repository could not be changed", output)
        self.assertTrue(output.endswith("went on\n"), output)

    def test_a_node_without_the_library_goes_on(self) -> None:
        self.assertEqual(self.call(None), (0, "went on\n"))

    def test_every_completed_deploy_asks(self) -> None:
        #
        # A completed run takes the incomplete marker away as its last act; the
        # settling of an earlier one does it inside a function of its own.
        #
        ends = re.findall(
            r'^ +rm -f "\$INCOMPLETE"\n(?: +log "Deploy complete\."\n)?(.*)$', self.text, re.M
        )
        self.assertEqual(sum("let_repository_follow" in line for line in ends), 3, ends)
        self.assertEqual(self.text.count('log "Deploy complete."\n'), 2)


if __name__ == "__main__":
    unittest.main()
