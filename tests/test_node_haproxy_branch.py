"""A deploy that completes lets HAProxy's repository follow the branch (26-12-25).

`haprion-pull-deploy` calls the package's `follow_haproxy_branch` on every way
out that says the node has the published release, and a failure there is a
warning: HAProxy serves the release whatever apt reads.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from haprion.haproxy_versions import BRANCH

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
        library = (
            'follow_haproxy_branch() { echo "asked for a $1 in $PWD"; }\n'
            "take_haproxy_branch() { echo took it; }\n"
        )
        code, output = self.call(library)
        self.assertEqual(code, 0, output)
        self.assertIn("asked for a node in ", output)
        self.assertIn("took it\n", output)
        self.assertTrue(output.endswith("went on\n"), output)

    def test_a_failure_is_a_warning(self) -> None:
        code, output = self.call("set -Eeuo pipefail\nfollow_haproxy_branch() { return 1; }\n")
        self.assertEqual(code, 0, output)
        self.assertIn("WARNING: HAProxy's repository could not be changed", output)
        self.assertTrue(output.endswith("went on\n"), output)

    def test_an_haproxy_that_does_not_run_fails_the_deploy(self) -> None:
        code, output = self.call(
            "follow_haproxy_branch() { :; }\ntake_haproxy_branch() { echo down; return 1; }\n"
        )
        self.assertNotEqual(code, 0, output)
        self.assertNotIn("went on", output)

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


class TheNodeTakesTheBranch(unittest.TestCase):
    """take_haproxy_branch, with apt, dpkg and systemctl answering from files."""

    STUBS = r"""
dpkg-query() { cat "$W/installed"; }
systemctl() { [[ ! -e "$W/stopped" ]] && ! { [[ -e "$W/down" ]] && grep -q only-upgrade "$W/calls"; }; }
timeout() { shift; "$@"; }
apt-cache() { printf '  Candidate: %s
' "$(cat "$W/candidate")"; }
apt-get() {
    echo "apt-get $*" >> "$W/calls"
    case " $* " in
        *" update "*) [[ ! -e "$W/offline" ]] ;;
        *" download "*) : > haproxy_new.deb ;;
        *" -s "*) : ;;
        *" install "*) [[ ! -e "$W/locked" ]] && cp "$W/candidate" "$W/installed" ;;
    esac
}
dpkg-deb() {
    mkdir -p "$3/usr/sbin"
    printf '#!/bin/sh
echo "tried $*" >> "%s/calls"
[ ! -e "%s/refuses" ] || { echo bad line; exit 1; }
'         "$W" "$W" > "$3/usr/sbin/haproxy"
    chmod 755 "$3/usr/sbin/haproxy"
}
"""

    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.work = Path(scratch.name)
        (self.work / "installed").write_text("3.4.11-1")
        (self.work / "candidate").write_text(f"{BRANCH}.2-1")
        (self.work / "calls").write_text("")
        self.source = self.work / f"etc/apt/sources.list.d/haproxy-{BRANCH}.sources"
        self.source.parent.mkdir(parents=True)
        self.source.write_text("")
        (self.work / "haproxy/conf.d").mkdir(parents=True)

    def take(self) -> tuple[int, str]:
        done = subprocess.run(  # fixed interpreter, the repository's library
            [
                "/bin/bash",
                "-c",
                f'source "$0"; {self.STUBS}\ntake_haproxy_branch || exit 1',
                str(SCRIPT.parents[1] / "node-lib.sh"),
            ],
            capture_output=True,
            text=True,
            check=False,
            env={
                "PATH": "/usr/bin:/bin",
                "W": str(self.work),
                "APT_ROOT": str(self.work),
                "TMPDIR": str(self.work),
                "HAPROXY_ETC": str(self.work / "haproxy"),
            },
        )
        self.assertEqual(list(self.work.glob("tmp.*")), [], "the download is left behind")
        return done.returncode, done.stdout + done.stderr

    def calls(self) -> str:
        return (self.work / "calls").read_text()

    def installed(self) -> str:
        return (self.work / "installed").read_text()

    def test_it_is_tried_on_the_configuration_and_then_installed(self) -> None:
        code, output = self.take()
        self.assertEqual((code, self.installed()), (0, f"{BRANCH}.2-1"), output)
        calls = self.calls()
        self.assertLess(calls.index("tried -c"), calls.index("--only-upgrade"), calls)
        self.assertIn(f"-f {self.work}/haproxy/conf.d", calls)

    def test_a_manager_has_no_conf_d_and_may_not_run_haproxy(self) -> None:
        (self.work / "haproxy/conf.d").rmdir()
        code, output = self.take()
        self.assertEqual((code, self.installed()), (0, f"{BRANCH}.2-1"), output)
        self.assertIn("tried -c", self.calls())
        self.assertNotIn("conf.d", self.calls())
        #
        # Not in service, the package's own configuration has no listener, and
        # `haproxy -c` fails on that: it says nothing about the move.
        #
        for name in ("stopped", "refuses"):
            (self.work / name).write_text("")
        (self.work / "installed").write_text("3.4.11-1")
        (self.work / "calls").write_text("")
        code, output = self.take()
        self.assertEqual((code, self.installed()), (0, f"{BRANCH}.2-1"), output)
        self.assertNotIn("tried", self.calls())

    def test_a_node_on_the_branch_asks_apt_nothing(self) -> None:
        (self.work / "installed").write_text(f"{BRANCH}.0-1")
        self.assertEqual((self.take(), self.calls()), ((0, ""), ""))

    def test_a_source_of_the_operators_own_is_left(self) -> None:
        self.source.unlink()
        self.assertEqual((self.take(), self.calls()), ((0, ""), ""))

    def test_what_keeps_it_on_the_old_one_is_said_and_fails_nothing(self) -> None:
        for name, said in (("offline", "update failed"), ("refuses", "bad line"), ("old", "no ")):
            with self.subTest(name):
                (self.work / name).write_text("")
                if name == "old":
                    (self.work / "candidate").write_text("3.4.12-1")
                code, output = self.take()
                self.assertEqual((code, self.installed()), (0, "3.4.11-1"), output)
                self.assertIn("HAProxy stays on 3.4.11-1", output)
                self.assertIn(said, output)
                self.assertNotIn("--only-upgrade", self.calls())
                (self.work / name).unlink()

    def test_an_install_apt_refuses_is_a_warning_while_haproxy_runs(self) -> None:
        (self.work / "locked").write_text("")
        code, output = self.take()
        self.assertEqual((code, self.installed()), (0, "3.4.11-1"), output)
        self.assertIn("could not be installed", output)
        self.assertNotIn("  ok ", output)

    def test_an_haproxy_that_does_not_run_afterwards_is_a_failure(self) -> None:
        (self.work / "down").write_text("")
        code, output = self.take()
        self.assertEqual(code, 1, output)
        self.assertIn("does not run", output)


class TheRepositoryIsMovedOnlyWhereTheBranchIsTaken(unittest.TestCase):
    """Moved by a package or a setup step, any `apt upgrade` took the new branch out of turn."""

    def test_nothing_else_moves_it(self) -> None:
        root = SCRIPT.parents[2]
        named = {
            str(path.relative_to(root))
            for directory in ("install", "tools")
            for path in (root / directory).rglob("*")
            if path.is_file() and b"follow_haproxy_branch" in path.read_bytes()
        }
        self.assertEqual(
            named,
            {
                "install/node-lib.sh",
                "install/node/haprion-pull-deploy",
                "install/platform/take-haproxy-branch",
            },
        )


class TheManagerFollowsLast(unittest.TestCase):
    """platform/take-haproxy-branch: once every node of every cluster runs the branch."""

    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.work = Path(scratch.name)
        (self.work / "platform").mkdir()
        (self.work / "bin").mkdir()
        shutil.copy(SCRIPT.parents[1] / "platform/take-haproxy-branch", self.work / "platform")
        (self.work / "node-lib.sh").write_text(
            f'HAPROXY_BRANCH="{BRANCH}"\nlog() {{ echo "$*"; }}\ndie() {{ echo "$*"; exit 1; }}\n'
            "follow_haproxy_branch() { echo followed; }\ntake_haproxy_branch() { echo took it; }\n"
        )
        self.command("dpkg-query", "printf 3.4.11-1")
        self.command("haprion-cluster-config", "echo alpha; echo beta")
        self.command("haprion-status", f'cat "{self.work}/$2.json"; exit 1')
        self.new = f"{BRANCH}.2-1"
        self.cluster("alpha", self.new, self.new)
        self.cluster("beta", self.new, self.new)

    def command(self, name: str, body: str) -> None:
        path = self.work / "bin" / name
        path.write_text(f"#!/bin/bash\n{body}\n")
        path.chmod(0o755)

    def cluster(self, name: str, running: str | None, package: str | None) -> None:
        """The first node runs the branch; the second is as given, unreadable with neither."""

        def status(runtime: str, haproxy: str | None) -> dict[str, object]:
            return {"runtime": {"version": runtime}, "packages": {"haproxy": haproxy}}

        nodes = [
            {"name": f"{name}-a", "status": status(self.new, self.new)},
            {"name": f"{name}-b", "status": status(running, package) if running else None},
        ]
        (self.work / f"{name}.json").write_text(json.dumps({"result": {"nodes": nodes}}))

    def run_it(self) -> tuple[int, str]:
        done = subprocess.run(  # the repository's own script
            [str(self.work / "platform/take-haproxy-branch")],
            capture_output=True,
            text=True,
            check=False,
            env={"PATH": f"{self.work}/bin:/usr/bin:/bin"},
        )
        return done.returncode, done.stdout + done.stderr

    def test_it_follows_when_every_node_runs_the_branch(self) -> None:
        self.assertEqual(self.run_it(), (0, "followed\ntook it\n"))

    def test_it_waits_for_a_node_on_the_old_branch_or_unreadable(self) -> None:
        for running, package in (("3.4.11", self.new), (self.new, "3.4.11-1"), (None, None)):
            with self.subTest(running=running, package=package):
                self.cluster("beta", running, package)
                code, output = self.run_it()
                self.assertEqual(code, 0, output)
                self.assertIn("waiting for beta's beta-b", output)
                self.assertNotIn("followed", output)
                self.assertNotIn("took it", output)

    def test_an_answer_that_cannot_be_read_moves_nothing(self) -> None:
        for answer in ("", '{"result": null}', '{"result": {"nodes": []}}'):
            with self.subTest(answer):
                (self.work / "beta.json").write_text(answer)
                code, output = self.run_it()
                self.assertEqual(code, 1, output)
                self.assertNotIn("took it", output)

    def test_a_manager_on_the_branch_asks_nobody(self) -> None:
        self.command("dpkg-query", f"printf {self.new}")
        self.command("haprion-cluster-config", "echo asked; exit 1")
        self.assertEqual(self.run_it(), (0, ""))


if __name__ == "__main__":
    unittest.main()
