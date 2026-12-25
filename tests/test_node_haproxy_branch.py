"""A deploy that completes moves the node to HAProxy's next branch (26-12-25).

`haprion-pull-deploy` calls the package's `move_haproxy_branch` on every way out
that says the node has the published release. What keeps the node on the branch
it has is a warning; an HAProxy that does not run afterwards fails the deploy.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import ClassVar

from haprion import haproxy_repository
from haprion.haproxy_versions import BRANCH

SCRIPT = Path(__file__).resolve().parents[1] / "install" / "node" / "haprion-pull-deploy"


class TheDeployLetsHaproxyFollow(unittest.TestCase):
    def setUp(self) -> None:
        self.text = SCRIPT.read_text()

    def call(self, library: str | None) -> tuple[int, str]:
        found = re.search(r"^let_haproxy_follow\(\) \{.*?^\}$", self.text, re.DOTALL | re.MULTILINE)
        assert found, "let_haproxy_follow is no longer where the test extracts it from"
        with tempfile.TemporaryDirectory() as raw:
            if library is not None:
                (Path(raw) / "node-lib.sh").write_text(library)
            done = subprocess.run(  # fixed interpreter, the repository's own function
                [
                    "/bin/bash",
                    "-c",
                    'set -Eeuo pipefail; log() { echo "$*"; }; NODE_INSTALL="$1"\n'
                    f"{found.group(0)}\nlet_haproxy_follow\necho went on",
                    "-",
                    raw,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        return done.returncode, done.stdout + done.stderr

    def test_it_asks_the_packages_library_for_a_node(self) -> None:
        code, output = self.call('move_haproxy_branch() { echo "asked for a $1 in $PWD"; }\n')
        self.assertEqual(code, 0, output)
        self.assertIn("asked for a node in ", output)
        self.assertTrue(output.endswith("went on\n"), output)

    def test_an_haproxy_that_does_not_run_fails_the_deploy(self) -> None:
        code, output = self.call("move_haproxy_branch() { echo down; return 1; }\n")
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
        self.assertEqual(sum("let_haproxy_follow" in line for line in ends), 3, ends)
        self.assertEqual(self.text.count('log "Deploy complete."\n'), 2)


class TheNodeTakesTheBranch(unittest.TestCase):
    """move_haproxy_branch, with apt, dpkg and systemctl answering from files."""

    STUBS = r"""
dpkg-query() { cat "$W/installed"; }
systemctl() {
    case "$1" in
        show) echo 7; return ;;
        reload) echo "reload" >> "$W/calls"; [[ ! -e "$W/held" ]]; return ;;
    esac
    [[ ! -e "$W/stopped" ]] && ! { [[ -e "$W/down" ]] && grep -q only-upgrade "$W/calls"; }; }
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

    UBUNTU: ClassVar[dict[str, str]] = {
        "ID": "ubuntu",
        "VERSION_ID": "26.04",
        "VERSION_CODENAME": "resolute",
    }

    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.work = Path(scratch.name)
        (self.work / "os-release").write_text("ID=ubuntu\nVERSION_CODENAME=resolute\n")
        (self.work / "candidate").write_text(f"{BRANCH}.2-1")
        (self.work / "haproxy/conf.d").mkdir(parents=True)
        (self.work / "proc/7").mkdir(parents=True)
        self.on("3.4")

    def on(self, branch: str, files: str | None = None) -> None:
        """A machine that runs a branch, with Haprion's files for it or for another."""

        (self.work / "installed").write_text(f"{branch}.1-1")
        (self.work / "calls").write_text("")
        shutil.rmtree(self.work / "etc", ignore_errors=True)
        for written in haproxy_repository.repository_files(self.UBUNTU, files or branch):
            path = self.work / written.path.lstrip("/")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(written.data)

    def branches(self) -> list[str]:
        """The branch each of apt's two files names."""

        apt = self.work / "etc/apt"
        found = sorted(apt.glob("*.d/haproxy-*"))
        for path in found:
            self.assertIn(path.stem.removeprefix("haproxy-"), path.read_text())
        return [path.stem.removeprefix("haproxy-") for path in found]

    def take(self, role: str = "node", before: str = "") -> tuple[int, str]:
        done = subprocess.run(  # fixed interpreter, the repository's library
            [
                "/bin/bash",
                "-c",
                f'source "$0"; cd "$(dirname "$0")"; {self.STUBS}\n{before}\n'
                'move_haproxy_branch "$1" || exit 1',
                str(SCRIPT.parents[1] / "node-lib.sh"),
                role,
            ],
            capture_output=True,
            text=True,
            check=False,
            env={
                "PATH": "/usr/bin:/bin",
                "W": str(self.work),
                "APT_ROOT": str(self.work),
                "TMPDIR": str(self.work),
                "OS_RELEASE": str(self.work / "os-release"),
                "HAPROXY_ETC": str(self.work / "haproxy"),
                "HAPROXY_CURRENT": str(self.work / "current"),
                "HAPROXY_PROC": str(self.work / "proc"),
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
        self.assertEqual(self.branches(), [BRANCH, BRANCH])

    def test_a_manager_has_no_conf_d_and_may_not_run_haproxy(self) -> None:
        (self.work / "haproxy/conf.d").rmdir()
        code, output = self.take("")
        self.assertEqual((code, self.installed()), (0, f"{BRANCH}.2-1"), output)
        self.assertIn("tried -c", self.calls())
        self.assertNotIn("conf.d", self.calls())
        #
        # Not in service, the package's own configuration has no listener, and
        # `haproxy -c` fails on that: it says nothing about the move.
        #
        for name in ("stopped", "refuses"):
            (self.work / name).write_text("")
        self.on("3.4")
        code, output = self.take("")
        self.assertEqual((code, self.installed()), (0, f"{BRANCH}.2-1"), output)
        self.assertNotIn("tried", self.calls())

    def running(self, version: str) -> None:
        program = self.work / "proc/7/exe"
        program.write_text(f"#!/bin/sh\necho 'HAProxy version {version}-1ppa1 2026/12/01'\n")
        program.chmod(0o755)

    def test_a_node_on_the_branch_asks_apt_nothing(self) -> None:
        self.on(BRANCH)
        self.running(f"{BRANCH}.0")
        self.assertEqual((self.take(), self.calls()), ((0, ""), ""))

    def test_a_process_left_on_the_old_branch_is_reloaded(self) -> None:
        """The package was upgraded and its reload was not: no deploy ever finished the move."""

        self.on(BRANCH)
        self.running("3.4.11")
        code, output = self.take()
        self.assertEqual((code, self.calls()), (0, "reload\n"), output)
        self.assertIn("reloaded from 3.4.11", output)
        (self.work / "held").write_text("")
        code, output = self.take()
        self.assertEqual(code, 0, output)
        self.assertIn("HAProxy 3.4.11 still runs", output)

    def old_release(self) -> None:
        """A release in service that logs traffic and has no `chroot` line."""

        release = self.work / "20261225-120000"
        (release / "conf.d").mkdir(parents=True)
        (release / "haproxy.cfg").write_text(
            "    log /var/lib/haproxy/dev/haprion-traffic profile mgd-traffic-json local1\n"
        )
        (self.work / "current").symlink_to(release)

    def test_a_process_is_not_reloaded_into_a_release_it_cannot_log_from(self) -> None:
        self.on(BRANCH)
        self.running("3.4.11")
        self.old_release()
        code, output = self.take()
        self.assertEqual((code, self.calls()), (0, ""), output)
        self.assertIn("waiting", output)

    def test_a_pin_of_the_operators_own_outlives_the_way_back(self) -> None:
        self.on("3.4", BRANCH)
        pin = self.work / "etc/apt/preferences.d/haproxy-3.4.pref"
        pin.write_text("# mine\n")
        (self.work / "refuses").write_text("")
        code, output = self.take()
        self.assertEqual((code, self.installed()), (0, "3.4.1-1"), output)
        self.assertEqual(pin.read_text(), "# mine\n")
        self.assertTrue((self.work / "etc/apt/sources.list.d/haproxy-3.4.sources").exists())
        self.assertFalse((self.work / f"etc/apt/preferences.d/haproxy-{BRANCH}.pref").exists())

    def test_no_room_for_the_download_puts_the_repository_back(self) -> None:
        code, output = self.take(before="mktemp() { return 1; }")
        self.assertEqual((code, self.installed()), (0, "3.4.1-1"), output)
        self.assertIn("no temporary directory", output)
        self.assertEqual(self.branches(), ["3.4", "3.4"])

    def test_a_source_of_the_operators_own_is_left(self) -> None:
        source = self.work / "etc/apt/sources.list.d/haproxy-3.4.sources"
        source.write_text(source.read_text() + "# stays\n")
        #
        # Beside a source of the new branch too, which alone read as the move made.
        #
        for beside in (False, True):
            if beside:
                (source.parent / f"haproxy-{BRANCH}.sources").write_text("# mine\n")
            with self.subTest(beside=beside):
                code, output = self.take()
                self.assertEqual((code, self.installed(), self.calls()), (0, "3.4.1-1", ""), output)
                self.assertIn("changed by hand", output)
        for path in (self.work / "etc/apt").glob("*.d/haproxy-*"):
            path.unlink()
        self.assertEqual((self.take(), self.calls()), ((0, ""), ""))

    def test_a_release_without_the_chroot_line_is_waited_for(self) -> None:
        self.old_release()
        # The second is a machine whose repository was moved before the release went back.
        for files in ("3.4", BRANCH):
            with self.subTest(files):
                self.on("3.4", files)
                code, output = self.take()
                self.assertEqual((code, self.installed(), self.calls()), (0, "3.4.1-1", ""), output)
                self.assertIn("waiting", output)
                self.assertEqual(self.branches(), ["3.4", "3.4"])

    def test_what_keeps_it_on_the_old_one_is_said_and_fails_nothing(self) -> None:
        """And the repository is the old one's again: an apt upgrade took what had just been refused."""

        for name, said in (("offline", "update failed"), ("refuses", "bad line"), ("old", "no ")):
            with self.subTest(name):
                self.on("3.4")
                (self.work / name).write_text("")
                if name == "old":
                    (self.work / "candidate").write_text("3.4.12-1")
                code, output = self.take()
                self.assertEqual((code, self.installed()), (0, "3.4.1-1"), output)
                self.assertIn("HAProxy stays on 3.4.1-1", output)
                self.assertIn(said, output)
                self.assertNotIn("--only-upgrade", self.calls())
                self.assertEqual(self.branches(), ["3.4", "3.4"])
                (self.work / name).unlink()

    def test_an_install_apt_refuses_is_a_warning_while_haproxy_runs(self) -> None:
        (self.work / "locked").write_text("")
        code, output = self.take()
        self.assertEqual((code, self.installed()), (0, "3.4.1-1"), output)
        self.assertIn("could not be installed", output)
        self.assertEqual(self.branches(), ["3.4", "3.4"])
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
        for name, places in (
            ("follow_haproxy_branch", set()),
            ("move_haproxy_branch", {"node/haprion-pull-deploy", "platform/take-haproxy-branch"}),
        ):
            named = {
                str(path.relative_to(root))
                for directory in ("install", "tools")
                for path in (root / directory).rglob("*")
                if path.is_file()
                and path.parent.name != "__pycache__"
                and name.encode() in path.read_bytes()
            }
            with self.subTest(name):
                self.assertEqual(
                    named, {"install/node-lib.sh"} | {f"install/{place}" for place in places}
                )


class TheManagerFollowsLast(unittest.TestCase):
    """platform/take-haproxy-branch: once every node of every cluster runs the branch."""

    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.work = Path(scratch.name)
        (self.work / "platform").mkdir()
        # The keys are beside the library, which looks for them from where it is run.
        (self.work / "apt-keys").mkdir()
        (self.work / "apt-keys/key").write_text("")
        (self.work / "bin").mkdir()
        shutil.copy(SCRIPT.parents[1] / "platform/take-haproxy-branch", self.work / "platform")
        (self.work / "node-lib.sh").write_text(
            f'HAPROXY_BRANCH="{BRANCH}"\nlog() {{ echo "$*"; }}\ndie() {{ echo "$*"; exit 1; }}\n'
            "move_haproxy_branch() { [[ -r apt-keys/key ]] && echo took it; }\n"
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
        self.assertEqual(self.run_it(), (0, "took it\n"))

    def test_it_waits_for_a_node_on_the_old_branch_or_unreadable(self) -> None:
        for running, package in (("3.4.11", self.new), (self.new, "3.4.11-1"), (None, None)):
            with self.subTest(running=running, package=package):
                self.cluster("beta", running, package)
                code, output = self.run_it()
                self.assertEqual(code, 0, output)
                self.assertIn("waiting for beta's beta-b", output)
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
