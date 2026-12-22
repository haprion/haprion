"""haprion-node-prepare: step 4 again on a prepared node, from its node.conf (B361).

Pass N, part 03's own point: a node installed from apt and joined in the
interface had no way to run step 4 again when a release changed what it sets
up - the documented way needed the source tree and an answers file.
"""

from __future__ import annotations

import base64
import contextlib
import importlib.machinery
import importlib.util
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import ModuleType
from typing import Any
from unittest import mock

from haprion import accounts, config, file_state, node_package, restore_answers, restore_source
from tests.restore_fixture import FILES, NODE_CONF, build

BASE = Path(__file__).resolve().parents[1]
SCRIPT = BASE / "install" / "node" / "haprion-node-prepare"
INSTALL = BASE / "install"
LIB = INSTALL / "lib.sh"


def load() -> ModuleType:
    loader = importlib.machinery.SourceFileLoader("haprion_node_prepare", str(SCRIPT))
    spec = importlib.util.spec_from_loader("haprion_node_prepare", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


PREPARE = load()


def restored(node_conf: str, cluster: str) -> str:
    """What a node restore derives from an archive carrying this node.conf."""

    work = Path(tempfile.mkdtemp())
    try:
        files = dict(FILES)
        files["/etc/haprion/node.conf"] = (node_conf, 0o600)
        source = restore_source.read(build(work, files=files))
        return restore_answers.derive(source, cluster, Path("/srv/haprion/published"))
    finally:
        shutil.rmtree(work)


def assignments(answers: str) -> list[str]:
    return [line for line in answers.splitlines() if line and not line.startswith("#")]


class TheAnswersAreTheRestoresReading(unittest.TestCase):
    """Two readers of node.conf, one on the manager and one on the node: the same answers."""

    def check(self, node_conf: str, cluster: str) -> None:
        answers, read_cluster = PREPARE.answers(node_conf)
        self.assertEqual(read_cluster, cluster)
        expected = [
            line
            for line in assignments(restored(node_conf, cluster))
            if not line.startswith("PUBLISH_ROOT=")
        ]
        self.assertEqual(assignments(answers), [*expected, "PREPARED_AGAIN=yes"])

    def test_the_fixture(self) -> None:
        self.check(NODE_CONF, "alpha")

    def test_without_a_certificate_account(self) -> None:
        self.check(NODE_CONF.split("\n\n# Where this node fetches certificates")[0] + "\n", "alpha")

    def test_a_cluster_id_with_a_hyphen(self) -> None:
        self.check(NODE_CONF.replace('"alpha', '"edge-a'), "edge-a")

    def test_the_patterns_and_names_are_the_engine_s(self) -> None:
        self.assertEqual(PREPARE.CLUSTER_ID.pattern, config.CLUSTER_ID.pattern)
        for name in ("LINE", "SAFE", "NAME", "NODE_PATH"):
            with self.subTest(name):
                self.assertEqual(
                    getattr(PREPARE, name).pattern, getattr(restore_answers, name).pattern
                )
        self.assertEqual(PREPARE.REQUIRED, restore_answers.REQUIRED)
        self.assertEqual(PREPARE.SERVICE_ACCOUNTS, restore_answers.SERVICE_ACCOUNTS)
        self.assertEqual(PREPARE.LOGS_GROUP, accounts.LOGS_GROUP)
        self.assertEqual(
            PREPARE.PULL_USERS,
            {"CONFIG_PULL_USER": accounts.PULL, "CERT_PULL_USER": accounts.CERT_PULL},
        )


class TheAnswersRenderNodeConfBack(unittest.TestCase):
    def test_step_four_s_template_gives_back_the_same_bytes(self) -> None:
        work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, work)
        answers, cluster = PREPARE.answers(NODE_CONF)
        (work / "answers.env").write_text(answers, encoding="utf-8")
        script = (
            f"set -euo pipefail; source {LIB}; source {work / 'answers.env'}; "
            f'render_node_conf {cluster} "$(cluster_value NODE_PATH {cluster})" '
            f"{accounts.LOGS_GROUP}"
        )
        rendered = subprocess.run(  # fixed interpreter, script built here
            ["/bin/bash", "-c", script], check=True, capture_output=True, text=True
        ).stdout
        self.assertEqual(rendered, NODE_CONF)

    def render(self, name: str | None) -> str:
        work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, work)
        answers, cluster = PREPARE.answers(NODE_CONF)
        (work / "answers.env").write_text(answers, encoding="utf-8")
        script = (
            f"set -euo pipefail; source {LIB}; source {work / 'answers.env'}; "
            f"{f'NODE_NAME={name}; ' if name else ''}"
            f'render_node_conf {cluster} "$(cluster_value NODE_PATH {cluster})" '
            f"{accounts.LOGS_GROUP}"
        )
        return subprocess.run(  # fixed interpreter, script built here
            ["/bin/bash", "-c", script], check=True, capture_output=True, text=True
        ).stdout

    def test_the_node_s_name_is_recorded_when_step_four_knows_it(self) -> None:
        # B447 N02: the name Haprion knows the node by, so a renamed host still finds its file.
        rendered = self.render("node-a")
        self.assertIn('MANAGER="mgr.example.com"\nNODE_NAME="node-a"\n', rendered)
        self.assertEqual(rendered.replace('NODE_NAME="node-a"\n', ""), NODE_CONF)

    def test_step_four_takes_the_name_from_the_host_each_run(self) -> None:
        text = (INSTALL / "04-node-prepare").read_text(encoding="utf-8")
        self.assertIn('NODE_NAME="$(hostname)"', text)
        self.assertLess(text.index('NODE_NAME="$(hostname)"'), text.index("render_node_conf"))

    def test_no_name_is_no_line(self) -> None:
        self.assertNotIn("NODE_NAME", self.render(None))


class WhatStopsIt(unittest.TestCase):
    def refused(self, node_conf: str, message: str) -> None:
        with self.assertRaisesRegex(PREPARE.Refused, message):
            PREPARE.answers(node_conf)

    def test_a_value_that_could_expand(self) -> None:
        self.refused(NODE_CONF.replace('MANAGER="mgr.example.com"', 'MANAGER="$(id)"'), "MANAGER")

    def test_a_missing_line(self) -> None:
        self.refused(NODE_CONF.replace('CONFIG_PULL_KEY="', 'X="'), "CONFIG_PULL_KEY")

    def test_other_service_accounts(self) -> None:
        self.refused(
            NODE_CONF.replace("_haprion-trigger _haprion-status", "a b", 1), "service accounts"
        )

    def test_another_cluster_s_path(self) -> None:
        self.refused(
            NODE_CONF.replace('CONFIG_REMOTE_PATH="alpha/', 'CONFIG_REMOTE_PATH="beta/'), "REMOTE"
        )


class CommandFixture(unittest.TestCase):
    """main() with a stand-in step 4."""

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="prepare-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.install = self.root / "install"
        self.install.mkdir()
        self.node_conf = self.root / "node.conf"
        self.node_conf.write_text(NODE_CONF)
        self.state = self.root / "lib"
        patches: list[Any] = [
            mock.patch.object(PREPARE, "INSTALL", self.install),
            mock.patch.object(PREPARE, "NODE_CONF", self.node_conf),
            mock.patch.object(PREPARE, "STATE_DIR", self.state),
            mock.patch.object(PREPARE, "RUN_LOCK", self.root / "run.lock"),
            mock.patch.object(PREPARE.os, "geteuid", return_value=0),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def step(self, exit_code: int) -> Path:
        seen = self.root / "seen"
        step = self.install / "04-node-prepare"
        step.write_text(f'#!/bin/sh\necho "$1 $2" > {seen}\nexit {exit_code}\n')
        step.chmod(0o755)
        return seen


class TheCommand(CommandFixture):
    def test_it_runs_step_four_with_the_answers_and_the_cluster(self) -> None:
        seen = self.step(0)
        self.assertEqual(PREPARE.main([]), 0)
        answers = self.state / "prepare.env"
        self.assertEqual(seen.read_text().split(), [str(answers), "alpha"])
        self.assertEqual(oct(answers.stat().st_mode & 0o777), "0o600")
        self.assertIn("PREPARED_AGAIN=yes", answers.read_text())

    def test_the_cluster_s_vip_is_an_answer_for_the_sshd_check(self) -> None:
        addresses = self.root / "addresses.conf"
        addresses.write_text("# generated\n192.0.2.10/32 dev eth0\n")
        self.step(0)
        with mock.patch.object(PREPARE, "KEEPALIVED_ADDRESSES", addresses):
            self.assertEqual(PREPARE.main([]), 0)
        self.assertIn('VIP_alpha="192.0.2.10"', (self.state / "prepare.env").read_text())

    def test_a_manager_that_moved_is_given_with_its_host_key_carried_over(self) -> None:
        """Review 26-10-25, 3-01: the manager's key did not change, only where it is."""

        self.step(0)
        known_hosts = self.root / "known_hosts"
        key = "ssh-ed25519 AAAAexampleHostKey"
        old = PREPARE._values(NODE_CONF)["MANAGER"]
        known_hosts.write_text(f"{old} {key}\n")
        with mock.patch.object(PREPARE, "KNOWN_HOSTS", known_hosts):
            self.assertEqual(PREPARE.main(["--manager", "mgr-new.example.com"]), 0)

        answers = (self.state / "prepare.env").read_text()
        self.assertIn('MANAGER_HOST="mgr-new.example.com"', answers)
        self.assertIn(f'MANAGER_HOST_KEY="{key}"', answers)

    def test_only_a_name_or_an_address_is_a_manager(self) -> None:
        self.step(0)
        for argv in (["--manager"], ["--manager", "a b"], ["--manager", "-oProxy"], ["x"]):
            with self.subTest(argv=argv), mock.patch.object(PREPARE.sys, "stderr"):
                self.assertEqual(PREPARE.main(argv), 64)
        self.assertFalse((self.state / "prepare.env").exists())

    def test_a_stopped_step_is_its_exit_code(self) -> None:
        self.step(1)
        self.assertEqual(PREPARE.main([]), 1)

    def test_a_node_never_prepared_is_told_how(self) -> None:
        self.step(0)
        self.node_conf.unlink()
        with mock.patch.object(PREPARE.sys, "stderr") as stderr:
            self.assertEqual(PREPARE.main([]), 64)
        self.assertIn(
            "haprion-node-key", "".join(call.args[0] for call in stderr.write.call_args_list)
        )

    def test_only_root(self) -> None:
        with (
            mock.patch.object(PREPARE.os, "geteuid", return_value=1000),
            mock.patch.object(PREPARE.sys, "stderr"),
        ):
            self.assertEqual(PREPARE.main([]), 77)


class AfterAnUpgrade(CommandFixture):
    """B617: the run the package starts. It waits for apt, and for a run by hand."""

    def setUp(self) -> None:
        super().setUp()
        self.apt_lock = self.root / "lock-frontend"
        self.apt_lock.touch()
        patch = mock.patch.object(PREPARE, "APT_LOCK", self.apt_lock)
        patch.start()
        self.addCleanup(patch.stop)

    def hold(self, lock: Path, call: str) -> subprocess.Popen[str]:
        """Another process holding `lock` until its stdin is closed."""

        holder = subprocess.Popen(  # fixed interpreter, a scratch file
            [
                sys.executable,
                "-c",
                "import fcntl, sys\n"
                "lock = open(sys.argv[1], 'a')\n"
                f"fcntl.{call}(lock, fcntl.LOCK_EX)\n"
                "print('held', flush=True)\n"
                "sys.stdin.read()\n",
                str(lock),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )

        def end() -> None:
            holder.communicate()

        self.addCleanup(end)
        assert holder.stdout is not None
        self.assertEqual(holder.stdout.readline(), "held\n")
        return holder

    def test_it_runs_the_step_with_the_node_s_own_answers(self) -> None:
        seen = self.step(0)
        self.assertEqual(PREPARE.main(["--after-upgrade"]), 0)
        self.assertTrue(seen.exists())

    def test_the_step_does_not_start_while_apt_holds_its_lock(self) -> None:
        seen = self.step(0)
        holder = self.hold(self.apt_lock, "lockf")
        self.assertFalse(PREPARE.wait_for_apt(limit=0, pause=0))
        done: list[int] = []
        runner = threading.Thread(target=lambda: done.append(PREPARE.main(["--after-upgrade"])))
        runner.start()
        self.addCleanup(runner.join)
        runner.join(0.5)
        self.assertEqual((done, seen.exists()), ([], False))
        assert holder.stdin is not None
        holder.stdin.close()
        runner.join(15)
        self.assertEqual((done, seen.exists()), ([0], True))

    def test_an_apt_that_never_ends_is_named_with_the_command(self) -> None:
        seen = self.step(0)
        self.hold(self.apt_lock, "lockf")
        said = io.StringIO()
        with (
            mock.patch.object(PREPARE, "wait_for_apt", lambda: False),
            contextlib.redirect_stderr(said),
        ):
            self.assertEqual(PREPARE.main(["--after-upgrade"]), 75)
        self.assertIn("run  sudo haprion-node-prepare", said.getvalue())
        self.assertFalse(seen.exists())

    def test_a_run_waits_for_the_one_before_and_reads_node_conf_after_it(self) -> None:
        """A `--manager` run by hand meanwhile would otherwise get this run's answers."""

        self.step(0)
        holder = self.hold(PREPARE.RUN_LOCK, "flock")
        done: list[int] = []
        runner = threading.Thread(target=lambda: done.append(PREPARE.main([])))
        runner.start()
        self.addCleanup(runner.join)
        runner.join(0.5)
        self.assertEqual((done, (self.state / "prepare.env").exists()), ([], False))
        text = self.node_conf.read_text()
        manager = re.search(r'^MANAGER="([^"]*)"$', text, re.MULTILINE)
        assert manager is not None
        self.node_conf.write_text(text.replace(manager[0], 'MANAGER="mgr-new.example.com"'))
        assert holder.stdin is not None
        holder.stdin.close()
        runner.join(15)
        self.assertEqual(done, [0])
        self.assertIn(
            'MANAGER_HOST="mgr-new.example.com"', (self.state / "prepare.env").read_text()
        )

    def test_a_node_removed_while_the_run_waited_is_left_alone(self) -> None:
        seen = self.step(0)
        holder = self.hold(PREPARE.RUN_LOCK, "flock")
        done: list[int] = []
        runner = threading.Thread(target=lambda: done.append(PREPARE.main(["--after-upgrade"])))
        runner.start()
        self.addCleanup(runner.join)
        runner.join(0.5)
        self.assertEqual(done, [])
        self.node_conf.unlink()
        assert holder.stdin is not None
        holder.stdin.close()
        runner.join(15)
        self.assertEqual((done, seen.exists(), self.state.exists()), ([0], False, False))

    def test_a_removal_holds_the_lock_and_a_listing_does_not_ask_for_it(self) -> None:
        """Codex review 26-12-22: a removal right after `apt upgrade` raced the run."""

        removal = self.root / "node-remove"
        removal.write_text(
            "import fcntl, os, sys\n"
            "lock = os.open(os.environ['PREPARE_LOCK'], os.O_RDWR | os.O_CREAT)\n"
            "try:\n"
            "    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
            "except BlockingIOError:\n"
            "    print('held', sys.argv[1:])\n"
            "else:\n"
            "    print('free', sys.argv[1:])\n"
        )
        for arguments, said in ((["--yes"], "held ['--yes']"), ([], "free []")):
            with self.subTest(arguments):
                done = subprocess.run(  # fixed interpreter, the command itself as root sees it
                    [
                        sys.executable,
                        "-c",
                        "import os, sys, runpy\n"
                        "os.geteuid = lambda: 0\n"
                        "sys.argv = sys.argv[1:]\n"
                        "runpy.run_path(sys.argv[0], run_name='__main__')\n",
                        str(SCRIPT),
                        "--remove",
                        *arguments,
                    ],
                    env={
                        **os.environ,
                        "HAPRION_NODE_INSTALL": str(self.install),
                        "PREPARE_LOCK": str(self.root / "removal.lock"),
                    },
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=30,
                )
                self.assertEqual((done.returncode, done.stdout.strip()), (0, said), done.stderr)

    def test_the_unit_runs_it_and_is_the_package_s(self) -> None:
        unit = (INSTALL / "node" / node_package.PREPARE_UNIT).read_text()
        self.assertIn("ExecStart=/usr/sbin/haprion-node-prepare --after-upgrade\n", unit)
        self.assertIn("Type=oneshot\n", unit)
        self.assertEqual(
            node_package.CONTENTS[f"usr/lib/systemd/system/{node_package.PREPARE_UNIT}"],
            (f"install/node/{node_package.PREPARE_UNIT}", 0o644),
        )


class TheKeyOption(CommandFixture):
    """`--key <purpose>=<key>`: one manager key, on a node that has joined (review 26-10-30)."""

    HEADER = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
    KEY = "ssh-ed25519 " + base64.b64encode(HEADER + bytes([1]) * 32).decode()
    OTHER = "ssh-ed25519 " + base64.b64encode(HEADER + bytes([2]) * 32).decode()

    def setUp(self) -> None:
        super().setUp()
        self.state.mkdir()
        (self.state / "joined").touch()

    def test_a_key_is_an_answer_of_step_four_with_the_node_s_own_answers(self) -> None:
        seen = self.step(0)
        self.assertEqual(PREPARE.main(["--key", f"status={self.KEY}"]), 0)
        answers = (self.state / "prepare.env").read_text()
        self.assertIn(f"STATUS_PUBKEY='{self.KEY}'\n", answers)
        self.assertIn("PREPARED_AGAIN=yes", answers)
        self.assertEqual(seen.read_text().split()[1], "alpha")

    def test_the_fingerprint_is_printed_to_compare_with_the_manager_s(self) -> None:
        self.step(0)
        expected = subprocess.run(  # the same fingerprint, by the tool that names it
            ["/usr/bin/ssh-keygen", "-lf", "-"],
            input=self.KEY + "\n",
            capture_output=True,
            text=True,
            check=True,
        ).stdout.split()[1]
        with mock.patch("sys.stdout") as stdout:
            self.assertEqual(PREPARE.main(["--key", f"status={self.KEY}"]), 0)
        printed = "".join(call.args[0] for call in stdout.write.call_args_list)
        self.assertIn(expected, printed)
        self.assertTrue(expected.startswith("SHA256:"))

    def test_a_comment_after_the_key_is_dropped(self) -> None:
        self.step(0)
        self.assertEqual(PREPARE.main(["--key", f"deploy={self.KEY} manager deploy"]), 0)
        answers = (self.state / "prepare.env").read_text()
        self.assertIn(f"DEPLOY_PUBKEY='{self.KEY}'\n", answers)

    def test_every_purpose_the_join_knows_is_one_and_no_other(self) -> None:
        join = importlib.machinery.SourceFileLoader(
            "haprion_node_join", str(INSTALL / "node" / "haprion-node-join")
        )
        spec = importlib.util.spec_from_loader("haprion_node_join", join)
        assert spec is not None
        module = importlib.util.module_from_spec(spec)
        join.exec_module(module)
        self.assertEqual(PREPARE.PURPOSES, module.PURPOSES)
        table = subprocess.run(  # node-lib.sh's own table
            [
                "/bin/bash",
                "-c",
                f'source "{INSTALL / "node-lib.sh"}"; printf "%s\\n" "${{NODE_KEY_PURPOSES[@]}}"',
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        names = {line.split()[0] + "_PUBKEY" for line in table.stdout.splitlines()}
        self.assertEqual(names, set(PREPARE.PURPOSES.values()))

    def refused(self, argument: str, said: str) -> None:
        seen = self.step(0)
        with mock.patch("sys.stderr") as stderr:
            self.assertEqual(PREPARE.main(["--key", argument]), 64)
        written = "".join(call.args[0] for call in stderr.write.call_args_list)
        self.assertIn(said, written)
        self.assertFalse(seen.exists())

    def test_an_unknown_purpose_is_refused(self) -> None:
        self.refused(f"admin={self.KEY}", "is not a purpose")
        self.refused(self.KEY, "is not a purpose")

    def test_a_malformed_key_is_refused(self) -> None:
        for bad in (
            "",
            "ssh-rsa AAAA",
            "ssh-ed25519 short",
            f"ssh-ed25519 {'A' * 68}'; id",
            self.KEY.split()[1],
            # Sixty-eight base64 characters that are not an ed25519 key.
            "ssh-ed25519 " + "A" * 68,
            "ssh-ed25519 " + base64.b64encode(b"\x00\x00\x00\x07ssh-rsa" + bytes(40)).decode()[:68],
            "ssh-ed25519 "
            + base64.b64encode(self.HEADER + bytes(32)).decode().replace("=", "A")[:67]
            + "=",
        ):
            with self.subTest(bad=bad):
                self.refused(f"status={bad}", "not one ssh-ed25519 public key")

    def test_a_node_that_has_not_joined_is_refused(self) -> None:
        (self.state / "joined").unlink()
        self.refused(f"status={self.KEY}", "has not joined")

    def test_a_new_one_time_key_does_not_undo_the_join(self) -> None:
        """Review 26-10-30, R2: after --again the node still has the old manager's keys."""

        (self.state / "join_key").write_text("private")
        self.step(0)
        self.assertEqual(PREPARE.main(["--key", f"status={self.KEY}"]), 0)

    def test_a_node_never_prepared_is_refused(self) -> None:
        self.node_conf.unlink()
        self.refused(f"status={self.KEY}", "never prepared")

    def test_only_root(self) -> None:
        with mock.patch.object(PREPARE.os, "geteuid", return_value=1000):
            self.assertEqual(PREPARE.main(["--key", f"status={self.KEY}"]), 77)

    def test_step_four_replaces_that_key_alone_and_a_second_run_changes_nothing(self) -> None:
        home = self.root / "home"
        for user in ("_haprion-trigger", "_haprion-status", "_haprion-backup"):
            (home / user / ".ssh").mkdir(parents=True)
            (home / user / ".ssh" / "authorized_keys").write_text("")

        def loop(**answers: str) -> subprocess.CompletedProcess[str]:
            assigned = "".join(f'{name}="{value}"\n' for name, value in answers.items())
            return subprocess.run(  # step 4's own function, on scratch files
                [
                    "/bin/bash",
                    "-c",
                    f'source "{INSTALL / "node-lib.sh"}"\nKEYS_HOME="{home}"\n'
                    f'MANAGER_SOURCES="mgr.example.com,192.0.2.10"\n{assigned}write_manager_keys\n',
                ],
                capture_output=True,
                text=True,
                check=False,
            )

        self.assertEqual(loop(DEPLOY_PUBKEY=self.KEY, STATUS_PUBKEY=self.KEY).returncode, 0)
        status = home / "_haprion-status" / ".ssh" / "authorized_keys"
        deploy = home / "_haprion-trigger" / ".ssh" / "authorized_keys"
        deploy_before = deploy.read_text()
        replaced = loop(STATUS_PUBKEY=self.OTHER)
        self.assertEqual(replaced.returncode, 0, replaced.stdout + replaced.stderr)
        self.assertEqual(deploy.read_text(), deploy_before)
        [line] = status.read_text().splitlines()
        self.assertTrue(
            line.startswith(
                'from="mgr.example.com,192.0.2.10",restrict,command="sudo -n /usr/sbin/haprion-node-status --json" '
            )
        )
        self.assertTrue(line.endswith(self.OTHER))
        self.assertEqual(oct(status.stat().st_mode & 0o777), "0o644")
        again = loop(STATUS_PUBKEY=self.OTHER)
        self.assertIn("ok       sudo -n /usr/sbin/haprion-node-status", again.stdout + again.stderr)
        self.assertEqual(status.read_text().splitlines(), [line])


class TheRecordOfTheStep(unittest.TestCase):
    """The postinst's question: is the step this package brings the one that last ran here?"""

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="prepared-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.step = self.root / "install"
        (self.step / "sysusers").mkdir(parents=True)
        (self.step / "04-node-prepare").write_text("step\n")
        (self.step / "sysusers" / "haprion-node.conf").write_text("u x\n")
        self.record = self.root / "state" / "prepared"

    def bash(self, call: str) -> int:
        return subprocess.run(  # fixed interpreter, the package's own files
            [
                "/bin/bash",
                "-c",
                f'. "{LIB}" && . "{INSTALL}/node-installation.sh" && {call} "$1"',
                "record",
                str(self.step),
            ],
            env={**os.environ, "NODE_PREPARED": str(self.record)},
            capture_output=True,
            text=True,
            check=False,
        ).returncode

    def test_no_record_is_a_step_not_run(self) -> None:
        self.assertNotEqual(self.bash("node_prepared_by"), 0)

    def test_the_recorded_step_is_current_until_a_file_changes(self) -> None:
        self.assertEqual(self.bash("record_node_prepared"), 0)
        self.assertEqual(self.bash("node_prepared_by"), 0)
        (self.step / "sysusers" / "haprion-node.conf").write_text("u y\n")
        self.assertNotEqual(self.bash("node_prepared_by"), 0)

    def test_step_four_records_itself_before_either_quiet_ending(self) -> None:
        step = (INSTALL / "04-node-prepare").read_text()
        record = step.index('record_node_prepared "$PWD"')
        self.assertLess(
            record, step.index('if [[ "${JOINED_BY_MANAGER:-}" == yes ]]; then\n    echo')
        )
        self.assertLess(record, step.index('if [[ "${PREPARED_AGAIN:-}" == yes ]]; then\n    echo'))

    def test_the_postinst_asks_on_a_joined_node_only(self) -> None:
        script = node_package.POSTINST
        guard = script.index("if [ -f /etc/haprion/node.conf ]; then")
        self.assertLess(guard, script.index(f"node_prepared_by {node_package.INSTALL_DIR}"))
        self.assertEqual(
            node_package.CONTENTS["usr/sbin/haprion-node-prepare"],
            ("install/node/haprion-node-prepare", 0o755),
        )


STATUS_SCRIPT = BASE / "install" / "node" / "haprion-node-status"


def status_reader(record: Path, step: Path, unit: str = "inactive") -> dict[str, Any]:
    """`step_digest` and `read_preparation`, cut verbatim from the node's status script."""

    text = STATUS_SCRIPT.read_text()
    code = text[text.index("def step_digest(") : text.index("def run(")]
    import hashlib

    namespace: dict[str, Any] = {
        "file_state": file_state,
        "hashlib": hashlib,
        "re": re,
        "Path": Path,
        "Any": Any,
        "NODE_PREPARED": record,
        "NODE_STEP": step,
        "PREPARE_UNIT": node_package.PREPARE_UNIT,
        "run": lambda *argv: subprocess.CompletedProcess(argv, 3, f"{unit}\n", ""),
    }
    exec(compile(code, str(STATUS_SCRIPT), "exec"), namespace)  # noqa: S102 - the script's own code
    return namespace


class TheStatusSaysIt(TheRecordOfTheStep):
    """B363: a node upgraded unattended is read by nobody; its status says it instead."""

    def test_the_node_s_digest_is_the_shell_s(self) -> None:
        (self.step / "sysusers" / "a-b.conf").write_text("x\n")
        (self.step / "a_b").write_text("y\n")
        (self.step / "link").symlink_to(self.step / "a_b")
        self.assertEqual(self.bash("record_node_prepared"), 0)
        reader = status_reader(self.record, self.step)
        self.assertEqual(reader["step_digest"](self.step), self.record.read_text().strip())

    def test_current_after_the_step_and_not_after_a_change(self) -> None:
        reader = status_reader(self.record, self.step)
        self.assertEqual(reader["read_preparation"](), {"current": False, "last_run": None})
        self.assertEqual(self.bash("record_node_prepared"), 0)
        recorded = self.record.read_text().strip()
        self.assertEqual(reader["read_preparation"](), {"current": True, "last_run": recorded})
        (self.step / "04-node-prepare").write_text("step, changed\n")
        # The step that last ran is still the one recorded (26-12-08).
        self.assertEqual(reader["read_preparation"](), {"current": False, "last_run": recorded})

    def test_a_record_that_is_not_a_digest_is_no_last_run(self) -> None:
        self.record.parent.mkdir(parents=True, exist_ok=True)
        self.record.write_text("not a digest\n")
        reader = status_reader(self.record, self.step)
        self.assertEqual(reader["read_preparation"](), {"current": False, "last_run": None})

    def test_while_the_upgrade_s_run_waits_or_works_nothing_is_said(self) -> None:
        """B617: the node was otherwise listed for every upgrade that brings a step."""

        for unit, said in (
            ("activating", None),
            ("failed", {"current": False, "last_run": None}),
            ("inactive", {"current": False, "last_run": None}),
        ):
            with self.subTest(unit):
                reader = status_reader(self.record, self.step, unit)
                self.assertEqual(reader["read_preparation"](), said)

    def test_an_unreadable_step_is_null(self) -> None:
        self.assertEqual(self.bash("record_node_prepared"), 0)
        reader = status_reader(self.record, self.root / "missing")
        self.assertEqual(
            reader["read_preparation"](),
            {"current": False, "last_run": self.record.read_text().strip()},
        )
        (self.step / "04-node-prepare").chmod(0)
        self.addCleanup((self.step / "04-node-prepare").chmod, 0o644)
        if os.geteuid() != 0:
            self.assertIsNone(status_reader(self.record, self.step)["read_preparation"]())

    def test_the_status_carries_it_and_the_contract_names_it(self) -> None:
        text = STATUS_SCRIPT.read_text()
        self.assertIn('"preparation": read_preparation(),', text)
        schema = (BASE / "schemas/v1/haprion-status.schema.json").read_text()
        self.assertIn('"preparation": {', schema)


class TheTrafficRuleIsThePackagesWhenTheRouteIsOn(unittest.TestCase):
    """B403, measured on a node 2026-10-30: prepared again, the node kept the old day-file rule.

    Step 4 refreshed 48-haprion-traffic.conf only when the answers carried the
    collector's key, and the answers haprion-node-prepare reads out of
    node.conf never do. The step's own block runs here against the
    prepare-again answers, with the enable script standing in.
    """

    current: str
    old: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.current = subprocess.run(
            [str(INSTALL / "node" / "haprion-traffic-log-enable"), "--print"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        #
        # The day-file rule as it was before B403: any line under the tag.
        #
        cls.old = cls.current.replace('$!haprion!origin == "haproxy" and ', "")
        assert cls.old != cls.current, "the rule no longer has the origin condition"

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="traffic-rule-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.sbin = self.root / "sbin"
        self.sbin.mkdir()
        self.rule = self.root / "48-haprion-traffic.conf"
        self.wanted = self.root / "wanted.conf"
        self.wanted.write_text(self.current)
        self.calls = self.root / "calls"
        enable = self.sbin / "haprion-traffic-log-enable"
        enable.write_text(
            "#!/bin/bash\n"
            f'[[ "${{1:-}}" == --print ]] && exec cat {self.wanted}\n'
            f'echo "enable $*" >> {self.calls}\n'
            f"cp {self.wanted} {self.rule}\n"
        )
        enable.chmod(0o755)

    def block(self) -> str:
        text = (INSTALL / "04-node-prepare").read_text(encoding="utf-8")
        found = re.search(
            r'^TRAFFIC_RULE="/etc/rsyslog\.d/48-haprion-traffic\.conf"\n.*?^fi\n',
            text,
            re.DOTALL | re.MULTILINE,
        )
        assert found, "04-node-prepare no longer has the traffic rule's block"
        return found.group(0).replace("/etc/rsyslog.d/48-haprion-traffic.conf", str(self.rule))

    def run_step(self, extra: str = "") -> list[str]:
        answers, _ = PREPARE.answers(NODE_CONF)
        (self.root / "answers.env").write_text(answers + extra, encoding="utf-8")
        script = (
            "set -Eeuo pipefail\n"
            'log() { echo "$*"; }\n'
            'die() { echo "DIE $*"; exit 3; }\n'
            f"source {self.root / 'answers.env'}\n"
            f"SBIN={self.sbin}\n"
            f"{self.block()}"
        )
        subprocess.run(["/bin/bash", "-c", script], check=True, capture_output=True, text=True)
        return self.calls.read_text().splitlines() if self.calls.exists() else []

    def test_prepared_again_an_older_rule_is_rewritten(self) -> None:
        self.rule.write_text(self.old)
        self.assertEqual(self.run_step(), ["enable "])
        self.assertEqual(self.rule.read_text(), self.current)

    def test_prepared_again_the_current_rule_is_left_and_rsyslog_not_restarted(self) -> None:
        self.rule.write_text(self.current)
        self.assertEqual(self.run_step(), [])

    def test_a_route_turned_off_stays_off(self) -> None:
        self.assertEqual(self.run_step(), [])
        self.assertFalse(self.rule.exists())

    def test_the_collector_s_key_turns_it_on(self) -> None:
        self.assertEqual(
            self.run_step("TRAFFIC_LOG_PUBKEY='ssh-ed25519 AAAAexample'\n"), ["enable "]
        )


if __name__ == "__main__":
    unittest.main()
