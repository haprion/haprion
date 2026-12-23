"""A node's answer, read within a budget (code review 2026-10-22, 4-5, 5-5, 5-6; security review S2).

The child here is a local Python process in place of ssh: what is held is how
the manager reads, not how a node answers. A node is a machine the manager does
not control, so each case is an answer a hostile or broken one could give.
"""

from __future__ import annotations

import ast
import re
import shutil
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from time import monotonic

from haprion import exit_codes, node_ssh


def child(code: str) -> list[str]:
    return [sys.executable, "-I", "-c", code]


class AnAnswerIsReadWithinItsBudget(unittest.TestCase):
    def test_an_answer_is_read_as_text(self) -> None:
        completed = node_ssh.run_bounded(
            child("import sys; sys.stdout.write('{\"ok\": true}')"), timeout=10
        )
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(node_ssh.parse_json(completed.stdout), {"ok": True})

    def test_the_request_reaches_the_node_on_stdin(self) -> None:
        completed = node_ssh.run_bounded(
            child("import sys; sys.stdout.write(sys.stdin.read().upper())"),
            timeout=10,
            request="probe",
        )
        self.assertEqual(completed.stdout, "PROBE")

    def test_an_answer_over_the_budget_is_stopped_there(self) -> None:
        started = monotonic()
        completed = node_ssh.run_bounded(
            child("import sys\nwhile True: sys.stdout.write('x' * 65536)"),
            timeout=30,
            max_bytes=1024 * 1024,
        )
        self.assertLess(monotonic() - started, 10)
        self.assertEqual(completed.returncode, exit_codes.FAILED)
        self.assertEqual(completed.stdout, "")
        self.assertIn("more than 1048576 bytes", completed.stderr)

    def test_a_node_that_never_finishes_runs_out_of_time(self) -> None:
        started = monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            node_ssh.run_bounded(child("import time; time.sleep(60)"), timeout=1)
        self.assertLess(monotonic() - started, 10)

    def test_a_child_that_closed_its_outputs_and_lives_on_runs_out_of_time(self) -> None:
        started = monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            node_ssh.run_bounded(
                child("import os, time; os.close(1); os.close(2); time.sleep(20)"), timeout=1
            )
        self.assertLess(monotonic() - started, 10)

    def test_a_sink_that_raises_stops_the_child_instead_of_waiting_for_it(self) -> None:
        """Review 26-10-24, 06-03: a full disk under a backup hung the call for good."""

        def full(_chunk: bytes) -> None:
            raise OSError(28, "No space left on device")

        raised: list[BaseException] = []

        def call() -> None:
            try:
                node_ssh.stream(
                    child("import sys\nwhile True: sys.stdout.write('x' * 65536)"),
                    full,
                    timeout=30,
                )
            except BaseException as exc:  # noqa: BLE001 - read below
                raised.append(exc)

        #
        # In a thread of its own, so that the old way - waiting for the child
        # for good - fails here instead of hanging the gate (review 26-10-25,
        # 5-03). The child writes without end and stops only when it is killed.
        #
        caller = threading.Thread(target=call, daemon=True)
        caller.start()
        caller.join(timeout=15)
        self.assertFalse(caller.is_alive(), "the call still waited for the child")
        self.assertEqual([type(exc) for exc in raised], [OSError])

    def test_bytes_that_are_not_utf8_are_a_bad_answer_not_an_exception(self) -> None:
        completed = node_ssh.run_bounded(
            child('import sys; sys.stdout.buffer.write(b\'{"x": "\\xff"}\')'), timeout=10
        )
        self.assertIn("\ufffd", completed.stdout)

    def test_the_exit_code_and_stderr_are_kept(self) -> None:
        completed = node_ssh.run_bounded(
            child("import sys; sys.stderr.write('refused'); sys.exit(65)"), timeout=10
        )
        self.assertEqual((completed.returncode, completed.stderr), (65, "refused"))


class AnyMalformedDocumentIsOneValueError(unittest.TestCase):
    def test_nesting_deeper_than_the_parser_goes(self) -> None:
        with self.assertRaises(ValueError):
            node_ssh.parse_json("[" * 200_000)

    def test_bytes_that_are_not_utf8(self) -> None:
        with self.assertRaises(ValueError):
            node_ssh.parse_json(b'{"x": "\xff"}')

    def test_not_json(self) -> None:
        with self.assertRaises(ValueError):
            node_ssh.parse_json("not json")


class TheOptionsAreOneSet(unittest.TestCase):
    def test_every_call_keeps_the_connection_alive_and_checks_the_host(self) -> None:
        argv = node_ssh.ssh_argv("/root/.ssh/key", "svc-app", "node-a", "status")
        self.assertEqual(argv[0], node_ssh.SSH)
        joined = " ".join(argv)
        for option in (
            "StrictHostKeyChecking=yes",
            "ServerAliveInterval=15",
            "ServerAliveCountMax=4",
            "ConnectTimeout=10",
        ):
            self.assertIn(option, joined)
        self.assertEqual(argv[-2:], ["svc-app@node-a", "status"])


class NoOtherCallBuildsItsOwn(unittest.TestCase):
    """The keep-alive of review 2026-10-03 I3 reached one copy of five; a sixth would repeat it."""

    OWN_SSH = re.compile(r'"/usr/bin/ssh"|BatchMode=yes|ServerAliveInterval')

    def test_only_node_ssh_names_ssh_or_its_options(self) -> None:
        base = Path(__file__).resolve().parents[1]
        found = [
            f"{path.relative_to(base)}:{number}"
            for root in (base / "src" / "haprion", base / "ui" / "src" / "haprion_ui")
            for path in sorted(root.rglob("*.py"))
            if path.name != "node_ssh.py"
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
            if self.OWN_SSH.search(line)
        ]
        self.assertEqual(found, [], "build the call with haprion.node_ssh.ssh_argv")


class NoSessionLearnsHostKeysOnItsOwn(unittest.TestCase):
    """K6-1 (code review 2026-12-18): root's ssh must not write known_hosts by itself.

    OpenSSH turns UpdateHostKeys on for the default known_hosts file and writes
    the node's other keys after any authenticated session. Done inside a node
    change that rewrites a journaled file, and the recovery stops on it.
    """

    BASE = Path(__file__).resolve().parents[1]
    # Where a caller's own options go on top of the shared ones.
    OPTION_SETS = (
        (),
        ("-o", "UserKnownHostsFile=/nonexistent/known_hosts"),
        (
            "-o",
            "UserKnownHostsFile=/nonexistent/known_hosts",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
        ),
    )

    def effective(self, argv: list[str]) -> dict[str, str]:
        ssh = shutil.which("ssh")
        if ssh is None:
            self.skipTest("no ssh client to ask")
        completed = subprocess.run(
            [ssh, "-G", *argv[1:]], capture_output=True, text=True, check=True, timeout=30
        )
        return dict(line.split(" ", 1) for line in completed.stdout.splitlines() if " " in line)

    def test_every_argv_builder_asks_for_no_update(self) -> None:
        for options in self.OPTION_SETS:
            with self.subTest(options=options):
                argv = node_ssh.ssh_argv(
                    "/nonexistent/key", "svc", "node-a.example.com", "request", options=options
                )
                self.assertEqual(self.effective(argv)["updatehostkeys"], "false")

    def test_no_caller_sets_the_option_itself_or_builds_the_call(self) -> None:
        callers = []
        for root in (self.BASE / "src" / "haprion", self.BASE / "ui" / "src" / "haprion_ui"):
            for path in sorted(root.rglob("*.py")):
                if path.name == "node_ssh.py":
                    continue
                text = path.read_text(encoding="utf-8")
                self.assertNotIn("UpdateHostKeys", text, path.name)
                for node in ast.walk(ast.parse(text)):
                    if (
                        isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Attribute)
                        and node.func.attr == "ssh_argv"
                    ):
                        callers.append(f"{path.name}:{node.lineno}")
                    if isinstance(node, ast.Constant) and node.value in (
                        "/usr/bin/scp",
                        "/usr/bin/sftp",
                    ):
                        self.fail(f"{path.name}:{node.lineno} starts {node.value} itself")
        # The builders this holds for: every one goes through ssh_argv.
        self.assertGreaterEqual(len(callers), 8, callers)

    # An ssh started with options, in a script or in advice a script prints;
    # not ssh-keygen, and not a word in a sentence.
    SSH_WITH_OPTIONS = re.compile(r"""(?:^|[\s"'(])ssh\s+-""")

    def test_every_ssh_a_script_runs_or_advises_says_it_too(self) -> None:
        """K6-1, K7-k1: the node's rsync -e ssh, the install check, the rig and the advice to accept a key.

        Every ssh with options under install/, which runs as root, not only the
        ones in BatchMode: a host key accepted by hand goes into the same root
        file. And the rig, which fetches as a node does. tools/install-node-package
        is not among them: it runs as the operator, into the operator's own file.
        """

        paths = [*sorted((self.BASE / "install").rglob("*")), self.BASE / "tools" / "install-test"]
        found = []
        for path in paths:
            if not path.is_file() or path.suffix in (".md", ".conf", ".service"):
                continue
            try:
                lines = path.read_text(encoding="utf-8").splitlines()
            except UnicodeDecodeError:
                continue
            where = path.relative_to(self.BASE)
            for number, line in enumerate(lines, 1):
                if line.lstrip().startswith("#") or not self.SSH_WITH_OPTIONS.search(line):
                    continue
                found.append((f"{where}:{number}", "UpdateHostKeys=no" in line))
        # The four node fetches, the install check, the rig and the two pieces of advice.
        self.assertGreaterEqual(len(found), 8, found)
        self.assertEqual([where for where, said in found if not said], [])


if __name__ == "__main__":
    unittest.main()
