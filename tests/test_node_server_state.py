"""The node's server state helper against a real HAProxy (Fas 20, B263).

`install/node/haprion-server-state` is loaded from the file the node package
installs and pointed at a scratch directory: its own admin socket, state file,
lock and configuration, and a `systemctl` that reloads the way the packaged
unit does - SIGUSR2 to the master. HAProxy is the one on this machine, the
same 3.4 the nodes run, so what the helper is tested against is HAProxy's
answer and not a stand-in for it.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import ipaddress
import json
import os
import re
import shutil
import signal
import socket as socket_module
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

BASE = Path(__file__).resolve().parents[1]
HELPER = BASE / "install" / "node" / "haprion-server-state"
TRIGGER = BASE / "install" / "node" / "haprion-server-state-trigger"
HAPROXY = shutil.which("haproxy") or ""

WEB_A = "srv:shop.1111111111111111"
WEB_B = "srv:shop.2222222222222222"
API = "srv:api.3333333333333333"


def load_helper() -> Any:
    #
    # No bytecode: the file sits in install/node, which the node package ships,
    # and a __pycache__ beside it is not a node script.
    #
    sys.dont_write_bytecode = True
    loader = importlib.machinery.SourceFileLoader("haproxy_server_state", str(HELPER))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def configuration(root: Path, servers: list[tuple[str, str, int]], *, socket: bool = True) -> str:
    """A generated-looking configuration: backends with GUIDs on their servers."""

    stats = f"    stats socket {root}/manager.sock mode 600 level admin\n" if socket else ""
    lines = [
        "global",
        stats.rstrip("\n"),
        "defaults",
        "    mode http",
        "    timeout connect 2s",
        "    timeout client 5s",
        "    timeout server 5s",
        "frontend fe",
        "    bind 127.0.0.1:18580",
        "    default_backend mgd-shop-web",
        "backend mgd-shop-web",
    ]
    for index, (guid, host, port) in enumerate(servers, start=1):
        lines.append(f"    server s{index} {host}:{port} guid {guid}")
    lines += [
        "backend mgd-api",
        f"    server s1 127.0.0.1:18583 guid {API}",
        #
        # The object's dynamic blocking tables, as the generator writes them.
        #
        "backend mgd-shop-dynblock-rate",
        "    stick-table type ipv6 size 1k expire 10s store http_req_rate(10s)",
        "backend mgd-shop-dynblock",
        "    stick-table type ipv6 size 1k expire 30m store gpc(1),gpt(1)",
        #
        # And a deny rule's table (B525): one on the same object, one on an
        # object that blocks by its rules alone.
        #
        "backend mgd-shop-ruleblock-120m",
        "    stick-table type ipv6 size 1k expire 2h store gpc(1),gpt(1)",
        "backend mgd-probe-ruleblock-30m",
        "    stick-table type ipv6 size 1k expire 30m store gpc(1),gpt(1)",
    ]
    return "\n".join(line for line in lines if line) + "\n"


@unittest.skipUnless(HAPROXY, "haproxy is not installed where the tests run")
class RunningHaproxy(unittest.TestCase):
    """The helper pointed at a scratch HAProxy; the tests are the subclasses'."""

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="srvstate-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        (self.root / "conf.d").mkdir()
        self.config = self.root / "haproxy.cfg"
        self.write([(WEB_A, "127.0.0.1", 18581), (WEB_B, "127.0.0.1", 18582)])
        self.helper = load_helper()
        systemctl = self.root / "systemctl"
        systemctl.write_text(
            f'#!/bin/sh\necho "$*" >> {self.root}/systemctl.log\n'
            f'kill -USR2 "$(head -1 {self.root}/pid)"\n'
        )
        systemctl.chmod(0o755)
        for name, value in (
            ("ADMIN_SOCKET", str(self.root / "manager.sock")),
            ("STATE_FILE", self.root / "state" / "server-state.json"),
            ("LOCK_FILE", str(self.root / "lock")),
            ("CONFIG", self.config),
            ("CONFIG_DIR", self.root / "conf.d"),
            ("CONFIG_PENDING", self.root / "pending"),
            ("UNAPPLIED", self.root / "unapplied"),
            ("WORKER_FILE", self.root / "worker"),
            ("RELOADING", self.root / "reloading"),
            ("RECOUNTED", self.root / "recounted"),
            ("PROC", self.root / "proc"),
            ("SYSTEMCTL", str(systemctl)),
        ):
            setattr(self.helper, name, value)
        self.process = subprocess.Popen(  # fixed binary, scratch configuration
            [HAPROXY, "-W", "-f", str(self.config), "-p", str(self.root / "pid")],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.addCleanup(self.stop)
        self.wait_for_socket()

    def stop(self) -> None:
        #
        # A master still draining an old worker can outlast ten seconds on a
        # loaded gate (2026-10-09); what this cleans up is a scratch process.
        #
        self.process.send_signal(signal.SIGTERM)
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=10)

    def write(self, servers: list[tuple[str, str, int]], *, socket: bool = True) -> None:
        self.config.write_text(configuration(self.root, servers, socket=socket))

    def wait_for_socket(self) -> None:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                if "Pid:" in self.helper.ask(["show info"]):
                    return
            except self.helper.Unavailable:
                pass
            time.sleep(0.05)
        self.fail("HAProxy did not answer on the admin socket")

    def run_helper(self, *argv: str) -> tuple[int, str]:
        out = io.StringIO()
        with redirect_stdout(out):
            code = self.helper.main(list(argv))
        return code, out.getvalue()

    def state_of(self, backend: str, server: str) -> int:
        reply = self.helper.ask([f"show servers state {backend}"])
        return int(self.helper.admin_states(reply)[(backend, server)])

    def kept(self) -> dict[str, str]:
        data: dict[str, Any] = json.loads(self.helper.STATE_FILE.read_text())
        servers: dict[str, str] = data["servers"]
        return servers


@unittest.skipUnless(HAPROXY, "haproxy is not installed where the tests run")
class TheHelperKeepsAServerWhereItWasPut(RunningHaproxy):
    def test_a_drain_is_set_kept_and_named_by_its_guid(self) -> None:
        code, out = self.run_helper("set", WEB_B, "drain")

        self.assertEqual(code, 0, out)
        answer = json.loads(out)
        self.assertEqual(
            (answer["outcome"], answer["backend"], answer["server"]), ("done", "mgd-shop-web", "s2")
        )
        self.assertTrue(self.state_of("mgd-shop-web", "s2") & self.helper.FORCED_DRAIN)
        self.assertEqual(self.kept(), {WEB_B: "drain"})
        self.assertEqual(self.helper.STATE_FILE.stat().st_mode & 0o777, 0o600)

    def test_ready_takes_it_back_and_out_of_the_file(self) -> None:
        self.run_helper("set", WEB_A, "maint")
        code, out = self.run_helper("set", WEB_A, "ready")

        self.assertEqual(code, 0, out)
        self.assertEqual(self.state_of("mgd-shop-web", "s1"), 0)
        self.assertEqual(self.kept(), {})

    def test_a_reload_puts_it_back_on_the_new_worker(self) -> None:
        """Without the helper a reload drops it: measured, and the reason it exists."""

        self.run_helper("set", WEB_B, "drain")
        self.run_helper("set", API, "maint")
        before = self.helper.worker_pid(self.helper.ask(["show info"]))

        code, out = self.run_helper("reload")

        self.assertEqual(code, 0, out)
        self.assertNotEqual(self.helper.worker_pid(self.helper.ask(["show info"])), before)
        self.assertTrue(self.state_of("mgd-shop-web", "s2") & self.helper.FORCED_DRAIN)
        self.assertTrue(self.state_of("mgd-api", "s1") & self.helper.FORCED_MAINT)
        self.assertIn("drain on mgd-shop-web/s2", out)

    def test_the_state_follows_the_server_when_the_pool_is_reordered(self) -> None:
        self.run_helper("set", WEB_B, "drain")
        self.write([(WEB_B, "127.0.0.1", 18582), (WEB_A, "127.0.0.1", 18581)])

        self.run_helper("reload")

        self.assertTrue(self.state_of("mgd-shop-web", "s1") & self.helper.FORCED_DRAIN)
        self.assertEqual(self.state_of("mgd-shop-web", "s2"), 0)

    def test_a_server_no_longer_configured_is_forgotten(self) -> None:
        self.run_helper("set", WEB_B, "drain")
        self.write([(WEB_A, "127.0.0.1", 18581)])

        code, out = self.run_helper("reload")

        self.assertEqual(code, 0, out)
        self.assertIn(f"{WEB_B} is no longer in the configuration", out)
        self.assertEqual(self.kept(), {})

    def test_start_puts_the_kept_states_back(self) -> None:
        self.run_helper("set", WEB_A, "maint")
        self.process.send_signal(signal.SIGTERM)
        self.process.wait(timeout=10)
        self.process = subprocess.Popen(  # fixed binary, scratch configuration
            [HAPROXY, "-W", "-f", str(self.config), "-p", str(self.root / "pid")],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.wait_for_socket()
        self.assertEqual(self.state_of("mgd-shop-web", "s1"), 0)

        code, out = self.run_helper("reapply")

        self.assertEqual(code, 0, out)
        self.assertTrue(self.state_of("mgd-shop-web", "s1") & self.helper.FORCED_MAINT)

    def unapplied(self) -> dict[str, str]:
        if not self.helper.UNAPPLIED.exists():
            return {}
        servers: dict[str, str] = json.loads(self.helper.UNAPPLIED.read_text())["servers"]
        return servers

    def test_a_reload_that_cannot_put_a_state_back_says_so(self) -> None:
        """Review 26-10-09, F1: it said `done` and the server took traffic again."""

        self.run_helper("set", WEB_B, "drain")
        self.helper.WAIT_FOR_WORKER_SECONDS = 0.5
        self.helper.ADMIN_SOCKET = str(self.root / "absent.sock")

        code, out = self.run_helper("reload")

        self.assertEqual(code, 0, out)
        self.assertEqual(self.unapplied(), {WEB_B: "drain"})

    def test_setting_it_again_or_a_reload_that_works_clears_it(self) -> None:
        self.run_helper("set", WEB_B, "drain")
        self.helper.record_unapplied({WEB_B: "drain", WEB_A: "maint"})

        self.run_helper("set", WEB_B, "drain")
        self.assertEqual(self.unapplied(), {WEB_A: "maint"})

        self.run_helper("reload")
        self.assertEqual(self.unapplied(), {})
        self.assertFalse(self.helper.UNAPPLIED.exists())

    def test_admin_states_are_read_by_column_name(self) -> None:
        """Review 26-10-09, F2: a column added before srv_admin_state must not shift it."""

        answer = "1\n# be_id be_name srv_id srv_name extra srv_admin_state\n2 web 1 s1 x 8\n"

        self.assertEqual(self.helper.admin_states(answer), {("web", "s1"): 8})

    def test_a_guid_the_running_configuration_lacks_is_refused(self) -> None:
        code, out = self.run_helper("set", "srv:gone.4444444444444444", "drain")

        self.assertEqual(code, self.helper.EXIT_UNKNOWN_SERVER)
        self.assertEqual(json.loads(out)["outcome"], "refused")
        self.assertFalse(self.helper.STATE_FILE.exists())

    def test_without_the_admin_socket_it_says_which_line_is_missing(self) -> None:
        self.helper.ADMIN_SOCKET = str(self.root / "absent.sock")

        code, out = self.run_helper("set", WEB_A, "drain")

        self.assertEqual(code, self.helper.EXIT_UNAVAILABLE)
        self.assertIn("level admin", json.loads(out)["message"])

    def test_words_that_are_not_a_request_are_refused_before_anything_runs(self) -> None:
        for argv in (
            ("set", WEB_A, "down"),
            ("set", "srv:Shop.1111111111111111", "drain"),
            ("set", "srv:shop.111", "drain"),
            ("set", WEB_A),
            ("drain", WEB_A),
        ):
            with self.subTest(argv):
                code, _out = self.run_helper(*argv)
                self.assertEqual(code, self.helper.EXIT_USAGE)


@unittest.skipUnless(HAPROXY, "haproxy is not installed where the tests run")
class AReloadCountsOnlyWhenANewWorkerAnswers(RunningHaproxy):
    """26-10-15: a port sshd held, the old worker kept serving, the deploy said done."""

    def test_a_configuration_that_cannot_bind_fails_the_reload(self) -> None:
        held = socket_module.socket(socket_module.AF_INET, socket_module.SOCK_STREAM)
        self.addCleanup(held.close)
        held.bind(("127.0.0.1", 0))
        held.listen()
        port = held.getsockname()[1]
        before = self.helper.worker_pid(self.helper.ask(["show info"]))
        with self.config.open("a") as config:
            config.write(f"frontend held\n    bind 127.0.0.1:{port}\n    default_backend mgd-api\n")
        journal = self.root / "journalctl"
        journal.write_text(
            "#!/bin/sh\necho '[ALERT]    (1) : Binding for frontend held: cannot bind socket'\n"
            "echo \"[ALERT]    (1) : backend 'mgd-api' has no server available!\"\n"
        )
        journal.chmod(0o755)
        self.helper.JOURNALCTL = str(journal)
        self.helper.WAIT_FOR_WORKER_SECONDS = 3

        code, out = self.run_helper("reload")

        self.assertEqual(code, 1, out)
        self.assertIn("did not start a new worker", out)
        self.assertIn("cannot bind socket", out)
        self.assertNotIn("no server available", out)
        self.assertEqual(self.helper.worker_pid(self.helper.ask(["show info"])), before)

    def test_a_reload_that_starts_a_worker_still_succeeds_with_nothing_kept(self) -> None:
        before = self.helper.worker_pid(self.helper.ask(["show info"]))

        code, out = self.run_helper("reload")

        self.assertEqual(code, 0, out)
        self.assertNotEqual(self.helper.worker_pid(self.helper.ask(["show info"])), before)


@unittest.skipUnless(HAPROXY, "haproxy is not installed where the tests run")
class KeptStates(RunningHaproxy):
    """Three kept states on two backends, and ways to replace the worker under them."""

    KEPT = {WEB_A: "drain", WEB_B: "maint", API: "drain"}
    FLAGS = {"drain": 0x08, "maint": 0x01}

    def keep_all(self) -> None:
        for guid, state in self.KEPT.items():
            code, out = self.run_helper("set", guid, state)
            self.assertEqual(code, 0, out)

    def worker(self) -> str:
        pid: str | None = self.helper.worker_pid(self.helper.ask(["show info"]))
        assert pid is not None
        return pid

    def signal_master(self) -> str:
        """What the unit's `kill -USR2` does; returns once another worker answers."""

        before = self.worker()
        os.kill(int((self.root / "pid").read_text().split()[0]), signal.SIGUSR2)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                if self.worker() != before:
                    return before
            except self.helper.Unavailable:
                pass
            time.sleep(0.02)
        self.fail("no new worker")

    def holds_every_kept_state(self) -> bool:
        located = {
            WEB_A: ("mgd-shop-web", "s1"),
            WEB_B: ("mgd-shop-web", "s2"),
            API: ("mgd-api", "s1"),
        }
        return all(
            self.state_of(*located[guid]) & self.FLAGS[state] for guid, state in self.KEPT.items()
        )

    def unapplied(self) -> dict[str, str]:
        if not self.helper.UNAPPLIED.exists():
            return {}
        servers: dict[str, str] = json.loads(self.helper.UNAPPLIED.read_text())["servers"]
        return servers


@unittest.skipUnless(HAPROXY, "haproxy is not installed where the tests run")
class ReloadsFromOutside(KeptStates):
    """B610: the haproxy package reloads on an upgrade; the drop-in's `ExecReload` runs `after-reload`."""

    def test_the_reload_drops_every_state_and_after_reload_puts_each_back(self) -> None:
        self.keep_all()
        saved = self.helper.read_worker()
        self.assertEqual(saved, self.worker(), "set records the worker it set on")

        replaced = self.signal_master()

        self.assertEqual(replaced, saved)
        self.assertFalse(self.holds_every_kept_state(), "control: the reload dropped them")
        code, out = self.run_helper("after-reload")

        self.assertEqual(code, 0, out)
        self.assertTrue(self.holds_every_kept_state())
        self.assertEqual(self.unapplied(), {})
        self.assertEqual(self.helper.read_worker(), self.worker())

    def test_after_reload_waits_for_the_worker_that_replaces_the_one_it_saved(self) -> None:
        """The signal is sent and the new worker is not up yet: the saved pid is what is waited past."""

        self.keep_all()
        self.helper.NO_PID_WAIT_SECONDS = 0
        before = self.worker()
        os.kill(int((self.root / "pid").read_text().split()[0]), signal.SIGUSR2)

        code, out = self.run_helper("after-reload")

        self.assertEqual(code, 0, out)
        self.assertNotEqual(self.worker(), before)
        self.assertTrue(self.holds_every_kept_state())

    def test_without_a_saved_pid_it_waits_for_the_worker_to_start_and_puts_back(self) -> None:
        self.keep_all()
        self.helper.WORKER_FILE.unlink()
        self.signal_master()

        code, out = self.run_helper("after-reload")

        self.assertEqual(code, 0, out)
        self.assertTrue(self.holds_every_kept_state())
        self.assertEqual(self.helper.read_worker(), self.worker())

    def test_a_reload_with_nothing_kept_still_records_the_new_worker(self) -> None:
        """Or a later `set` and reload would wait past a pid that is long gone."""

        self.run_helper("set", WEB_A, "ready")
        self.signal_master()

        code, out = self.run_helper("after-reload")

        self.assertEqual(code, 0, out)
        self.assertEqual(self.helper.read_worker(), self.worker())

    def replace_worker(self, way: str) -> None:
        if way == "outside":
            self.signal_master()
        elif way == "start":
            self.process.send_signal(signal.SIGTERM)
            self.process.wait(timeout=10)
            self.process = subprocess.Popen(  # fixed binary, scratch configuration
                [HAPROXY, "-W", "-f", str(self.config), "-p", str(self.root / "pid")],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            self.wait_for_socket()

    COMMAND = {"start": "reapply", "reload": "reload", "outside": "after-reload"}

    def test_every_way_that_replaces_the_worker_puts_each_state_back_or_writes_it(self) -> None:
        """The invariant over the whole set: start, the helper's reload, a reload from outside."""

        for way, command in self.COMMAND.items():
            with self.subTest(way):
                self.keep_all()
                self.replace_worker(way)

                code, out = self.run_helper(command)

                self.assertEqual(code, 0, out)
                self.assertTrue(self.holds_every_kept_state())
                self.assertEqual(self.unapplied(), {})
                self.assertEqual(self.helper.read_worker(), self.worker())
        self.helper.WAIT_FOR_WORKER_SECONDS = 0.3
        for way, command in self.COMMAND.items():
            with self.subTest(f"{way}, socket unanswered"):
                self.keep_all()
                self.replace_worker(way)
                real = self.helper.ADMIN_SOCKET
                self.helper.ADMIN_SOCKET = str(self.root / "absent.sock")
                try:
                    code, _out = self.run_helper(command)
                finally:
                    self.helper.ADMIN_SOCKET = real

                self.assertEqual(code, 0 if way == "reload" else 1)
                self.assertEqual(self.unapplied(), self.KEPT)
                self.assertIsNone(self.helper.read_worker(), "the next one waits past no stale pid")
                self.helper.record_unapplied({})

    def test_a_new_worker_that_never_starts_leaves_the_old_one_holding_and_no_alarm(self) -> None:
        self.keep_all()
        held = socket_module.socket(socket_module.AF_INET, socket_module.SOCK_STREAM)
        self.addCleanup(held.close)
        held.bind(("127.0.0.1", 0))
        held.listen()
        with self.config.open("a") as config:
            config.write(
                f"frontend held\n    bind 127.0.0.1:{held.getsockname()[1]}\n"
                "    default_backend mgd-api\n"
            )
        self.helper.WAIT_FOR_WORKER_SECONDS = 0.5
        before = self.worker()
        os.kill(int((self.root / "pid").read_text().split()[0]), signal.SIGUSR2)

        code, out = self.run_helper("after-reload")

        self.assertEqual(code, 0, out)
        self.assertEqual(self.worker(), before, "the master kept the old worker")
        self.assertEqual(self.unapplied(), {})
        self.assertTrue(self.holds_every_kept_state())

    def test_a_worker_that_never_changes_and_does_not_hold_a_state_is_reported(self) -> None:
        self.keep_all()
        self.helper.WAIT_FOR_WORKER_SECONDS = 0.3
        original = self.helper.ask
        original(["set server mgd-shop-web/s1 state ready"])

        def ask(commands: list[str]) -> str:
            return str(original([c for c in commands if "mgd-shop-web/s1" not in c]))

        self.helper.ask = ask

        code, out = self.run_helper("after-reload")

        self.assertEqual(code, 1, out)
        self.assertEqual(self.unapplied(), {WEB_A: "drain"})

    def test_a_reload_the_helper_makes_is_left_to_it(self) -> None:
        """The marker: no second putting back, and no waiting for the lock the helper holds."""

        self.keep_all()
        self.signal_master()
        command = self.root / "proc" / "4242" / "cmdline"
        command.parent.mkdir(parents=True)
        command.write_bytes(b"/usr/bin/python3\0/usr/sbin/haprion-server-state\0reload\0")
        self.helper.RELOADING.write_text("4242\n")
        held = self.helper.lock()
        self.addCleanup(os.close, held)
        self.helper.LOCK_SECONDS = 1

        code, out = self.run_helper("after-reload")

        self.assertEqual(code, 0, out)
        self.assertFalse(self.holds_every_kept_state(), "left to the helper that holds the lock")

        self.helper.RELOADING.unlink()
        code, _out = self.run_helper("after-reload")
        self.assertEqual(code, 1, "without the marker it waits for the lock, and gives up")

    def test_the_helper_s_own_reload_through_the_unit_does_not_lock_itself(self) -> None:
        """`systemctl reload` runs the `ExecReload` lines while `reload` holds the lock."""

        self.keep_all()
        inner: list[int] = []
        helper = self.helper
        self.helper.LOCK_SECONDS = 2
        test = self

        class Shim:
            @staticmethod
            def run(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                test.signal_master()
                inner.append(helper.main(["after-reload"]))
                return subprocess.CompletedProcess(argv, 0)

            CompletedProcess = subprocess.CompletedProcess
            TimeoutExpired = subprocess.TimeoutExpired

        self.helper.subprocess = Shim
        command = self.root / "proc" / str(os.getpid()) / "cmdline"
        command.parent.mkdir(parents=True)
        command.write_bytes(b"/usr/bin/python3\0/usr/sbin/haprion-server-state\0reload\0")

        code, out = self.run_helper("reload")

        self.assertEqual((code, inner), (0, [0]), out)
        self.assertTrue(self.holds_every_kept_state())
        self.assertFalse(self.helper.RELOADING.exists())

    def test_an_old_worker_left_serving_is_only_checked_and_its_servers_are_not_renamed(
        self,
    ) -> None:
        """Codex C1: the configuration on disk names the servers in another order than the old
        worker runs, and the new worker never starts. Nothing is set on the old one."""

        self.keep_all()
        held = socket_module.socket(socket_module.AF_INET, socket_module.SOCK_STREAM)
        self.addCleanup(held.close)
        held.bind(("127.0.0.1", 0))
        held.listen()
        self.write([(WEB_B, "127.0.0.1", 18582), (WEB_A, "127.0.0.1", 18581)])
        with self.config.open("a") as config:
            config.write(
                f"frontend held\n    bind 127.0.0.1:{held.getsockname()[1]}\n"
                "    default_backend mgd-api\n"
            )
        self.helper.WAIT_FOR_WORKER_SECONDS = 0.5
        before = self.worker()
        os.kill(int((self.root / "pid").read_text().split()[0]), signal.SIGUSR2)

        self.run_helper("after-reload")

        self.assertEqual(self.worker(), before, "the master kept the old worker")
        self.assertEqual(self.state_of("mgd-shop-web", "s1") & 0x09, 0x08, "s1 is still drain only")
        self.assertEqual(self.state_of("mgd-shop-web", "s2") & 0x01, 0x01, "s2 is still in maint")
        self.assertEqual(self.kept(), self.KEPT, "nothing was forgotten")

    def test_a_reload_the_helper_starts_while_this_waits_for_the_lock_is_given_way_to(
        self,
    ) -> None:
        """Codex C3: the marker appears after the first look; waiting on would wait for itself."""

        self.keep_all()
        self.signal_master()
        held = self.helper.lock()
        self.addCleanup(os.close, held)
        self.helper.LOCK_SECONDS = 5
        answer: list[int] = []
        waiting = threading.Thread(target=lambda: answer.append(self.helper.main(["after-reload"])))
        began = time.monotonic()
        waiting.start()
        time.sleep(0.3)
        command = self.root / "proc" / "4244" / "cmdline"
        command.parent.mkdir(parents=True)
        command.write_bytes(b"/usr/bin/python3\0/usr/sbin/haprion-server-state\0reload\0")
        self.helper.RELOADING.write_text("4244\n")
        waiting.join(timeout=10)

        self.assertEqual(answer, [0])
        self.assertLess(time.monotonic() - began, 3, "it gave way, not the lock's timeout")

    def test_a_marker_a_crash_left_is_ignored_and_removed(self) -> None:
        for text, command in (
            ("999999\n", None),
            ("4243\n", b"/usr/sbin/sshd\0-D\0"),
            ("not a pid\n", None),
        ):
            with self.subTest(text):
                self.keep_all()
                self.signal_master()
                self.helper.RELOADING.write_text(text)
                if command is not None:
                    path = self.root / "proc" / "4243" / "cmdline"
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(command)

                code, out = self.run_helper("after-reload")

                self.assertEqual(code, 0, out)
                self.assertTrue(self.holds_every_kept_state())
                self.assertFalse(self.helper.RELOADING.exists())

    def test_a_set_that_holds_the_lock_finishes_first(self) -> None:
        self.keep_all()
        self.signal_master()
        held = self.helper.lock()
        threading.Timer(0.4, os.close, args=(held,)).start()
        started = time.monotonic()

        code, out = self.run_helper("after-reload")

        self.assertEqual(code, 0, out)
        self.assertGreaterEqual(time.monotonic() - started, 0.3)
        self.assertTrue(self.holds_every_kept_state())

    def test_a_check_that_fails_stops_the_chain_before_any_worker_changes(self) -> None:
        """systemd runs the `ExecReload` lines in order and stops at the first that fails."""

        self.keep_all()
        before = self.worker()
        broken = self.root / "broken.cfg"
        broken.write_text("this is not a haproxy configuration\n")
        chain = (
            [HAPROXY, "-c", "-f", str(broken)],
            ["kill", "-USR2", (self.root / "pid").read_text().split()[0]],
            [sys.executable, str(HELPER), "after-reload"],
        )
        ran = 0
        for line in chain:
            done = subprocess.run(line, capture_output=True, check=False)
            ran += 1
            if done.returncode != 0:
                break

        self.assertEqual(ran, 1)
        self.assertEqual(self.worker(), before)
        self.assertTrue(self.holds_every_kept_state())


@unittest.skipUnless(HAPROXY, "haproxy is not installed where the tests run")
class ACountersFileOfAnotherBranch(KeptStates):
    """3.4 and 3.5 refuse each other's shared counters file, and leave it where it is."""

    def write(self, servers: list[tuple[str, str, int]], *, socket: bool = True) -> None:
        self.shm = self.root / "stats.shm"
        text = configuration(self.root, servers, socket=socket)
        own = f"global\n    expose-experimental-directives\n    shm-stats-file {self.shm}\n"
        self.config.write_text(text.replace("global\n", own, 1))

    def setUp(self) -> None:
        super().setUp()
        self.helper.PROC = Path("/proc")

    def make_foreign(self) -> None:
        """The other branch's minor version in the head, and none of this one's workers."""

        with self.shm.open("r+b") as handle:
            head = bytearray(handle.read(self.helper.SHM_PLACES_END))
            head[1] += 1
            head[self.helper.SHM_PLACES_START :] = bytes(64 * 8)
            handle.seek(0)
            handle.write(head)

    def places(self) -> set[int]:
        head = self.shm.read_bytes()[self.helper.SHM_PLACES_START : self.helper.SHM_PLACES_END]
        return {pid for pid, _heartbeat in struct.iter_unpack("=iI", head)}

    def asked(self) -> int:
        """How many reloads the helper has asked systemd for."""

        log = self.root / "systemctl.log"
        return len(log.read_text().splitlines()) if log.exists() else 0

    def shares_again(self) -> None:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if self.shm.exists() and int(self.worker()) in self.places():
                return
            time.sleep(0.05)
        self.fail("the worker does not count in the shared file")

    def test_it_is_replaced_without_waiting_for_the_next_deploy(self) -> None:
        """26-12-24: every object showed the same wrong counters until somebody reloaded by hand."""

        for command, reloads in (("after-reload", 1), ("reapply", 1), ("reload", 2)):
            with self.subTest(command=command):
                self.helper.RECOUNTED.unlink(missing_ok=True)
                self.make_foreign()
                self.signal_master()
                self.assertNotIn(int(self.worker()), self.places(), "control: HAProxy refused it")
                before = self.asked()

                code, out = self.run_helper(command)

                self.assertEqual(code, 0, out)
                self.assertEqual(self.asked() - before, reloads)
                self.shares_again()

    def test_one_reload_for_each_version_and_never_one_after_another(self) -> None:
        for reloads in (1, 0):
            self.make_foreign()
            self.signal_master()
            before = self.asked()
            self.assertEqual(self.run_helper("after-reload")[0], 0)
            self.assertEqual(self.asked() - before, reloads)
            if reloads:
                self.shares_again()
        self.assertFalse(self.shm.exists(), "removed all the same")
        self.signal_master()
        self.shares_again()

        self.helper.RECOUNTED.write_text("3.4.11\n")
        self.make_foreign()
        self.signal_master()
        before = self.asked()
        self.assertEqual(self.run_helper("after-reload")[0], 0)
        self.assertEqual(self.asked() - before, 1, "another version is another change of branch")
        self.shares_again()

    def test_a_line_without_indentation_names_the_file_too(self) -> None:
        text = self.config.read_text()
        self.config.write_text(text.replace("    shm-stats-file", "shm-stats-file"))
        self.make_foreign()
        self.signal_master()

        code, out = self.run_helper("after-reload")

        self.assertEqual(code, 0, out)
        self.shares_again()

    def test_a_file_in_use_stays(self) -> None:
        self.signal_master()
        for command in ("after-reload", "reload", "reapply"):
            with self.subTest(command=command):
                self.assertEqual(self.run_helper(command)[0], 0)
                self.assertIn(int(self.worker()), self.places())

    def test_what_cannot_be_read_removes_nothing_and_fails_nothing(self) -> None:
        self.make_foreign()
        self.signal_master()
        self.helper.PROC = self.root / "proc"

        code, _out = self.run_helper("after-reload")

        self.assertEqual(code, 0)
        self.assertTrue(self.shm.exists())


@unittest.skipUnless(HAPROXY, "haproxy is not installed where the tests run")
class WhatHaproxyDoesNotHold(KeptStates):
    """`unapplied --json`: the kept states HAProxy does not hold now, compared with HAProxy."""

    def unapplied_json(self) -> tuple[int, dict[str, str]]:
        code, out = self.run_helper("unapplied", "--json")
        servers: dict[str, str] = json.loads(out)["servers"] if out else {}
        return code, servers

    def test_nothing_kept_is_nothing_unapplied_without_asking_haproxy(self) -> None:
        self.helper.ADMIN_SOCKET = str(self.root / "absent.sock")

        self.assertEqual(self.unapplied_json(), (0, {}))

    def test_every_state_lost_to_a_reload_is_listed_and_a_held_one_is_not(self) -> None:
        self.keep_all()
        self.assertEqual(self.unapplied_json(), (0, {}))
        self.signal_master()

        self.assertEqual(self.unapplied_json(), (0, self.KEPT))
        self.run_helper("after-reload")
        self.assertEqual(self.unapplied_json(), (0, {}))

    def test_a_state_lost_any_other_way_is_listed(self) -> None:
        """Whatever took it - a hand on the socket, here - and the other kind: maint held as drain."""

        self.keep_all()
        self.helper.ask(["set server mgd-shop-web/s1 state ready"])
        self.helper.ask(["set server mgd-shop-web/s2 state drain"])

        self.assertEqual(self.unapplied_json(), (0, {WEB_A: "drain", WEB_B: "maint"}))

    def test_a_server_haproxy_does_not_report_is_not_held(self) -> None:
        """Codex C2: no row is not a state; -1 has every flag set, maint among them."""

        self.keep_all()
        original = self.helper.ask

        def ask(commands: list[str]) -> str:
            return "\n".join(
                line for line in str(original(commands)).splitlines() if " s2 " not in line
            )

        self.helper.ask = ask

        self.assertEqual(self.unapplied_json(), (0, {WEB_B: "maint"}))
        for state in ("ready", "drain", "maint"):
            self.assertFalse(self.helper.holds(-1, state), state)

    def test_it_only_reads(self) -> None:
        self.keep_all()
        self.signal_master()
        before = {
            path.name: path.read_bytes()
            for path in sorted(self.root.iterdir())
            if path.is_file() and path.name not in ("pid",)
        } | {"state": self.helper.STATE_FILE.read_bytes()}

        self.unapplied_json()

        after = {
            path.name: path.read_bytes()
            for path in sorted(self.root.iterdir())
            if path.is_file() and path.name not in ("pid",)
        } | {"state": self.helper.STATE_FILE.read_bytes()}
        self.assertEqual(before, after)

    def test_a_lock_in_use_answers_with_the_file_and_does_not_wait(self) -> None:
        self.keep_all()
        self.signal_master()
        self.helper.record_unapplied({WEB_B: "maint"})
        held = self.helper.lock()
        self.addCleanup(os.close, held)
        started = time.monotonic()

        self.assertEqual(self.unapplied_json(), (0, {WEB_B: "maint"}))

        self.assertLess(time.monotonic() - started, 1)

    def test_a_socket_that_does_not_answer_is_an_error_not_an_empty_answer(self) -> None:
        self.keep_all()
        self.helper.ADMIN_SOCKET = str(self.root / "absent.sock")

        code, servers = self.unapplied_json()

        self.assertEqual((code, servers), (self.helper.EXIT_UNAVAILABLE, {}))

    def test_a_server_the_configuration_no_longer_has_is_not_reported(self) -> None:
        self.keep_all()
        self.write([(WEB_A, "127.0.0.1", 18581)])

        self.assertEqual(self.unapplied_json(), (0, {}))

    def test_only_the_json_form_is_a_command(self) -> None:
        for argv in (
            ("unapplied",),
            ("unapplied", "--yaml"),
            ("unapplied", "--json", "x"),
            ("after-reload", "x"),
        ):
            with self.subTest(argv):
                self.assertEqual(self.run_helper(*argv)[0], self.helper.EXIT_USAGE)


class TheDropInKeepsThePackagesReloadLines(unittest.TestCase):
    """B610: the drop-in `04-node-prepare` writes adds a line after the unit's; it does not reset them."""

    PACKAGE = (
        "[Service]\n"
        "ExecStartPre=/usr/sbin/haproxy -Ws -f $CONFIG -f $CFGDIR -c -q $EXTRAOPTS\n"
        "ExecStart=/usr/sbin/haproxy -Ws -f $CONFIG -f $CFGDIR -p $PIDFILE $EXTRAOPTS\n"
        "ExecReload=/usr/sbin/haproxy -Ws -f $CONFIG -f $CFGDIR -c $EXTRAOPTS\n"
        "ExecReload=/bin/kill -USR2 $MAINPID\n"
    )

    @staticmethod
    def written() -> str:
        found = re.search(
            r'install_file "\$HAPROXY_DROPIN" root:root 644 "(.*?)"\n',
            INSTALLER.read_text(),
            re.DOTALL,
        )
        assert found, "04-node-prepare no longer writes the drop-in where the test looks"
        return found.group(1).replace("${SBIN}", "/usr/sbin")

    def merged(self, dropin: str) -> list[str]:
        analyze = shutil.which("systemd-analyze")
        if not analyze:
            self.skipTest("systemd-analyze is not installed where the tests run")
        root = Path(tempfile.mkdtemp(prefix="dropin-"))
        self.addCleanup(shutil.rmtree, root, True)
        unit = root / "etc" / "systemd" / "system"
        (unit / "haproxy.service.d").mkdir(parents=True)
        (unit / "haproxy.service").write_text(self.PACKAGE)
        (unit / "haproxy.service.d" / "haprion-server-state.conf").write_text(dropin)
        done = subprocess.run(
            [analyze, f"--root={root}", "cat-config", "systemd/system/haproxy.service"],
            capture_output=True,
            text=True,
            check=True,
        )
        return [line for line in done.stdout.splitlines() if line.startswith("ExecReload=")]

    def test_after_reload_stands_after_the_packages_lines_and_nothing_is_reset(self) -> None:
        lines = self.merged(self.written())

        self.assertEqual(
            lines,
            [
                "ExecReload=/usr/sbin/haproxy -Ws -f $CONFIG -f $CFGDIR -c $EXTRAOPTS",
                "ExecReload=/bin/kill -USR2 $MAINPID",
                "ExecReload=-/usr/sbin/haprion-server-state after-reload",
            ],
        )
        self.assertNotIn("ExecReload=", lines, "an empty ExecReload= resets the list")

    def test_a_drop_in_that_reset_the_list_is_what_this_test_would_catch(self) -> None:
        lines = self.merged(
            "[Service]\nExecReload=\nExecReload=-/usr/sbin/haprion-server-state after-reload\n"
        )

        self.assertIn("ExecReload=", lines)

    def test_preparing_a_running_node_writes_the_worker_the_first_reload_waits_from(self) -> None:
        """B610: the first package reload after the drop-in has a pid to wait for, not a fixed time."""

        text = INSTALLER.read_text()
        dropin = text.index('install_file "$HAPROXY_DROPIN"')
        asked = text.index('"${SBIN}/haprion-server-state" reapply', dropin)
        guard = text.rindex("if systemctl is-active --quiet haproxy; then", dropin, asked)
        self.assertLess(dropin, guard)
        self.assertNotIn("\nfi\n", text[guard:asked])

    def test_the_start_line_is_still_there(self) -> None:
        self.assertIn("ExecStartPost=-/usr/sbin/haprion-server-state reapply", self.written())


@unittest.skipUnless(HAPROXY, "haproxy is not installed where the tests run")
class TheHelperLiftsABlock(RunningHaproxy):
    """`unblock` (B271) against the same real HAProxy."""

    def block(self, *addresses: str) -> None:
        for address in addresses:
            for table in ("mgd-shop-dynblock-rate", "mgd-shop-dynblock"):
                self.helper.ask([f"set table {table} key {address} data.gpc[0] 1"])

    def held(self) -> str:
        return str(
            self.helper.ask(["show table mgd-shop-dynblock", "show table mgd-shop-dynblock-rate"])
        )

    def test_the_addresses_leave_both_tables(self) -> None:
        self.block("192.0.2.7", "2001:db8::7", "192.0.2.8")

        code, out = self.run_helper("unblock", "shop", "192.0.2.7", "2001:db8::7")

        self.assertEqual(code, 0, out)
        answer = json.loads(out)
        self.assertEqual(answer["outcome"], "done")
        self.assertEqual(
            answer["addresses"],
            [
                {"address": "192.0.2.7", "outcome": "done"},
                {"address": "2001:db8::7", "outcome": "done"},
            ],
        )
        held = self.held()
        self.assertNotIn("key=::ffff:192.0.2.7 ", held)
        self.assertNotIn("key=2001:db8::7 ", held)
        self.assertEqual(held.count("key=::ffff:192.0.2.8 "), 2, "the neighbour stays in both")

    def test_a_block_places_the_addresses_in_the_blocked_table(self) -> None:
        """B412: what going over the limit does, asked for from outside."""

        code, out = self.run_helper("block", "shop", "192.0.2.9", "2001:db8::9")

        self.assertEqual(code, 0, out)
        answer = json.loads(out)
        self.assertEqual(answer["outcome"], "done")
        self.assertEqual(
            answer["addresses"],
            [
                {"address": "192.0.2.9", "outcome": "done"},
                {"address": "2001:db8::9", "outcome": "done"},
            ],
        )
        blocked = str(self.helper.ask(["show table mgd-shop-dynblock"]))
        self.assertIn("key=::ffff:192.0.2.9 ", blocked)
        self.assertIn("key=2001:db8::9 ", blocked)
        #
        # B424: placed through the API, which the entry says: the
        # fourth reason, as the status reading maps it to `manual`.
        #
        self.assertEqual(blocked.count("gpt0=4"), 2, blocked)
        self.assertNotIn(
            "192.0.2.9", str(self.helper.ask(["show table mgd-shop-dynblock-rate"])),
            "the count is not touched: the block is the blocked table's alone",
        )  # fmt: skip

        code, out = self.run_helper("unblock", "shop", "192.0.2.9")
        self.assertEqual(code, 0, out)
        self.assertNotIn(
            "key=::ffff:192.0.2.9 ", str(self.helper.ask(["show table mgd-shop-dynblock"]))
        )

    def test_an_object_without_dynamic_blocking_is_refused(self) -> None:
        for verb in ("unblock", "block"):
            with self.subTest(verb):
                code, out = self.run_helper(verb, "api", "192.0.2.7")
                self.assertEqual(code, self.helper.EXIT_UNKNOWN_SERVER)
                self.assertEqual(json.loads(out)["outcome"], "refused")

    def test_an_unblock_clears_a_rule_s_table_too(self) -> None:
        """B525: a deny rule's block is in a table named by its time, and lifts with the rest."""

        for table in ("mgd-shop-dynblock", "mgd-shop-ruleblock-120m"):
            self.helper.ask([f"set table {table} key 192.0.2.7 data.gpt[0] 5"])
        self.helper.ask(["set table mgd-shop-ruleblock-120m key 192.0.2.8 data.gpt[0] 5"])

        code, out = self.run_helper("unblock", "shop", "192.0.2.7")

        self.assertEqual(code, 0, out)
        self.assertEqual(json.loads(out)["outcome"], "done")
        rules = str(self.helper.ask(["show table mgd-shop-ruleblock-120m"]))
        self.assertNotIn("key=::ffff:192.0.2.7 ", rules)
        self.assertIn("key=::ffff:192.0.2.8 ", rules, "the neighbour stays")
        self.assertNotIn("192.0.2.7", self.held())

    def test_an_object_that_blocks_by_its_rules_alone_lifts_but_takes_no_block_by_hand(
        self,
    ) -> None:
        self.helper.ask(["set table mgd-probe-ruleblock-30m key 192.0.2.7 data.gpt[0] 5"])

        code, out = self.run_helper("unblock", "probe", "192.0.2.7")
        self.assertEqual(code, 0, out)
        self.assertNotIn("192.0.2.7", str(self.helper.ask(["show table mgd-probe-ruleblock-30m"])))
        code, out = self.run_helper("block", "probe", "192.0.2.7")
        self.assertEqual(code, self.helper.EXIT_UNKNOWN_SERVER)
        self.assertIn("no dynamic blocking", json.loads(out)["message"])

    def test_words_that_are_not_a_request_are_refused(self) -> None:
        for argv in (
            ("unblock", "shop"),
            ("unblock", "Shop", "192.0.2.7"),
            ("unblock", "shop", "192.0.2.300"),
            ("unblock", "shop", "example.com"),
            ("unblock", "shop", *[f"192.0.2.{index}" for index in range(65)]),
            # A zone is carried verbatim into the admin-socket line (5-15).
            ("unblock", "shop", "fe80::1%x;shutdown"),
            ("unblock", "shop", "192.0.2.7", "fe80::1%eth0"),
            ("block", "shop"),
            ("block", "shop", "example.com"),
            ("block", "shop", "fe80::1%x;shutdown"),
        ):
            with self.subTest(argv[:3]):
                code, _out = self.run_helper(*argv)
                self.assertEqual(code, self.helper.EXIT_USAGE)


def pem(directory: Path, name: str) -> str:
    """A fresh self-signed certificate and its key, in one file as the nodes keep them."""

    key, cert = directory / f"{name}.key", directory / f"{name}.crt"
    subprocess.run(
        [
            "/usr/bin/openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=shop.example.com",
            "-days", "30", "-keyout", str(key), "-out", str(cert),
        ],
        check=True,
        capture_output=True,
    )  # fmt: skip
    return cert.read_text() + key.read_text()


@unittest.skipUnless(HAPROXY, "haproxy is not installed where the tests run")
class TheHelperReplacesACertificateWithoutAReload(unittest.TestCase):
    """Fas 20 P5: `set ssl cert` and `commit ssl cert`, against HAProxy 3.4."""

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="sslstate-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.certs = self.root / "certs"
        self.certs.mkdir()
        (self.certs / "shop.pem").write_text(pem(self.root, "old"))
        (self.certs / "api.pem").write_text(pem(self.root, "api"))
        (self.root / "list.txt").write_text(f"{self.certs}/shop.pem\n{self.certs}/api.pem\n")
        self.config = self.root / "haproxy.cfg"
        self.config.write_text(
            "\n".join(
                (
                    "global",
                    f"    stats socket {self.root}/manager.sock mode 600 level admin",
                    "defaults",
                    "    mode http",
                    "    timeout connect 2s",
                    "    timeout client 5s",
                    "    timeout server 5s",
                    "frontend fe",
                    f"    bind 127.0.0.1:18590 ssl crt-list {self.root}/list.txt",
                    "    http-request return status 200",
                    "",
                )
            )
        )
        self.helper = load_helper()
        for name, value in (
            ("ADMIN_SOCKET", str(self.root / "manager.sock")),
            ("LOCK_FILE", str(self.root / "lock")),
            ("CERTS_DIR", self.certs),
        ):
            setattr(self.helper, name, value)
        self.process = subprocess.Popen(  # fixed binary, scratch configuration
            [HAPROXY, "-W", "-f", str(self.config), "-p", str(self.root / "pid")],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.addCleanup(self.stop)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                self.pid = self.helper.worker_pid(self.helper.ask(["show info"]))
                if self.pid:
                    return
            except self.helper.Unavailable:
                pass
            time.sleep(0.05)
        self.fail("HAProxy did not answer on the admin socket")

    def stop(self) -> None:
        self.process.send_signal(signal.SIGTERM)
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=10)

    def run_helper(self, *argv: str) -> tuple[int, str]:
        out = io.StringIO()
        with redirect_stdout(out):
            code = self.helper.main(list(argv))
        return code, out.getvalue()

    def served(self) -> tuple[str, str] | None:
        reply = self.helper.ask([f"show ssl cert {self.certs}/shop.pem"])
        found: tuple[str, str] | None = self.helper.served_identity(reply)
        return found

    def identity_of(self, text: str) -> tuple[str, str]:
        copy = self.root / "compare.pem"
        copy.write_text(text)
        found: tuple[str, str] = self.helper.identity(str(copy))
        return found

    def test_the_new_file_is_served_by_the_same_worker(self) -> None:
        new = pem(self.root, "new")
        (self.certs / "shop.pem").write_text(new)

        code, out = self.run_helper("update-certs", "shop")

        self.assertEqual(code, 0, out)
        self.assertEqual(self.served(), self.identity_of(new))
        self.assertEqual(self.helper.worker_pid(self.helper.ask(["show info"])), self.pid)

    def test_a_certificate_haproxy_does_not_hold_asks_for_a_reload(self) -> None:
        (self.certs / "other.pem").write_text(pem(self.root, "other"))

        code, out = self.run_helper("update-certs", "shop", "other")

        self.assertEqual(code, self.helper.EXIT_NOT_HELD, out)
        self.assertIn("other", out)

    def test_a_file_haproxy_refuses_is_aborted_and_the_old_one_still_served(self) -> None:
        before = self.served()
        self.assertIsNotNone(before)
        certificate_only = pem(self.root, "new").split("-" * 5 + "BEGIN PRIVATE KEY")[0]
        (self.certs / "shop.pem").write_text(certificate_only)

        code, out = self.run_helper("update-certs", "shop")

        self.assertEqual(code, self.helper.EXIT_REFUSED, out)
        self.assertEqual(self.served(), before)
        self.assertEqual(self.helper.held_certificates()[1], set())

    def test_a_transaction_a_stopped_run_left_open_is_aborted_first(self) -> None:
        """HAProxy allows one at a time, so a leftover would block every later one."""

        new = pem(self.root, "new")
        #
        # On another certificate: one left on the same name is merely updated.
        #
        name = f"{self.certs}/api.pem"
        self.helper.ask([f"set ssl cert {name} <<\n{pem(self.root, 'stray').strip()}\n"])
        self.assertEqual(self.helper.held_certificates()[1], {name})
        (self.certs / "shop.pem").write_text(new)

        code, out = self.run_helper("update-certs", "shop")

        self.assertEqual(code, 0, out)
        self.assertIn("aborting a transaction", out)
        self.assertEqual(self.served(), self.identity_of(new))

    def test_words_that_are_not_certificate_ids_are_refused(self) -> None:
        for argv in (
            ("update-certs",),
            ("update-certs", "../etc/passwd"),
            ("update-certs", "Shop"),
        ):
            with self.subTest(argv):
                self.assertEqual(self.run_helper(*argv)[0], self.helper.EXIT_USAGE)


@unittest.skipUnless(HAPROXY, "haproxy is not installed where the tests run")
class TheHelperSwapsABlocklistWithoutAReload(unittest.TestCase):
    """`update-lists` against a real HAProxy: two frontends, one list (B500)."""

    PORTS = (18596, 18597)

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="srvlists-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.lists = self.root / "blocklists"
        self.lists.mkdir()
        self.path = self.lists / "crowdsec.lst"
        self.path.write_text("192.0.2.0/24\n")
        lines = [
            "global",
            f"    stats socket {self.root}/manager.sock mode 600 level admin",
            "defaults",
            "    mode http",
            "    timeout connect 2s",
            "    timeout client 5s",
            "    timeout server 5s",
        ]
        for index, port in enumerate(self.PORTS):
            lines += [
                f"frontend fe{index}",
                f"    bind 127.0.0.1:{port}",
                f"    acl mgd-shop{index}-deny-from src -f {self.path}",
                f"    http-request deny deny_status 403 if mgd-shop{index}-deny-from",
                "    http-request return status 200",
            ]
        config = self.root / "haproxy.cfg"
        config.write_text("\n".join(lines) + "\n")
        self.helper = load_helper()
        for name, value in (
            ("ADMIN_SOCKET", str(self.root / "manager.sock")),
            ("LOCK_FILE", str(self.root / "lock")),
            ("BLOCKLISTS_DIR", self.lists),
        ):
            setattr(self.helper, name, value)
        self.process = subprocess.Popen(  # fixed binary, scratch configuration
            [HAPROXY, "-W", "-f", str(config), "-p", str(self.root / "pid")],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.addCleanup(self.stop)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                if "Pid:" in self.helper.ask(["show info"]):
                    break
            except self.helper.Unavailable:
                time.sleep(0.05)
        self.pid = self.helper.worker_pid(self.helper.ask(["show info"]))

    def stop(self) -> None:
        self.process.send_signal(signal.SIGTERM)
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=10)

    def run_helper(self, *argv: str) -> tuple[int, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = self.helper.main(list(argv))
        return code, out.getvalue() + err.getvalue()

    def statuses(self) -> list[int]:
        found = []
        for port in self.PORTS:
            with socket_module.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.sendall(b"GET / HTTP/1.0\r\n\r\n")
                found.append(int(sock.recv(64).split()[1]))
        return found

    def test_the_new_list_is_matched_by_every_object_by_the_same_worker(self) -> None:
        self.assertEqual(self.statuses(), [200, 200])
        self.path.write_text("192.0.2.0/24\n127.0.0.1\n2001:db8::/32\n")

        code, out = self.run_helper("update-lists", "crowdsec")

        self.assertEqual(code, 0, out)
        self.assertIn("3 entries", out)
        self.assertEqual(self.statuses(), [403, 403])
        self.assertEqual(self.helper.worker_pid(self.helper.ask(["show info"])), self.pid)

    def test_a_hundred_thousand_entries_swap(self) -> None:
        entries = [str(ipaddress.ip_address("2001:db8::") + 2 * n) for n in range(100_000)]
        self.path.write_text("\n".join([*entries, "127.0.0.1"]) + "\n")
        started = time.monotonic()

        code, out = self.run_helper("update-lists", "crowdsec")

        self.assertEqual(code, 0, out)
        self.assertLess(time.monotonic() - started, 20)
        self.assertEqual(self.statuses(), [403, 403])

    def test_an_entry_haproxy_refuses_leaves_the_old_list_matched(self) -> None:
        """A commit after a failed add empties the list (measured); none is made."""

        self.path.write_text("127.0.0.1\n999.0.0.1\n")
        before = self.helper.held_lists()[str(self.path)]

        code, out = self.run_helper("update-lists", "crowdsec")

        self.assertEqual(code, self.helper.EXIT_REFUSED, out)
        self.assertEqual(self.helper.held_lists()[str(self.path)], before)
        self.assertEqual(self.statuses(), [200, 200])
        shown = self.helper.ask([f"show acl {self.path}"])
        self.assertIn("192.0.2.0/24", shown)

    def test_a_line_that_is_not_an_address_is_refused_before_haproxy_is_asked(self) -> None:
        self.path.write_text("127.0.0.1\nadd acl x y\n")

        code, out = self.run_helper("update-lists", "crowdsec")

        self.assertEqual(code, self.helper.EXIT_UNAVAILABLE, out)
        self.assertEqual(self.statuses(), [200, 200])

    def test_a_list_no_configuration_loads_is_left_to_the_next_reload(self) -> None:
        (self.lists / "drop.lst").write_text("127.0.0.1\n")

        code, out = self.run_helper("update-lists", "drop")

        self.assertEqual(code, 0, out)
        self.assertIn("not loaded", out)

    def test_the_names_are_checked(self) -> None:
        for argv in (
            ("update-lists",),
            ("update-lists", "../x"),
            ("update-lists", "Crowdsec"),
            ("update-lists", *[f"l{n}" for n in range(33)]),
        ):
            with self.subTest(argv=argv):
                self.assertEqual(self.run_helper(*argv)[0], self.helper.EXIT_USAGE)


class TheHelperRefusesATrailingNewline(unittest.TestCase):
    """Review 26-10-24, 10-07: `$` matches before a final newline, so a GUID,
    certificate ID or object name with one passed the helper's own check."""

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="srvstate-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.helper = load_helper()
        self.helper.LOCK_FILE = str(self.root / "lock")
        self.helper.STATE_FILE = self.root / "server-state.json"
        self.helper.ADMIN_SOCKET = str(self.root / "missing.sock")

    def test_each_name_is_refused_before_anything_runs(self) -> None:
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(self.helper.command_set(f"{WEB_A}\n", "drain"), 64)
            self.assertEqual(self.helper.command_update_certs(["shop\n"]), 64)
            self.assertEqual(self.helper.command_unblock("shop\n", ["192.0.2.1"]), 64)
        self.assertFalse((self.root / "lock").exists())

    def test_a_kept_state_with_one_is_not_put_back(self) -> None:
        self.helper.STATE_FILE.write_text(
            json.dumps({"servers": {f"{WEB_A}\n": "drain", WEB_B: "maint"}})
        )
        self.assertEqual(self.helper.read_wanted(), {WEB_B: "maint"})


class TheTriggerValidatesBeforeSudo(unittest.TestCase):
    """The forced command, run with a `sudo` that only records what it was asked."""

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="srvtrigger-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        sudo = self.root / "sudo"
        sudo.write_text('#!/bin/sh\nprintf "%s\\n" "$*"\n')
        sudo.chmod(0o755)

    def trigger(self, request: str | None) -> subprocess.CompletedProcess[str]:
        env = {"PATH": f"{self.root}:{os.environ['PATH']}"}
        if request is not None:
            env["SSH_ORIGINAL_COMMAND"] = request
        return subprocess.run(  # the file under test
            ["/bin/bash", str(TRIGGER)], env=env, capture_output=True, text=True, check=False
        )

    def test_a_valid_request_reaches_the_helper_as_three_words(self) -> None:
        done = self.trigger(f"server-state {WEB_A} drain")

        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(
            done.stdout.strip(), f"-n /usr/sbin/haprion-server-state set {WEB_A} drain"
        )

    def test_an_unblock_reaches_the_helper_with_its_addresses(self) -> None:
        done = self.trigger("unblock shop 192.0.2.7 2001:db8::7")

        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(
            done.stdout.strip(),
            "-n /usr/sbin/haprion-server-state unblock shop 192.0.2.7 2001:db8::7",
        )

    def test_a_block_reaches_the_helper_with_its_addresses(self) -> None:
        done = self.trigger("block shop 192.0.2.7")

        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(
            done.stdout.strip(), "-n /usr/sbin/haprion-server-state block shop 192.0.2.7"
        )

    def test_an_unblock_that_is_not_one_is_refused_before_sudo(self) -> None:
        for request in (
            "unblock",
            "unblock shop",
            "unblock Shop 192.0.2.7",
            "unblock shop 192.0.2.7;id",
            "unblock shop $(id)",
            "unblock ../x 192.0.2.7",
            "unblock shop " + " ".join(f"192.0.2.{index}" for index in range(65)),
            "block",
            "block shop",
            "block shop 192.0.2.7;id",
            "blocks shop 192.0.2.7",
        ):
            with self.subTest(request[:40]):
                done = self.trigger(request)
                self.assertEqual(done.returncode, 64)
                self.assertEqual(done.stdout, "")

    def test_the_commands_of_the_unit_and_the_status_are_not_reachable(self) -> None:
        """B610: `after-reload` and `unapplied` are for root's own callers; the key gets no more."""

        for request in (
            "after-reload",
            "unapplied",
            "unapplied --json",
            "reload",
            "reapply",
            "server-state after-reload",
            "server-state unapplied --json",
            "update-certs shop.example.com",
        ):
            with self.subTest(request):
                done = self.trigger(request)
                self.assertEqual(done.returncode, 64)
                self.assertEqual(done.stdout, "")

    def test_sudo_lets_the_key_run_only_the_three_commands(self) -> None:
        rules = re.findall(
            r"^\$\{TRIGGER_USER\} ALL=\(root\) NOPASSWD: \$\{SBIN\}/haprion-server-state (\S+)",
            (BASE / "install" / "04-node-prepare").read_text(),
            re.MULTILINE,
        )

        self.assertEqual(sorted(rules), ["block", "set", "unblock"])

    def test_anything_else_is_refused_and_never_reaches_sudo(self) -> None:
        for request in (
            None,
            "",
            f"server-state {WEB_A} down",
            f"server-state {WEB_A}",
            f"server-state {WEB_A} drain extra",
            "server-state srv:shop.1111;id drain",
            f"cert-pull {WEB_A} drain",
            "server-state ../../etc/passwd drain",
        ):
            with self.subTest(request):
                done = self.trigger(request)
                self.assertEqual(done.returncode, 64)
                self.assertEqual(done.stdout, "")


INSTALLER = BASE / "install" / "04-node-prepare"
KEY_A = "ssh-ed25519 AAAAexampleKeyA"
KEY_B = "ssh-ed25519 AAAAexampleKeyB"


FROM = 'from="mgr.example.com,192.0.2.10",'


class TheNodeWritesTheManagersKeysFromTheAnswers(unittest.TestCase):
    """Step 4 writes each of the manager's keys from the answers, by the table in
    node-lib.sh (B263 for the server state key, B317 for the rest), on scratch files."""

    def setUp(self) -> None:
        # The step's own call, run with node-lib.sh's function.
        self.assertIn("\nwrite_manager_keys\n", INSTALLER.read_text())
        self.loop = "write_manager_keys\n"
        self.root = Path(tempfile.mkdtemp(prefix="srvkeys-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        for user in ("_haprion-trigger", "_haprion-status", "_haprion-backup"):
            (self.root / user / ".ssh").mkdir(parents=True)
            (self.root / user / ".ssh" / "authorized_keys").write_text("")

    def keys(self, user: str) -> list[str]:
        return (self.root / user / ".ssh" / "authorized_keys").read_text().splitlines()

    def run_loop(self, **answers: str) -> subprocess.CompletedProcess[str]:
        answers = {"MANAGER_SOURCES": "mgr.example.com,192.0.2.10", **answers}
        assigned = "".join(f'{name}="{value}"\n' for name, value in answers.items())
        script = (
            f'source "{BASE / "install" / "node-lib.sh"}"\nKEYS_HOME="{self.root}"\n'
            f"{assigned}{self.loop}"
        )
        return subprocess.run(  # the loop under test
            ["/bin/bash", "-c", script], capture_output=True, text=True, check=False
        )

    def test_each_key_gets_its_account_and_forced_command(self) -> None:
        done = self.run_loop(DEPLOY_PUBKEY=KEY_A, SERVER_STATE_PUBKEY=KEY_B, STATUS_PUBKEY=KEY_A)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(
            self.keys("_haprion-trigger"),
            [
                f'{FROM}restrict,command="sudo -n /usr/sbin/haprion-pull-deploy" {KEY_A}',
                f'{FROM}restrict,command="/usr/sbin/haprion-server-state-trigger" {KEY_B}',
            ],
        )
        self.assertEqual(
            self.keys("_haprion-status"),
            [f'{FROM}restrict,command="sudo -n /usr/sbin/haprion-node-status --json" {KEY_A}'],
        )
        self.assertEqual(self.keys("_haprion-backup"), [])

    def test_a_rotated_key_replaces_the_old_one_and_again_is_ok(self) -> None:
        self.run_loop(SERVER_STATE_PUBKEY=KEY_A)
        again = self.run_loop(SERVER_STATE_PUBKEY=KEY_A)
        self.run_loop(SERVER_STATE_PUBKEY=KEY_B)
        self.assertIn("ok", again.stdout)
        self.assertEqual(
            self.keys("_haprion-trigger"),
            [f'{FROM}restrict,command="/usr/sbin/haprion-server-state-trigger" {KEY_B}'],
        )

    def test_a_join_without_a_purposes_key_leaves_no_line_for_it(self) -> None:
        """Review 26-10-24, 10-04: joined to a manager without a backup key, the
        node keeps no earlier manager's backup line; prepared by hand, it does."""
        self.run_loop(DEPLOY_PUBKEY=KEY_A, BACKUP_PUBKEY=KEY_B)
        self.run_loop(DEPLOY_PUBKEY=KEY_A)
        self.assertEqual(len(self.keys("_haprion-backup")), 1)
        done = self.run_loop(DEPLOY_PUBKEY=KEY_B, JOINED_BY_MANAGER="yes")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(self.keys("_haprion-backup"), [])
        self.assertEqual(
            self.keys("_haprion-trigger"),
            [f'{FROM}restrict,command="sudo -n /usr/sbin/haprion-pull-deploy" {KEY_B}'],
        )

    def test_a_manager_that_moved_is_bound_again_when_the_step_runs_again(self) -> None:
        """Review 26-10-25, 3-01: haprion-node-prepare gives no keys, and the old
        `from=` stayed, so the manager reached no node at its new address."""

        self.run_loop(DEPLOY_PUBKEY=KEY_A, STATUS_PUBKEY=KEY_B, MANAGER_SOURCES="192.0.2.10")

        done = self.run_loop(MANAGER_SOURCES="192.0.2.99")

        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(
            self.keys("_haprion-trigger"),
            [f'from="192.0.2.99",restrict,command="sudo -n /usr/sbin/haprion-pull-deploy" {KEY_A}'],
        )
        self.assertEqual(
            self.keys("_haprion-status"),
            [
                f'from="192.0.2.99",restrict,command="sudo -n /usr/sbin/haprion-node-status --json"'
                f" {KEY_B}"
            ],
        )
        self.assertEqual(self.keys("_haprion-backup"), [])

    def test_a_key_works_only_from_the_manager_s_addresses(self) -> None:
        """Review 26-10-24, 10-05: a key copied off the manager worked from anywhere."""

        done = self.run_loop(DEPLOY_PUBKEY=KEY_A, MANAGER_SOURCES="192.0.2.10")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(
            self.keys("_haprion-trigger"),
            [f'from="192.0.2.10",restrict,command="sudo -n /usr/sbin/haprion-pull-deploy" {KEY_A}'],
        )
        refused = self.run_loop(DEPLOY_PUBKEY=KEY_B, MANAGER_SOURCES='192.0.2.10" x')
        self.assertNotEqual(refused.returncode, 0)

    def test_the_manager_s_host_is_bound_to_its_addresses(self) -> None:
        def sources(host: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(  # the function under test
                ["/bin/bash", "-c", f'source "{BASE / "install" / "node-lib.sh"}"; manager_sources "$1"',
                 "-", host],
                capture_output=True, text=True, check=False,
            )  # fmt: skip

        self.assertEqual(sources("192.0.2.10").stdout, "192.0.2.10\n")
        self.assertEqual(sources("localhost").stdout, "localhost,127.0.0.1\n")
        self.assertNotEqual(sources("mgr.invalid").returncode, 0)
        step = INSTALLER.read_text()
        self.assertIn('MANAGER_SOURCES="$(manager_sources "$MANAGER_HOST")" || exit 1\n', step)

    def test_anything_but_one_ed25519_key_is_refused(self) -> None:
        for bad in ("ssh-rsa AAAAB3Nza", f"{KEY_A} comment", f"{KEY_A}\\nssh-ed25519 AAAA", ""):
            with self.subTest(key=bad):
                done = self.run_loop(DEPLOY_PUBKEY=bad)
                if bad:
                    self.assertNotEqual(done.returncode, 0)
                self.assertEqual(self.keys("_haprion-trigger"), [])


class TheLinesStep3PrintsAreAnswers(unittest.TestCase):
    """03-manager-keys prints each key as <PURPOSE>_PUBKEY for the nodes' answers
    file, which lib.sh sources as shell: pasted as printed, it gives the key back."""

    def test_the_printed_line_sourced_is_the_key(self) -> None:
        text = (BASE / "install" / "03-manager-keys").read_text()
        found = re.search(r'^    echo "\$\{purpose\}_PUBKEY=(.*)"$', text, re.MULTILINE)
        assert found, "03-manager-keys no longer prints <PURPOSE>_PUBKEY"
        printed = "SERVER_STATE_PUBKEY=" + found.group(1).replace(
            '\\"$(pub "${!manager_var}")\\"', f'"{KEY_A}"'
        )
        with tempfile.TemporaryDirectory() as raw:
            answers = Path(raw) / "answers.env"
            answers.write_text(printed + "\n")
            done = subprocess.run(  # sourcing the line under test
                [
                    "/bin/bash",
                    "-c",
                    'set -e; source "$1"; printf %s "$SERVER_STATE_PUBKEY"',
                    "-",
                    str(answers),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual((done.returncode, done.stdout), (0, KEY_A), done.stderr)

    def test_the_join_hands_over_the_purposes_the_table_writes(self) -> None:
        lib = (BASE / "install" / "node-lib.sh").read_text()
        table = re.search(r"^NODE_KEY_PURPOSES=\((.*?)^\)", lib, re.MULTILINE | re.DOTALL)
        assert table
        purposes = {line.split()[0] for line in re.findall(r'"([^"]+)"', table.group(1))}
        join = (BASE / "install" / "node" / "haprion-node-join").read_text()
        handed = dict(re.findall(r'^    "([a-z_]+)": "([A-Z_]+_PUBKEY)",$', join, re.MULTILINE))
        self.assertEqual({purpose.upper() for purpose in handed}, purposes)
        self.assertTrue(all(var == f"{p.upper()}_PUBKEY" for p, var in handed.items()))

    def test_the_node_takes_every_purpose_the_manager_hands_over(self) -> None:
        from haprion import node_enrollment

        join = (BASE / "install" / "node" / "haprion-node-join").read_text()
        taken = set(re.findall(r'^    "([a-z_]+)": "[A-Z_]+_PUBKEY",$', join, re.MULTILINE))
        handed = {*node_enrollment.JOIN_PURPOSES.values(), node_enrollment.COLLECTOR_PURPOSE}
        self.assertEqual(handed, taken)


class TheSocketIsTheOneTheCoreNames(unittest.TestCase):
    def test_the_helper_and_the_core_template_agree(self) -> None:
        from haprion import cluster_definition

        self.assertIn(f'ADMIN_SOCKET = "{cluster_definition.MANAGER_SOCKET}"', HELPER.read_text())


class EveryReloadGoesThroughTheHelper(unittest.TestCase):
    """A plain reload drops every kept drain; only the helper may call systemctl for it."""

    def test_no_node_script_reloads_haproxy_on_its_own(self) -> None:
        for path in sorted((BASE / "install" / "node").iterdir()):
            if path.name == HELPER.name or not path.is_file():
                continue
            code = [
                line
                for line in path.read_text().splitlines()
                if not line.lstrip().startswith("#")
                and re.search(r"systemctl\s+(reload|restart)\s+haproxy\b", line)
            ]
            with self.subTest(path.name):
                self.assertEqual(code, [])
