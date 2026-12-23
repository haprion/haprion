"""What the node reports of a server written as a name, against a real HAProxy (B635).

A small DNS server on loopback answers for the name, then answers that it does
not exist. `haprion-node-status` reads HAProxy's own `show servers state`, so
what it says of the address and the failed lookup is HAProxy's word.
"""

from __future__ import annotations

import contextlib
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

from haprion.generate import _server_address
from haprion.proxy_model import Server as PoolServer
from tests.spawned import free_port
from tests.test_dnsdist_behaviour import Server
from tests.test_node_runtime_stat import state_reader

HAPROXY = shutil.which("haproxy") or ""
NAME = "health.example.com"


@unittest.skipUnless(HAPROXY, "haproxy is not installed where the tests run")
class ANameThatMovesAndGoesAway(unittest.TestCase):
    def setUp(self) -> None:
        self.dns = Server("192.0.2.11")
        self.dns.start()
        self.addCleanup(self.dns.stop)
        self.root = Path(tempfile.mkdtemp(prefix="named-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        follows = _server_address(PoolServer(host=NAME, port=8080), "cluster-dns")
        config = self.root / "haproxy.cfg"
        config.write_text(
            f"""global
    stats socket {self.root}/admin.sock mode 600 level admin
resolvers cluster-dns
    nameserver ns1 127.0.0.1:{self.dns.port}
    resolve_retries 1
    timeout resolve 100ms
    timeout retry 100ms
    hold valid 100ms
    hold nx 100ms
    hold obsolete 100ms
defaults
    mode http
    timeout connect 1s
    timeout client 1s
    timeout server 1s
frontend fe
    bind 127.0.0.1:{free_port()}
    default_backend web
backend web
    server s1 {NAME}:8080{follows}
    server s3 127.0.0.1:8080
backend other
    server s2 {NAME}:8080{follows}
"""
        )
        self.process = subprocess.Popen(  # the installed HAProxy, our own file
            [HAPROXY, "-db", "-f", str(config)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.addCleanup(self.stop)
        self.read = state_reader()

    def stop(self) -> None:
        self.process.send_signal(signal.SIGTERM)
        self.process.wait(timeout=10)

    def ask(self, command: str) -> str:
        """HAProxy's answer, empty while its socket is not there yet."""

        answer = b""
        with contextlib.suppress(OSError), socket.socket(socket.AF_UNIX) as client:
            client.settimeout(2)
            client.connect(str(self.root / "admin.sock"))
            client.sendall(command.encode() + b"\n")
            while data := client.recv(65536):
                answer += data
        return answer.decode()

    def until(self, expected: dict[str, tuple[Any, ...]]) -> None:
        """The three servers' admin state, address and failed lookup, once they are `expected`."""

        deadline = time.monotonic() + 15
        seen: dict[str, tuple[Any, ...]] = {}
        while time.monotonic() < deadline:
            states = self.read(self.ask("show servers state")) or {}
            seen = {server: tuple(row.values()) for (_pool, server), row in states.items()}
            if seen == expected:
                return
            time.sleep(0.1)
        self.assertEqual(seen, expected)

    def test_the_address_follows_the_name_and_goes_with_it(self) -> None:
        plain = {"s3": ("ready", "127.0.0.1", False)}
        self.until(
            {"s1": ("ready", "192.0.2.11", False), "s2": ("ready", "192.0.2.11", False), **plain}
        )

        self.dns.answer = bytes((192, 0, 2, 12))
        self.until(
            {"s1": ("ready", "192.0.2.12", False), "s2": ("ready", "192.0.2.12", False), **plain}
        )

        self.ask("set server other/s2 state drain")
        self.dns.checked = 3
        self.until({"s1": ("ready", None, True), "s2": ("drain", None, True), **plain})
        self.assertIn("MAINT (resolution)", self.ask("show stat"))


if __name__ == "__main__":
    unittest.main()
