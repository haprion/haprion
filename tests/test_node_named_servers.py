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

from haprion.config import Vip
from haprion.generate import backend_name, generate
from haprion.proxy_model import load_proxy
from tests.spawned import free_port
from tests.test_dnsdist_behaviour import Server
from tests.test_node_runtime_stat import state_reader

HAPROXY = shutil.which("haproxy") or ""
NAME = "health.example.com"


def generated(*pools: tuple[str | int, ...]) -> dict[str, str]:
    """The server lines the generator writes for pools of `NAME` on the given ports."""

    backends = "".join(
        f"  {pool}:\n    balance: roundrobin\n    health: {{type: disabled}}\n    servers: ["
        + ", ".join(f"{{host: {NAME}, port: {port}}}" for port in ports)
        + "]\n"
        for pool, *ports in pools
    )
    routes = "".join(
        f"  - {{path: {'/' if index == 0 else f'/{pool}'}, backend: {pool}}}\n"
        for index, (pool, *_ports) in enumerate(pools)
    )
    proxy = load_proxy(
        "shop",
        (
            "schema: 1\nname: shop\nhostnames: [shop.example.com]\n"
            f"listen: {{protocol: http}}\nroutes:\n{routes}backends:\n{backends}"
        ).encode(),
    )
    layer = generate(
        [proxy],
        vips={"main": Vip("main", "127.0.0.1")},
        default_vip="main",
        resolvers="cluster-dns",
    )
    text = "\n".join(layer.configuration.values())
    return {
        str(pool): "\n".join(
            line
            for line in text.partition(f"\nbackend {backend_name(proxy, str(pool))}\n")[2]
            .partition("\nbackend ")[0]
            .splitlines()
            if line.startswith("    server ")
        )
        for pool, *_ports in pools
    }


@unittest.skipUnless(HAPROXY, "haproxy is not installed where the tests run")
class ANameThatMovesAndGoesAway(unittest.TestCase):
    def setUp(self) -> None:
        self.dns = Server("192.0.2.11")
        self.dns.start()
        self.addCleanup(self.dns.stop)
        self.root = Path(tempfile.mkdtemp(prefix="named-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        servers = generated(("web", 8080), ("other", 8080), ("ports", 8080, 8081))
        config = self.root / "haproxy.cfg"
        config.write_text(
            f"""global
    noreuseport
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
{servers["web"]}
    server plain 127.0.0.1:8080
backend other
{servers["other"]}
backend ports
{servers["ports"]}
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
        """The servers' admin state, address and failed lookup, once they are `expected`."""

        deadline = time.monotonic() + 15
        seen: dict[str, tuple[Any, ...]] = {}
        while time.monotonic() < deadline:
            states = self.read(self.ask("show servers state")) or {}
            seen = {f"{pool}/{name}": tuple(row.values()) for (pool, name), row in states.items()}
            if seen == expected:
                return
            time.sleep(0.1)
        self.assertEqual(seen, expected)

    def test_the_address_follows_the_name_and_goes_with_it(self) -> None:
        #
        # Both ports of one name in one pool among them: HAProxy gave the
        # address to the first alone, and the other got no traffic.
        #
        named = ("web/s1", "other/s1", "ports/s1", "ports/s2")
        plain = {"web/plain": ("ready", "127.0.0.1", False)}
        for last in (11, 12):
            self.dns.answer = bytes((192, 0, 2, last))
            self.until({name: ("ready", f"192.0.2.{last}", False) for name in named} | plain)

        self.ask("set server other/s1 state drain")
        self.dns.checked = 3
        self.until(
            {name: ("ready", None, True) for name in named}
            | {"other/s1": ("drain", None, True)}
            | plain
        )
        self.assertIn("MAINT (resolution)", self.ask("show stat"))


if __name__ == "__main__":
    unittest.main()
