"""What dnsdist actually does with what we generate (Fas 19, B249).

`dnsdist --check-config` proves the file is a configuration; it does not prove
the configuration answers whom it should, refuses whom it should, and carries
the client's address to the servers behind. This test runs the generated file
in a real dnsdist on loopback, with two small DNS servers behind it that each
answer with an address of their own and remember whether the client's subnet
came along.

Skipped where dnsdist is not installed, for the reason `test_generate_behaviour`
gives for HAProxy: a machine that cannot run the process cannot answer the
question.
"""

from __future__ import annotations

import contextlib
import ipaddress
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

from haprion import dnsdist_config
from haprion.config import Vip
from haprion.generate import generate
from haprion.golden import cases, expected_dns
from haprion.proxy_model import Proxy, load_proxy
from tests.spawned import free_port
from tests.test_node_dns_metrics import parse_dns_metrics

DNSDIST = shutil.which("dnsdist")
# Starts of dnsdist before a lost port is a failure (see setUp).
STARTS = 5


def question(name: str) -> bytes:
    header = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    return header + labels + b"\0" + struct.pack(">HH", 1, 1)


def ask(port: int, name: str = "www.example.com") -> tuple[int, str | None]:
    """The answer's rcode and its first A record, over UDP from 127.0.0.1."""

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(3)
        client.sendto(question(name), ("127.0.0.1", port))
        data = client.recv(4096)
    rcode = data[3] & 15
    if struct.unpack(">H", data[6:8])[0] == 0:
        return rcode, None
    return rcode, str(ipaddress.ip_address(data[-4:]))


def ask_tcp(port: int, name: str = "www.example.com") -> None:
    """One question over TCP. The servers here answer UDP only, so none comes back."""

    query = question(name)
    with socket.create_connection(("127.0.0.1", port), timeout=3) as client:
        client.sendall(struct.pack(">H", len(query)) + query)
        with contextlib.suppress(TimeoutError):
            client.recv(4096)


class Server(threading.Thread):
    """Answers every A question with its own address; remembers client subnets."""

    def __init__(self, answer: str, checked: int | None = 0) -> None:
        """`checked` is the code the health check's name gets, `None` for NOERROR without an answer."""

        super().__init__(daemon=True)
        self.checked = checked
        self.answer = ipaddress.ip_address(answer).packed
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 0))
        self.socket.settimeout(0.2)
        self.port = int(self.socket.getsockname()[1])
        self.subnets: list[str] = []
        self.stopped = threading.Event()

    def run(self) -> None:
        while not self.stopped.is_set():
            try:
                data, peer = self.socket.recvfrom(4096)
            except TimeoutError:
                continue
            end = 12
            while data[end] != 0:
                end += data[end] + 1
            end += 5
            subnet = self._subnet(data[end:])
            if subnet is not None:
                self.subnets.append(subnet)
            if self.checked != 0 and b"\x06health" in data[12:end].lower():
                self.socket.sendto(
                    data[:2]
                    + struct.pack(">HHHHH", 0x8180 | (self.checked or 0), 1, 0, 0, 0)
                    + data[12:end],
                    peer,
                )
                continue
            reply = (
                data[:2]
                + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0)
                + data[12:end]
                + b"\xc0\x0c"
                + struct.pack(">HHIH", 1, 1, 60, 4)
                + self.answer
            )
            self.socket.sendto(reply, peer)

    @staticmethod
    def _subnet(additional: bytes) -> str | None:
        """The address in an EDNS Client Subnet option (code 8), if one came."""

        if len(additional) < 11 or additional[0] != 0 or additional[1:3] != b"\x00\x29":
            return None
        options = additional[11 : 11 + struct.unpack(">H", additional[9:11])[0]]
        while len(options) >= 4:
            code, length = struct.unpack(">HH", options[:4])
            body = options[4 : 4 + length]
            if code == 8 and struct.unpack(">H", body[:2])[0] == 1:
                return str(ipaddress.ip_address(body[4:].ljust(4, b"\0")))
            options = options[4 + length :]
        return None

    def stop(self) -> None:
        self.stopped.set()
        self.join()
        self.socket.close()


def dns_object(
    name: str, port: int, servers: list[Server], allow: str, balance: str, check: str = ""
) -> bytes:
    members = ", ".join(f"{{host: 127.0.0.1, port: {server.port}}}" for server in servers)
    return f"""schema: 1
name: {name}
listen: {{protocol: dns, port: {port}}}
backend: {name}-dns
allow_from: [{allow}]
backends:
  {name}-dns:
    balance: {balance}
    servers: [{members}]
    health: {{type: dns, query_name: health.example.com{check}}}
""".encode()


class RunningDnsdist(unittest.TestCase):
    """The generated file of `objects()` in a real dnsdist, answering on `open_port`."""

    open_port: int
    closed_port: int

    def backends(self) -> list[Server]:
        return [Server("192.0.2.1"), Server("192.0.2.2")]

    def objects(self) -> list[Proxy]:
        raise NotImplementedError

    def setUp(self) -> None:
        self.servers = self.backends()
        for server in self.servers:
            server.start()
            self.addCleanup(server.stop)
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory)
        #
        # A port free_port() found is free only until it is let go: another
        # test process can take it before dnsdist binds it. dnsdist then stops
        # at once - `Fatal error ... Address already in use`, measured
        # 26-11-14 - and the test used to wait out its deadline and say only
        # that nothing answered (a pre-push gate, 26-11-14). A start that lost
        # its port is made again on new ones; any other stop fails with what
        # dnsdist said.
        #
        for attempt in range(1, STARTS + 1):
            said = self._start(directory)
            if said is None:
                return
            if "Address already in use" not in said or attempt == STARTS:
                self.fail(f"dnsdist stopped on start {attempt}:\n{said}")

    def _start(self, directory: Path) -> str | None:
        """dnsdist on two new ports, answering; or what it said when it stopped instead."""

        self.open_port, self.closed_port = free_port(), free_port()
        layer = generate(
            self.objects(), vips={"main": Vip("main", "127.0.0.1")}, default_vip="main"
        )
        config = directory / dnsdist_config.FILE
        config.write_text(layer.dns_files[dnsdist_config.FILE])
        checked = subprocess.run(  # the installed dnsdist, our own file
            [str(DNSDIST), "--check-config", "-C", str(config)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)
        self.assertNotIn('prio="Warning"', checked.stdout + checked.stderr)
        output = directory / "dnsdist.out"
        with output.open("wb") as written:
            process = subprocess.Popen(  # the installed dnsdist, our own file
                [str(DNSDIST), "--supervised", "--disable-syslog", "-C", str(config)],
                stdout=written,
                stderr=subprocess.STDOUT,
            )
        self.addCleanup(self._stop, process)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if process.poll() is not None:
                return (
                    output.read_text(errors="replace") or f"exit {process.returncode}, nothing said"
                )
            try:
                if ask(self.open_port)[0] == 0:
                    return None
            except OSError:
                pass
            time.sleep(0.2)
        self.fail(
            "dnsdist did not answer on the generated listener:\n"
            + output.read_text(errors="replace")
        )

    @staticmethod
    def _stop(process: subprocess.Popen[bytes]) -> None:
        if process.poll() is None:
            process.terminate()
        process.wait(timeout=10)

    def _metrics(self) -> str:
        with urllib.request.urlopen(  # loopback, fixed port
            f"http://127.0.0.1:{dnsdist_config.STATS_PORT}/metrics", timeout=5
        ) as response:
            return str(response.read().decode())


@unittest.skipUnless(DNSDIST, "dnsdist is not installed here")
class GeneratedConfigurationInDnsdist(RunningDnsdist):
    def objects(self) -> list[Proxy]:
        return [
            load_proxy(
                "lan", dns_object("lan", self.open_port, self.servers, "127.0.0.0/8", "roundrobin")
            ),
            load_proxy(
                "elsewhere",
                dns_object("elsewhere", self.closed_port, self.servers, "192.0.2.0/24", "chashed"),
            ),
        ]

    def test_an_allowed_client_is_answered_by_the_pool_in_turn(self) -> None:
        answers = {ask(self.open_port)[1] for _ in range(6)}
        self.assertEqual(answers, {"192.0.2.1", "192.0.2.2"})

    def test_a_client_outside_allow_from_is_refused(self) -> None:
        rcode, answer = ask(self.closed_port)
        self.assertEqual((rcode, answer), (5, None))

    def test_the_client_address_travels_to_the_servers(self) -> None:
        for server in self.servers:
            server.subnets.clear()
        for _ in range(4):
            ask(self.open_port)
        carried = {subnet for server in self.servers for subnet in server.subnets}
        self.assertEqual(carried, {"127.0.0.1"})

    def test_the_counters_are_readable_on_loopback_without_a_key(self) -> None:
        ask(self.open_port)
        body = self._metrics()
        self.assertIn('dnsdist_server_queries{server="lan-dns/s1"', body)
        self.assertIn('dnsdist_server_status{server="elsewhere-dns/s2"', body)

    def test_the_node_counts_each_pool_as_the_generator_named_it(self) -> None:
        """What `haprion-node-status` reports, read from this dnsdist (B4, 26-10-06).

        Asked, refused, over TCP and answered per pool, and per server: the
        rules count what came in, the servers what came back. The question over
        TCP is asked and never answered - the servers here speak UDP only - which
        is the unanswered query the card shows as asked less answered.
        """

        parse = parse_dns_metrics()
        before = parse(self._metrics())
        for _ in range(4):
            ask(self.open_port)
        ask_tcp(self.open_port)
        for _ in range(3):
            ask(self.closed_port)
        parsed = parse(self._metrics())
        assert before is not None and parsed is not None

        def grown(pool: str, key: str) -> int:
            then = {row["pool"]: row for row in before["pools"]}
            now = {row["pool"]: row for row in parsed["pools"]}
            return int(now[pool][key]) - int(then.get(pool, {}).get(key) or 0)

        self.assertEqual({row["pool"] for row in parsed["pools"]}, {"lan-dns", "elsewhere-dns"})
        self.assertEqual(
            [grown("lan-dns", key) for key in ("queries", "tcp_queries", "refused", "answered")],
            [5, 1, 0, 4],
        )
        self.assertEqual(
            [grown("elsewhere-dns", key) for key in ("queries", "refused", "answered")], [3, 3, 0]
        )
        lan = [row for row in parsed["servers"] if row["pool"] == "lan-dns"]
        self.assertEqual([row["server"] for row in lan], ["s1", "s2"])
        self.assertEqual({row["status"] for row in lan}, {"UP"})
        self.assertIsInstance(parsed["uptime_sec"], int)


@unittest.skipUnless(DNSDIST, "dnsdist is not installed here")
class ACheckThatMustResolve(RunningDnsdist):
    """B635: which answers take a server out, with the box ticked and without."""

    def backends(self) -> list[Server]:
        return [
            Server("192.0.2.1"),
            Server("192.0.2.2", checked=None),
            Server("192.0.2.3", checked=2),
            Server("192.0.2.4", checked=3),
            Server("192.0.2.5", checked=5),
        ]

    def objects(self) -> list[Proxy]:
        return [
            load_proxy(
                name, dns_object(name, port, self.servers, "127.0.0.0/8", "roundrobin", check)
            )
            for name, port, check in (
                ("usual", self.open_port, ""),
                ("strict", self.closed_port, ", must_resolve: true"),
            )
        ]

    def test_nxdomain_and_refused_take_a_server_out_only_where_ticked(self) -> None:
        parse = parse_dns_metrics()
        expected = {
            "usual-dns": ["UP", "UP", "DOWN", "UP", "UP"],
            "strict-dns": ["UP", "UP", "DOWN", "DOWN", "DOWN"],
        }
        #
        # A server's first check may come after the listener answers.
        #
        deadline = time.monotonic() + 15
        while True:
            parsed = parse(self._metrics())
            assert parsed is not None
            seen: dict[str, list[str]] = {}
            for row in sorted(parsed["servers"], key=lambda row: (row["pool"], row["server"])):
                seen.setdefault(str(row["pool"]), []).append(str(row["status"]))
            if seen == expected or time.monotonic() > deadline:
                break
            time.sleep(0.2)
        self.assertEqual(seen, expected)
        self.assertEqual({ask(self.closed_port)[1] for _ in range(6)}, {"192.0.2.1", "192.0.2.2"})


@unittest.skipUnless(DNSDIST, "dnsdist is not installed here")
class EveryGoldenDnsdistFileIsAConfiguration(unittest.TestCase):
    """The frozen files, as dnsdist reads them: no error and no warning.

    A warning is a failure here because dnsdist ignores an unknown key with
    one and exits 0 (`Unknown key, ignored`, measured on 2.1.2) - a setting
    the generator misspelt would otherwise be accepted and quietly dropped.
    """

    def test_the_file_with_prometheus_s_sources_is_one_as_well(self) -> None:
        """B253: the nodes' own addresses and a wider ACL, held to the same standard."""

        from haprion import dnsdist_config
        from haprion.cluster_settings import ClusterSettings, Metrics
        from haprion.config import Vip
        from haprion.generate import generate
        from haprion.proxy_model import load_proxy

        proxy = load_proxy(
            "resolver",
            b"""schema: 1
name: resolver
listen: {protocol: dns, port: 53}
backend: resolver
backends:
  resolver: {balance: roundrobin, servers: [{host: 198.51.100.53, port: 53}]}
""",
        )
        content = generate(
            [proxy],
            vips={"main": Vip("main", "192.0.2.10")},
            default_vip="main",
            settings=ClusterSettings(metrics=Metrics(port=8405, sources=("198.51.100.0/24",))),
            node_addresses=(("node-a", "192.0.2.1"), ("node-b", "192.0.2.2")),
        ).dns_files[dnsdist_config.FILE]
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / dnsdist_config.FILE
            path.write_text(content)
            result = subprocess.run(  # the installed dnsdist, a generated file
                [str(DNSDIST), "--check-config", "-C", str(path)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, output)
        self.assertNotIn('prio="Warning"', output)
        self.assertNotIn('prio="Error"', output)

    def test_dnsdist_accepts_them_without_a_word(self) -> None:
        checked = 0
        for case in cases():
            for name, content in expected_dns(case).items():
                with self.subTest(case.name), tempfile.TemporaryDirectory() as raw:
                    path = Path(raw) / name
                    path.write_text(content)
                    result = subprocess.run(  # the installed dnsdist, a golden file
                        [str(DNSDIST), "--check-config", "-C", str(path)],
                        capture_output=True,
                        text=True,
                        timeout=30,
                        check=False,
                    )
                    output = result.stdout + result.stderr
                    self.assertEqual(result.returncode, 0, output)
                    self.assertNotIn('prio="Warning"', output)
                    self.assertNotIn('prio="Error"', output)
                    checked += 1
        self.assertGreater(checked, 0)


@unittest.skipUnless(DNSDIST, "dnsdist is not installed here")
class AStartThatLostItsPort(unittest.TestCase):
    def test_is_made_again_on_new_ports(self) -> None:
        """The race of 26-11-14, made on purpose: the listener's port is held when dnsdist starts."""

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as held:
            held.bind(("127.0.0.1", 0))
            taken = int(held.getsockname()[1])
            ports = iter([taken, free_port(), free_port(), free_port()])
            starts: list[list[str]] = []
            popen = subprocess.Popen

            def counted(arguments: list[str], **options: object) -> subprocess.Popen[bytes]:
                if "--supervised" in arguments:
                    starts.append(list(arguments))
                return popen(arguments, **options)  # type: ignore[call-overload,no-any-return]

            case = GeneratedConfigurationInDnsdist("test_a_client_outside_allow_from_is_refused")
            result = unittest.TestResult()
            with (
                mock.patch(f"{__name__}.free_port", side_effect=lambda: next(ports)),
                mock.patch.object(subprocess, "Popen", side_effect=counted),
            ):
                case.run(result)
        self.assertEqual(result.failures + result.errors, [])
        self.assertEqual(len(starts), 2, "the first start, on the held port, should have been lost")


if __name__ == "__main__":
    unittest.main()
