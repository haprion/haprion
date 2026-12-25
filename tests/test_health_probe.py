"""The node-side probe, run as a node runs it: JSON in, JSON out, no arguments.

The script is executed rather than imported, because how it is *called* is half
of what it is. It is the forced command on a key somebody else holds, so the
request is client-controlled data, and a request it should refuse must be
refused by the file itself and not by whatever imports it.

Every case here is a real connection to a real socket in this process. A probe
that says a server answered is worth nothing unless the thing that says it
actually opened the connection.
"""

from __future__ import annotations

import ast
import importlib.machinery
import importlib.util
import io
import json
import re
import shutil
import socket
import ssl
import subprocess as sp
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest import mock

from haprion.health_probe import OLD_NODE_REFUSALS
from tests import spawned
from tests.needs_tags import absent
from tests.spawned import free_port

SCRIPT = Path(__file__).resolve().parents[1] / "install" / "node" / "haprion-health-probe"


class Handler(BaseHTTPRequestHandler):
    def do_HEAD(self) -> None:  # the name is the library's
        self.answer_method(203)

    def do_OPTIONS(self) -> None:  # the name is the library's
        self.answer_method(204)

    def answer_method(self, status: int) -> None:
        """`/method` says which method arrived, by its status (B517 p. 3)."""

        self.send_response(status if self.path == "/method" else 404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:  # the name is the library's
        body = b"served"
        status = {"/healthz": 200, "/moved": 302, "/method": 200}.get(self.path, 404)
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        try:
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            #
            # The probe reads the status line and hangs up, which is the point:
            # it never reads a body. Writing into the closed socket is not a
            # failure of anything being tested.
            pass

    def log_message(self, *_: object) -> None:
        """Silence."""


def ask(request: dict[str, object]) -> tuple[int, dict[str, Any]]:
    completed = sp.run(
        [str(SCRIPT)],
        input=json.dumps(request).encode(),
        capture_output=True,
        check=False,
    )
    return completed.returncode, json.loads(completed.stdout)


def load_probe() -> Any:
    """The script as a module of its own, for what a test replaces in it."""

    loader = importlib.machinery.SourceFileLoader("health_probe_script", str(SCRIPT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def target(**fields: object) -> dict[str, object]:
    entry: dict[str, object] = {"type": "http", "host": "127.0.0.1", "path": "/healthz"}
    entry.update(fields)
    return entry


class WhatTheProbeAnswers(unittest.TestCase):
    server: ThreadingHTTPServer
    port: int
    thread: threading.Thread

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = int(cls.server.server_address[1])
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        # `shutdown` stops the loop; the listening socket stays open until
        # `server_close`. One leaked socket per class per run, otherwise.
        cls.server.shutdown()
        cls.server.server_close()

    def probe(self, **fields: object) -> dict[str, object]:
        version = 2 if fields.get("method", "GET") != "GET" else 1
        code, answer = ask(
            {"schema_version": version, "targets": [target(port=self.port, **fields)]}
        )
        self.assertEqual(code, 0)
        result: dict[str, object] = answer["results"][0]
        return result

    def test_a_server_that_answers_is_usable(self) -> None:
        result = self.probe()
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], 200)
        self.assertIsNone(result["error"])

    def test_the_check_s_method_is_the_one_sent(self) -> None:
        """B517 p. 3: HEAD and OPTIONS as the check sends them; none is GET, as an older manager asks."""

        self.assertEqual(self.probe(path="/method")["status"], 200)
        self.assertEqual(self.probe(path="/method", method="GET")["status"], 200)
        self.assertEqual(self.probe(path="/method", method="HEAD")["status"], 203)
        self.assertEqual(self.probe(path="/method", method="OPTIONS")["status"], 204)

    def test_a_method_with_side_effects_is_refused(self) -> None:
        for method in ("POST", "DELETE", "get", "GET /x HTTP/1.0\r\nX: y"):
            with self.subTest(method=method):
                code, answer = ask(
                    {"schema_version": 2, "targets": [target(port=self.port, method=method)]}
                )
                self.assertNotEqual(code, 0)
                self.assertIn("method must be one of", str(answer["error"]))

    def test_the_node_and_the_engine_know_the_same_methods(self) -> None:
        from haprion.proxy_model import HEALTH_METHODS

        written = re.search(r"^METHODS = (\(.*\))$", SCRIPT.read_text(), re.M)
        assert written is not None
        self.assertEqual(ast.literal_eval(written.group(1)), HEALTH_METHODS)

    def test_a_redirect_counts_as_usable(self) -> None:
        """The range HAProxy's own check accepts, so the two agree."""

        self.assertTrue(self.probe(path="/moved")["ok"])

    def test_a_server_that_answers_wrongly_is_not_usable(self) -> None:
        """404 is the mistake this exists to catch: a check on the wrong path."""

        result = self.probe(path="/nowhere")
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 404)
        self.assertEqual(result["error"], "answered 404")

    def test_a_tcp_probe_asks_only_whether_the_port_answers(self) -> None:
        result = self.probe(type="tcp")
        self.assertTrue(result["ok"])
        self.assertIsNone(result["status"])

    def test_a_port_nothing_listens_on_is_reported_as_refused(self) -> None:
        code, answer = ask({"schema_version": 1, "targets": [target(type="tcp", port=free_port())]})
        self.assertEqual(code, 0)
        result = answer["results"][0]
        self.assertFalse(result["ok"])
        self.assertIn("refused", str(result["error"]).lower())

    def test_plain_http_against_a_tls_expectation_fails_rather_than_hangs(self) -> None:
        result = self.probe(tls=True, verify=False)
        self.assertFalse(result["ok"])
        self.assertIsNotNone(result["error"])

    def test_the_body_never_comes_back(self) -> None:
        """A key that returned pages would be a way to read through the node."""

        self.assertNotIn("served", json.dumps(self.probe()))

    def test_every_target_is_answered_in_order(self) -> None:
        code, answer = ask(
            {
                "schema_version": 1,
                "targets": [
                    target(port=self.port),
                    target(port=self.port, path="/nowhere"),
                ],
            }
        )
        self.assertEqual(code, 0)
        self.assertEqual([entry["ok"] for entry in answer["results"]], [True, False])


class SlowServers:
    """Listeners that accept and then say nothing, or say it a byte at a time."""

    def __init__(self, count: int, *, drip: float | None = None) -> None:
        self.stop = threading.Event()
        self.listeners: list[socket.socket] = []
        for _ in range(count):
            listener = socket.socket()
            listener.bind(("127.0.0.1", 0))
            listener.listen(8)
            listener.settimeout(0.1)
            self.listeners.append(listener)
            threading.Thread(target=self._serve, args=(listener, drip), daemon=True).start()

    @property
    def ports(self) -> list[int]:
        return [int(listener.getsockname()[1]) for listener in self.listeners]

    def _serve(self, listener: socket.socket, drip: float | None) -> None:
        held = []
        while not self.stop.is_set():
            try:
                connection, _ = listener.accept()
            except OSError:
                continue
            held.append(connection)
            if drip is not None:
                threading.Thread(target=self._drip, args=(connection, drip), daemon=True).start()
        for connection in held:
            connection.close()

    def _drip(self, connection: socket.socket, every: float) -> None:
        while not self.stop.is_set():
            try:
                connection.sendall(b"H")
            except OSError:
                return
            time.sleep(every)

    def close(self) -> None:
        self.stop.set()
        for listener in self.listeners:
            listener.close()


class HowLongAProbeTakes(unittest.TestCase):
    """All targets at once, and none longer than three timeouts (review 2026-09-28).

    One after the other, twenty silent servers took 40 s at the default
    timeout - past the manager's 30 s for the node - and the answer was lost
    exactly when the whole pool was down.
    """

    def test_silent_servers_are_waited_for_together(self) -> None:
        servers = SlowServers(5)
        self.addCleanup(servers.close)
        started = time.monotonic()
        code, answer = ask(
            {
                "schema_version": 1,
                "timeout_ms": 300,
                "targets": [target(port=port) for port in servers.ports],
            }
        )
        elapsed = time.monotonic() - started
        self.assertEqual(code, 0)
        self.assertEqual([entry["port"] for entry in answer["results"]], servers.ports)
        self.assertTrue(all(not entry["ok"] for entry in answer["results"]))
        # One after the other would be 1.5 s; together it is one timeout.
        self.assertLess(elapsed, 1.2)

    def test_a_server_sending_a_byte_at_a_time_is_cut_off(self) -> None:
        # Each byte arrives inside the timeout, so only the deadline stops it.
        servers = SlowServers(1, drip=0.1)
        self.addCleanup(servers.close)
        started = time.monotonic()
        code, answer = ask(
            {"schema_version": 1, "timeout_ms": 300, "targets": [target(port=servers.ports[0])]}
        )
        elapsed = time.monotonic() - started
        self.assertEqual(code, 0)
        self.assertEqual(answer["results"][0]["error"], "no answer within 300 ms")
        self.assertLess(elapsed, 2.0)


class WhichNodeTheQuestionBelongsTo(unittest.TestCase):
    """A source address is only answerable from the node that carries it.

    In an active/passive pair the address lives on one node at a time. The other
    one can still *bind* it - `ip_nonlocal_bind` sees to that - and then fails
    the route lookup with ENETUNREACH, which reads as a pool that cannot be
    reached. It is not: the pool is fine and the question was asked in the wrong
    place. So the node checks first and says which it is.

    Both cases here use real addresses of this machine: 127.0.0.1 is carried by
    every host, and a TEST-NET-2 address is carried by none.
    """

    server: ThreadingHTTPServer
    port: int
    thread: threading.Thread

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = int(cls.server.server_address[1])
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        # `shutdown` stops the loop; the listening socket stays open until
        # `server_close`. One leaked socket per class per run, otherwise.
        cls.server.shutdown()
        cls.server.server_close()

    def ask_from(self, source: str) -> dict[str, Any]:
        code, answer = ask(
            {
                "schema_version": 1,
                "source": source,
                "targets": [target(port=self.port)],
            }
        )
        self.assertEqual(code, 0)
        return answer

    def test_an_address_this_node_carries_is_probed_from(self) -> None:
        answer = self.ask_from("127.0.0.1")
        self.assertTrue(answer["source_held"])
        self.assertTrue(answer["results"][0]["ok"])

    def test_an_address_it_does_not_carry_is_said_rather_than_attempted(self) -> None:
        answer = self.ask_from("198.51.100.77")
        self.assertFalse(answer["source_held"])
        self.assertEqual(answer["results"], [])
        self.assertTrue(answer["ok"])
        self.assertIsNone(answer["error"])

    def test_no_source_is_every_node_s_question(self) -> None:
        code, answer = ask({"schema_version": 1, "targets": [target(port=self.port)]})
        self.assertEqual(code, 0)
        self.assertTrue(answer["source_held"])
        self.assertTrue(answer["results"][0]["ok"])


class WhatTheProbeRefuses(unittest.TestCase):
    """The request is data from a client, and this is the whole surface."""

    def refusal(self, request: object) -> str:
        completed = sp.run(
            [str(SCRIPT)],
            input=json.dumps(request).encode(),
            capture_output=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 64)
        answer = json.loads(completed.stdout)
        self.assertFalse(answer["ok"])
        self.assertEqual(answer["results"], [])
        return str(answer["error"])

    def test_another_schema_version_is_refused_rather_than_guessed(self) -> None:
        self.assertIn("schema_version", self.refusal({"schema_version": 4, "targets": []}))

    def test_a_method_or_http2_is_schema_two_and_nothing_older(self) -> None:
        for field in ({"method": "HEAD"}, {"http2": True}):
            with self.subTest(field=field):
                request = {"schema_version": 1, "targets": [target(port=1, **field)]}
                self.assertIn("needs schema_version 2", self.refusal(request))

    def test_what_only_a_newer_check_says_is_schema_three_and_nothing_older(self) -> None:
        for field in (
            {"type": "ldap"},
            {"type": "smtp"},
            {"type": "tcp", "expect": "SSH-2.0"},
            {"type": "tcp", "proxy_protocol": True},
        ):
            with self.subTest(field=field):
                request = {"schema_version": 2, "targets": [target(port=1, **field)]}
                self.assertIn("need schema_version 3", self.refusal(request))

    def test_a_field_that_means_nothing_for_the_check_is_refused(self) -> None:
        for field in (
            {"type": "http", "expect": "PONG"},
            {"type": "tcp", "send": "PING"},
            {"type": "ldap", "helo": "lb.example.com"},
            {"type": "udp", "host": "198.51.100.10", "proxy_protocol": True},
            {"type": "tcp", "expect": "two words"},
            {"type": "smtp", "helo": "a\r\nMAIL"},
        ):
            with self.subTest(field=field):
                self.refusal({"schema_version": 3, "targets": [target(port=1, **field)]})

    def test_the_answer_says_the_version_that_was_asked(self) -> None:
        for version in (1, 2, 3):
            with self.subTest(version=version):
                code, answer = ask({"schema_version": version, "targets": []})
                self.assertEqual(code, 64)
                self.assertEqual(answer["schema_version"], version)

    def test_the_node_package_before_schema_two_refuses_a_head_question(self) -> None:
        """A v1.2.2 node read `method` as nothing and answered GET over HTTP/1.0, green."""

        self.assertIn(self.refused_by("v1.2.2", 2, method="HEAD"), OLD_NODE_REFUSALS)

    def test_the_node_package_before_schema_three_refuses_an_ldap_question(self) -> None:
        self.assertIn(self.refused_by("v1.4.2", 3, type="ldap"), OLD_NODE_REFUSALS)

    def refused_by(self, tag: str, version: int, **fields: object) -> str:
        """What that release's node script answers a request of this version."""

        git = shutil.which("git")
        #
        # The script comes from the tag, which a shallow checkout lacks; CI's
        # fetches them all and fails here without the tag.
        #
        tagged = git is not None and (
            sp.run(
                [git, "rev-parse", "--verify", "--quiet", f"{tag}^{{commit}}"],
                cwd=SCRIPT.parents[2],
                capture_output=True,
                check=False,
            ).returncode
            == 0
        )
        if not tagged:
            absent(self, f"the {tag} tag is not in this checkout")
        old = sp.run(
            [str(git), "show", f"{tag}:install/node/haprion-health-probe"],
            cwd=SCRIPT.parents[2],
            capture_output=True,
            check=True,
        ).stdout
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "haprion-health-probe"
            script.write_bytes(old)
            script.chmod(0o700)
            completed = sp.run(
                [str(script)],
                input=json.dumps(
                    {"schema_version": version, "targets": [target(port=1, **fields)]}
                ).encode(),
                capture_output=True,
                check=False,
            )
        answer = json.loads(completed.stdout)
        self.assertFalse(answer["ok"])
        return str(answer["error"])

    def test_something_that_is_not_a_request(self) -> None:
        self.assertIn("not an object", self.refusal(["targets"]))

    def test_a_host_or_address_that_is_a_number_is_refused_not_a_traceback(self) -> None:
        # `ip_address` takes an int; a number then met `":" in` and crashed (26-10-18).
        for entry in (
            {"type": "tcp", "host": 2130706433, "port": 80},
            {"type": "udp", "host": 2130706433, "port": 514},
            {"type": "dns", "host": "127.0.0.1", "port": 53, "address": 2130706433,
             "query_name": "example.com", "query_type": "A"},
        ):  # fmt: skip
            with self.subTest(entry["type"]):
                self.refusal({"schema_version": 1, "targets": [entry]})

    def test_a_host_with_a_space_in_it(self) -> None:
        self.assertIn(
            "host",
            self.refusal(
                {"schema_version": 1, "targets": [{"type": "tcp", "host": "a b", "port": 80}]}
            ),
        )

    def test_a_port_that_is_not_a_port(self) -> None:
        for port in (0, 65536, "80", True):
            with self.subTest(port=port):
                self.assertIn(
                    "port",
                    self.refusal(
                        {
                            "schema_version": 1,
                            "targets": [{"type": "tcp", "host": "127.0.0.1", "port": port}],
                        }
                    ),
                )

    def test_a_type_nobody_asked_for(self) -> None:
        self.assertIn(
            "tcp, http, dns, udp, ldap or smtp",
            self.refusal(
                {
                    "schema_version": 1,
                    "targets": [{"type": "imap", "host": "127.0.0.1", "port": 25}],
                }
            ),
        )

    def test_more_targets_than_a_pool_has(self) -> None:
        """A probe that took hundreds would be a port scanner with a key."""

        many = [{"type": "tcp", "host": "127.0.0.1", "port": 80} for _ in range(21)]
        self.assertIn("at most", self.refusal({"schema_version": 1, "targets": many}))

    def test_a_path_that_carries_a_request_of_its_own(self) -> None:
        self.assertIn(
            "path",
            self.refusal(
                {
                    "schema_version": 1,
                    "targets": [
                        {
                            "type": "http",
                            "host": "127.0.0.1",
                            "port": 80,
                            "path": "/x HTTP/1.1\r\nX-Injected: 1",
                        }
                    ],
                }
            ),
        )

    def test_a_trailing_newline_is_refused_in_every_field(self) -> None:
        """Review 26-10-24, 10-07: `$` matches before a final newline, so "/x\\n"
        passed and became `GET /x\\n HTTP/1.1`."""

        http = {"type": "http", "host": "127.0.0.1", "port": 80}
        dns = {"type": "dns", "host": "127.0.0.1", "address": "127.0.0.1", "port": 53,
               "query_name": "example.com.", "query_type": "A"}  # fmt: skip
        for target, authorities, said in (
            ({**http, "path": "/x\n"}, {}, "path is not usable"),
            ({**http, "host": "example.com\n"}, {}, "host is not usable"),
            ({**http, "host_header": "example.com\n"}, {}, "host_header is not usable"),
            ({**http, "ca": "ca\n"}, {}, "ca is not usable"),
            ({**dns, "query_name": "example.com.\n"}, {}, "query_name is not a DNS name"),
            (http, {"ca\n": "x"}, "an authority's id is not usable"),
        ):
            with self.subTest(said=said):
                request = {"schema_version": 1, "targets": [target], "authorities": authorities}
                self.assertIn(said, self.refusal(request))

    def test_arguments_are_refused_even_though_the_key_forbids_them(self) -> None:
        completed = sp.run(
            [str(SCRIPT), "--all"],
            input=b"{}",
            capture_output=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 64)
        self.assertIn("takes no arguments", json.loads(completed.stdout)["error"])


class AUdpCheck(unittest.TestCase):
    """Fas 19b B5: keepalived's `UDP_CHECK` - a datagram, and a refusal back or none."""

    def probe(self, port: int, host: str = "127.0.0.1") -> dict[str, Any]:
        entry = {"type": "udp", "host": host, "port": port}
        code, answer = ask({"schema_version": 1, "timeout_ms": 300, "targets": [entry]})
        self.assertEqual(code, 0, answer)
        result: dict[str, Any] = answer["results"][0]
        return result

    def test_a_port_something_listens_on_is_not_refused(self) -> None:
        receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(receiver.close)
        receiver.bind(("127.0.0.1", 0))

        result = self.probe(int(receiver.getsockname()[1]))

        self.assertEqual((result["ok"], result["error"], result["status"]), (True, None, None))
        receiver.settimeout(1)
        self.assertEqual(receiver.recvfrom(64)[0], b"", "one empty datagram, nothing to store")

    def test_a_port_nothing_listens_on_is_refused(self) -> None:
        #
        # A UDP port, on a loopback address no other test binds: `free_port`
        # hands out a TCP port on 127.0.0.1, and in the gate's parallel run a
        # UDP receiver in another module took the same number in between
        # (26-10-19), so the probe found something listening.
        #
        host = "127.42.0.27"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind((host, 0))
            port = int(sock.getsockname()[1])
        result = self.probe(port, host)

        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "refused: nothing listens on the port")

    def test_an_ipv6_receiver_is_asked_over_ipv6(self) -> None:
        if not socket.has_ipv6:
            self.skipTest("no IPv6 here")
        receiver = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        self.addCleanup(receiver.close)
        try:
            receiver.bind(("::1", 0))
        except OSError:
            self.skipTest("no IPv6 loopback here")

        self.assertTrue(self.probe(int(receiver.getsockname()[1]), host="::1")["ok"])

    def test_a_receiver_is_an_address_and_never_a_name(self) -> None:
        completed = sp.run(
            [str(SCRIPT)],
            input=json.dumps(
                {
                    "schema_version": 1,
                    "targets": [{"type": "udp", "host": "logs.example.com", "port": 514}],
                }
            ).encode(),
            capture_output=True,
            check=False,
        )

        self.assertEqual(completed.returncode, 64)
        self.assertIn("must be an IP address", json.loads(completed.stdout)["error"])


class AnIpv6Server(unittest.TestCase):
    """Review 26-10-08 F5: a syslog pool on an IPv6 VIP has IPv6 receivers, tcp-checked too."""

    def test_a_tcp_check_reaches_an_ipv6_listener(self) -> None:
        listener = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        try:
            listener.bind(("::1", 0))
        except OSError:
            self.skipTest("no IPv6 loopback here")
        listener.listen(1)
        entry = {"type": "tcp", "host": "::1", "port": int(listener.getsockname()[1])}

        code, answer = ask({"schema_version": 1, "timeout_ms": 500, "targets": [entry]})

        self.assertEqual(code, 0, answer)
        self.assertTrue(answer["results"][0]["ok"], answer)


class DnsServer:
    """A UDP server answering each question as told: the code, or a wrong question, or nothing."""

    def __init__(self, mode: str = "answer", rcode: int = 0) -> None:
        self.mode, self.rcode = mode, rcode
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = int(self.sock.getsockname()[1])
        self.asked: list[bytes] = []
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self) -> None:
        while True:
            try:
                query, sender = self.sock.recvfrom(4096)
            except OSError:
                return
            self.asked.append(query)
            if self.mode == "silent":
                continue
            question = query[12:]
            if self.mode == "other":
                question = b"\x05other\x07example\x00" + question[-4:]
            flags = 0x8180 | self.rcode
            self.sock.sendto(query[:2] + flags.to_bytes(2, "big") + query[4:12] + question, sender)

    def close(self) -> None:
        self.sock.close()


class ADnsCheck(unittest.TestCase):
    """B253: the question dnsdist asks, judged as dnsdist judges the answer (2.1's source)."""

    def probe(self, server: DnsServer, **fields: object) -> dict[str, Any]:
        self.addCleanup(server.close)
        entry = {
            "type": "dns",
            "host": "ns1.example.com",
            "address": "127.0.0.1",
            "port": server.port,
            "query_name": "example.com.",
            "query_type": "SOA",
            **fields,
        }
        code, answer = ask({"schema_version": 1, "timeout_ms": 300, "targets": [entry]})
        self.assertEqual(code, 0, answer)
        result: dict[str, Any] = answer["results"][0]
        return result

    def test_an_answer_counts_and_reports_the_server_as_written(self) -> None:
        server = DnsServer()
        result = self.probe(server)
        self.assertTrue(result["ok"])
        self.assertEqual((result["host"], result["status"]), ("ns1.example.com", 0))
        query = server.asked[0]
        self.assertEqual(query[2:4], b"\x01\x00", "RD set, nothing else")
        self.assertEqual(query[12:], b"\x07example\x03com\x00\x00\x06\x00\x01")

    def test_the_same_question_over_tcp_is_answered_beside_and_decides_nothing(self) -> None:
        """26-12-25: UDP answers, and nothing listens on TCP."""

        silent = self.probe(DnsServer())
        both = self.probe(DnsServer(), over_tcp=True)

        self.assertNotIn("tcp", silent)
        self.assertTrue(both["ok"])
        self.assertEqual(both["tcp"], {"ok": False, "status": None, "error": "connection refused"})

    def test_nxdomain_and_refused_count_as_dnsdist_counts_them(self) -> None:
        for rcode in (3, 5):
            with self.subTest(rcode=rcode):
                self.assertTrue(self.probe(DnsServer(rcode=rcode))["ok"])

    def test_servfail_does_not(self) -> None:
        result = self.probe(DnsServer(rcode=2))
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "answered SERVFAIL")

    def test_an_answer_to_another_question_does_not(self) -> None:
        result = self.probe(DnsServer(mode="other"))
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "the answer is about another question")

    def test_silence_is_a_timeout(self) -> None:
        result = self.probe(DnsServer(mode="silent"))
        self.assertFalse(result["ok"])
        self.assertIn("no answer", str(result["error"]))

    def test_the_question_and_address_are_held_to_their_shapes(self) -> None:
        for fields in (
            {"query_name": "a b."},
            {"query_type": "ANY"},
            {"address": "ns1.example.com"},
            {"address": None},
        ):
            with self.subTest(fields=fields):
                code, answer = ask(
                    {
                        "schema_version": 1,
                        "targets": [
                            {
                                "type": "dns",
                                "host": "ns1.example.com",
                                "address": "127.0.0.1",
                                "port": 53,
                                "query_name": "example.com.",
                                "query_type": "A",
                                **fields,
                            }
                        ],
                    }
                )
                self.assertEqual(code, 64)
                self.assertFalse(answer["ok"])


if __name__ == "__main__":
    unittest.main()


def self_signed(directory: Path) -> tuple[Path, Path]:
    """A certificate for 127.0.0.1. Nothing verifies it; the probe is told not to."""

    openssl = shutil.which("openssl")
    assert openssl is not None
    certificate = directory / "cert.pem"
    key = directory / "key.pem"
    sp.run(
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(certificate),
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
            "-days",
            "1",
        ],
        capture_output=True,
        check=True,
    )
    return certificate, key


@unittest.skipUnless(shutil.which("openssl"), "openssl is not installed here")
class TheHandshakeIsHAProxys(unittest.TestCase):
    """The probe names in its TLS handshake what HAProxy's check names.

    Nobody for an unverified pool, and the server for a verified one, which the
    node's check names with `check-sni` (B413). A probe that sent the Host
    header as SNI could reach a backend that needs one and report it usable
    while the node's own check marks it down. A real TLS server in this process
    records the name each handshake carried.
    """

    server: ThreadingHTTPServer
    port: int
    thread: threading.Thread
    directory: tempfile.TemporaryDirectory[str]
    names: list[str | None]

    @classmethod
    def setUpClass(cls) -> None:
        cls.directory = tempfile.TemporaryDirectory()
        certificate, key = self_signed(Path(cls.directory.name))
        cls.names = []
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certificate, key)
        context.sni_callback = lambda _socket, name, _context: cls.names.append(name)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.server.socket = context.wrap_socket(cls.server.socket, server_side=True)
        cls.port = int(cls.server.server_address[1])
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.directory.cleanup()

    def test_no_name_is_sent_even_with_a_host_header(self) -> None:
        self.names.clear()
        code, answer = ask(
            {
                "schema_version": 1,
                "targets": [
                    target(port=self.port, tls=True, verify=False, host_header="app.example.com")
                ],
            }
        )

        self.assertEqual(code, 0)
        self.assertTrue(answer["results"][0]["ok"], answer)
        self.assertEqual(self.names, [None])

    def test_a_verified_pool_is_sent_its_server_name(self) -> None:
        """As the node's check is, with `check-sni` (B413) - and never the Host header."""

        self.names.clear()
        ask(
            {
                "schema_version": 1,
                "targets": [
                    target(
                        host="localhost",
                        port=self.port,
                        tls=True,
                        verify=True,
                        host_header="app.example.com",
                    )
                ],
            }
        )

        self.assertEqual(self.names, ["localhost"])


class HowOldATlsBackendMayBe(unittest.TestCase):
    """The floor is the probe's own, not whatever OpenSSL on the node was built with.

    `ssl.create_default_context()` leaves the lowest acceptable version to the
    build, so the same pool could answer differently on two nodes and the result
    would describe the node rather than the backend. The probe says TLS 1.2, and
    these two cases are the same request against two backends that differ only
    in how old they are willing to be.
    """

    directory: tempfile.TemporaryDirectory[str]
    certificate: Path
    key: Path

    @classmethod
    def setUpClass(cls) -> None:
        cls.directory = tempfile.TemporaryDirectory()
        cls.certificate, cls.key = self_signed(Path(cls.directory.name))

    @classmethod
    def tearDownClass(cls) -> None:
        cls.directory.cleanup()

    def probe_against(self, version: str) -> dict[str, object]:
        server, port = spawned.old_tls_server(self.certificate, self.key, version)
        try:
            code, answer = ask(
                {
                    "schema_version": 1,
                    "targets": [target(port=port, tls=True, verify=False, path="/")],
                }
            )
            self.assertEqual(code, 0)
            result: dict[str, object] = answer["results"][0]
            return result
        finally:
            server.terminate()
            server.wait(timeout=5)

    def test_a_backend_that_speaks_tls_1_2_is_reached(self) -> None:
        result = self.probe_against("-tls1_2")

        self.assertTrue(result["ok"], result["error"])
        self.assertEqual(result["status"], 200)

    def test_a_backend_that_will_go_no_higher_than_tls_1_1_is_refused(self) -> None:
        """And refused as a TLS failure, which is what it is.

        The error names the handshake rather than the pool, so somebody reading
        the health card is told the backend is too old - not that it is down.
        """

        result = self.probe_against("-tls1_1")

        self.assertFalse(result["ok"])
        self.assertIn("TLS failed", str(result["error"]))
        self.assertNotIn("verification", str(result["error"]))


@unittest.skipUnless(shutil.which("openssl"), "openssl is not installed here")
class AFloorTheObjectChose(unittest.TestCase):
    """The probe reaches what HAProxy would reach, and refuses what it would refuse.

    A pool whose object says `legacy` is reached by HAProxy over TLS 1.1. If the
    probe kept its own floor of TLS 1.2 it would answer that the pool is down
    while the pool is serving - and a health card is read during an incident, so
    a confident wrong answer is the expensive kind.

    The default is unchanged and stays TLS 1.2: a request from a manager too old
    to send the field means exactly what it used to mean.
    """

    directory: tempfile.TemporaryDirectory[str]
    certificate: Path
    key: Path

    @classmethod
    def setUpClass(cls) -> None:
        cls.directory = tempfile.TemporaryDirectory()
        cls.certificate, cls.key = self_signed(Path(cls.directory.name))

    @classmethod
    def tearDownClass(cls) -> None:
        cls.directory.cleanup()

    def probe(self, **fields: object) -> dict[str, object]:
        server, port = spawned.old_tls_server(self.certificate, self.key, "-tls1_1")
        try:
            code, answer = ask(
                {
                    "schema_version": 1,
                    "targets": [target(port=port, tls=True, verify=False, path="/", **fields)],
                }
            )
            self.assertEqual(code, 0)
            result: dict[str, object] = answer["results"][0]
            return result
        finally:
            server.terminate()
            server.wait(timeout=5)

    def test_a_target_that_asks_for_tls_1_1_reaches_a_tls_1_1_backend(self) -> None:
        result = self.probe(min_version="TLSv1.1")

        self.assertTrue(result["ok"], result["error"])
        self.assertEqual(result["status"], 200)

    def test_the_same_backend_is_refused_when_nothing_asks(self) -> None:
        """The default is a floor, not an absence of one."""

        result = self.probe()

        self.assertFalse(result["ok"])
        self.assertIn("TLS failed", str(result["error"]))

    def test_a_floor_that_is_not_one_of_the_names_is_refused(self) -> None:
        """And refused as a request, not attempted and reported as a failure."""

        code, answer = ask(
            {
                "schema_version": 1,
                "targets": [target(port=free_port(), tls=True, min_version="SSLv3")],
            }
        )

        self.assertEqual(code, 64)
        self.assertFalse(answer["ok"])
        self.assertIn("min_version", str(answer["error"]))


#
# A name that resolves without DNS: a verified pool is named, and the probe
# holds its certificate to that name as the node's `check-sni` does (B413).
#
POOL_NAME = "localhost"


def authority_and_leaf(
    directory: Path, names_in: str | None = f"DNS:{POOL_NAME}", also: str = ""
) -> tuple[Path, Path, Path]:
    """A CA, and a certificate for `POOL_NAME` it issued: the pool's own CA (B276).

    `names_in` is the leaf's subject alternative names, or None for none;
    `also` is further lines of its extensions.
    """

    openssl = shutil.which("openssl")
    assert openssl is not None
    ca_key, ca = directory / "ca.key", directory / "ca.pem"
    key, request, leaf = directory / "leaf.key", directory / "leaf.csr", directory / "leaf.pem"

    def run(*argv: str) -> None:
        sp.run([openssl, *argv], capture_output=True, check=True)

    run(
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        str(ca_key),
        "-out",
        str(ca),
        "-subj",
        "/CN=Example Test CA",
        "-days",
        "1",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign",
    )
    run(
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        str(key),
        "-out",
        str(request),
        "-subj",
        f"/CN={POOL_NAME}",
    )
    names = directory / "leaf.ext"
    extensions = f"basicConstraints=CA:FALSE\n{also}"
    names.write_text(extensions + (f"subjectAltName={names_in}\n" if names_in else ""))
    run(
        "x509",
        "-req",
        "-in",
        str(request),
        "-CA",
        str(ca),
        "-CAkey",
        str(ca_key),
        "-CAcreateserial",
        "-out",
        str(leaf),
        "-days",
        "1",
        "-extfile",
        str(names),
    )
    return ca, leaf, key


@unittest.skipUnless(shutil.which("openssl"), "openssl is not installed here")
class APoolsOwnCaIsTheOneTrusted(unittest.TestCase):
    """The probe trusts the pool's CA, as HAProxy's `ca-file` does (26-10-12).

    Against the node's own store a pool behind an internal CA read as
    CERTIFICATE_VERIFY_FAILED while the node's check called it up. The CA comes
    with the request: the probe runs unprivileged and cannot read the node's copy.
    """

    server: ThreadingHTTPServer
    port: int
    directory: tempfile.TemporaryDirectory[str]
    authority: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.directory = tempfile.TemporaryDirectory()
        ca, leaf, key = authority_and_leaf(Path(cls.directory.name))
        cls.authority = ca.read_text()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(leaf, key)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.server.socket = context.wrap_socket(cls.server.socket, server_side=True)
        cls.port = int(cls.server.server_address[1])
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.directory.cleanup()

    def asked(
        self, authorities: dict[str, str] | None, **fields: object
    ) -> tuple[int, dict[str, Any]]:
        request: dict[str, object] = {
            "schema_version": 1,
            "targets": [target(**{"host": POOL_NAME, "port": self.port, "tls": True, **fields})],
        }
        if authorities is not None:
            request["authorities"] = authorities
        return ask(request)

    def test_the_pools_ca_verifies_the_server(self) -> None:
        code, answer = self.asked({"example-ca": self.authority}, verify=True, ca="example-ca")

        self.assertEqual(code, 0)
        self.assertTrue(answer["results"][0]["ok"], answer)

    def test_the_server_is_held_to_its_name(self) -> None:
        """B413: what the node's `check-sni` does, measured on 3.4.7 on 2026-10-31."""

        code, answer = self.asked(
            {"example-ca": self.authority}, host="127.0.0.1", verify=True, ca="example-ca"
        )

        self.assertEqual(code, 0)
        self.assertEqual(
            answer["results"][0]["error"],
            "TLS verification failed: IP address mismatch, certificate is not valid for '127.0.0.1'",
        )
        self.assertNotIn("certificate", answer["results"][0])

    def test_the_nodes_own_store_does_not_know_it(self) -> None:
        """B496 nr 9: OpenSSL's reason, where `reason` said CERTIFICATE_VERIFY_FAILED for all."""

        code, answer = self.asked(None, verify=True)

        self.assertEqual(code, 0)
        self.assertEqual(
            answer["results"][0]["error"],
            "TLS verification failed: unable to get local issuer certificate",
        )

    def test_a_verified_server_says_the_certificate_it_presented(self) -> None:
        code, answer = self.asked({"example-ca": self.authority}, verify=True, ca="example-ca")

        self.assertEqual(code, 0)
        certificate = answer["results"][0]["certificate"]
        self.assertRegex(certificate.pop("not_after"), r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertIn(certificate.pop("version"), ("TLSv1.2", "TLSv1.3"))
        self.assertEqual(
            certificate, {"subject": POOL_NAME, "names": [POOL_NAME], "issuer": "Example Test CA"}
        )

    def test_an_unverified_pool_still_says_the_certificate(self) -> None:
        """Python reads nothing of an unverified peer; openssl reads its DER the same way."""

        code, answer = self.asked(None, host="127.0.0.1", verify=False)

        self.assertEqual(code, 0)
        self.assertTrue(answer["results"][0]["ok"], answer)
        self.assertEqual(answer["results"][0]["certificate"]["subject"], POOL_NAME)
        self.assertEqual(answer["results"][0]["certificate"]["issuer"], "Example Test CA")

    def test_a_check_without_tls_says_no_certificate(self) -> None:
        code, answer = ask(
            {"schema_version": 1, "targets": [target(host="127.0.0.1", port=self.port)]}
        )

        self.assertEqual(code, 0)
        self.assertNotIn("certificate", answer["results"][0])

    def test_a_ca_named_but_not_sent_is_refused(self) -> None:
        code, answer = self.asked({}, verify=True, ca="example-ca")

        self.assertEqual(code, 64)
        self.assertIn("named but not sent", answer["error"])

    def test_an_authority_with_a_key_or_no_certificate_is_refused(self) -> None:
        for pem in ("-" * 5 + "BEGIN PRIVATE KEY" + "-" * 5 + "\nx\n", "not a certificate"):
            with self.subTest(pem=pem[:12]):
                code, answer = self.asked({"example-ca": pem}, verify=True, ca="example-ca")
                self.assertEqual(code, 64)
                self.assertIn("not a certificate bundle", answer["error"])

    def test_a_ca_name_that_is_no_certificate_id_is_refused(self) -> None:
        code, answer = self.asked({"example-ca": self.authority}, verify=True, ca="../x")

        self.assertEqual(code, 64)
        self.assertIn("ca is not usable", answer["error"])


@unittest.skipUnless(shutil.which("openssl"), "openssl is not installed here")
class ACommonNameHaproxyDoesNotRead(unittest.TestCase):
    """3.5 refuses a certificate whose alternative names hold no DNS name (2026-12-23)."""

    def answer(
        self, names_in: str | None, branch: tuple[int, int] | None, also: str = ""
    ) -> dict[str, Any]:
        with tempfile.TemporaryDirectory() as raw:
            ca, leaf, key = authority_and_leaf(Path(raw), names_in, also)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(leaf, key)
            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            server.socket = context.wrap_socket(server.socket, server_side=True)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            module = load_probe()
            module.haproxy_branch = lambda: branch
            said = io.StringIO()
            port = server.server_address[1]
            request = {
                "schema_version": 1,
                "targets": [target(host=POOL_NAME, port=port, tls=True, verify=True, ca="own")],
                "authorities": {"own": ca.read_text()},
            }
            try:
                code = module.main([], io.BytesIO(json.dumps(request).encode()), said)
            finally:
                server.shutdown()
                server.server_close()
        self.assertEqual(code, 0)
        result: dict[str, Any] = json.loads(said.getvalue())["results"][0]
        return result

    def test_it_is_refused_where_the_node_runs_3_5(self) -> None:
        for names_in in ("IP:192.0.2.1", "URI:urn:example"):
            with self.subTest(names_in):
                answer = self.answer(names_in, (3, 5))
                self.assertFalse(answer["ok"])
                self.assertIn("hold no DNS name", answer["error"])
                self.assertEqual(answer["certificate"]["subject"], POOL_NAME)

    def test_it_is_accepted_where_the_node_runs_3_4_or_cannot_say(self) -> None:
        for branch in ((3, 4), None):
            with self.subTest(branch):
                self.assertTrue(self.answer("IP:192.0.2.1", branch)["ok"])

    def test_a_certificate_without_the_extension_still_goes_by_its_common_name(self) -> None:
        self.assertTrue(self.answer(None, (3, 5))["ok"])

    def test_the_extensions_own_number_elsewhere_in_the_certificate_is_not_the_extension(
        self,
    ) -> None:
        self.assertTrue(self.answer(None, (3, 5), "2.999=ASN1:OID:subjectAltName\n")["ok"])

    def test_the_branch_is_read_from_the_installed_haproxy(self) -> None:
        module = load_probe()
        with tempfile.TemporaryDirectory() as raw:
            module.HAPROXY = str(Path(raw) / "haproxy")
            self.assertIsNone(module.haproxy_branch())
            Path(module.HAPROXY).write_text(
                "#!/bin/sh\necho 'HAProxy version 3.5.2-1 2026/12/23'\n"
            )
            Path(module.HAPROXY).chmod(0o755)
            self.assertEqual(module.haproxy_branch(), (3, 5))


@unittest.skipUnless(shutil.which("openssl"), "openssl is not installed here")
class AnExpiredCertificate(unittest.TestCase):
    """B496 nr 9: the case `reason` hid - expired, wrong name and unknown CA all read alike."""

    server: ThreadingHTTPServer
    port: int
    directory: tempfile.TemporaryDirectory[str]
    authority: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        ca, _leaf, key = authority_and_leaf(root)
        openssl = shutil.which("openssl")
        assert openssl is not None
        expired = root / "expired.pem"
        names = root / "expired.ext"
        names.write_text(f"subjectAltName=DNS:{POOL_NAME}\n")
        sp.run(
            [openssl, "req", "-new", "-key", str(key), "-out", str(root / "expired.csr"),
             "-subj", f"/CN={POOL_NAME}"],
            capture_output=True,
            check=True,
        )  # fmt: skip
        sp.run(
            [openssl, "x509", "-req", "-in", str(root / "expired.csr"), "-CA", str(ca),
             "-CAkey", str(root / "ca.key"), "-CAcreateserial", "-not_before",
             "20200101000000Z", "-not_after", "20200102000000Z", "-extfile", str(names),
             "-out", str(expired)],
            capture_output=True,
            check=True,
        )  # fmt: skip
        cls.authority = ca.read_text()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(expired, key)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.server.socket = context.wrap_socket(cls.server.socket, server_side=True)
        cls.port = int(cls.server.server_address[1])
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.directory.cleanup()

    def test_a_verified_pool_says_it_has_expired(self) -> None:
        code, answer = ask(
            {
                "schema_version": 1,
                "authorities": {"example-ca": self.authority},
                "targets": [
                    target(host=POOL_NAME, port=self.port, tls=True, verify=True, ca="example-ca")
                ],
            }
        )

        self.assertEqual(code, 0)
        self.assertEqual(
            answer["results"][0]["error"], "TLS verification failed: certificate has expired"
        )
        self.assertNotIn("certificate", answer["results"][0])

    def test_an_unverified_pool_is_reached_and_says_when_it_expired(self) -> None:
        code, answer = ask(
            {
                "schema_version": 1,
                "targets": [target(host="127.0.0.1", port=self.port, tls=True, verify=False)],
            }
        )

        self.assertEqual(code, 0)
        self.assertTrue(answer["results"][0]["ok"], answer)
        self.assertEqual(answer["results"][0]["certificate"]["not_after"], "2020-01-02T00:00:00Z")


class CurlsWordsAreRead(unittest.TestCase):
    """What curl's exit and reason mean, read without a server to race against."""

    def answer(self, said: str) -> dict[str, Any]:
        module = load_probe()
        module.CURL_COMMANDS = (sys.executable,)

        def run(argv: list[str], **kwargs: Any) -> sp.CompletedProcess[bytes]:
            return sp.CompletedProcess(argv, 0, said.encode(), b"")

        entry = module.read_request(
            io.BytesIO(
                json.dumps(
                    {
                        "schema_version": 2,
                        "targets": [target(host="192.0.2.10", port=8080, http2=True)],
                    }
                ).encode()
            )
        )["targets"][0]
        with mock.patch.object(module.subprocess, "run", run):
            result: dict[str, Any] = module.http2_check(entry, 1000, None)
        return result

    SETTINGS = "Remote peer returned unexpected data while we expected SETTINGS frame."

    def test_an_http1_server_that_closed_first_still_does_not_speak_http2(self) -> None:
        """26-11-21: under the gate's load curl exits 55 or 56 with nghttp2's reason, not 16."""

        for code in (16, 55, 56):
            with self.subTest(code):
                result = self.answer(f"{code}\t000\t0\t{self.SETTINGS}\n")
                self.assertFalse(result["ok"])
                self.assertIn("does not speak HTTP/2", result["error"])

    def test_a_reset_with_its_own_reason_says_that_reason(self) -> None:
        result = self.answer("56\t000\t0\tRecv failure: Connection reset by peer\n")
        self.assertEqual(result["error"], "Recv failure: Connection reset by peer")


class CurlIsHeldToTheRequest(unittest.TestCase):
    """The HTTP/2 check's curl reads nothing the request did not hand it."""

    def curl_call(self) -> tuple[list[str], dict[str, str] | None]:
        module = load_probe()
        module.CURL_COMMANDS = (sys.executable,)
        seen: dict[str, Any] = {}

        def run(argv: list[str], **kwargs: Any) -> sp.CompletedProcess[bytes]:
            seen["argv"] = argv
            seen["env"] = kwargs.get("env")
            return sp.CompletedProcess(argv, 0, b"", b"")

        entry = module.read_request(
            io.BytesIO(
                json.dumps(
                    {
                        "schema_version": 2,
                        "targets": [target(host="192.0.2.10", port=443, tls=True, http2=True)],
                    }
                ).encode()
            )
        )["targets"][0]
        with mock.patch.object(module.subprocess, "run", run):
            module.http2_check(entry, 1000, None)
        return seen["argv"], seen["env"]

    def test_curl_is_told_first_to_read_no_config_file(self) -> None:
        """`--disable` counts only as the first argument; a `~/.curlrc` could say `insecure`."""

        argv, _ = self.curl_call()
        self.assertEqual(argv[1], "--disable")

    def test_curl_inherits_no_environment(self) -> None:
        """`CURL_CA_BUNDLE`, `SSL_CERT_FILE`, `CURL_HOME` and proxy variables steer it otherwise."""

        _, env = self.curl_call()
        self.assertEqual(env, {"PATH": "/usr/bin:/bin", "LC_ALL": "C"})


H2_SERVERS = """global
{noreuseport}defaults
    mode http
    timeout connect 5s
    timeout client 10s
    timeout server 10s
frontend plain
    bind 127.0.0.1:{plain} proto h2
    bind 127.0.0.1:{tls} ssl crt {pem} alpn h2
    bind 127.0.0.1:{tls_h1} ssl crt {pem} alpn http/1.1
    http-request return status 203 if METH_HEAD
    http-request return status 204 if METH_OPTIONS
    http-request return status 205 unless {{ req.hdr_cnt(host) gt 0 }}
    http-request return status 404 if {{ req.hdr(user-agent) -m found }}
    http-request return status 200
"""


@unittest.skipUnless(
    shutil.which("haproxy") and shutil.which("curl"), "haproxy or curl is not installed here"
)
class AnHttp2PoolIsAskedOverHttp2(unittest.TestCase):
    """B517 p. 14: the node asks with curl, as HAProxy's check asks, and HTTP/1.1 is a failure."""

    directory: tempfile.TemporaryDirectory[str]
    servers: sp.Popen[bytes]
    plain: int
    tls: int
    tls_h1: int
    http1: ThreadingHTTPServer
    pem: str

    @classmethod
    @spawned.retry_on_taken_port
    def setUpClass(cls) -> None:
        from tests.test_generate_behaviour import self_signed

        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        certificate, key = self_signed(root, "pool", expired=False, common_name="localhost")
        cls.pem = certificate.read_text()
        (root / "pool.pem").write_text(cls.pem + key.read_text())
        cls.plain, cls.tls, cls.tls_h1 = free_port(), free_port(), free_port()
        (root / "servers.cfg").write_text(
            H2_SERVERS.format(
                noreuseport=spawned.NOREUSEPORT,
                plain=cls.plain,
                tls=cls.tls,
                tls_h1=cls.tls_h1,
                pem=root / "pool.pem",
            )
        )
        binary = shutil.which("haproxy")
        assert binary is not None
        cls.servers = spawned.start_haproxy(binary, ["-f", str(root / "servers.cfg")], cls.plain)
        cls.http1 = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.http1.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.servers.terminate()
        cls.servers.wait(timeout=5)
        cls.http1.shutdown()
        cls.http1.server_close()
        cls.directory.cleanup()

    def probe(self, port: int, **fields: object) -> dict[str, Any]:
        request: dict[str, object] = {
            "schema_version": 2,
            "targets": [target(port=port, http2=True, **fields)],
        }
        if fields.get("ca"):
            request["authorities"] = {str(fields["ca"]): self.pem}
        code, answer = ask(request)
        self.assertEqual(code, 0, answer)
        result: dict[str, Any] = answer["results"][0]
        return result

    def test_a_plain_server_that_speaks_http2_is_usable(self) -> None:
        result = self.probe(self.plain, host_header="app.example.com")
        self.assertEqual((result["ok"], result["status"], result["error"]), (True, 200, None))

    def test_no_host_user_agent_or_accept_is_sent_unless_asked(self) -> None:
        """As HAProxy's check sends it (measured 26-11-20): 205 is no Host, 404 a User-Agent."""

        self.assertEqual(self.probe(self.plain)["status"], 205)

    def test_the_method_is_the_check_s(self) -> None:
        self.assertEqual(self.probe(self.plain, method="HEAD")["status"], 203)
        self.assertEqual(self.probe(self.plain, method="OPTIONS")["status"], 204)

    def test_a_plain_server_that_speaks_only_http1_is_not_usable(self) -> None:
        result = self.probe(int(self.http1.server_address[1]))
        self.assertFalse(result["ok"])
        self.assertIn("does not speak HTTP/2", result["error"])

    def test_a_tls_server_over_http2_is_usable_and_says_its_certificate(self) -> None:
        result = self.probe(self.tls, tls=True, host_header="app.example.com")
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["certificate"]["subject"], "localhost")
        self.assertEqual(result["certificate"]["version"], "TLSv1.3")

    def test_a_tls_server_that_answers_over_http1_is_not_usable(self) -> None:
        """HAProxy would speak HTTP/1.1 to it without a word; a gRPC service then fails."""

        result = self.probe(self.tls_h1, tls=True, host_header="app.example.com")
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 200)
        self.assertIn("over HTTP/1.1, not HTTP/2", result["error"])

    def test_a_verified_pool_is_held_to_its_own_ca_and_name(self) -> None:
        trusted = self.probe(
            self.tls,
            tls=True,
            verify=True,
            ca="pool-ca",
            host="localhost",
            host_header="x.example.com",
        )
        self.assertTrue(trusted["ok"], trusted)
        untrusted = self.probe(self.tls, tls=True, verify=True, host="localhost")
        self.assertFalse(untrusted["ok"])
        self.assertIn("TLS verification failed", untrusted["error"])
