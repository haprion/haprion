"""The checks a tcp object may have, asked by a real HAProxy and by the node's probe.

One server per row, both askers against it, and one expected verdict: *Test
health check* stands in for HAProxy's check, so a row where the two disagree is
a defect in one of them. The rows cross each check with the pool's TLS, the
check's own TLS, a check port and the PROXY header, because each of those once
made a serving server read as down (26-12-24): the check used to open a
connection of its own, which took none of them from the server line.

Skipped where HAProxy is missing.
"""

from __future__ import annotations

import contextlib
import csv
import io
import json
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from haprion.check_policy import EffectiveCheck, effective_checks
from haprion.config import Vip
from haprion.generate import generate
from haprion.health_probe import Target, build_request
from haprion.proxy_model import load_proxy
from tests import spawned
from tests.spawned import free_port, start_haproxy
from tests.test_generate_behaviour import self_signed, write_release

HAPROXY = shutil.which("haproxy")
PROBE = Path(__file__).resolve().parents[1] / "install/node/haprion-health-probe"
PROXY_SIGNATURE = b"\r\n\r\n\x00\r\nQUIT\n"

Talk = Callable[[socket.socket], None]


def ldap(code: int = 0, *, long_form: bool = False) -> Talk:
    """A directory that answers a bind with this result code."""

    response = bytes([0x61, 7, 0x0A, 1, code, 4, 0, 4, 0])
    message = b"\x02\x01\x01" + response
    length = b"\x84" + len(message).to_bytes(4, "big") if long_form else bytes([len(message)])

    def talk(stream: socket.socket) -> None:
        stream.recv(100)
        stream.sendall(b"\x30" + length + message)
        stream.recv(100)

    return talk


def smtp(
    greeting: bytes = b"220 mail.example.com ready\r\n",
    hello: bytes = b"250 mail.example.com\r\n",
    goodbye: bytes = b"221 bye\r\n",
    named: bytes = b"localhost",
) -> Talk:
    def talk(stream: socket.socket) -> None:
        stream.sendall(greeting)
        asked = stream.recv(100)
        if not asked:
            return
        stream.sendall(hello if asked == b"HELO " + named + b"\r\n" else b"501 who?\r\n")
        if stream.recv(100) == b"QUIT\r\n":
            stream.sendall(goodbye)
            stream.recv(100)

    return talk


def greets(text: bytes) -> Talk:
    def talk(stream: socket.socket) -> None:
        stream.sendall(text)
        stream.recv(100)

    return talk


def answers(asked: bytes, text: bytes) -> Talk:
    def talk(stream: socket.socket) -> None:
        stream.sendall(text if stream.recv(100) == asked else b"-ERR\r\n")
        stream.recv(100)

    return talk


def silent(stream: socket.socket) -> None:
    stream.recv(100)
    stream.recv(100)


@dataclass(frozen=True)
class Row:
    """A server, the check that asks it, and whether it is up."""

    talk: Talk
    health: str
    up: bool = True
    pool_tls: bool = False
    server_tls: bool = False
    """What the port the check reaches speaks."""
    own_port: bool = False
    """Whether the check goes to a port of its own; the traffic's is then dead."""
    announced: bool = False
    needs_name: bool = False
    """A TLS server that turns away a client naming no host."""


@dataclass
class Server:
    row: Row
    context: ssl.SSLContext
    port: int = 0
    listener: socket.socket = field(init=False)

    def __post_init__(self) -> None:
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self) -> None:
        with contextlib.suppress(OSError):
            while True:
                stream, _ = self.listener.accept()
                threading.Thread(target=self.one, args=(stream,), daemon=True).start()

    def one(self, stream: socket.socket) -> None:
        stream.settimeout(5)
        with contextlib.suppress(OSError):
            if self.row.announced:
                header = stream.recv(16, socket.MSG_WAITALL)
                if not header.startswith(PROXY_SIGNATURE):
                    stream.close()
                    return
                stream.recv(int.from_bytes(header[14:16], "big"), socket.MSG_WAITALL)
            if self.row.server_tls:
                stream = self.context.wrap_socket(stream, server_side=True)
            self.row.talk(stream)
        stream.close()


SSH = greets(b"SSH-2.0-OpenSSH_9.9\r\n")
REDIS = answers(b"PING\r\n", b"+PONG\r\n")
PING = "type: tcp, send: 'PING\\r\\n', expect: PONG"


def crossed(name: str, talk: Talk, health: str) -> dict[str, Row]:
    """One service that is up, asked in every way a pool and its check combine."""

    over_tls = f"{health}, tls: true"
    return {
        name: Row(talk, health),
        f"{name}-announced": Row(talk, health, announced=True),
        f"{name}-port": Row(talk, health, own_port=True),
        f"{name}-port-announced": Row(talk, health, own_port=True, announced=True),
        f"{name}-tls-pool": Row(talk, health, pool_tls=True, server_tls=True),
        f"{name}-tls-pool-said": Row(talk, over_tls, pool_tls=True, server_tls=True),
        f"{name}-tls-pool-announced": Row(
            talk, health, pool_tls=True, server_tls=True, announced=True
        ),
        f"{name}-tls-pool-port": Row(talk, health, pool_tls=True, server_tls=True, own_port=True),
        f"{name}-tls-pool-plain-check": Row(
            talk, f"{health}, tls: false", pool_tls=True, own_port=True
        ),
        f"{name}-tls-check": Row(talk, over_tls, server_tls=True),
        f"{name}-tls-check-port": Row(talk, over_tls, server_tls=True, own_port=True),
        f"{name}-tls-check-announced": Row(talk, over_tls, server_tls=True, announced=True),
    }


ROWS: dict[str, Row] = {
    **crossed("ldap", ldap(), "type: ldap"),
    **crossed("smtp", smtp(named=b"lb.example.com"), "type: smtp, helo: lb.example.com"),
    **crossed("greeting", SSH, "type: tcp, expect: SSH-2.0"),
    **crossed("exchange", REDIS, PING),
    **crossed("connect", silent, "type: tcp"),
    "ldap-long-form": Row(ldap(long_form=True), "type: ldap"),
    "ldap-refused": Row(ldap(48), "type: ldap", up=False),
    "ldap-silent": Row(silent, "type: ldap", up=False),
    "ldap-not-ldap": Row(greets(b"220 mail\r\n"), "type: ldap", up=False),
    "smtp-unnamed": Row(smtp(), "type: smtp"),
    "smtp-lines": Row(smtp(hello=b"250-one\r\n250 two\r\n"), "type: smtp"),
    #
    # HAProxy reads a reply to its code and asks on, and takes what comes after
    # for the next answer: a line in two pieces is a server that is down.
    #
    "smtp-greeting-in-pieces": Row(
        smtp(greeting=b"220 ready\r", hello=b"\n250 mail.example.com\r\n"), "type: smtp", up=False
    ),
    "smtp-reply-in-pieces": Row(
        smtp(hello=b"250 mail.example.com\r", goodbye=b"\n221 bye\r\n"), "type: smtp", up=False
    ),
    "smtp-busy": Row(smtp(greeting=b"554 no\r\n"), "type: smtp", up=False),
    "smtp-long-greeting": Row(smtp(greeting=b"220-one\r\n220 two\r\n"), "type: smtp", up=False),
    "smtp-refused": Row(smtp(hello=b"550 no\r\n"), "type: smtp", up=False),
    "smtp-no-goodbye": Row(smtp(goodbye=b"500 no\r\n"), "type: smtp", up=False),
    "smtp-silent": Row(silent, "type: smtp", up=False),
    "greeting-other": Row(greets(b"220 ftp\r\n"), "type: tcp, expect: SSH-2.0", up=False),
    "greeting-silent": Row(silent, "type: tcp, expect: SSH-2.0", up=False),
    "exchange-other": Row(answers(b"x", b""), PING, up=False),
    "connect-tls-check-plain-server": Row(greets(b"hello\r\n"), "type: tcp, tls: true", up=False),
    #
    # A pool the TLS passes through: the server wants a name the check has not
    # got, and serves everybody who sends one.
    #
    "connect-tls-check-needs-name": Row(
        silent, "type: tcp, tls: true", server_tls=True, needs_name=True
    ),
    "exchange-tls-check-needs-name": Row(
        REDIS, f"{PING}, tls: true", up=False, server_tls=True, needs_name=True
    ),
}


def document(name: str, row: Row, port: int, server: int, dead: int) -> str:
    health = f"{row.health}, interval: 500ms, rise: 1, fall: 1"
    if row.own_port:
        health += f", port: {server}"
    return f"""
schema: 1
name: {name}
listen: {{protocol: tcp, port: {port}}}
backend: {name}
backends:
  {name}:
    balance: roundrobin
{"    proxy_protocol: v2" if row.announced else ""}
{"    tls: {verify: none}" if row.pool_tls else ""}
    health: {{{health}}}
    servers:
      - host: 127.0.0.1
        port: {dead if row.own_port else server}
"""


def target_of(check: EffectiveCheck) -> Target:
    return Target(
        host=check.host,
        port=check.port,
        type=check.type,
        tls=check.encrypted,
        verify=check.verify,
        min_version=check.min_version,
        send=check.send or "",
        expect=check.expect or "",
        helo=check.helo or "",
        greeting=check.greeting,
        proxy_protocol=check.proxy_protocol,
    )


@unittest.skipUnless(HAPROXY, "haproxy is not installed here")
class EveryCheckAgainstItsServer(unittest.TestCase):
    directory: tempfile.TemporaryDirectory[str]
    root: Path
    checks: dict[str, EffectiveCheck]
    documents: dict[str, str]
    first_port: int
    servers: list[Server]

    @classmethod
    def setUpClass(cls) -> None:
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        cls.root = Path(cls.directory.name)
        certificate, key = self_signed(cls.root, "server", expired=False)
        easy = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        easy.minimum_version = ssl.TLSVersion.TLSv1_2
        easy.load_cert_chain(certificate, key)
        strict = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        strict.minimum_version = ssl.TLSVersion.TLSv1_2
        strict.load_cert_chain(certificate, key)

        def named(_stream: Any, name: str | None, _context: Any) -> int | None:
            return None if name else int(ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME)

        strict.sni_callback = named
        cls.servers = [Server(row, strict if row.needs_name else easy) for row in ROWS.values()]
        for server in cls.servers:
            cls.addClassCleanup(server.listener.close)
        cls.write()

    @classmethod
    def write(cls) -> None:
        dead = free_port()
        cls.documents = {}
        cls.checks = {}
        for (name, row), server in zip(ROWS.items(), cls.servers, strict=True):
            port = free_port()
            if not cls.documents:
                cls.first_port = port
            cls.documents[name] = document(name, row, port, server.port, dead)
            proxy = load_proxy(name, cls.documents[name].encode())
            (cls.checks[name],) = effective_checks(proxy)

    def test_the_probe_says_what_the_server_is(self) -> None:
        names = list(self.checks)
        for first in range(0, len(names), 20):
            batch = names[first : first + 20]
            request = build_request(
                [target_of(self.checks[name]) for name in batch], timeout_ms=1000
            )
            answered = subprocess.run(
                [str(PROBE)], input=request, capture_output=True, text=True, check=True
            )
            results = json.loads(answered.stdout)["results"]
            for name, result in zip(batch, results, strict=True):
                with self.subTest(name):
                    self.assertEqual(result["ok"], ROWS[name].up, result["error"])
                    self.assertEqual(result["error"] is None, ROWS[name].up)

    def test_haproxy_says_what_the_server_is(self) -> None:
        for name, row in self.verdicts().items():
            with self.subTest(name):
                self.assertEqual(
                    row["status"],
                    "UP" if ROWS[name].up else "DOWN",
                    f"{row['check_status']} {row['last_chk']}",
                )

    @spawned.retry_on_taken_port
    def verdicts(self) -> dict[str, dict[str, str]]:
        """HAProxy's row for each server, once its first check has decided."""

        self.write()
        layer = generate(
            [load_proxy(name, text.encode()) for name, text in self.documents.items()],
            vips={"main": Vip(name="main", address="127.0.0.1")},
            default_vip="main",
        )
        release = Path(tempfile.mkdtemp(dir=self.root))
        stats = release / "stats.sock"
        extra = release / "stats.cfg"
        extra.write_text(f"global\n    stats socket {stats} mode 600\n")
        assert HAPROXY is not None
        process = start_haproxy(
            HAPROXY, [*write_release(release, layer), "-f", str(extra)], self.first_port
        )
        try:
            deadline = time.monotonic() + 15
            while True:
                rows = {
                    row["pxname"]: row
                    for row in csv.DictReader(io.StringIO(self.asked(stats).lstrip("# ")))
                    if row["svname"] == "s1"
                }
                #
                # `INI` before the first check and `* ` in front while it runs.
                #
                decided = [
                    row["check_status"] not in ("", "INI") and row["check_status"][0] != "*"
                    for row in rows.values()
                ]
                if (len(rows) == len(ROWS) and all(decided)) or time.monotonic() > deadline:
                    return rows
                time.sleep(0.1)
        finally:
            process.terminate()
            process.wait(timeout=5)

    @staticmethod
    def asked(stats: Path) -> str:
        with socket.socket(socket.AF_UNIX) as control:
            control.connect(str(stats))
            control.sendall(b"show stat\n")
            answer = b""
            while chunk := control.recv(65536):
                answer += chunk
        return answer.decode()

    def test_no_answer_is_ever_repeated(self) -> None:
        """What the server said stays on the node: the probe tells only why it failed."""

        request = build_request([target_of(self.checks["greeting-other"])], timeout_ms=1000)
        answered = subprocess.run(
            [str(PROBE)], input=request, capture_output=True, text=True, check=True
        )
        self.assertNotIn("ftp", answered.stdout)
        self.assertIn("did not contain the expected text", answered.stdout)


if __name__ == "__main__":
    unittest.main()
