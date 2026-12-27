"""Virtual patching in the real HAProxy and the real engine (B618, B628).

The generated layer, two engine processes and a handful of made-up rules in
the form the Hub's converter writes them. What is held here is what an operator
is promised: each protection works without the other, one that is down never
takes the other with it, and `on_engine_error` decides only about a request
nothing judged.

Both processes are the installed `coraza-spoa`: virtual patching's own build
differs in the variables its rules may read, which these do not use.
"""

from __future__ import annotations

import contextlib
import json
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path

from haprion import crs
from haprion.config import Vip
from haprion.generate import (
    SPOE_INTERRUPT,
    VPATCH_ENGINE_PORT,
    WAF_ENGINE_PORT,
    GeneratedLayer,
    generate,
)
from haprion.proxy_model import ModelError, PatchException, Proxy, load_proxy
from haprion.traffic_collector import _waf_row
from tests import spawned
from tests import test_generate_behaviour as behaviour

PATCH = "SecRule REQUEST_FILENAME \"@contains {path}\" \"id:{id},phase:2,deny,log,msg:'{name}',tag:'crowdsec-crowdsecurity/{name}',severity:'emergency',t:lowercase,logdata:'%{{MATCHED_VAR_NAME}}=%{{MATCHED_VAR_NAME}}=%{{MATCHED_VAR}}'"
#
# One and ten, so that an exception for the first shows it is not a prefix; a
# chain, and numbers above a signed 32-bit integer, as the converter makes both.
#
RULES = "\n".join(
    (
        PATCH.format(path="/exploit", id=3000000001, name="vpatch-example-1") + ',chain"',
        'SecRule ARGS_GET:cmd "@streq run" "id:3000000002,phase:2,log,tag:\'crowdsec-crowdsecurity/vpatch-example-1\'"',
        PATCH.format(path="/ten", id=4000000010, name="vpatch-example-10") + '"',
        "SecRule ARGS_POST:cmd \"@streq run\" \"id:4000000011,phase:2,deny,log,msg:'body',tag:'crowdsec-crowdsecurity/vpatch-example-body',severity:'emergency'\"",
        "",
    )
)
EXPLOIT = "/exploit?cmd=run"
OBJECTS = {
    "both": "  mode: block\n  virtual_patching: block",
    "alone": "  mode: off\n  virtual_patching: block\n  large_bodies: [/upload]",
    "open": "  mode: off\n  virtual_patching: block\n  on_engine_error: allow",
    "looks": "  mode: off\n  virtual_patching: log",
    "crslogs": "  mode: log\n  virtual_patching: block",
    "vplogs": "  mode: block\n  virtual_patching: log",
    "crsonly": "  mode: block",
    "excepted": "  mode: off\n  virtual_patching: block\n  patch_exceptions:\n"
    "    - patch: vpatch-example-1\n    - patch: vpatch-example-10\n      paths: [/a/ten]",
    # Whoever tunes it is only logged (26-12-27); the tests reach it from two addresses.
    "spares": "  mode: block\n  virtual_patching: block\n  log_only_from: [127.0.0.2]\n"
    "  large_bodies: [/upload]",
    "sparescrs": "  mode: block\n  log_only_from: [127.0.0.2]",
    "sparesvp": "  mode: off\n  virtual_patching: block\n  log_only_from: [127.0.0.2]",
}
SPARED = "127.0.0.2"
OTHER = "127.0.0.1"


def waf_object(name: str, waf: str, web: int = 8080) -> Proxy:
    text = behaviour.WAF_OBJECT.format(name=name, waf=waf, web=web)
    return behaviour.load_apart(name, text.encode())


@unittest.skipUnless(
    shutil.which("haproxy") and behaviour.WAF_ENGINE.is_file() and behaviour.WAF_RULES.is_dir(),
    "haproxy, the WAF engine or the rule set is not installed here",
)
class Rig(unittest.TestCase):
    """HAProxy with each engine answering, gone, or taking the request and saying nothing."""

    crs = "up"
    vpatch = "up"
    trusted: tuple[str, ...] = ()
    servers: list[ThreadingHTTPServer]
    engines: list[subprocess.Popen[bytes]]
    haproxy: subprocess.Popen[bytes]
    held: list[socket.socket]
    sink: socket.socket
    directory: tempfile.TemporaryDirectory[str]
    port: int

    @classmethod
    @spawned.retry_on_taken_port
    def setUpClass(cls) -> None:
        if cls is Rig:
            raise unittest.SkipTest("the rig, not a case")
        web = spawned.free_port()
        cls.servers = [behaviour.body_server(web)]
        spawned.wait_for(web)
        cls.port = spawned.free_port()
        ports = {
            WAF_ENGINE_PORT: spawned.free_port(),
            VPATCH_ENGINE_PORT: spawned.free_port(),
        }
        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        installed = crs.installed(behaviour.WAF_RULES)
        assert installed is not None
        layer = generate(
            [waf_object(name, waf, web) for name, waf in OBJECTS.items()],
            vips={"main": Vip(name="main", address="127.0.0.1")},
            default_vip="main",
            ports={"http": cls.port},
            rule_definitions=crs.definitions(installed),
            traffic_logging=True,
            trusted_proxies=cls.trusted,
        )

        def local(text: str) -> str:
            text = text.replace("/etc/haproxy/waf/", f"{root}/waf/")
            text = text.replace("/etc/haproxy/vpatch/", f"{root}/vpatch/")
            for port, chosen in ports.items():
                text = text.replace(f"127.0.0.1:{port}", f"127.0.0.1:{chosen}")
            return text.replace(
                "log /var/lib/haproxy/dev/haprion-traffic ", f"log {root}/log.sock "
            )

        (root / "waf" / "crs").mkdir(parents=True)
        for name, text in layer.waf_files.items():
            (root / "waf" / name).write_text(local(text))
        shutil.copy(
            behaviour.WAF_RULES / "crs-setup.conf.example", root / "waf" / "crs" / "crs-setup.conf"
        )
        shutil.copytree(behaviour.WAF_RULES / "rules", root / "waf" / "crs" / "rules")
        (root / "vpatch").mkdir()
        (root / "vpatch" / "rules.conf").write_text(RULES)
        arguments = behaviour.write_release(
            root,
            GeneratedLayer(
                configuration={name: local(text) for name, text in layer.configuration.items()},
                certificate_lists=layer.certificate_lists,
            ),
        )
        cls.sink = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        cls.sink.bind(str(root / "log.sock"))
        cls.sink.settimeout(0.2)
        cls.engines = []
        cls.held = []
        for state, port, configuration in (
            (cls.crs, ports[WAF_ENGINE_PORT], "coraza.yaml"),
            (cls.vpatch, ports[VPATCH_ENGINE_PORT], "vpatch.yaml"),
        ):
            if state == "up":
                with (root / f"{configuration}.log").open("wb") as written:
                    cls.engines.append(
                        subprocess.Popen(
                            [
                                str(behaviour.WAF_ENGINE),
                                "-config",
                                str(root / "waf" / configuration),
                            ],
                            stdout=written,
                            stderr=subprocess.STDOUT,
                            preexec_fn=spawned.die_with_the_test_run,
                        )
                    )
                spawned.wait_for(port)
                continue
            #
            # Down is a port held and not listened on, so that nothing else can
            # take it and answer.
            #
            held = socket.socket()
            held.bind(("127.0.0.1", port))
            if state == "silent":
                held.listen(64)
            cls.held.append(held)
        binary = shutil.which("haproxy")
        assert binary is not None
        cls.haproxy = spawned.start_haproxy(binary, arguments, cls.port)

    @classmethod
    def tearDownClass(cls) -> None:
        for process in (cls.haproxy, *cls.engines):
            process.terminate()
            process.wait(timeout=5)
        for server in cls.servers:
            server.shutdown()
            server.server_close()
        for listener in (cls.sink, *cls.held):
            listener.close()
        cls.directory.cleanup()

    def record(self, path: str, name: str) -> dict[str, object]:
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            try:
                datagram = self.sink.recv(65536).decode()
            except TimeoutError:
                continue
            entry: dict[str, object] = json.loads(datagram[datagram.index("{") :])
            if entry.get("path") == path and entry.get("host") == f"{name}.example.com":
                return entry
        self.fail(f"no traffic record for {path}")

    def ask(
        self,
        target: str,
        name: str,
        body: bytes | None = None,
        content_type: str = behaviour.FORM,
        *,
        source: str = OTHER,
        forwarded: str = "",
    ) -> tuple[int, dict[str, object]]:
        """The status, and the traffic record of the same request, sent from `source`."""

        connection = HTTPConnection("127.0.0.1", self.port, timeout=5, source_address=(source, 0))
        headers = {"Host": f"{name}.example.com", **behaviour.CLIENT_HEADERS}
        if forwarded:
            headers["X-Forwarded-For"] = forwarded
        if body is not None:
            headers["Content-Type"] = content_type
        try:
            connection.request("GET" if body is None else "POST", target, body, headers)
            response = connection.getresponse()
            response.read()
        finally:
            connection.close()
        return response.status, self.record(target.partition("?")[0], name)

    def verdict(
        self,
        target: str,
        name: str,
        body: bytes | None = None,
        content_type: str = behaviour.FORM,
        *,
        source: str = OTHER,
        forwarded: str = "",
    ) -> tuple[int, object]:
        status, entry = self.ask(
            target, name, body, content_type, source=source, forwarded=forwarded
        )
        return status, entry["rule"]


class BothEnginesAnswer(Rig):
    def test_an_ordinary_request_is_served_and_named_by_nothing(self) -> None:
        for name in OBJECTS:
            with self.subTest(name):
                self.assertEqual(self.verdict("/?q=hello", name), (200, ""))

    def test_each_protection_refuses_what_is_its_own_with_or_without_the_other(self) -> None:
        for name, exploit, sqli in (
            ("both", (403, "vpatch:deny"), (403, "crs:deny")),
            ("alone", (403, "vpatch:deny"), (200, "")),
            ("looks", (200, "vpatch:log"), (200, "")),
            ("crslogs", (403, "vpatch:deny"), (200, "crs:log")),
            ("vplogs", (200, "vpatch:log"), (403, "crs:deny")),
            ("crsonly", (200, ""), (403, "crs:deny")),
        ):
            with self.subTest(name):
                self.assertEqual(self.verdict(EXPLOIT, name), exploit)
                self.assertEqual(self.verdict(behaviour.SQLI, name), sqli)

    def test_whoever_is_spared_is_only_logged_and_everyone_else_refused(self) -> None:
        padded = b"a=" + b"x" * 20000 + b"&cmd=run"
        for name, target, body, refused, logged in (
            ("spares", EXPLOIT, None, (403, "vpatch:deny"), "vpatch:log"),
            ("spares", behaviour.SQLI, None, (403, "crs:deny"), "crs:log"),
            ("spares", "/form", padded, (413, "waf-body:deny"), "waf-body:log"),
            ("sparescrs", behaviour.SQLI, None, (403, "crs:deny"), "crs:log"),
            ("sparesvp", EXPLOIT, None, (403, "vpatch:deny"), "vpatch:log"),
        ):
            with self.subTest(name, target=target):
                self.assertEqual(self.verdict(target, name, body), refused)
                self.assertEqual(self.verdict(target, name, body, source=SPARED), (200, logged))

    def test_what_a_spared_request_matched_is_a_finding(self) -> None:
        self.ask("/exploit/spared?cmd=run", "spares", source=SPARED)
        self.ask(f"/spared?q={behaviour.ATTACK}", "spares", source=SPARED)
        self.assertEqual(
            self.found("spares", "/exploit/spared"),
            [(0, "ARGS_GET:cmd", "run", "vpatch-example-1")],
        )
        self.assertIn(942100, [rule for rule, *_ in self.found("spares", "/spared")])

    def test_a_spared_client_that_half_closes_is_not_refused(self) -> None:
        """Where the object blocks, a client that left before the answer is; `log` refuses nobody."""

        for number in range(10):
            path = f"/left-{number}"
            with socket.create_connection(
                ("127.0.0.1", self.port), timeout=5, source_address=(SPARED, 0)
            ) as client:
                client.sendall(f"GET {path} HTTP/1.1\r\nHost: spares.example.com\r\n\r\n".encode())
                client.shutdown(socket.SHUT_WR)
                with contextlib.suppress(OSError):
                    client.recv(200)
            self.assertNotIn(":deny", str(self.record(path, "spares")["rule"]))

    def test_the_whole_chain_has_to_meet(self) -> None:
        self.assertEqual(self.verdict("/exploit?cmd=stop", "alone"), (200, ""))

    def test_the_record_names_the_rule_and_whose_request_it_was(self) -> None:
        for name in ("alone", "looks"):
            with self.subTest(name):
                _status, entry = self.ask(EXPLOIT, name)
                self.assertEqual(entry["vpatch_rule"], 3000000001)
                self.assertRegex(str(entry["vpatch_id"]), rf"^{name}\.v\.[0-9a-f-]{{36}}$")
                self.assertEqual((entry["vpatch_error"], entry["waf_id"]), ("", ""))

    def test_a_refusal_by_virtual_patching_never_asks_the_rule_set(self) -> None:
        _status, entry = self.ask(EXPLOIT + "&q=" + behaviour.ATTACK, "both")
        self.assertEqual((entry["rule"], entry["waf_id"]), ("vpatch:deny", ""))

    def test_an_exception_lets_its_patch_through_and_no_other(self) -> None:
        self.assertEqual(self.verdict(EXPLOIT, "excepted"), (200, ""))
        self.assertEqual(self.verdict("/a/ten", "excepted"), (200, ""))
        self.assertEqual(self.verdict("/b/ten", "excepted"), (403, "vpatch:deny"))
        # Another object keeps the patch.
        self.assertEqual(self.verdict(EXPLOIT, "alone"), (403, "vpatch:deny"))

    def test_a_body_is_read_and_one_too_long_is_refused_where_either_blocks(self) -> None:
        padded = b"a=" + b"x" * 20000 + b"&cmd=run"
        self.assertEqual(self.verdict("/form", "alone", b"cmd=run"), (403, "vpatch:deny"))
        self.assertEqual(self.verdict("/form", "alone", padded), (413, "waf-body:deny"))
        self.assertEqual(self.verdict("/form", "crslogs", padded), (413, "waf-body:deny"))
        self.assertEqual(self.verdict("/form", "looks", padded), (200, "waf-body:log"))
        # The path that expects one: what fits is read, and the rest let through.
        self.assertEqual(self.verdict("/upload/a", "alone", padded), (200, ""))
        self.assertEqual(
            self.verdict("/upload/a", "alone", b"cmd=run&a=" + b"x" * 20000), (403, "vpatch:deny")
        )

    def test_a_body_that_cannot_be_read_is_refused(self) -> None:
        status, entry = self.ask("/json", "alone", b'{"a": ', "application/json")
        self.assertEqual((status, entry["rule"]), (403, "vpatch:deny"))
        self.assertEqual(entry["vpatch_rule"], 190002)

    def test_a_cut_body_on_its_path_is_not_taken_for_an_unreadable_one(self) -> None:
        body = b'{"a": "' + b"x" * 20000 + b'"}'
        self.assertEqual(self.verdict("/upload/j", "alone", body, "application/json"), (200, ""))

    def found(self, name: str, path: str) -> list[tuple[object, ...]]:
        """What the collector makes of both engines' own logs: rule, field, value and patch per match."""

        rows: list[tuple[object, ...]] = []
        for log in ("coraza.yaml.log", "vpatch.yaml.log"):
            for line in (Path(self.directory.name) / log).read_text().splitlines():
                row = _waf_row("alpha", "node-a", 1_790_000_000_000_000, "s=1", line)
                if row is not None and (row[5], row[9]) == (name, path):
                    rows.append((row[6], row[7], row[8], row[11]))
        return rows

    def test_a_match_is_kept_by_its_patch_s_name_with_what_it_met(self) -> None:
        self.ask("/exploit/kept?cmd=run", "looks")
        self.assertEqual(
            self.found("looks", "/exploit/kept"), [(0, "ARGS_GET:cmd", "run", "vpatch-example-1")]
        )

    def test_a_request_that_cannot_be_read_is_one_finding(self) -> None:
        for name in ("alone", "crslogs", "vplogs", "both", "looks"):
            with self.subTest(name):
                self.ask(f"/json/{name}", name, b'{"a": ', "application/json")
                rules = [rule for rule, *_ in self.found(name, f"/json/{name}")]
                self.assertEqual(rules.count(190002), 1, rules)


class BehindATrustedProxy(Rig):
    """Who is spared is the visitor the proxy names, never the proxy (B227)."""

    trusted = ("127.0.0.3/32",)

    def test_the_visitor_the_proxy_names_is_the_one_spared(self) -> None:
        for forwarded, answer in (
            (SPARED, (200, "crs:log")),
            (f"192.0.2.9, {SPARED}", (200, "crs:log")),
            # The last address is the proxy's word; what the client wrote before it is not.
            (f"{SPARED}, 192.0.2.9", (403, "crs:deny")),
            # No address to go by is nobody's.
            ("", (403, "crs:deny")),
        ):
            with self.subTest(forwarded):
                self.assertEqual(
                    self.verdict(behaviour.SQLI, "spares", source="127.0.0.3", forwarded=forwarded),
                    answer,
                )

    def test_a_header_from_anyone_else_spares_nobody(self) -> None:
        self.assertEqual(
            self.verdict(behaviour.SQLI, "spares", forwarded=SPARED), (403, "crs:deny")
        )
        self.assertEqual(
            self.verdict(behaviour.SQLI, "spares", source=SPARED, forwarded="192.0.2.9"),
            (200, "crs:log"),
        )


class VirtualPatchingIsDown(Rig):
    vpatch = "down"
    unanswered = "waf-engine/virtual-patching"

    def test_a_request_the_rule_set_judges_is_still_served_and_refused_by_it(self) -> None:
        """B628: the one that answers goes on alone, whatever the object says of a silent engine."""

        self.assertEqual(self.verdict("/?q=hello", "both"), (200, f"{self.unanswered}:log"))
        self.assertEqual(self.verdict(behaviour.SQLI, "both"), (403, "crs:deny"))

    def test_alone_or_beside_a_rule_set_that_only_logs_the_object_s_choice_decides(self) -> None:
        self.assertEqual(self.verdict("/", "alone"), (503, f"{self.unanswered}:deny"))
        self.assertEqual(self.verdict("/", "crslogs"), (503, f"{self.unanswered}:deny"))
        self.assertEqual(self.verdict("/", "open"), (200, f"{self.unanswered}:log"))

    def test_one_that_only_logs_refuses_nothing(self) -> None:
        self.assertEqual(self.verdict("/", "looks"), (200, f"{self.unanswered}:log"))
        self.assertEqual(self.verdict("/", "vplogs"), (200, f"{self.unanswered}:log"))

    def test_an_object_without_it_does_not_notice(self) -> None:
        self.assertEqual(self.verdict("/", "crsonly"), (200, ""))

    def test_the_record_says_why(self) -> None:
        _status, entry = self.ask("/why", "both")
        self.assertGreater(int(str(entry["vpatch_error"])), 0)
        self.assertEqual(entry["waf_error"], "")


class VirtualPatchingIsSilent(VirtualPatchingIsDown):
    """The process takes the request and says nothing: HAProxy's timeout, not a refused connection."""

    vpatch = "silent"

    def test_a_client_that_half_closes_does_not_get_past_it(self) -> None:
        #
        # HAProxy does not always see the client go before its own timeout, so
        # they keep leaving until two were seen to (as in the rule set's test).
        #
        seen = attempt = 0
        while seen < 2 and attempt < 80:
            path = f"/half-{attempt}"
            attempt += 1
            with socket.create_connection(("127.0.0.1", self.port), timeout=5) as client:
                client.sendall(f"GET {path} HTTP/1.1\r\nHost: open.example.com\r\n\r\n".encode())
                client.shutdown(socket.SHUT_WR)
                client.recv(4096)
            entry = self.record(path, "open")
            left = entry["vpatch_error"] == SPOE_INTERRUPT
            seen += left
            self.assertEqual(
                entry["rule"],
                "waf-engine/interrupted:deny" if left else f"{self.unanswered}:log",
                entry,
            )
            if left:
                self.assertNotIn(path, self.servers[0].seen)  # type: ignore[attr-defined]
        self.assertEqual(seen, 2, "no client was seen leaving")


class TheRuleSetIsDown(Rig):
    crs = "down"

    def test_the_object_s_choice_decides_as_before(self) -> None:
        self.assertEqual(self.verdict("/", "both"), (503, "waf-engine:deny"))
        self.assertEqual(self.verdict("/", "crslogs"), (200, "waf-engine:log"))
        self.assertEqual(self.verdict("/", "alone"), (200, ""))

    def test_virtual_patching_goes_on_refusing(self) -> None:
        for name in ("both", "crslogs", "alone"):
            with self.subTest(name):
                self.assertEqual(self.verdict(EXPLOIT, name), (403, "vpatch:deny"))


class BothEnginesAreDown(Rig):
    crs = "down"
    vpatch = "down"

    def test_nothing_judged_the_request(self) -> None:
        self.assertEqual(self.verdict("/", "both"), (503, "waf-engine:deny"))
        self.assertEqual(self.verdict("/", "vplogs"), (503, "waf-engine:deny"))
        self.assertEqual(self.verdict("/", "looks"), (200, "waf-engine/virtual-patching:log"))

    def test_whoever_is_spared_is_served_all_the_same(self) -> None:
        for name in ("spares", "sparescrs", "sparesvp"):
            with self.subTest(name):
                self.assertEqual(self.verdict("/", name)[0], 503)
                status, rule = self.verdict("/", name, source=SPARED)
                self.assertEqual(status, 200)
                self.assertRegex(str(rule), r"^waf-engine(/virtual-patching)?:log$")


class WhatAnObjectMaySay(unittest.TestCase):
    def waf(self, text: str) -> Proxy:
        return waf_object("shop", text)

    def test_it_is_off_unless_chosen_and_apart_from_the_rule_set(self) -> None:
        plain = self.waf("  mode: block")
        self.assertIsNone(plain.patched)
        self.assertIsNotNone(plain.inspected)
        alone = self.waf("  mode: off\n  virtual_patching: off")
        self.assertIsNone(alone.patched)
        alone = self.waf("  mode: off\n  virtual_patching: log")
        self.assertIsNotNone(alone.patched)
        self.assertIsNone(alone.inspected)

    def test_an_exception_is_a_patch_s_name_and_paths(self) -> None:
        proxy = self.waf(
            "  virtual_patching: block\n  patch_exceptions:\n"
            "    - patch: vpatch-CVE-2000-0001\n      paths: [/b, /a]\n      by: admin\n"
            "      at: 2026-12-22T09:00:00Z\n      reason: An example\n"
        )
        assert proxy.waf is not None
        self.assertEqual(
            proxy.waf.patch_exceptions,
            (
                PatchException(
                    patch="vpatch-CVE-2000-0001",
                    paths=("/a", "/b"),
                    by="admin",
                    at="2026-12-22T09:00:00Z",
                    reason="An example",
                ),
            ),
        )

    def test_what_is_refused(self) -> None:
        for text, said in (
            ("  virtual_patching: on", "waf.virtual_patching must be one of"),
            ("  log_only_from: 192.0.2.7", "waf.log_only_from must list"),
            ("  log_only_from: [0.0.0.0/0]", "may not spare an entire address family"),
            ("  log_only_from: [office, office]", "same group or range twice"),
            ("  patch_exceptions: [{patch: 942100}]", "must be a virtual patch's name"),
            ("  patch_exceptions: [{patch: 'vpatch-a,deny'}]", "must be a virtual patch's name"),
            ("  patch_exceptions: [{patch: crowdsecurity/vpatch-a}]", "must be a virtual patch's"),
            ("  patch_exceptions: [{patch: vpatch-a, field: 'ARGS:q'}]", "field"),
            ("  patch_exceptions: [{patch: vpatch-a, paths: ['/a b']}]", "must be a request path"),
            ("  patch_exceptions: [{patch: vpatch-a}, {patch: vpatch-a}]", "same scope twice"),
        ):
            with self.subTest(text), self.assertRaisesRegex(ModelError, said):
                self.waf(text)

    def test_a_rule_may_not_take_its_name_on_the_record(self) -> None:
        text = behaviour.WAF_OBJECT.format(name="shop", waf="  mode: off", web=8080)
        text += "deny_rules:\n  - name: vpatch\n    mode: log\n    paths: [/x]\n"
        with self.assertRaises(ModelError):
            load_proxy("shop", text.encode())


class WhatIsWritten(unittest.TestCase):
    def layer(self, waf: str) -> GeneratedLayer:
        return generate(
            [waf_object("shop", waf)],
            vips={"main": Vip(name="main", address="192.0.2.20")},
            default_vip="main",
        )

    def test_the_engines_are_given_the_visitor_behind_a_trusted_proxy(self) -> None:
        """Every finding is counted by the address the engine was given (`src-ip`)."""

        for trusted, source in (((), "src"), (("192.0.2.7/32",), "var(txn.visitor)")):
            layer = generate(
                [waf_object("shop", "  mode: block\n  virtual_patching: block")],
                vips={"main": Vip(name="main", address="192.0.2.20")},
                default_vip="main",
                trusted_proxies=trusted,
            )
            for name in ("spoe.conf", "vpatch-spoe.conf"):
                with self.subTest(trusted=trusted, name=name):
                    self.assertIn(f" src-ip={source} src-port=", layer.waf_files[name])

    def test_each_engine_s_files_only_where_it_is_used(self) -> None:
        for waf, files, backends in (
            ("  mode: block", ["coraza.yaml", "spoe.conf"], ["mgd-waf-engine"]),
            (
                "  mode: off\n  virtual_patching: log",
                ["vpatch-spoe.conf", "vpatch.yaml"],
                ["mgd-vpatch-engine"],
            ),
            ("  mode: off", [], []),
        ):
            with self.subTest(waf):
                layer = self.layer(waf)
                self.assertEqual(sorted(layer.waf_files), files)
                text = "\n".join(layer.configuration.values())
                found = [
                    line.split()[1]
                    for line in text.splitlines()
                    if line.startswith("backend ") and line.endswith("-engine")
                ]
                self.assertEqual(found, backends)
                self.assertEqual(text.count("filter spoe engine"), len(backends))

    def test_the_mark_on_a_cut_body_never_reaches_the_server(self) -> None:
        """Set before the engines are asked, taken away after the last of them."""

        for modes in (("block", "off"), ("off", "block"), ("block", "block")):
            with self.subTest(modes):
                text = self.layer(
                    "  mode: {}\n  virtual_patching: {}\n  large_bodies: [/upload]".format(*modes)
                ).configuration["1000-frontends.cfg"]
                marked = text.index("http-request set-header x-haprion-body-cut 1")
                self.assertLess(marked, text.index("send-spoe-group"))
                self.assertLess(
                    text.rindex("send-spoe-group"),
                    text.rindex("http-request del-header x-haprion-body-cut"),
                )

    def test_nobody_is_spared_where_nothing_is_refused(self) -> None:
        """Then the list changes no line, so turning it on is a change only where it does something."""

        for modes in (("log", "log"), ("off", "log"), ("log", "off"), ("off", "off")):
            with self.subTest(modes):
                plain = "  mode: '{}'\n  virtual_patching: '{}'".format(*modes)
                spared = self.layer(f"{plain}\n  log_only_from: [192.0.2.7]")
                self.assertEqual(spared, self.layer(plain))

    def test_the_engines_are_asked_once_and_told_nothing_of_who_is_spared(self) -> None:
        plain = "  mode: block\n  virtual_patching: block"
        spared = self.layer(f"{plain}\n  log_only_from: [192.0.2.7]")
        self.assertEqual(spared.waf_files, self.layer(plain).waf_files)
        text = spared.configuration["1000-frontends.cfg"]
        self.assertIn("    acl mgd-shop-waf-log-only src 192.0.2.7/32\n", text)
        self.assertEqual(text.count("send-spoe-group"), 2)

    def test_the_rules_come_after_the_exceptions(self) -> None:
        text = self.layer(
            "  mode: off\n  virtual_patching: block\n  patch_exceptions:\n    - patch: vpatch-a"
        ).waf_files["vpatch.yaml"]
        exception = text.index('ctl:ruleRemoveByTag=crowdsec-crowdsecurity/vpatch-a"')
        self.assertLess(exception, text.index("Include /etc/haproxy/vpatch/*.conf"))


if __name__ == "__main__":
    unittest.main()
