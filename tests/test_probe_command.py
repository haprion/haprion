"""The probe command and its privileged half, at the boundary between them.

The helper is where a request from a web form stops being text somebody typed,
so the cases here are mostly refusals: what it will not send to a node, and what
it does when the nodes cannot answer. The node validates the same fields again,
and that is not redundant - this check protects a node from this manager, and
the node's protects it from whoever holds the key.

The last class is a different question: not what the helper decides, but whether
the interface can reach it at all. That is the half that was written on an
assumption once and found to be impossible on the machine, so it is proved here
over a real socket rather than reasoned about.
"""

from __future__ import annotations

import io
import json
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

import yaml

from haprion import dnsdist_config
from haprion.certificates import DELIMITER
from haprion.cli import probe, probe_helper
from haprion.config import DeployIdentity, Node
from haprion.probe_socket import ask, build_request
from tests.contract_schema import assert_contract

BASE = Path(__file__).resolve().parents[1]


def answer(
    results: list[dict[str, object]], *, source_held: bool | None = None
) -> subprocess.CompletedProcess[str]:
    payload: dict[str, object] = {
        "schema_version": 1,
        "ok": True,
        "node": "node",
        "source": "",
        "error": None,
        "results": results,
    }
    if source_held is not None:
        payload["source_held"] = source_held
    return subprocess.CompletedProcess(
        args=["ssh"], returncode=0, stdout=json.dumps(payload), stderr=""
    )


class HelperFixture(unittest.TestCase):
    """A real policy and a real cluster file, built from the shipped example.

    Rewriting the cluster file here by hand would be a second description of a
    cluster to keep in step with the first, and the fields this helper does not
    read are exactly the ones that would be forgotten.
    """

    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        config_root = self.root / "config"
        publish_root = self.root / "published"
        cert_root = self.root / "certs"
        for directory in (config_root, publish_root, cert_root):
            directory.mkdir(parents=True, exist_ok=True)
        (cert_root / "validation.pem").write_text("dummy PEM\n", encoding="utf-8")
        (config_root / "alpha").mkdir(exist_ok=True)

        clusters = yaml.safe_load((BASE / "examples/clusters.yaml").read_text())
        entry = clusters["clusters"]["alpha"]
        entry["config_path"] = str(config_root / "alpha")
        entry["publish_path"] = str(publish_root / "alpha")
        entry["validation_certs"] = str(cert_root)
        self.clusters = self.root / "clusters.yaml"
        self.clusters.write_text(yaml.safe_dump(clusters), encoding="utf-8")
        self.nodes = [node["name"] for node in entry["nodes"]]

        self.policy = self.root / "runtime-policy.yaml"
        self.write_policy(identity=True)

    def write_policy(self, *, identity: bool) -> None:
        document: dict[str, object] = {
            "schema_version": 1,
            "cluster_file": str(self.clusters),
            "config_root": str(self.root / "config"),
            "publish_root": str(self.root / "published"),
            "validation_certs_root": str(self.root / "certs"),
        }
        if identity:
            document["probe_identity"] = {
                "key": str(self.root / "probe.key"),
            }
        self.policy.write_text(yaml.safe_dump(document), encoding="utf-8")

    def run_helper(
        self, parameters: dict[str, object], *, ask: object = None
    ) -> tuple[int, str, str]:
        request = {
            "schema_version": 1,
            "operation": "probe",
            "cluster": "alpha",
            "request_id": "3f1c2b64-6f3f-4f3a-9c6e-1d2b3c4d5e6f",
            "parameters": parameters,
        }
        out, err = io.StringIO(), io.StringIO()
        code = probe_helper.main(
            [],
            policy_path=self.policy,
            input_stream=io.BytesIO(json.dumps(request).encode()),
            output_stream=out,
            error_stream=err,
            require_secure=False,
            require_root=False,
            ask=ask or (lambda node, identity, body: answer([])),
        )
        #
        # Whatever the helper printed is held to its schema: warnings as bare
        # strings and refusals with nothing on stdout both passed every test
        # that read the fields it needed (review 2026-10-22, 4-3).
        #
        if out.getvalue():
            assert_contract("haprion-probe", out.getvalue())
        return code, out.getvalue(), err.getvalue()

    def target(self, **fields: object) -> dict[str, object]:
        entry: dict[str, object] = {"host": "198.51.100.10", "port": 8080, "type": "tcp"}
        entry.update(fields)
        return entry


class WhatTheHelperRefusesToSend(HelperFixture):
    def refusal(self, parameters: dict[str, object]) -> str:
        """One failure envelope once the request is read (B32; review 2026-10-22, 4-3)."""

        code, out, err = self.run_helper(parameters)
        self.assertEqual(code, 65)
        document = json.loads(out)
        self.assertEqual((document["outcome"], document["error"]["code"]), ("failed", "bad_input"))
        self.assertEqual(document["request_id"], "3f1c2b64-6f3f-4f3a-9c6e-1d2b3c4d5e6f")
        self.assertIn(document["error"]["message"], err)
        return err

    def test_a_probe_with_no_targets(self) -> None:
        self.assertIn("targets", self.refusal({"targets": []}))

    def test_a_host_that_is_not_a_name_or_an_address(self) -> None:
        self.assertIn("host", self.refusal({"targets": [self.target(host="198.51.100.10:8080")]}))

    def test_a_port_that_is_not_a_port(self) -> None:
        self.assertIn("port", self.refusal({"targets": [self.target(port=0)]}))

    def test_a_type_nobody_asked_for(self) -> None:
        self.assertIn(
            "tcp, http, dns, udp, ldap, smtp",
            self.refusal({"targets": [self.target(type="imap")]}),
        )

    def test_a_field_the_check_has_no_use_for(self) -> None:
        for fields, said in (
            ({"type": "tcp", "send": "PING"}, "send needs expect"),
            ({"type": "http", "expect": "PONG"}, "a target's expect"),
            ({"type": "ldap", "helo": "lb.example.com"}, "a target's helo"),
            ({"type": "smtp", "helo": "two words"}, "a target's helo"),
            ({"type": "tcp", "expect": 5}, "a target's expect"),
        ):
            with self.subTest(fields):
                self.assertIn(said, self.refusal({"targets": [self.target(**fields)]}))

    def test_a_path_that_is_not_a_path(self) -> None:
        self.assertIn(
            "path",
            self.refusal({"targets": [self.target(type="http", path="healthz")]}),
        )

    def test_a_ca_that_names_no_certificate(self) -> None:
        self.assertIn(
            "ca does not name a certificate",
            self.refusal({"targets": [self.target(tls=True, verify=True, ca="../x")]}),
        )

    def test_more_targets_than_a_pool_has(self) -> None:
        many = [self.target(port=port) for port in range(1, 25)]
        self.assertIn("at most", self.refusal({"targets": many}))


class TheCertificateGoesOn(HelperFixture):
    def test_the_nodes_reading_reaches_the_web_in_the_contract(self) -> None:
        """B496 nr 9; `run_helper` holds the document to the schema."""

        read = {
            "subject": "app.example.com",
            "names": ["app.example.com"],
            "issuer": "Example Internal CA",
            "not_after": "2027-02-01T12:00:00Z",
            "version": "TLSv1.3",
        }
        rows = [
            {"host": "198.51.100.10", "port": 8443, "ok": True, "status": None, "error": None,
             "ms": 4, "certificate": read},
            {"host": "198.51.100.11", "port": 8443, "ok": False, "status": None,
             "error": "TLS failed: certificate has expired", "ms": 3},
        ]  # fmt: skip
        code, out, _err = self.run_helper(
            {
                "targets": [
                    self.target(port=8443, tls=True),
                    self.target(host="198.51.100.11", port=8443, tls=True),
                ]
            },
            ask=lambda node, identity, body: answer(rows),
        )
        self.assertEqual(code, 0, out)
        results = json.loads(out)["result"]["nodes"][0]["results"]
        self.assertEqual(results[0]["certificate"], read)
        self.assertIsNone(results[1]["certificate"])


class APoolsOwnCa(HelperFixture):
    """The CA a pool is verified against travels with the request (B276, 26-10-12).

    Read from the manager's distribution root, where the nodes fetch it from:
    the node's probe runs unprivileged and cannot read the node's own copy.
    """

    PEM = f"{DELIMITER}BEGIN CERTIFICATE{DELIMITER}\nMIIB\n{DELIMITER}END CERTIFICATE{DELIMITER}\n"

    def setUp(self) -> None:
        super().setUp()
        self.distribution = self.root / "distribution"
        (self.distribution / "ca").mkdir(parents=True)
        (self.distribution / "ca" / "example-ca.pem").write_text(self.PEM, encoding="ascii")
        document = yaml.safe_load(self.policy.read_text())
        document["certificate_root"] = str(self.distribution)
        self.policy.write_text(yaml.safe_dump(document), encoding="utf-8")

    def sent(self, *targets: dict[str, object]) -> tuple[int, str, dict[str, Any]]:
        bodies: list[dict[str, Any]] = []

        def ask(node: str, identity: object, body: object) -> subprocess.CompletedProcess[str]:
            assert isinstance(body, (str, bytes))
            bodies.append(json.loads(body))
            return answer([])

        code, _out, err = self.run_helper({"targets": list(targets)}, ask=ask)
        return code, err, bodies[0] if bodies else {}

    def test_the_ca_goes_once_with_the_request_and_only_when_named(self) -> None:
        own = self.target(tls=True, verify=True, ca="example-ca")
        code, err, body = self.sent(own, dict(own), self.target())

        self.assertEqual(code, 0, err)
        self.assertEqual(body["authorities"], {"example-ca": self.PEM})
        self.assertEqual(body["targets"][0]["ca"], "example-ca")
        self.assertNotIn("ca", body["targets"][2])

    def test_without_a_named_ca_nothing_extra_is_sent(self) -> None:
        code, err, body = self.sent(self.target())

        self.assertEqual(code, 0, err)
        self.assertNotIn("authorities", body)

    def test_a_ca_not_published_here_is_refused(self) -> None:
        code, err, _body = self.sent(self.target(tls=True, verify=True, ca="other-ca"))

        self.assertEqual(code, 65)
        self.assertIn("the CA other-ca is not published on this manager", err)

    def test_a_file_holding_a_key_is_never_sent(self) -> None:
        (self.distribution / "ca" / "example-ca.pem").write_text(
            self.PEM + f"{DELIMITER}BEGIN PRIVATE KEY{DELIMITER}\nx\n", encoding="ascii"
        )
        code, err, _body = self.sent(self.target(tls=True, verify=True, ca="example-ca"))

        self.assertEqual(code, 65)
        self.assertIn("not a certificate bundle", err)


class AUdpTarget(HelperFixture):
    """Fas 19b B5: keepalived's check on a syslog pool, whose receivers are addresses."""

    def sent(self, **fields: object) -> dict[str, object]:
        asked: list[dict[str, object]] = []

        def ask(
            node: Node, identity: DeployIdentity, body: bytes
        ) -> subprocess.CompletedProcess[str]:
            asked.append(json.loads(body))
            return answer([])

        code, _out, err = self.run_helper(
            {"targets": [self.target(type="udp", port=514, **fields)], "timeout_ms": 5000},
            ask=ask,
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(asked[0]["timeout_ms"], 5000)
        sent: dict[str, object] = asked[0]["targets"][0]  # type: ignore[index]
        return sent

    def test_an_address_is_asked_as_written(self) -> None:
        for host in ("198.51.100.10", "2001:db8::71"):
            with self.subTest(host=host):
                sent = self.sent(host=host)
                self.assertEqual((sent["host"], sent["type"]), (host, "udp"))

    def test_a_tcp_check_may_name_an_ipv6_receiver(self) -> None:
        """Review 26-10-08 F5."""

        code, _out, err = self.run_helper(
            {"targets": [self.target(type="tcp", port=601, host="2001:db8::71")]}
        )
        self.assertEqual(code, 0, err)

    def test_a_name_or_a_bracketed_address_is_refused(self) -> None:
        for host in ("logs.example.com", "[2001:db8::71]"):
            with self.subTest(host=host):
                code, _out, err = self.run_helper(
                    {"targets": [self.target(type="udp", port=514, host=host)]}
                )
                self.assertEqual(code, 65)
                self.assertIn("udp target's host must be an IP address", err)


class ThePersonsUdpCheck(unittest.TestCase):
    """`haprion-probe --udp`, the command's half of the form's button (Fas 19b B5)."""

    def sent(self, argv: list[str]) -> tuple[list[dict[str, object]], int]:
        with mock.patch.object(probe, "run_probe_helper") as run:
            run.return_value = subprocess.CompletedProcess([], 0, stdout="", stderr="")
            with mock.patch.object(sys, "stderr", io.StringIO()):
                probe.main(argv, writer=io.StringIO())
        targets: list[dict[str, object]] = run.call_args.args[2]
        return targets, run.call_args.kwargs["timeout_ms"]

    def test_receivers_are_asked_as_udp_with_keepalived_s_wait(self) -> None:
        targets, timeout = self.sent(
            ["-c", "alpha", "-t", "198.51.100.10:514,[2001:db8::71]:514", "--udp"]
        )

        self.assertEqual(
            [(t["host"], t["port"], t["type"]) for t in targets],
            [("198.51.100.10", 514, "udp"), ("2001:db8::71", 514, "udp")],
        )
        self.assertEqual(timeout, 5000)

    def test_http_or_tls_beside_it_is_a_usage_error(self) -> None:
        for extra in (["--http", "/"], ["--tls"], ["--host", "logs.example.com"]):
            with (
                self.subTest(extra=extra),
                self.assertRaises(SystemExit),
                mock.patch.object(sys, "stdout", io.StringIO()),
            ):
                probe._parse(["-c", "alpha", "-t", "198.51.100.10:514", "--udp", *extra])

    def test_verify_and_min_version_are_each_read_once(self) -> None:
        """`--verify` never moved on, and the command never returned (found 26-10-08)."""

        parsed: list[dict[str, object]] = []
        argv = [
            "-c",
            "alpha",
            "-t",
            "198.51.100.10:8443",
            "--tls",
            "--verify",
            "--min-version",
            "TLSv1.3",
            "--json",
        ]
        #
        # In a thread, so a parser that loops again fails this test instead of
        # holding the whole run.
        #
        reader = threading.Thread(target=lambda: parsed.append(probe._parse(argv)), daemon=True)
        reader.start()
        reader.join(5)
        self.assertFalse(reader.is_alive(), "the parser did not return")
        options = parsed[0]

        self.assertEqual(
            (options["verify"], options["min_version"], options["json"]), (True, "TLSv1.3", True)
        )


class TheServersOwnChecks(unittest.TestCase):
    """`--ldap`, `--smtp` and `--expect`: the command asks what an object's check asks."""

    def sent(self, *extra: str) -> dict[str, object]:
        with mock.patch.object(probe, "run_probe_helper") as run:
            run.return_value = subprocess.CompletedProcess([], 0, stdout="", stderr="")
            with mock.patch.object(sys, "stderr", io.StringIO()):
                probe.main(["-c", "alpha", "-t", "198.51.100.10:25", *extra], writer=io.StringIO())
        (target,) = run.call_args.args[2]
        return dict(target)

    def test_each_is_sent_as_the_check_it_is(self) -> None:
        for extra, expected in (
            (["--ldap", "--tls"], {"type": "ldap", "tls": True}),
            (["--smtp", "--helo", "lb.example.com"], {"type": "smtp", "helo": "lb.example.com"}),
            (["--expect", "SSH-2.0"], {"type": "tcp", "expect": "SSH-2.0"}),
            (
                ["--send", "PING\\r\\n", "--expect", "PONG", "--proxy-protocol"],
                {"type": "tcp", "send": "PING\\r\\n", "expect": "PONG", "proxy_protocol": True},
            ),
        ):
            with self.subTest(extra):
                target = self.sent(*extra)
                self.assertEqual({key: target.get(key) for key in expected}, expected)

    def test_two_questions_at_once_are_a_usage_error(self) -> None:
        for extra in (
            ["--ldap", "--smtp"],
            ["--ldap", "--http", "/"],
            ["--ldap", "--helo", "lb.example.com"],
            ["--smtp", "--expect", "220"],
            ["--http", "/", "--expect", "ok"],
            ["--send", "PING"],
            ["--udp", "--proxy-protocol"],
        ):
            with (
                self.subTest(extra),
                self.assertRaises(SystemExit),
                mock.patch.object(sys, "stdout", io.StringIO()),
            ):
                probe._parse(["-c", "alpha", "-t", "198.51.100.10:25", *extra])


class TheCheckSMethod(unittest.TestCase):
    """`haprion-probe --method`: the command sends what the form's test sends (B517 p. 3)."""

    def sent(self, argv: list[str]) -> list[dict[str, object]]:
        with mock.patch.object(probe, "run_probe_helper") as run:
            run.return_value = subprocess.CompletedProcess([], 0, stdout="", stderr="")
            with mock.patch.object(sys, "stderr", io.StringIO()):
                probe.main(argv, writer=io.StringIO())
        targets: list[dict[str, object]] = run.call_args.args[2]
        return targets

    def test_the_method_goes_with_every_target(self) -> None:
        targets = self.sent(
            ["-c", "alpha", "-t", "192.0.2.1:80,192.0.2.2:80", "--http", "/", "--method", "HEAD"]
        )
        self.assertEqual([t["method"] for t in targets], ["HEAD", "HEAD"])

    def test_without_it_the_check_is_a_get(self) -> None:
        self.assertEqual(self.sent(["-c", "alpha", "-t", "192.0.2.1:80"])[0]["method"], "GET")

    def test_http2_goes_with_every_target(self) -> None:
        """B517 p. 14: the nodes ask over HTTP/2, as the form's test does for such a pool."""

        targets = self.sent(["-c", "alpha", "-t", "192.0.2.1:50051", "--http", "/", "--http2"])
        self.assertEqual([t["http2"] for t in targets], [True])
        self.assertEqual(self.sent(["-c", "alpha", "-t", "192.0.2.1:80"])[0]["http2"], False)
        with self.assertRaises(SystemExit), mock.patch.object(sys, "stdout", io.StringIO()):
            probe._parse(["-c", "alpha", "-t", "192.0.2.1:80", "--http2"])

    def test_another_method_or_one_without_a_path_is_a_usage_error(self) -> None:
        for extra in (["--http", "/", "--method", "POST"], ["--method", "HEAD"]):
            with (
                self.subTest(extra=extra),
                self.assertRaises(SystemExit),
                mock.patch.object(sys, "stdout", io.StringIO()),
            ):
                probe._parse(["-c", "alpha", "-t", "192.0.2.1:80", *extra])


class ThePersonsPoolCa(unittest.TestCase):
    """`haprion-probe --ca`: the command trusts a pool's own CA as the form does (B276)."""

    def sent(self, argv: list[str]) -> list[dict[str, object]]:
        with mock.patch.object(probe, "run_probe_helper") as run:
            run.return_value = subprocess.CompletedProcess([], 0, stdout="", stderr="")
            with mock.patch.object(sys, "stderr", io.StringIO()):
                probe.main(argv, writer=io.StringIO())
        targets: list[dict[str, object]] = run.call_args.args[2]
        return targets

    def test_the_named_ca_goes_with_every_target(self) -> None:
        targets = self.sent(
            [
                "-c",
                "alpha",
                "-t",
                "app1.example.com:443,app2.example.com:443",
                "--tls",
                "--verify",
                "--ca",
                "example-ca",
            ]
        )

        self.assertEqual([t["ca"] for t in targets], ["example-ca", "example-ca"])

    def test_without_it_no_ca_is_named(self) -> None:
        targets = self.sent(["-c", "alpha", "-t", "app.example.com:443", "--tls", "--verify"])

        self.assertNotIn("ca", targets[0])

    def test_a_ca_without_verification_is_a_usage_error(self) -> None:
        for extra in (["--tls"], ["--verify"], []):
            with (
                self.subTest(extra=extra),
                self.assertRaises(SystemExit),
                mock.patch.object(sys, "stdout", io.StringIO()),
            ):
                probe._parse(["-c", "alpha", "-t", "app.example.com:443", *extra, "--ca", "x"])


class ADnsTarget(HelperFixture):
    """B253: a dns check's question is held to the model, and a name is looked up here."""

    def sent(self, **fields: object) -> dict[str, object]:
        asked: list[dict[str, object]] = []

        def ask(
            node: Node, identity: DeployIdentity, body: bytes
        ) -> subprocess.CompletedProcess[str]:
            asked.append(json.loads(body))
            return answer([])

        with mock.patch.object(
            dnsdist_config,
            "lookup",
            side_effect=lambda host: {"ns1.example.com": "192.0.2.53"}[host],
        ):
            code, _out, err = self.run_helper(
                {"targets": [self.target(type="dns", port=53, **fields)]}, ask=ask
            )
        self.assertEqual(code, 0, err)
        sent: dict[str, object] = asked[0]["targets"][0]  # type: ignore[index]
        return sent

    def test_a_named_server_is_asked_at_the_address_the_manager_gives_it(self) -> None:
        sent = self.sent(host="ns1.example.com", query_name="example.com", query_type="SOA")
        self.assertEqual(
            (sent["host"], sent["address"], sent["query_name"], sent["query_type"]),
            ("ns1.example.com", "192.0.2.53", "example.com.", "SOA"),
        )

    def test_dnsdist_s_question_when_none_is_written(self) -> None:
        sent = self.sent()
        self.assertEqual(
            (sent["address"], sent["query_name"], sent["query_type"]),
            ("198.51.100.10", "a.root-servers.net.", "A"),
        )

    def test_a_question_the_model_would_refuse_is_refused(self) -> None:
        refused: tuple[tuple[dict[str, object], str], ...] = (
            ({"query_name": 'x"y'}, "query_name"),
            ({"query_type": "ANY"}, "query_type"),
            ({"must_resolve": "yes"}, "must_resolve"),
            ({"over_tcp": "yes"}, "over_tcp"),
        )
        for fields, said in refused:
            with self.subTest(fields=fields):
                code, out, err = self.run_helper({"targets": [self.target(type="dns", **fields)]})
                self.assertEqual(code, 65)
                self.assertEqual(json.loads(out)["error"]["code"], "bad_input")
                self.assertIn(said, err)

    def test_nxdomain_and_refused_fail_where_the_object_says_so(self) -> None:
        """B635: judged here from the node's code, so an older node package is too."""

        def judged(rcode: int, ok: bool, **fields: object) -> tuple[bool, object]:
            entry = {"host": "198.51.100.10", "port": 53, "ok": ok, "status": rcode}
            asked: list[dict[str, object]] = []

            def ask(
                node: Node, identity: DeployIdentity, body: bytes
            ) -> subprocess.CompletedProcess[str]:
                asked.append(json.loads(body)["targets"][0])
                return answer([entry])

            code, out, err = self.run_helper(
                {"targets": [self.target(type="dns", port=53, **fields)]}, ask=ask
            )
            self.assertEqual(code, 0, err)
            self.assertNotIn("must_resolve", asked[0])
            result = json.loads(out)["result"]["nodes"][0]["results"][0]
            return result["ok"], result["error"]

        for rcode, name in ((3, "NXDOMAIN"), (5, "REFUSED")):
            with self.subTest(name):
                self.assertEqual(judged(rcode, True), (True, None))
                self.assertEqual(judged(rcode, True, must_resolve=False), (True, None))
                self.assertEqual(
                    judged(rcode, True, must_resolve=True), (False, f"answered {name}")
                )
        self.assertEqual(judged(0, True, must_resolve=True), (True, None))
        self.assertFalse(judged(2, False, must_resolve=True)[0])

    def test_the_answer_over_tcp_comes_beside_and_is_held_to_the_same_rule(self) -> None:
        """26-12-25: only a node that was asked says anything of TCP."""

        asked: list[dict[str, object]] = []

        def run(**fields: object) -> dict[str, object]:
            tcp = {"ok": True, "status": 3, "error": None}
            entry = {"host": "198.51.100.10", "port": 53, "ok": True, "status": 0, "tcp": tcp}

            def ask(
                node: Node, identity: DeployIdentity, body: bytes
            ) -> subprocess.CompletedProcess[str]:
                asked.append(json.loads(body)["targets"][0])
                return answer([entry])

            code, out, err = self.run_helper(
                {"targets": [self.target(type="dns", port=53, over_tcp=True, **fields)]}, ask=ask
            )
            self.assertEqual(code, 0, err)
            found: dict[str, object] = json.loads(out)["result"]["nodes"][0]["results"][0]
            return found

        self.assertEqual(run()["tcp"], {"ok": True, "status": 3, "error": None})
        self.assertIs(asked[0]["over_tcp"], True)
        strict = run(must_resolve=True)
        self.assertEqual(strict["tcp"], {"ok": False, "status": 3, "error": "answered NXDOMAIN"})
        self.assertIs(strict["ok"], True)

    def test_one_server_asked_twice_is_judged_by_each_question(self) -> None:
        targets = [
            self.target(type="dns", port=53, query_name=name, must_resolve=strict)
            for name, strict in (("a.example.com", False), ("b.example.com", True))
        ]
        entry = {"host": "198.51.100.10", "port": 53, "ok": True, "status": 3}
        code, out, err = self.run_helper(
            {"targets": targets}, ask=lambda node, identity, body: answer([entry, entry])
        )
        self.assertEqual(code, 0, err)
        results = json.loads(out)["result"]["nodes"][0]["results"]
        self.assertEqual([row["ok"] for row in results], [True, False])

    def test_a_name_that_does_not_resolve_says_so(self) -> None:
        with mock.patch.object(
            dnsdist_config,
            "lookup",
            side_effect=dnsdist_config.Unresolved("gone.example.com has no address on the manager"),
        ):
            code, out, err = self.run_helper(
                {"targets": [self.target(type="dns", host="gone.example.com")]}
            )
        self.assertEqual(code, 65)
        self.assertIn("gone.example.com has no address", err)
        #
        # An envelope, so the form says the sentence rather than "nothing at all".
        #
        refusal = json.loads(out)["error"]
        self.assertEqual(refusal["code"], "dns_unresolved")
        self.assertEqual(refusal["message"], "gone.example.com has no address on the manager")


class WhatTheHelperAnswers(HelperFixture):
    def test_every_node_is_asked_and_the_answers_are_carried(self) -> None:
        asked = []

        def ask(
            node: Node, identity: DeployIdentity, body: bytes
        ) -> subprocess.CompletedProcess[str]:
            asked.append((node.name, json.loads(body)))
            return answer(
                [
                    {
                        "host": "198.51.100.10",
                        "port": 8080,
                        "ok": True,
                        "status": None,
                        "error": None,
                        "ms": 2,
                    }
                ]
            )

        code, out, _ = self.run_helper(
            {"targets": [self.target()], "source": "192.0.2.25"}, ask=ask
        )
        self.assertEqual(code, 0)
        envelope = json.loads(out)
        self.assertEqual(envelope["outcome"], "done")
        self.assertEqual([name for name, _ in asked], self.nodes)
        self.assertEqual(asked[0][1]["source"], "192.0.2.25")
        self.assertEqual(len(envelope["result"]["nodes"]), 2)
        self.assertTrue(envelope["result"]["nodes"][0]["results"][0]["ok"])

    def test_a_server_that_is_down_is_a_finding_and_not_a_failed_command(self) -> None:
        """A red job every time somebody checks a broken pool teaches nothing."""

        def ask(
            node: Node, identity: DeployIdentity, body: bytes
        ) -> subprocess.CompletedProcess[str]:
            return answer(
                [
                    {
                        "host": "198.51.100.10",
                        "port": 8080,
                        "ok": False,
                        "status": 503,
                        "error": "answered 503",
                        "ms": 4,
                    }
                ]
            )

        code, out, _ = self.run_helper({"targets": [self.target()]}, ask=ask)
        self.assertEqual(code, 0)
        envelope = json.loads(out)
        self.assertEqual(envelope["outcome"], "done")
        self.assertFalse(envelope["result"]["nodes"][0]["results"][0]["ok"])

    def test_a_node_that_refuses_is_a_warning_the_contract_can_read(self) -> None:
        """Review 2026-10-22, 4-3: warnings were bare strings, against common.schema.json."""

        def ask(
            node: Node, identity: DeployIdentity, body: bytes
        ) -> subprocess.CompletedProcess[str]:
            payload = {"schema_version": 1, "ok": False, "error": "target refused", "results": []}
            return subprocess.CompletedProcess(
                args=["ssh"], returncode=0, stdout=json.dumps(payload), stderr=""
            )

        code, out, _ = self.run_helper({"targets": [self.target()]}, ask=ask)
        envelope = json.loads(out)
        self.assertTrue(envelope["warnings"])
        for warning in envelope["warnings"]:
            self.assertEqual(warning["code"], "probe_node_error")
            self.assertIn(warning["node"], self.nodes)
            self.assertIn("target refused", warning["message"])
        self.assertEqual(code, 0 if envelope["outcome"] == "done" else 68)

    def test_no_node_answering_is_a_failure_of_the_command(self) -> None:
        def ask(
            node: Node, identity: DeployIdentity, body: bytes
        ) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(args=["ssh"], returncode=255, stdout="", stderr="")

        code, out, _ = self.run_helper({"targets": [self.target()]}, ask=ask)
        self.assertEqual(code, 68)
        envelope = json.loads(out)
        self.assertEqual(envelope["outcome"], "failed")
        self.assertEqual(envelope["error"]["code"], "probe_unavailable")

    def test_an_installation_without_an_identity_says_what_is_missing(self) -> None:
        """Named, never guessed: a wrong guess reaches a node as somebody else."""

        self.write_policy(identity=False)
        request = {
            "schema_version": 1,
            "operation": "probe",
            "cluster": "alpha",
            "request_id": "3f1c2b64-6f3f-4f3a-9c6e-1d2b3c4d5e6f",
            "parameters": {"targets": [self.target()]},
        }
        out, err = io.StringIO(), io.StringIO()
        code = probe_helper.main(
            [],
            policy_path=self.policy,
            input_stream=io.BytesIO(json.dumps(request).encode()),
            output_stream=out,
            error_stream=err,
            require_secure=False,
            require_root=False,
        )
        self.assertEqual(code, 78)
        self.assertIn("probe_identity", err.getvalue())
        self.assertEqual(json.loads(out.getvalue())["error"]["code"], "probe_unavailable")


class WhatTheHelperWillNotBeCalledAs(HelperFixture):
    def test_it_refuses_command_line_arguments(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        code = probe_helper.main(
            ["-c", "alpha"],
            policy_path=self.policy,
            input_stream=io.BytesIO(b"{}"),
            output_stream=out,
            error_stream=err,
            require_secure=False,
            require_root=False,
        )
        self.assertNotEqual(code, 0)
        self.assertEqual(out.getvalue(), "")


class ThePersonsWayIn(unittest.TestCase):
    def test_sudo_may_ask_for_the_password(self) -> None:
        """A person has a `%sudo` rule and a terminal, not a NOPASSWD line (B71).

        `sudo -n` refused everybody without a cached sudo, while the
        installation guide said the command goes through the person's own rule.
        """

        with mock.patch.object(subprocess, "run") as run:
            probe.run_probe_helper("alpha", "request", [])
        argv = run.call_args.args[0]
        self.assertEqual(argv, [probe.SUDO, "--", probe.HELPER])
        self.assertNotIn("-n", argv)


if __name__ == "__main__":
    unittest.main()


class HowTheInterfaceReachesIt(HelperFixture):
    """The helper behind a socket, asked by the client the interface uses.

    The web service cannot sudo - its unit forbids gaining privilege at all -
    so the request travels to the privilege instead. Both halves of that are
    exercised here: the client half-closes its write side, and the helper reads
    stdin to end of file and answers on the same connection. Each looked right
    on its own before; what had never been run was the pair.
    """

    def serve_one(self, path: str) -> threading.Thread:
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(path)
        listener.listen(1)
        self.addCleanup(listener.close)

        def answer_one() -> None:
            connection, _ = listener.accept()
            with connection, connection.makefile("rb") as reader:
                writer = io.StringIO()
                probe_helper.main(
                    [],
                    policy_path=self.policy,
                    input_stream=reader,
                    output_stream=writer,
                    error_stream=io.StringIO(),
                    require_secure=False,
                    require_root=False,
                    ask=lambda node, identity, body: answer(
                        [
                            {
                                "host": "198.51.100.10",
                                "port": 8080,
                                "ok": True,
                                "status": None,
                                "error": None,
                                "ms": 3,
                            }
                        ]
                    ),
                )
                connection.sendall(writer.getvalue().encode())

        thread = threading.Thread(target=answer_one, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        return thread

    def test_a_request_written_to_the_socket_comes_back_as_an_envelope(self) -> None:
        path = str(self.root / "probe.sock")
        self.serve_one(path)

        envelope = json.loads(
            ask(
                build_request(
                    "alpha",
                    "3f1c2b64-6f3f-4f3a-9c6e-1d2b3c4d5e6f",
                    [{"host": "198.51.100.10", "port": 8080, "type": "tcp"}],
                    source="192.0.2.25",
                ),
                path=path,
                timeout=10,
            )
        )

        self.assertTrue(envelope["ok"])
        self.assertEqual(envelope["operation"], "probe")
        self.assertEqual(envelope["cluster"], "alpha")
        self.assertEqual(envelope["result"]["source"], "192.0.2.25")
        self.assertEqual(len(envelope["result"]["nodes"]), len(self.nodes))


class WhichNodeCouldAnswerAtAll(HelperFixture):
    """A source address lives on one node, so only that node is asked to bind it.

    The other one would bind it anyway - `ip_nonlocal_bind` allows that - and
    fail the route lookup, producing a red row about a pool that is perfectly
    healthy. The node says it does not hold the address instead, and that has to
    travel all the way out rather than being flattened into a failure here.
    """

    def test_a_node_without_the_address_is_carried_through_as_such(self) -> None:
        held = iter([False, True])

        def ask(
            node: Node, identity: DeployIdentity, body: bytes
        ) -> subprocess.CompletedProcess[str]:
            return answer(
                [
                    {
                        "host": "198.51.100.10",
                        "port": 8080,
                        "ok": True,
                        "status": None,
                        "error": None,
                        "ms": 2,
                    }
                ]
                if (this := next(held))
                else [],
                source_held=this,
            )

        code, out, _ = self.run_helper(
            {"targets": [self.target()], "source": "192.0.2.25"}, ask=ask
        )
        envelope = json.loads(out)

        self.assertEqual(code, 0)
        self.assertTrue(envelope["ok"])
        self.assertEqual(envelope["outcome"], "done")
        self.assertEqual(
            [node["source_held"] for node in envelope["result"]["nodes"]], [False, True]
        )

    def test_an_address_no_node_carries_is_a_probe_that_did_not_run(self) -> None:
        """Nothing was tried anywhere, which is not the same as a pool that failed."""

        code, out, _ = self.run_helper(
            {"targets": [self.target()], "source": "192.0.2.25"},
            ask=lambda node, identity, body: answer([], source_held=False),
        )
        envelope = json.loads(out)

        self.assertEqual(code, 68)
        self.assertFalse(envelope["ok"])
        self.assertEqual(envelope["error"]["code"], "probe_unavailable")
        self.assertIn("192.0.2.25", envelope["error"]["message"])

    def test_a_node_whose_script_predates_the_field_is_still_asked(self) -> None:
        """`null` is a node that said nothing, never a node that said no."""

        code, out, _ = self.run_helper(
            {"targets": [self.target()], "source": "192.0.2.25"},
            ask=lambda node, identity, body: answer(
                [
                    {
                        "host": "198.51.100.10",
                        "port": 8080,
                        "ok": True,
                        "status": None,
                        "error": None,
                        "ms": 2,
                    }
                ]
            ),
        )
        envelope = json.loads(out)

        self.assertTrue(envelope["ok"])
        self.assertEqual(
            [node["source_held"] for node in envelope["result"]["nodes"]], [None, None]
        )


class WhatTheCommandPrints(unittest.TestCase):
    """The human output, where a node with nothing to say once said nothing.

    A bare node name with no rows under it reads as a node that answered about
    an empty pool. It has to say which of the two it is - the same distinction
    the interface makes, because the command line is the authoritative path and
    the two must not describe one probe differently.
    """

    def envelope(self, nodes: list[dict[str, object]], source: str = "192.0.2.25") -> str:
        written = io.StringIO()
        probe._render({"cluster": "alpha", "result": {"source": source, "nodes": nodes}}, written)
        return written.getvalue()

    def test_a_node_that_does_not_hold_the_address_says_so(self) -> None:
        printed = self.envelope(
            [
                {
                    "node": "node-a",
                    "reachable": True,
                    "error": None,
                    "source_held": False,
                    "results": [],
                },
            ]
        )
        self.assertIn("NOT HERE", printed)
        self.assertIn("192.0.2.25", printed)

    def test_a_node_that_probed_lists_what_it_found(self) -> None:
        printed = self.envelope(
            [
                {
                    "node": "node-a",
                    "reachable": True,
                    "error": None,
                    "source_held": True,
                    "results": [
                        {
                            "host": "198.51.100.10",
                            "port": 8080,
                            "ok": True,
                            "status": 200,
                            "error": None,
                            "ms": 2,
                        }
                    ],
                },
            ]
        )
        self.assertIn("OK", printed)
        self.assertNotIn("NOT HERE", printed)

    def test_a_node_that_said_nothing_about_the_field_is_not_labelled(self) -> None:
        printed = self.envelope(
            [{"node": "node-a", "reachable": True, "error": None, "results": []}]
        )
        self.assertNotIn("NOT HERE", printed)
