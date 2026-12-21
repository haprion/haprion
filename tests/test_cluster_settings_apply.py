"""``haprion-cluster-settings apply`` (Fas 23): *Logs & metrics* from a file.

Compared field by field with the helper's reading, so the same file publishes
nothing; a difference is one version against the head read, carrying the
canonical document.
"""

from __future__ import annotations

import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

from haprion.cli import cluster_settings
from tests.contract_schema import assert_contract

HEAD = "a" * 40
STORED = {
    "log_targets": [
        {"name": "loki", "address": "192.0.2.41", "port": 514, "disk_mib": 1024, "tls": False}
    ],
    "not_logged_from": [],
    "metrics": {"port": 8405, "sources": ["198.51.100.0/24"]},
    "peers": None,
    "tls_profiles": [],
}
SAME = """log_targets:
  loki: {address: 192.0.2.41, port: 514, disk_mib: 1024, tls: false}
metrics: {port: 8405, sources: [198.51.100.0/24]}
"""


class TheSettingsFromAFile(unittest.TestCase):
    def run_apply(self, text: str, *extra: str) -> tuple[int, str, list[dict[str, Any]]]:
        published: list[dict[str, Any]] = []

        def read(cluster: str, request_id: str) -> subprocess.CompletedProcess[str]:
            answer = {
                "schema_version": 1,
                "ok": True,
                "outcome": "done",
                "operation": "cluster_settings",
                "cluster": cluster,
                "request_id": request_id,
                "result": {"cluster": cluster, "head": HEAD, "stored": True, **STORED},
                "warnings": [],
                "error": None,
            }
            return subprocess.CompletedProcess([], 0, json.dumps(answer), "")

        def publish(request: str) -> subprocess.CompletedProcess[str]:
            sent = json.loads(request)
            published.append(sent)
            answer = {
                "schema_version": 1,
                "ok": True,
                "outcome": "done",
                "operation": "changes_publish",
                "cluster": sent["cluster"],
                "request_id": sent["request_id"],
                "result": {"changed": True, "version": 8, "hash": "b" * 40},
                "warnings": [],
                "error": None,
            }
            return subprocess.CompletedProcess([], 0, json.dumps(answer), "")

        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "settings.yaml"
            path.write_text(text)
            out = io.StringIO()
            code = cluster_settings.main(
                ["apply", "-c", "alpha", str(path), *extra],
                stream_out=out,
                stream_err=io.StringIO(),
                run_helper=read,
                run_publish=publish,
            )
        return code, out.getvalue(), published

    def test_what_is_stored_publishes_nothing(self) -> None:
        code, out, published = self.run_apply(SAME, "--json")

        self.assertEqual((code, published), (0, []))
        self.assertFalse(
            assert_contract("haprion-cluster-settings-apply", out)["result"]["changed"]
        )

    def test_a_difference_is_one_version_against_the_head_read(self) -> None:
        code, out, published = self.run_apply(SAME.replace("8405", "8406"), "--json")

        self.assertEqual(code, 0)
        (sent,) = published
        self.assertEqual(sent["parameters"]["expected_head"], HEAD)
        self.assertIn("port: 8406", sent["parameters"]["settings"])
        answer = assert_contract("haprion-cluster-settings-apply", out)
        self.assertTrue(answer["result"]["deployment_required"])

    def test_the_challenge_address_is_a_field_of_its_own(self) -> None:
        wanted = SAME + "acme_challenge: {address: 192.0.2.5, port: 80}\n"
        code, _, published = self.run_apply(wanted, "--json")

        self.assertEqual(code, 0)
        (sent,) = published
        self.assertIn(
            "acme_challenge:\n  address: 192.0.2.5\n  port: 80\n", sent["parameters"]["settings"]
        )
        STORED["acme_challenge"] = {"address": "192.0.2.5", "port": 80}
        try:
            self.assertEqual(self.run_apply(wanted, "--json")[2], [])
            self.assertEqual(len(self.run_apply(SAME, "--json")[2]), 1)
        finally:
            del STORED["acme_challenge"]

    def test_a_tls_profile_is_sent_and_one_that_is_stored_is_not_sent_again(self) -> None:
        """B579: the cluster's TLS profiles are part of the file `apply` compares."""

        wanted = SAME + (
            "tls_profiles:\n  tls13-chacha:\n    versions: tls13\n"
            "    tls13_suites: [TLS_CHACHA20_POLY1305_SHA256]\n"
        )
        code, _, published = self.run_apply(wanted, "--json")

        self.assertEqual(code, 0)
        (sent,) = published
        self.assertIn("tls_profiles:\n  tls13-chacha:\n", sent["parameters"]["settings"])
        STORED["tls_profiles"] = [
            {
                "name": "tls13-chacha",
                "description": "",
                "versions": "tls13",
                "tls13_suites": ["TLS_CHACHA20_POLY1305_SHA256"],
                "tls12_ciphers": [],
                "curves": None,
            }
        ]
        try:
            self.assertEqual(self.run_apply(wanted, "--json")[2], [])
            self.assertEqual(len(self.run_apply(SAME, "--json")[2]), 1)
        finally:
            STORED["tls_profiles"] = []

    def test_check_asks_the_publish_to_write_nothing(self) -> None:
        code, out, published = self.run_apply(SAME.replace("8405", "8406"), "--check")

        self.assertEqual(code, 0)
        (asked,) = published
        self.assertTrue(asked["parameters"]["check"])
        self.assertIn("Would change", out)
        self.assertNotIn("Published version", out)

    def test_a_wrong_file_is_named_before_anything_is_asked(self) -> None:
        code, out, published = self.run_apply("metrics: {port: x}\n", "--json")

        self.assertEqual((code, published), (65, []))
        answer = assert_contract("haprion-cluster-settings-apply", out)
        self.assertEqual(answer["error"]["code"], "settings_invalid")
        self.assertIsNone(answer["cluster"], "no cluster has been looked up yet (W10)")
        # The operator's file is named once; where the document is stored is not its name.
        message = answer["error"]["message"]
        self.assertEqual(message.count("settings.yaml"), 1, message)
        self.assertNotIn("managed/cluster.yaml", message)


class TheSettingsAsText(unittest.TestCase):
    """What `haprion-cluster-settings -c <cluster>` prints (review 2026-10-24)."""

    def render(self, result: dict[str, Any]) -> str:
        out = io.StringIO()
        cluster_settings._render(result, "alpha", out)
        return out.getvalue()

    def test_metrics_are_said_to_be_on_each_nodes_own_address(self) -> None:
        shown = self.render({"metrics": {"port": 8405, "sources": ["192.0.2.0/24"]}})
        self.assertIn("on port 8405, on each node's own address, for 192.0.2.0/24", shown)
        self.assertNotIn("every address", shown)

    def test_the_challenge_address_is_shown(self) -> None:
        self.assertIn("HTTP-01 CHALLENGE\n-----------------\nnot sent anywhere\n", self.render({}))
        self.assertIn(
            "to the manager at [2001:db8::5]:8080",
            self.render({"acme_challenge": {"address": "2001:db8::5", "port": 8080}}),
        )

    def test_shared_counters_are_shown(self) -> None:
        self.assertIn("SHARED COUNTERS\n---------------\noff\n", self.render({}))
        self.assertIn("on port 10000, between the nodes", self.render({"peers": {"port": 10000}}))
