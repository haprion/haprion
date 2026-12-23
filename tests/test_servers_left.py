"""What a pool has left once servers are taken out is one rule, for the page and the terminal (B635, 29)."""

from __future__ import annotations

import io
import json
import subprocess
import unittest
from typing import Any
from unittest import mock

from haprion import exit_codes
from haprion.cli import server_state as command
from haprion.cluster_status import node_statuses
from haprion.proxy_model import load_proxy
from haprion.server_state import resolve
from haprion.servers_left import read_nodes, sentences

SHOP = """schema: 1
name: shop
hostnames: [shop.example.com]
listen: {protocol: http}
routes:
  - {path: /, backend: web}
  - {path: /api, backend: api}
backends:
  web:
    balance: roundrobin
    servers:
      - {host: 192.0.2.10, port: 8080}
      - {host: 192.0.2.11, port: 8080}
      - {host: 192.0.2.12, port: 8080}
  api:
    balance: roundrobin
    servers:
      - {host: 192.0.2.20, port: 9000}
      - {host: 192.0.2.21, port: 9000, backup: true}
"""
BOTH = ["192.0.2.10:8080", "192.0.2.11:8080"]
COMMIT = "a" * 40


def node(
    name: str, web: str = "UP UP UP", api: str = "UP UP", *, owner: bool = True, ok: bool = True
) -> dict[str, Any]:
    """A node by its servers' words: UP, DOWN, NOCHECK, DRAIN, MAINT, or ? for one not reported."""

    servers = []
    for pool, words in (("web", web), ("api", api)):
        for index, word in enumerate(words.split(), start=1):
            if word == "?":
                continue
            held = {"DRAIN": "drain", "MAINT": "maint"}.get(word)
            servers.append(
                {
                    "backend": pool,
                    "server": f"s{index}",
                    "status": "no check" if word == "NOCHECK" else word,
                    "admin": held or "ready",
                }
            )
    return {
        "name": name,
        "status_ok": ok,
        "status": {"servers": servers, "vip": {"owner": owner}} if ok else None,
    }


class WhatIsLeft(unittest.TestCase):
    def left(
        self,
        *nodes: dict[str, Any],
        taken: list[str] | None = None,
        current: bool = True,
        sourced: bool = False,
        document: str = SHOP,
    ) -> list[str]:
        proxy = load_proxy("shop", document.encode())
        read = read_nodes(node_statuses({"nodes": list(nodes)}), current=current, sourced=sourced)
        return list(sentences(proxy, read, resolve(proxy, taken or BOTH)))

    def test_a_pool_that_keeps_a_healthy_server_on_every_node_is_no_news(self) -> None:
        self.assertEqual(self.left(node("node-a"), node("node-b")), [])

    def test_the_last_healthy_one_on_both_nodes(self) -> None:
        self.assertEqual(
            self.left(node("node-a", "UP UP DOWN"), node("node-b", "UP UP DRAIN")),
            ["No healthy server is left in web on node-a and node-b."],
        )

    def test_the_nodes_are_judged_apart(self) -> None:
        self.assertEqual(
            self.left(node("node-a"), node("node-b", "UP UP DOWN"), node("node-c", "UP UP MAINT")),
            ["No healthy server is left in web on node-b and node-c."],
        )

    def test_a_backup_is_not_an_ordinary_server(self) -> None:
        self.assertEqual(
            self.left(node("node-a"), node("node-b", api="UP DOWN"), taken=["192.0.2.20:9000"]),
            ["Only the backup is left in api on node-a. No healthy server is left on node-b."],
        )

    def test_two_backups_are_said_as_two(self) -> None:
        document = SHOP + "      - {host: 192.0.2.22, port: 9000, backup: true}\n"
        self.assertEqual(
            self.left(node("node-a", api="UP UP UP"), taken=["192.0.2.20:9000"], document=document),
            ["Only backups are left in api on node-a."],
        )

    def test_each_pool_has_its_own_line(self) -> None:
        self.assertEqual(
            self.left(node("node-a", "UP UP DOWN"), taken=[*BOTH, "192.0.2.20:9000"]),
            [
                "Only the backup is left in api on node-a.",
                "No healthy server is left in web on node-a.",
            ],
        )

    def test_a_server_without_a_check_takes_traffic(self) -> None:
        self.assertEqual(self.left(node("node-a", "NOCHECK NOCHECK NOCHECK")), [])

    def test_what_a_node_did_not_say_is_not_healthy(self) -> None:
        silent = node("node-b", ok=False)
        self.assertEqual(
            self.left(node("node-a"), silent), ["What is left in web is not known on node-b."]
        )
        self.assertEqual(
            self.left(silent, node("node-a", "UP UP DOWN")),
            ["No healthy server is left in web on node-a. Not known on node-b."],
        )
        self.assertEqual(
            self.left(node("node-a", "UP UP ?")), ["What is left in web is not known on node-a."]
        )

    def test_nodes_on_another_version_say_nothing_of_this_one(self) -> None:
        self.assertEqual(
            self.left(node("node-a"), node("node-b"), current=False),
            ["What is left in web is not known on node-a and node-b."],
        )

    def test_a_node_that_cannot_be_judged_is_not_known_with_every_server_named_either(self) -> None:
        every = [*BOTH, "192.0.2.12:8080"]
        self.assertEqual(
            self.left(node("node-a"), node("node-b", ok=False), taken=every),
            ["No healthy server is left in web on node-a. Not known on node-b."],
        )
        self.assertEqual(
            self.left(node("node-a"), taken=every, current=False),
            ["What is left in web is not known on node-a."],
        )

    def test_no_reading_at_all_is_not_a_healthy_pool(self) -> None:
        self.assertEqual(self.left(), ["What is left in web is not known."])

    def test_the_standby_of_a_sourced_object_is_no_news_by_itself(self) -> None:
        aside = node("node-b", "DOWN DOWN DOWN", owner=False)
        self.assertEqual(self.left(node("node-a"), aside, sourced=True), [])
        self.assertEqual(
            self.left(node("node-a", "UP UP DOWN"), aside, sourced=True),
            ["No healthy server is left in web on node-a. Not known on node-b."],
        )
        self.assertEqual(
            self.left(aside, sourced=True), ["What is left in web is not known on node-b."]
        )

    def test_servers_that_are_out_already_are_not_taken_twice(self) -> None:
        """Ticked to be put back: nothing goes out, so there is nothing to say."""

        out = node("node-a", "DRAIN MAINT DOWN")
        self.assertEqual(self.left(out), [])
        self.assertEqual(
            self.left(out, node("node-b", "UP DRAIN DOWN")),
            ["No healthy server is left in web on node-a and node-b."],
        )


class TheCheckAtTheTerminal(unittest.TestCase):
    def run_check(
        self,
        *nodes: dict[str, Any],
        argv: list[str] | None = None,
        state: str = "current",
        target: str = COMMIT,
        objects: Any = None,
        status: Any = None,
    ) -> tuple[int, str, str]:
        listed = {
            "result": {
                "commit": COMMIT,
                "objects": [{"name": "shop", "document": SHOP, "source": None}],
            }
        }
        reading = {
            "result": {
                "nodes": list(nodes),
                "summary": {"target": {"version": 4, "hash": target}},
                "objects": {"shop": {"state": state}},
            }
        }

        def answer(document: Any) -> Any:
            code = 0 if document.get("result") else 69
            return lambda *_a: subprocess.CompletedProcess([], code, json.dumps(document), "")

        out, errors = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(command, "run_objects_helper", answer(objects or listed)),
            mock.patch.object(command, "run_status_helper", answer(status or reading)),
            mock.patch.object(command, "run_helper", side_effect=AssertionError("nothing is set")),
            mock.patch("sys.stderr", errors),
        ):
            code = command.main(
                ["-c", "alpha", "-o", "shop", *(argv or ["drain", *BOTH, "--check"])], writer=out
            )
        return code, out.getvalue(), errors.getvalue()

    def test_it_says_what_is_left_and_sets_nothing(self) -> None:
        code, said, _ = self.run_check(node("node-a", "UP UP DOWN"), node("node-b"))
        self.assertEqual(code, 0)
        self.assertIn("State:   drain, not set\n", said)
        self.assertIn("\nNo healthy server is left in web on node-a.\n", said)

    def test_nothing_lost_is_said_too(self) -> None:
        code, said, _ = self.run_check(node("node-a"))
        self.assertEqual(code, 0)
        self.assertIn("No pool is left without a healthy server by this.", said)

    def test_another_version_on_the_nodes_or_published_is_not_judged(self) -> None:
        for changed in ({"state": "changed"}, {"state": "unknown"}, {"target": "b" * 40}):
            with self.subTest(changed):
                _, said, _ = self.run_check(node("node-a"), **changed)  # type: ignore[arg-type]
                self.assertIn("The nodes do not run this version of the object", said)
                self.assertIn("What is left in web is not known on node-a.", said)

    def test_what_cannot_be_read_is_an_error_and_not_a_healthy_pool(self) -> None:
        refused: Any = {"result": None, "error": {"code": "x", "message": "no node answered"}}
        readings: tuple[dict[str, Any], ...] = ({"objects": refused}, {"status": refused})
        for reading in readings:
            with self.subTest(reading):
                code, said, errors = self.run_check(node("node-a"), **reading)
                self.assertEqual((code, said), (69, ""))
                self.assertIn("ERROR: no node answered", errors)

    def test_a_server_or_an_object_that_is_not_there(self) -> None:
        code, _, errors = self.run_check(argv=["drain", "192.0.2.99:1", "--check"])
        self.assertEqual(code, exit_codes.REFUSED)
        self.assertIn("has no server 192.0.2.99:1", errors)
        code, _, errors = self.run_check(objects={"result": {"commit": COMMIT, "objects": []}})
        self.assertEqual(code, exit_codes.REFUSED)
        self.assertIn("there is no object shop", errors)

    def test_only_a_drain_or_a_maintenance_is_checked(self) -> None:
        for argv in (["ready", *BOTH, "--check"], ["drain", *BOTH, "--check", "--json"]):
            with (
                self.subTest(argv),
                mock.patch("sys.stdout", io.StringIO()),
                self.assertRaises(SystemExit),
            ):
                self.run_check(argv=argv)


if __name__ == "__main__":
    unittest.main()
