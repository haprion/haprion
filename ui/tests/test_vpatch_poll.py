"""The poller's `vpatch_state` reading: the virtual patches as the manager has them (B628)."""

from __future__ import annotations

import json
import subprocess
import unittest
from collections.abc import Mapping
from contextlib import nullcontext
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest import mock

from haprion_ui import poller
from tests.test_poller import document

TAKEN = datetime(2026, 12, 22, 6, 0, 2, tzinfo=UTC)
CVES: dict[str, Any] = {
    "source": "cves",
    "url": "https://cdn-hub.crowdsec.net/crowdsecurity/master/",
    "every_hours": 8,
    "attempted_at": "2026-12-22T14:00:02Z",
    "fetched_at": "2026-12-22T06:00:02Z",
    "failed_at": "2026-12-22T14:00:02Z",
    "failure": "source",
    "error": "the source answered 503",
    "held": {"at": "2026-12-22T10:00:02Z", "version": "17.9", "patches": 1},
    "version": "17.8",
    "taken_at": "2026-12-22T06:00:02Z",
    "patches": 3,
    "alone": 2,
}
WORDPRESS: dict[str, Any] = {
    **CVES,
    "source": "wordpress",
    "url": "https://hub.example.com/",
    "every_hours": 12,
    "failed_at": None,
    "failure": "",
    "error": "",
    "held": None,
    "patches": 1,
    "alone": 0,
}
STATE: dict[str, Any] = {
    "enabled": True,
    **{key: value for key, value in CVES.items() if key not in ("source", "url", "alone")},
    "patches": 1,
    "rules": 2,
    "sources": [CVES, WORDPRESS],
    "unmerged": {"at": "2026-12-22T14:00:02Z", "error": "duplicated rule id 7"},
    "listed": [
        {
            "name": "vpatch-CVE-2026-0001",
            "label": "Shop - RCE",
            "description": "Detects one thing",
            "cves": ["CVE-2026-0001"],
            "changed_at": "2026-12-22T06:00:02Z",
        }
    ],
}


class Pool:
    def connection(self) -> Any:
        return nullcontext(mock.Mock())


class ThePollerReading(unittest.TestCase):
    def poll(self, result: Any, *, known: Any = None) -> tuple[mock.Mock, dict[str, Any]]:
        """One manager pass; what was written, and what each reading was asked with."""

        asked: dict[str, Any] = {}

        def run(cluster: str | None, request_id: str, reads: Mapping[str, Any]) -> Any:
            asked.update(reads)
            answers = {}
            for name in reads:
                body = result if name == "vpatch_state" else None
                answers[name] = {
                    "exit_code": 0 if body is not None else 74,
                    "envelope": None
                    if body is None
                    else document(name, result=body, cluster=None, request_id=request_id),
                    "stderr": "",
                }
            outer = document(
                "readings", result={"reads": answers}, cluster=None, request_id=request_id
            )
            return subprocess.CompletedProcess([], 0, json.dumps(outer), "")

        with (
            self.assertLogs("haprion_ui.poller", "WARNING"),
            mock.patch("haprion_ui.db.record_manager_certificates"),
            mock.patch("haprion_ui.db.path_list_names", return_value=[]),
            mock.patch("haprion_ui.db.vpatch_state", return_value=known),
            mock.patch("haprion_ui.db.record_vpatch") as recorded,
        ):
            poller.poll_manager(Pool(), run, blocklists=True)
        return recorded, asked

    def test_the_state_and_the_patches_are_written(self) -> None:
        recorded, asked = self.poll(STATE)

        self.assertEqual(asked["vpatch_state"], {})
        _, state, rules = recorded.call_args.args
        self.assertEqual((state.enabled, state.version, state.patches), (True, "17.8", 1))
        self.assertEqual((state.taken_at, state.error), (TAKEN, "duplicated rule id 7"))
        self.assertEqual(state.failed_at, datetime(2026, 12, 22, 14, 0, 2, tzinfo=UTC))
        first, second = state.sources
        self.assertEqual((first.source, first.every_hours, first.alone), ("cves", 8, 2))
        self.assertEqual((first.failure, first.error), ("source", "the source answered 503"))
        self.assertEqual((first.held_version, first.held_patches), ("17.9", 1))
        self.assertEqual(first.held_at, datetime(2026, 12, 22, 10, 0, 2, tzinfo=UTC))
        self.assertEqual((second.source, second.url), ("wordpress", "https://hub.example.com/"))
        self.assertEqual((second.failed_at, second.held_at, second.held_patches), (None, None, 0))
        self.assertEqual([(rule.name, rule.cves, rule.changed_at) for rule in rules],
                         [("vpatch-CVE-2026-0001", ["CVE-2026-0001"], TAKEN)])  # fmt: skip

    def test_patches_it_has_are_not_asked_for_again(self) -> None:
        recorded, asked = self.poll(
            {**STATE, "unmerged": None, "listed": None}, known=SimpleNamespace(taken_at=TAKEN)
        )

        self.assertEqual(asked["vpatch_state"], {"known_taken_at": "2026-12-22T06:00:02+00:00"})
        _, state, rules = recorded.call_args.args
        self.assertIsNone(rules)
        self.assertEqual((state.failed_at, state.error), (None, ""))

    def test_a_reading_that_did_not_answer_writes_nothing(self) -> None:
        recorded, _ = self.poll(None)

        recorded.assert_not_called()


if __name__ == "__main__":
    unittest.main()
