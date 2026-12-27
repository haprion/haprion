"""A page reads each cached reading once, and no more of it than it draws.

The readings are the large rows: every object's document, every node's status.
Counted here rather than timed, so a loaded machine proves the same thing.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any
from unittest import mock

from haprion_ui import demo
from haprion_ui.db import StatusAccess
from tests.test_cluster_traffic import ReadingACluster
from tests.test_login import configuration

CLUSTER = demo.CLUSTERS[0]


class HowManyTimesAPageReads(ReadingACluster):
    def setUp(self) -> None:
        super().setUp()
        self.read: Counter[tuple[str, str | None]] = Counter()

        def rows(name: str, made: Any) -> Any:
            def answer(_connection: Any, cluster: str | None = None, **_k: Any) -> list[Any]:
                self.read[name, cluster] += 1
                return [row for row in made() if cluster is None or row.cluster == cluster]

            return answer

        for name, answer in (
            ("cluster_statuses", rows("status", demo.status_rows)),
            ("cluster_objects", rows("objects", demo.object_rows)),
            ("read_draft", lambda *_a, **_k: None),
            (
                "status_access",
                lambda *_a: [StatusAccess("192.0.2.0/24", "admin", datetime.now(UTC))],
            ),
        ):
            patch = mock.patch(f"haprion_ui.db.{name}", side_effect=answer)
            patch.start()
            self.addCleanup(patch.stop)

    def opened(self, path: str) -> str:
        client = self.client(replace(configuration(), clusters=demo.CLUSTERS))
        self.sign_in(client)
        self.read.clear()
        answer = client.get(path, headers={"X-Forwarded-For": "192.0.2.10"})
        self.assertEqual(answer.status_code, 200)
        return str(answer.text)

    def test_needs_attention_judges_the_waf_and_the_lamps_by_one_reading(self) -> None:
        self.opened("/status/attention.json")
        self.assertEqual(self.read, {("status", None): 1, ("objects", None): 1})

    def test_a_proxy_s_page_reads_the_objects_once(self) -> None:
        self.opened(f"/proxies/{CLUSTER}/public-web")
        self.assertEqual(self.read["objects", None], 1)

    def test_one_cluster_s_metrics_read_its_own_rows_only(self) -> None:
        text = self.opened(f"/clusters/{CLUSTER}/metrics")
        # The status says which servers are still down, for the marks.
        self.assertEqual(self.read, {("objects", CLUSTER): 1, ("status", CLUSTER): 1})
        # Every cluster is still offered.
        for cluster in demo.CLUSTERS:
            self.assertIn(f'href="/clusters/{cluster}/metrics', text)

    def test_every_cluster_s_metrics_read_all_rows_at_once(self) -> None:
        self.opened("/metrics")
        self.assertEqual(self.read, {("objects", None): 1, ("status", None): 1})
