"""`GET /clusters/{cluster}/connection-errors`: the connections that failed before a request (B570)."""

from __future__ import annotations

import tempfile
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest import mock

from haprion_ui.config import TrafficLogs
from haprion_ui.traffic_logs import FailedConnection, Reading
from tests.test_api import ApiTestCase
from tests.test_api_traffic import NODE, SERVED
from tests.test_login import configuration

SEEN = datetime(2026, 12, 10, 11, 59, 30, tzinfo=UTC)
STORED = datetime(2026, 12, 10, 12, 0, 45, tzinfo=UTC)


def failed(**changes: Any) -> FailedConnection:
    values: dict[str, Any] = {
        "cluster": "alpha",
        "node": "node-a",
        "at": SEEN,
        "client": "192.0.2.5",
        "client_port": 50000,
        "frontend": "mgd-main-https",
        "address": "198.51.100.1",
        "port": 443,
        "name": "shop.example.com",
        "error": "SSL handshake failure",
        "error_code": 34,
        "tls_error": "error:0A0000C1:SSL routines::no shared cipher",
        "handshake_time": 3,
        "status": 0,
        "termination": "CR",
        "offered_versions": "8a8a03040303",
        "offered_ciphers": "NULL-SHA256,AES128-SHA",
        "inserted_at": STORED,
    }
    values.update(changes)
    values.setdefault("event", bytes([values["client_port"] % 256]) * 32)
    return FailedConnection(**values)


EXPECTED_ROW = {
    "time": "2026-12-10T11:59:30+00:00",
    "inserted_at": "2026-12-10T12:00:45+00:00",
    "node": "node-a",
    "client": "192.0.2.5",
    "client_port": 50000,
    "frontend": "mgd-main-https",
    "vip": "main",
    "address": "198.51.100.1",
    "port": 443,
    "name": "shop.example.com",
    "error": "SSL handshake failure",
    "error_code": 34,
    "tls_error": "error:0A0000C1:SSL routines::no shared cipher",
    "status": 0,
    "happened": "SSL handshake failure · no shared cipher",
    "handshake_time": 3,
    "termination": "CR",
    # The GREASE value a browser offers first (8a8a) is no version.
    "offered_versions": ["TLS 1.3", "TLS 1.2"],
    "offered_ciphers": ["NULL-SHA256", "AES128-SHA"],
}


class TheConnectionErrorRoute(ApiTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.read = mock.Mock(
            return_value=Reading((), (NODE,), 0, False, errors=(failed(),), dropped=12)
        )
        for patch in (
            mock.patch("haprion_ui.db.cluster_objects", side_effect=lambda _c, **_kw: [SERVED]),
            mock.patch("haprion_ui.traffic_logs.read_connection_errors", self.read),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def get(self, query: str = "", cluster: str = "alpha", **token: Any) -> Any:
        config = replace(
            configuration(),
            clusters=("alpha", "beta"),
            traffic_logs=TrafficLogs(
                enabled=True, directory=Path(self.directory.name), max_lines=500
            ),
        )
        secret = self.issue(**token)
        return self.client(config).get(
            f"/api/v1/clusters/{cluster}/connection-errors{query}",
            headers={"Authorization": f"Bearer {secret}"},
        )

    def test_the_rows_in_the_envelope(self) -> None:
        response = self.get()
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual((body["operation"], body["cluster"]), ("connection_error_list", "alpha"))
        result = body["result"]
        self.assertEqual(result["errors"], [EXPECTED_ROW])
        self.assertEqual(
            {name: result[name] for name in ("enabled", "truncated", "next", "limit", "dropped")},
            {"enabled": True, "truncated": False, "next": None, "limit": 100, "dropped": 12},
        )
        asked = self.read.call_args
        self.assertEqual(
            {name: asked.kwargs[name] for name in ("limit", "cluster", "substring", "before")},
            {"limit": 101, "cluster": "alpha", "substring": "", "before": None},
        )

    def test_a_request_haproxy_could_not_read_says_its_status(self) -> None:
        self.read.return_value = Reading(
            (),
            (NODE,),
            0,
            False,
            errors=(failed(error="Success", error_code=0, tls_error="", status=431, name="",
                           offered_versions="", offered_ciphers=""),),
        )  # fmt: skip
        row = self.get().json()["result"]["errors"][0]
        self.assertEqual(
            (row["happened"], row["offered_versions"], row["offered_ciphers"]),
            ("431 Request Header Fields Too Large", [], []),
        )

    def test_a_cut_list_gives_the_place_the_next_page_begins_and_takes_it_back(self) -> None:
        rows = tuple(
            failed(client_port=port, at=SEEN.replace(second=port % 60)) for port in (3, 2, 1)
        )
        self.read.return_value = Reading((), (NODE,), 0, False, errors=rows)
        first = self.get("?limit=2").json()["result"]
        self.assertTrue(first["truncated"])
        self.assertIsNotNone(first["next"])
        self.get(f"?limit=2&before={first['next']}")
        placed = self.read.call_args.kwargs["before"]
        self.assertEqual(placed, (rows[1].at, "node-a", rows[1].event))
        self.assertEqual(self.read.call_args.kwargs["from_at"].isoformat(), first["from"])

    def test_what_the_log_did_not_give_is_refused(self) -> None:
        for query, word in (
            ("?before=not-a-place", "before"),
            ("?from=2026-12-10T12:00:00Z&to=2026-12-10T11:00:00Z", "from"),
            ("?q=(a", ""),
        ):
            with self.subTest(query=query):
                if not word:
                    self.read.return_value = Reading((), (), 0, False, "Unbalanced parenthesis.")
                response = self.get(query)
                self.assertEqual(response.status_code, 400, response.text)
                self.assertEqual(response.json()["error"]["code"], "bad_input")

    def test_a_cluster_outside_the_token_is_not_there(self) -> None:
        response = self.get(cluster="beta", clusters=("alpha",))
        self.assertEqual(response.status_code, 404)
        self.read.assert_not_called()
