"""`GET /clusters/{cluster}/connection-errors`: the connections that failed before a request (B570)."""

from __future__ import annotations

import base64
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest import mock

from haprion_ui.config import TrafficLogs
from haprion_ui.traffic_logs import MAX_NODE_ID, FailedConnection, Reading
from tests.test_api import ApiTestCase
from tests.test_api_traffic import NODE, SERVED, entry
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

    def test_the_longest_place_the_log_gives_is_taken_back(self) -> None:
        """Review 26-12-23, A3: the same limit as the traffic log's, which refused its own `next`."""

        node = "n" * MAX_NODE_ID
        rows = tuple(
            replace(failed(), node=node, at=SEEN.replace(microsecond=number)) for number in (2, 1)
        )
        self.read.return_value = Reading((), (), 0, False, errors=rows)
        first = self.get("?limit=1").json()["result"]

        second = self.get("?limit=1&before=" + first["next"])

        self.assertEqual(second.status_code, 200, second.text)
        self.assertEqual(self.read.call_args.kwargs["before"][:2], (rows[0].at, node))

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


NOON = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)
EVENT = "ab" * 32
START = "2026-12-10T10:00:00+00:00"


@dataclass(frozen=True)
class LogRoute:
    """One of the two log routes, as the window's tests ask it."""

    path: str
    read: str
    rows: Callable[[int], Reading]
    place: str
    """A place after a row, as text, with the window's start alone: a cursor as one was given before K1."""


ROUTES = (
    LogRoute(
        "traffic",
        "haprion_ui.traffic_logs.read_database",
        lambda count: Reading(
            tuple(entry(request=n) for n in range(count, 0, -1)), (NODE,), 0, False
        ),
        f"{START}|2026-10-31T11:59:30+00:00|7|node-a|{EVENT}",
    ),
    LogRoute(
        "connection-errors",
        "haprion_ui.traffic_logs.read_connection_errors",
        lambda count: Reading(
            (),
            (NODE,),
            0,
            False,
            errors=tuple(
                failed(client_port=port, at=SEEN.replace(second=port))
                for port in range(count, 0, -1)
            ),
        ),
        f"{START}|2026-12-10T11:59:30+00:00|node-a|{EVENT}",
    ),
)


def _cursor(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


class BothLogRoutesReadOneWindow(ApiTestCase):
    """Review 26-12-12, K1: one window, worked out once, in the query, the answer and the next page."""

    def setUp(self) -> None:
        super().setUp()
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        for patch in (
            mock.patch("haprion_ui.db.cluster_objects", side_effect=lambda _c, **_kw: [SERVED]),
            mock.patch("haprion_ui.api.traffic._now", return_value=NOON),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def each_route(self, check: Callable[[LogRoute, mock.Mock], None], rows: int = 1) -> None:
        """`check` for each route in turn, in a subtest, with its reading held by a mock."""

        for route in ROUTES:
            read = mock.Mock(return_value=route.rows(rows))
            with self.subTest(route=route.path), mock.patch(route.read, read):
                check(route, read)

    def get(self, route: LogRoute, query: str = "") -> Any:
        config = replace(
            configuration(),
            clusters=("alpha", "beta"),
            traffic_logs=TrafficLogs(
                enabled=True, directory=Path(self.directory.name), max_lines=500
            ),
        )
        return self.client(config).get(
            f"/api/v1/clusters/alpha/{route.path}{query}",
            headers={"Authorization": f"Bearer {self.issue()}"},
        )

    @staticmethod
    def window(read: mock.Mock, result: dict[str, Any]) -> tuple[Any, ...]:
        asked = read.call_args.kwargs
        return asked["from_at"], asked["to_at"], result["from"], result["to"]

    def test_without_to_the_query_ends_where_the_answer_says(self) -> None:
        def check(route: LogRoute, read: mock.Mock) -> None:
            result = self.get(route).json()["result"]
            self.assertEqual(
                self.window(read, result),
                (
                    NOON - timedelta(hours=1),
                    NOON,
                    "2026-12-10T11:00:00+00:00",
                    "2026-12-10T12:00:00+00:00",
                ),
            )

        self.each_route(check)

    def test_a_start_after_the_end_is_refused_whether_or_not_the_end_was_given(self) -> None:
        def check(route: LogRoute, read: mock.Mock) -> None:
            for query in (
                "?from=2026-12-10T13:00:00Z",
                "?from=2026-12-10T13:00:00Z&to=2026-12-10T11:00:00Z",
            ):
                response = self.get(route, query)
                self.assertEqual(response.status_code, 400, response.text)
                self.assertEqual(response.json()["error"]["code"], "bad_input")
            read.assert_not_called()

        self.each_route(check)

    def test_a_storing_time_reads_the_whole_log_unless_it_names_a_window(self) -> None:
        def check(route: LogRoute, read: mock.Mock) -> None:
            result = self.get(route, "?inserted_after=2026-12-10T11:58:00Z").json()["result"]
            self.assertEqual(
                self.window(read, result),
                (
                    datetime(1970, 1, 1, tzinfo=UTC),
                    datetime(9999, 1, 1, tzinfo=UTC),
                    "1970-01-01T00:00:00+00:00",
                    "9999-01-01T00:00:00+00:00",
                ),
            )
            # A start past now is no reversed window there: a node's clock may be ahead.
            late = self.get(route, "?inserted_after=2026-12-10T11:58:00Z&from=2026-12-10T13:00:00Z")
            self.assertEqual(late.status_code, 200, late.text)
            self.assertEqual(late.json()["result"]["to"], "9999-01-01T00:00:00+00:00")

        self.each_route(check)

    def test_a_next_page_keeps_both_ends_of_the_window(self) -> None:
        def check(route: LogRoute, read: mock.Mock) -> None:
            first = self.get(route, "?limit=2").json()["result"]
            with mock.patch("haprion_ui.api.traffic._now", return_value=NOON + timedelta(hours=1)):
                second = self.get(route, "?limit=2&before=" + first["next"]).json()["result"]
            self.assertEqual(
                self.window(read, second),
                (NOON - timedelta(hours=1), NOON, first["from"], first["to"]),
            )
            # Times the caller names still win over the page's.
            self.get(route, "?limit=2&to=2026-12-10T11:30:00Z&before=" + first["next"])
            self.assertEqual(
                read.call_args.kwargs["to_at"], datetime(2026, 12, 10, 11, 30, tzinfo=UTC)
            )

        self.each_route(check, rows=3)

    def test_a_cursor_given_before_keeps_its_start_and_ends_now(self) -> None:
        def check(route: LogRoute, read: mock.Mock) -> None:
            result = self.get(route, "?before=" + _cursor(route.place)).json()["result"]
            self.assertEqual(
                self.window(read, result)[:2], (datetime(2026, 12, 10, 10, tzinfo=UTC), NOON)
            )

        self.each_route(check)

    def test_a_window_end_the_log_did_not_give_is_refused(self) -> None:
        def check(route: LogRoute, read: mock.Mock) -> None:
            for end in ("~0001-01-01T00:00:00+00:00", "~not-a-time", "~"):
                place = route.place.replace(f"{START}|", f"{START}|{end}|", 1)
                response = self.get(route, "?before=" + _cursor(place))
                self.assertEqual(response.status_code, 400, (end, response.text))
            read.assert_not_called()

        self.each_route(check)
