from __future__ import annotations

import json
import os
import re
import tempfile
import time
import unittest
from collections.abc import Mapping
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

from haprion.generate import WAF_INTERRUPTED
from haprion.proxy_model import RESERVED_RULE_NAMES, RESERVED_RULE_PREFIXES, load_proxy

from haprion_ui import metrics, traffic_logs
from haprion_ui.config import TrafficLogs
from haprion_ui.db import ClusterObjects
from haprion_ui.form_groups import GROUPS
from haprion_ui.templates import ZONE_COOKIE, rule_setting
from haprion_ui.traffic_logs import (
    Freshness,
    Reading,
    configured_server_addresses,
    read_database,
    read_freshness,
    resolve_server_addresses,
)
from tests.stored_entries import entry_of as parse
from tests.test_login import LoginTestCase, configuration

NOW = datetime(2026, 9, 8, 12, 0, 0, tzinfo=UTC)


class TheWebReadsTheView(unittest.TestCase):
    def test_no_web_query_reads_the_traffic_log_table_itself(self) -> None:
        """`traffic_log_read`, never `traffic_log`: only the view lets the planner use the search index (0083)."""

        source = Path(__file__).resolve().parents[1] / "src" / "haprion_ui"
        table = re.compile(r"\b(?:from|join)\s+traffic_log\b(?!_)", re.IGNORECASE)
        readers = [
            path.name for path in sorted(source.glob("*.py")) if table.search(path.read_text())
        ]
        self.assertEqual(readers, [])
        self.assertIn("from traffic_log_read", (source / "traffic_logs.py").read_text())


class TrafficFreshnessTests(unittest.TestCase):
    def test_a_failure_in_the_same_pass_as_the_last_mirror_success_is_visible(self) -> None:
        freshness = Freshness("alpha", "node-a", NOW, NOW, "database")

        self.assertTrue(freshness.latest_attempt_failed())


PROXY = """schema: 1
name: sample-proxy
hostnames:
- service.example.com
listen:
  protocol: http
routes:
- path: /
  backend: primary-backend
backends:
  primary-backend:
    balance: roundrobin
    servers:
    - host: app-one.example.net
      port: 8080
    - host: app-two.example.net
      port: 8080
    - host: app-three.example.net
      port: 8080
"""


def object_reading() -> ClusterObjects:
    return ClusterObjects(
        cluster="alpha",
        observed_at=NOW,
        outcome="done",
        result={
            "commit": "a" * 40,
            "objects": [
                {
                    "name": "sample-proxy",
                    "document": PROXY,
                    "readable": True,
                    "protocol": "http",
                    "hostnames": ["service.example.com"],
                }
            ],
        },
        warnings=[],
        error=None,
        poll_error=None,
    )


def record(**overrides: object) -> bytes:
    value: dict[str, object] = {
        "schema": 1,
        "at": int(NOW.timestamp()),
        "request": 1,
        "client": "192.0.2.5",
        "method": "GET",
        "host": "app.example.com",
        "path": "/index.html",
        "frontend": "fe-https",
        "backend": "be-app",
        "server": "srv1",
        "status": 200,
        "request_time": 1,
        "queue_time": 0,
        "connect_time": 0,
        "response_time": 2,
        "total_time": 3,
        "bytes": 512,
    }
    value.update(overrides)
    return json.dumps(value).encode("utf-8") + b"\n"


class TheSearchNamesTheClientAndTheDestination(unittest.TestCase):
    """A term is also a client address, a network, a destination (26-11-01) and a request ID (B523); PostgreSQL's half is in test_database_integration."""

    ADDRESSES = {
        ("alpha", "be-shop", "s1"): "198.51.100.7:8080",
        ("alpha", "be-shop", "s2"): "Backend.Internal:9090",
        ("beta", "be-other", "s1"): "198.51.100.7:8080",
    }

    RULE = " or (rule <> '' and rule ilike %s)"

    def built(
        self, text: str, destinations: Any = None, *, rules: bool = False
    ) -> tuple[str, list[Any]]:
        """The statement and its parameters; without `rules`, less every term's rule clause (B550)."""

        parameters: list[Any] = []
        expression = traffic_logs._Parser(traffic_logs._tokens(text)).parse()
        statement = traffic_logs._search_sql(expression, parameters, destinations).as_string(None)
        if rules:
            return statement, parameters
        marks = [found.start() for found in re.finditer("%s", statement)]
        kept = [
            parameter
            for parameter, at in zip(parameters, marks, strict=True)
            if not statement[:at].endswith("rule ilike ")
        ]
        return statement.replace(self.RULE, ""), kept

    TEXT = "(server_address is not null and server_address ilike %s)"
    MAPPED = "(cluster || ' ' || backend || ' ' || server) = any(%s::text[])"

    @staticmethod
    def given_at(statement: str, parameters: list[Any], condition: str) -> list[Any]:
        """The parameters of every `condition` in the statement, in order."""

        marks = [found.start() for found in re.finditer("%s", statement)]
        return [
            parameter
            for parameter, at in zip(parameters, marks, strict=True)
            if statement[:at].endswith(condition.split("%s")[0])
        ]

    def test_a_term_is_sent_as_written_and_ilike_folds_both_sides(self) -> None:
        """Review 2026-11-05, U08: a lower-cased pattern is wrong in a database whose locale
        folds only ASCII (`'É' ilike '%é%'` is false in the C locale); `ilike` folds the
        pattern the way it folds the text it searches."""

        for term in ("Straße", '"Straße"'):
            with self.subTest(term=term):
                statement, parameters = self.built(term)
                self.assertIn("ilike", statement)
                self.assertEqual(parameters[0], "%Straße%")
        self.assertEqual(
            self.built("API AND NOT Health")[1], ["%API%", "API", "%Health%", "Health"]
        )
        self.assertEqual(traffic_logs.like_pattern("Été_100%"), "%Été\\_100\\%%")

    def test_an_address_is_the_client_in_either_form_and_still_text(self) -> None:
        for term in ("192.0.2.5", "::ffff:192.0.2.5"):
            with self.subTest(term=term):
                statement, parameters = self.built(term)
                self.assertIn("traffic_log_client_inet(client) = any(%s::inet[])", statement)
                self.assertIn("ilike", statement)
                self.assertEqual(parameters[1], ["192.0.2.5", "::ffff:192.0.2.5"])
        self.assertEqual(self.built("2001:DB8::1")[1][1], ["2001:db8::1"])

    def test_a_network_is_the_clients_in_it_in_both_forms(self) -> None:
        statement, parameters = self.built("192.0.2.77/24")
        self.assertEqual(statement.count("traffic_log_client_inet(client) <<= %s::inet"), 2)
        self.assertEqual(parameters[1:3], ["192.0.2.0/24", "::ffff:192.0.2.0/120"])
        # A mapped network is the IPv4 one, and an IPv6 network has the one form.
        self.assertEqual(self.built("::ffff:192.0.2.0/120")[1][1:3], parameters[1:3])
        self.assertEqual(self.built("2001:db8::/32")[1][1:2], ["2001:db8::/32"])

    def test_a_network_with_a_zone_is_refused_and_an_address_with_one_is_text(self) -> None:
        # Review 26-11-01, P3-1: PostgreSQL cannot read it, so it was a 500.
        with self.assertRaises(traffic_logs.SearchSyntaxError):
            self.built("fe80::%eth0/64")
        statement, parameters = self.built("fe80::1%eth0")
        self.assertNotIn("client", statement)
        self.assertEqual(len(parameters), 1)
        reading = traffic_logs.read_database(
            StoredRows(Path("/nonexistent")),  # type: ignore[arg-type]
            Path("/nonexistent"),
            ("alpha",),
            substring="fe80::%eth0/64",
        )
        self.assertIsNotNone(reading.filter_error)
        self.assertEqual(reading.entries, ())

    def test_what_is_no_address_is_text_and_perhaps_a_request_id(self) -> None:
        for term in ("shop", "192.0.2", "192.0.2.300", "192.0.2.0/33", "/health"):
            with self.subTest(term=term):
                statement, parameters = self.built(term)
                self.assertNotIn("client", statement)
                self.assertEqual(parameters, [f"%{term}%", term])
        statement, parameters = self.built('"two words"')
        self.assertNotIn("request_id", statement)
        self.assertEqual(parameters, ["%two words%"])

    def test_a_request_id_is_asked_for_exactly(self) -> None:
        statement, parameters = self.built("01a1f943-7a70-7013-b09e-89c4f2706ed9")
        self.assertIn("request_id = %s", statement)
        self.assertEqual(parameters[-1], "01a1f943-7a70-7013-b09e-89c4f2706ed9")

    def test_a_protocol_is_asked_for_by_its_column(self) -> None:
        statement, parameters = self.built("TLS1.2")
        self.assertIn('"tls" = %s', statement)
        self.assertEqual(parameters[-1], "TLSv1.2")
        statement, parameters = self.built('"HTTP/2"')
        self.assertIn('"http" = %s', statement)
        self.assertEqual(parameters[-1], "2.0")

    def test_a_protocol_written_as_the_row_writes_it_is_one_term(self) -> None:
        """B550: `TLS 1.3` unquoted, `HTTP 2`, and a timing line's `HTTP/2 · TLS 1.3` copied whole."""

        for query, column, value in (
            ("TLS 1.3", "tls", "TLSv1.3"),
            ("tls v1.2", "tls", "TLSv1.2"),
            ("HTTP 2", "http", "2.0"),
            ("http 1.1", "http", "1.1"),
        ):
            with self.subTest(query=query):
                statement, parameters = self.built(query)
                self.assertIn(f'"{column}" = %s', statement)
                self.assertNotIn(") and (", statement)
                self.assertEqual(parameters[-1], value)
        statement, parameters = self.built("HTTP/2 · TLS 1.3")
        self.assertIn('"http" = %s', statement)
        self.assertIn('"tls" = %s', statement)
        self.assertNotIn("%·%", parameters)
        # Not a version, a quoted word, or an operator between them: two terms, as before.
        for query in ("TLS 1.9", '"TLS" 1.3', "tls AND 1.3", "api tls"):
            with self.subTest(query=query):
                statement, _ = self.built(query)
                self.assertNotIn('"tls" = %s', statement)

    def test_proxy_and_a_name_are_one_term_for_that_object(self) -> None:
        """B550: `Proxy public-web`, as the row writes it; PostgreSQL's half is in the integration suite."""

        self.assertEqual(
            traffic_logs._tokens("Proxy Public-Web"),
            (traffic_logs._Token("term", "public-web", proxy=True),),
        )
        for query in ("proxy", '"Proxy" public-web', "proxy AND public-web", "proxy /a.b"):
            with self.subTest(query=query):
                self.assertFalse(any(token.proxy for token in traffic_logs._tokens(query)))
        statement, parameters = self.built("Proxy public-web")
        self.assertEqual((statement, parameters), ("false", []))
        # Every term is also a rule's name, in the records that have one.
        for query in ("admin-only", '"two words"', "192.0.2.5"):
            with self.subTest(query=query):
                statement, parameters = self.built(query, rules=True)
                self.assertEqual(statement.count(self.RULE), 1)
                self.assertEqual(parameters[-1], traffic_logs.like_pattern(query.strip('"')))

    def test_a_term_that_names_a_destination_asks_for_its_servers(self) -> None:
        statement, parameters = self.built("198.51.100.7", self.ADDRESSES)
        self.assertIn(self.MAPPED, statement)
        self.assertNotIn("unnest", statement)
        self.assertEqual(
            self.given_at(statement, parameters, self.MAPPED),
            [["alpha be-shop s1", "beta be-other s1"]],
        )
        # By host, whatever its case, as the text search reads.
        statement, parameters = self.built("backend.internal", self.ADDRESSES)
        self.assertEqual(self.given_at(statement, parameters, self.MAPPED), [["alpha be-shop s2"]])

    def test_an_address_is_the_destinations_host_and_not_the_start_of_one(self) -> None:
        # Review 26-11-01, P2-2: `192.0.2.3` is not `192.0.2.33`, and `:80` not `:8080`.
        given = {
            ("alpha", "be", "s1"): "192.0.2.10:8080",
            ("alpha", "be", "s2"): "192.0.2.1:80",
            ("alpha", "be", "s3"): "[2001:db8::10]:443",
            ("alpha", "be", "s4"): "app.example.com:80",
        }

        def servers(term: str) -> list[str]:
            return [key[2] for key in traffic_logs._destinations(term, given)]

        self.assertEqual(servers("192.0.2.1"), ["s2"])
        self.assertEqual(servers("192.0.2.10"), ["s1"])
        self.assertEqual(servers("192.0.2.1:80"), ["s2"])
        self.assertEqual(servers("192.0.2.10:8080"), ["s1"])
        self.assertEqual(servers("192.0.2.1:8080"), [])
        self.assertEqual(servers("192.0.2.0/24"), ["s1", "s2"])
        self.assertEqual(servers("198.51.100.0/24"), [])
        self.assertEqual(servers("2001:db8::10"), ["s3"])
        self.assertEqual(servers("[2001:db8::10]:443"), ["s3"])
        self.assertEqual(servers("[2001:DB8::10]:80"), [])
        self.assertEqual(servers("2001:db8::/32"), ["s3"])
        # Anything else is part of the text, as before.
        self.assertEqual(servers("example"), ["s4"])
        self.assertEqual(servers(":80"), ["s1", "s2", "s4"])
        self.assertEqual(servers("192.0.2"), ["s1", "s2"])
        # No search for an address reads the servers' list as a substring.
        statement, parameters = self.built("192.0.2.1", given)
        self.assertEqual(self.given_at(statement, parameters, self.MAPPED), [["alpha be s2"]])
        statement, _ = self.built("192.0.2.5", given)
        self.assertNotIn("= any(%s::text[])", statement)

    def test_an_ipv6_destination_is_written_in_brackets_and_found_as_written(self) -> None:
        proxy = load_proxy(
            "shop",
            b"schema: 1\nname: shop\nhostnames: [shop.example.com]\nlisten:\n  protocol: http\n"
            b"routes:\n  - path: /\n    backend: web\nbackends:\n  web:\n"
            b"    balance: roundrobin\n    servers:\n      - host: 2001:db8::10\n        port: 443\n",
        )
        given = configured_server_addresses("alpha", [proxy])
        self.assertEqual(given, {("alpha", "web", "s1"): "[2001:db8::10]:443"})
        self.assertEqual(
            traffic_logs._destinations("[2001:db8::10]:443", given), [("alpha", "web", "s1")]
        )

    def test_a_reader_not_given_destinations_cannot_search_them(self) -> None:
        statement, parameters = self.built("198.51.100.7", None)
        self.assertNotIn("= any(%s::text[])", statement)
        self.assertNotIn("server_address", statement)
        self.assertEqual(len(parameters), 3)
        # One shown destinations but with none configured still has the stored ones (A1).
        statement, parameters = self.built("198.51.100.7", {})
        self.assertNotIn("= any(%s::text[])", statement)
        self.assertIn("server_address like %s", statement)

    def test_a_stored_destination_is_read_as_the_configured_one(self) -> None:
        """Review 26-12-12, A1: the address a row stored, by P2-2's rules - a host, not the start of one."""

        def stored(term: str) -> tuple[str, list[Any]]:
            parameters: list[Any] = []
            condition, _ = traffic_logs._stored_destination_sql(term, parameters)
            return (condition.as_string(None) if condition else ""), parameters

        self.assertEqual(
            stored("192.0.2.1"),
            (
                "(server_address is not null and (server_address like %s or server_address like %s))",
                ["192.0.2.1:%", "[::ffff:192.0.2.1]:%"],
            ),
        )
        self.assertEqual(stored("::ffff:192.0.2.1")[1], ["192.0.2.1:%", "[::ffff:192.0.2.1]:%"])
        self.assertEqual(
            stored("192.0.2.1:80"),
            (
                "(server_address is not null and (server_address = %s or server_address = %s))",
                ["192.0.2.1:80", "[::ffff:192.0.2.1]:80"],
            ),
        )
        self.assertEqual(
            stored("2001:DB8::10"),
            ("(server_address is not null and (server_address like %s))", ["[2001:db8::10]:%"]),
        )
        self.assertEqual(stored("[2001:db8:0::10]:443")[1], ["[2001:db8::10]:443"])
        # A network is no prefix of the text at every length: the configuration answers it.
        self.assertEqual(stored("192.0.2.0/24"), ("", []))
        # Anything else is part of the text, as in the configuration.
        self.assertEqual(stored("192.0.2"), (self.TEXT, ["%192.0.2%"]))
        self.assertEqual(stored(":80"), (self.TEXT, ["%:80%"]))
        self.assertEqual(stored("[fe80::1%eth0]:80")[0], self.TEXT)

    def test_a_row_that_stored_its_address_is_not_also_asked_by_todays(self) -> None:
        """A1: where the stored address settles the term, a server since moved does not find the row."""

        mapped = f"(server_address is null and {self.MAPPED})"
        for term in ("198.51.100.7", "198.51.100.7:8080"):
            with self.subTest(term=term):
                self.assertIn(mapped, self.built(term, self.ADDRESSES)[0])
        for term in ("backend.internal", "198.51.100.0/24"):
            with self.subTest(term=term):
                statement, _ = self.built(term, self.ADDRESSES)
                self.assertIn(self.MAPPED, statement)
                self.assertNotIn(mapped, statement)

    def test_or_is_one_condition_among_the_filters(self) -> None:
        # Joined with `and`, a bare `a or b` would be `x and a or b`: the first
        # parenthesis must close only at the very end.
        statement, _ = self.built("shop or backend.internal")
        depth = 0
        for position, character in enumerate(statement):
            depth += {"(": 1, ")": -1}.get(character, 0)
            if depth == 0:
                self.assertEqual(position, len(statement) - 1, statement)

    def test_not_covers_all_three(self) -> None:
        statement, _ = self.built("not 198.51.100.7", self.ADDRESSES)
        self.assertTrue(statement.startswith("not (("))
        self.assertIn("traffic_log_client_inet(client) = any(%s::inet[])", statement)
        self.assertIn("= any(%s::text[])", statement)


class StoredRows:
    """A connection whose `traffic_log_read` holds every record of the mirror files.

    The page and its filters are the real code: `read_database` builds its
    statement as it does against PostgreSQL. What this does not do is evaluate
    the statement's conditions - search, status, time, rule, object. Those are
    PostgreSQL's, and `test_database_integration` proves them against a real
    server; here every row of the clusters asked for comes back, newest first
    as the statement orders them, within its limit. The file reader that stood
    in for the table filtered as it did itself, not as the database does
    (review 2026-10-22, 1B-8).
    """

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.parameters: list[Any] = []

    def cursor(self, **_options: Any) -> StoredRows:
        return self

    def __enter__(self) -> StoredRows:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None

    def execute(self, _statement: object, parameters: list[Any]) -> None:
        self.parameters = parameters

    def fetchall(self) -> list[traffic_logs.Entry]:
        clusters, limit = self.parameters[0], self.parameters[-1]
        rows = []
        for path in sorted(self.directory.glob("*--*.jsonl")):
            cluster, node = path.name[: -len(".jsonl")].split("--", 1)
            if cluster not in clusters:
                continue
            for line in path.read_bytes().splitlines():
                try:
                    rows.append(parse(line, cluster, node))
                except ValueError:
                    continue
        rows.sort(key=lambda entry: (entry.at, entry.request), reverse=True)
        return rows[:limit]


class TrafficLogReadingTests(unittest.TestCase):
    """What the page reads beside the rows: the collector's files, and the records it parses."""

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def meta(self, cluster: str, node: str, **overrides: object) -> None:
        value: dict[str, object] = {
            "schema_version": 1,
            "cluster": cluster,
            "node": node,
            "last_attempt": NOW.isoformat(),
            "last_success": NOW.isoformat(),
            "outcome": "ok",
        }
        value.update(overrides)
        (self.root / f"{cluster}--{node}.meta.json").write_text(json.dumps(value))

    def test_generated_server_positions_resolve_to_configured_destinations(self) -> None:
        parsed = load_proxy("sample-proxy", PROXY.encode())
        addresses = configured_server_addresses("alpha", (parsed,))
        reading = Reading(
            entries=(
                parse(
                    record(backend="primary-backend", server="s3"),
                    "alpha",
                    "node-a",
                ),
            ),
            nodes=(),
            malformed=0,
            unavailable=False,
        )

        resolved = resolve_server_addresses(reading, addresses)

        self.assertEqual(resolved.entries[0].server, "app-three.example.net:8080")

    def test_configured_destination_is_preferred_to_the_stored_address(self) -> None:
        entry = replace(
            parse(record(server="s2"), "alpha", "node-a"), server_address="192.0.2.31:8006"
        )
        reading = Reading(
            entries=(entry, replace(entry, server="s3"), replace(entry, server="named")),
            nodes=(),
            malformed=0,
            unavailable=False,
        )
        resolved = resolve_server_addresses(
            reading, {("alpha", entry.backend, "s2"): "app.example.com:8006"}
        )
        self.assertEqual(
            [row.server for row in resolved.entries],
            ["app.example.com:8006", "192.0.2.31:8006", "named"],
        )

    def test_an_unresolved_generated_alias_is_not_presented_as_a_destination(self) -> None:
        reading = Reading(
            entries=(parse(record(server="s2"), "alpha", "node-a"),),
            nodes=(),
            malformed=0,
            unavailable=False,
        )

        resolved = resolve_server_addresses(reading, {})

        self.assertEqual(resolved.entries[0].server, "")

    def test_a_node_that_has_never_answered_is_still_listed(self) -> None:
        """The whole point of the strip: silence must not look like calm.

        A node with metadata and no rows produced no records. Listing only the
        nodes with rows would drop exactly the node an operator needs to see.
        """

        self.meta("alpha", "node-b", last_success=None, outcome="unreachable")

        reading = read_freshness(self.root, ("alpha",))

        self.assertEqual(reading.entries, ())
        self.assertEqual([node.node for node in reading.nodes], ["node-b"])
        self.assertIsNone(reading.nodes[0].last_success)
        self.assertEqual(reading.nodes[0].outcome, "unreachable")
        self.assertIsNone(reading.nodes[0].stale_seconds(now=NOW))

    def test_a_stale_mirror_reports_its_age_rather_than_looking_current(self) -> None:
        self.meta("alpha", "node-a", last_success=(NOW - timedelta(minutes=42)).isoformat())

        reading = read_freshness(self.root, ("alpha",))
        self.assertEqual(reading.nodes[0].stale_seconds(now=NOW), 2520.0)

    def test_successful_contact_still_reports_backlog_and_invalid_counts_are_unknown(self) -> None:
        self.meta("alpha", "node-a", current_complete=False, remaining_bytes=1234, pending_days=2)
        node = read_freshness(self.root, ("alpha",)).nodes[0]
        self.assertTrue(node.catching_up())
        self.assertFalse(node.latest_attempt_failed())
        self.assertEqual((node.remaining_bytes, node.pending_days), (1234, 2))
        self.meta(
            "alpha", "node-a", current_complete="false", remaining_bytes=True, pending_days=-1
        )
        node = read_freshness(self.root, ("alpha",)).nodes[0]
        self.assertEqual(
            (node.current_complete, node.remaining_bytes, node.pending_days), (None,) * 3
        )

    def test_the_waf_outcome_is_read_and_a_value_that_is_not_one_is_unknown(self) -> None:
        self.meta("alpha", "node-a", waf_outcome="protocol", waf_last_success=NOW.isoformat())
        node = read_freshness(self.root, ("alpha",)).nodes[0]
        self.assertTrue(node.waf_failed())
        self.assertEqual((node.waf_outcome, node.waf_last_success), ("protocol", NOW))
        self.meta("alpha", "node-a", waf_outcome="ok")
        self.assertFalse(read_freshness(self.root, ("alpha",)).nodes[0].waf_failed())
        self.meta("alpha", "node-a", waf_outcome=7)
        self.assertFalse(read_freshness(self.root, ("alpha",)).nodes[0].waf_failed())
        self.meta("alpha", "node-a")
        self.assertFalse(read_freshness(self.root, ("alpha",)).nodes[0].waf_failed())

    def test_import_paused_is_read_only_as_a_boolean(self) -> None:
        self.meta("alpha", "node-a", import_paused=True)
        self.assertTrue(read_freshness(self.root, ("alpha",)).nodes[0].import_paused)
        self.meta("alpha", "node-a", import_paused="yes")
        self.assertFalse(read_freshness(self.root, ("alpha",)).nodes[0].import_paused)
        self.meta("alpha", "node-a")
        self.assertFalse(read_freshness(self.root, ("alpha",)).nodes[0].import_paused)

    def test_the_gaps_are_read_as_counts_and_nothing_else_is_believed(self) -> None:
        self.meta(
            "alpha",
            "node-a",
            gaps={
                "2026-09-07": {"skipped": 3, "lost": 0},
                "2026-09-08": {"skipped": 2, "lost": 4096},
                "not a day": {"skipped": 1, "lost": 1},
                "2026-09-09": {"skipped": -1, "lost": "x"},
            },
        )
        node = read_freshness(self.root, ("alpha",)).nodes[0]
        self.assertEqual(node.skipped_records(), 5)
        self.assertEqual(node.lost_days(), ("2026-09-08",))
        self.meta("alpha", "node-a", gaps="nothing")
        node = read_freshness(self.root, ("alpha",)).nodes[0]
        self.assertEqual((node.skipped_records(), node.lost_days()), (0, ()))

    def test_unreadable_metadata_never_stops_the_page(self) -> None:
        (self.root / "alpha--node-a.meta.json").write_bytes(b"{ not json")

        reading = read_freshness(self.root, ("alpha",))

        self.assertEqual(reading.nodes[0].outcome, "unknown")

    def test_a_cluster_the_deployment_does_not_name_reads_nothing(self) -> None:
        """The rows are in the table; whether they may be read is the config's call."""

        self.meta("beta", "node-c")
        (self.root / "beta--node-c.jsonl").write_bytes(record())
        table = StoredRows(self.root)

        self.assertEqual(read_freshness(self.root, ("alpha",)), Reading((), (), 0, False))
        self.assertEqual(
            read_database(table, self.root, ("alpha",), cluster="beta"),  # type: ignore[arg-type]
            Reading((), (), 0, False),
        )
        self.assertEqual(read_database(table, self.root, ("alpha",)).entries, ())  # type: ignore[arg-type]

    def test_a_file_name_that_is_not_a_node_is_ignored(self) -> None:
        for name in ("alpha--.meta.json", "alpha--../escape.meta.json", "alpha--a b.meta.json"):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("{}")

        self.assertEqual(read_freshness(self.root, ("alpha",)).nodes, ())

    def test_an_invalid_search_is_explained_and_never_silently_shows_everything(self) -> None:
        (self.root / "alpha--node-a.jsonl").write_bytes(record())

        reading = read_database(StoredRows(self.root), self.root, ("alpha",), substring="api AND")  # type: ignore[arg-type]

        self.assertEqual(reading.entries, ())
        self.assertEqual(reading.filter_error, "The search expression ends with an operator.")


class TheTrafficLogPage(LoginTestCase):
    """What the page must not get wrong, whatever it looks like.

    Two things carry weight here. Log text is written by whoever made the
    request, so it has to reach the browser as text and never as markup. And
    the page has to say how old each node's mirror is, because a node that
    stopped answering renders an empty table that otherwise reads as calm.
    """

    def setUp(self) -> None:
        super().setUp()
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        # What zone.js would have written; None is a browser that has not yet.
        self.browser_zone: str | None = None
        # What each page asked `read_database` for, in order.
        self.asked: list[dict[str, Any]] = []

    def test_successful_contact_with_backlog_shows_a_log_warning(self) -> None:
        (self.root / "alpha--node-a.meta.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "last_attempt": NOW.isoformat(),
                    "last_success": NOW.isoformat(),
                    "outcome": "ok",
                    "current_complete": False,
                    "remaining_bytes": 1234,
                    "pending_days": 2,
                }
            )
        )
        page = self.page(now=NOW)
        self.assertIn("collection succeeded; catching up", page)
        self.assertIn("last success 0 s ago", page)
        self.assertIn("1234 bytes remaining", page)
        self.assertIn("2 older days pending", page)

    def test_a_node_paused_for_its_share_of_the_copy_says_so_on_the_page(self) -> None:
        """Review 2026-11-05, T02: `failed (budget)` named neither the node's
        part in it nor when it ends."""

        (self.root / "alpha--node-a.meta.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "last_attempt": NOW.isoformat(),
                    "last_success": (NOW - timedelta(minutes=3)).isoformat(),
                    "outcome": "budget",
                    "budget_reason": "share",
                }
            )
        )
        page = self.page(now=NOW)
        self.assertIn("paused", page)
        self.assertIn("this node&#39;s logs are most of the manager&#39;s copy", page)
        self.assertNotIn("failed (budget)", page)

    def test_a_node_whose_clock_differs_says_so_and_not_ssh(self) -> None:
        """Review 2026-11-05, T04: exit 66 from the node read as `failed (ssh)`."""

        (self.root / "alpha--node-a.meta.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "last_attempt": NOW.isoformat(),
                    "last_success": (NOW - timedelta(minutes=3)).isoformat(),
                    "outcome": "clock",
                }
            )
        )
        page = self.page(now=NOW)
        self.assertIn("the node's clock differs from the manager's", page)
        self.assertNotIn("failed (clock)", page)

    def test_a_node_whose_import_is_held_for_the_database_budget_says_so(self) -> None:
        self.meta_file = self.root / "alpha--node-a.meta.json"
        self.meta_file.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "last_attempt": NOW.isoformat(),
                    "last_success": NOW.isoformat(),
                    "outcome": "ok",
                    "import_paused": True,
                }
            )
        )
        page = self.page(now=NOW)
        self.assertIn("today's logs are not imported into the database", page)
        self.assertIn("space budget", page)

    def test_a_hole_the_collector_knows_of_is_in_the_log_warning(self) -> None:
        """Review 2026-11-05, T06: skipped records and a day removed before its import
        were in the collector's journal alone, and the page read as calm."""

        (self.root / "alpha--node-a.meta.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "last_attempt": NOW.isoformat(),
                    "last_success": NOW.isoformat(),
                    "outcome": "ok",
                    "gaps": {
                        "2026-09-07": {"skipped": 3, "lost": 0},
                        "2026-09-08": {"skipped": 2, "lost": 4096},
                    },
                }
            )
        )
        page = self.page(now=NOW)
        self.assertIn("5 records could not be imported", page)
        self.assertIn("2026-09-08", page)
        self.assertIn("removed before they were imported", page)

    def test_only_the_recent_days_of_a_hole_are_in_the_log_warning(self) -> None:
        """Review 2026-11-05, U06: one unreadable record is normal, and a count kept for the
        14 days of the window would keep the page warning for as long. Y05: that holds for the
        skipped records, not for the bytes removed before they were imported."""

        (self.root / "alpha--node-a.meta.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "last_attempt": NOW.isoformat(),
                    "last_success": NOW.isoformat(),
                    "outcome": "ok",
                    "gaps": {
                        (NOW - timedelta(days=5)).date().isoformat(): {"skipped": 7, "lost": 0},
                        (NOW - timedelta(days=4)).date().isoformat(): {"skipped": 0, "lost": 99},
                        (NOW - timedelta(days=1)).date().isoformat(): {"skipped": 2, "lost": 0},
                    },
                }
            )
        )
        page = self.page(now=NOW)
        self.assertIn("2 records could not be imported", page)
        self.assertNotIn(str((NOW - timedelta(days=5)).date()), page)
        # Y05: what the budget removed is a hole for as long as the day is kept.
        self.assertIn(
            f"records of {(NOW - timedelta(days=4)).date()} were removed before they were imported",
            page,
        )
        (self.root / "alpha--node-a.meta.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "last_attempt": NOW.isoformat(),
                    "last_success": NOW.isoformat(),
                    "outcome": "ok",
                    "gaps": {
                        (NOW - timedelta(days=5)).date().isoformat(): {"skipped": 7, "lost": 0},
                    },
                }
            )
        )
        self.assertNotIn("could not be imported", self.page(now=NOW))

    def test_a_journal_that_could_not_be_collected_is_in_the_log_warning(self) -> None:
        (self.root / "alpha--node-a.meta.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "last_attempt": NOW.isoformat(),
                    "last_success": NOW.isoformat(),
                    "outcome": "ok",
                    "waf_outcome": "ssh",
                    "waf_last_success": (NOW - timedelta(hours=2)).isoformat(),
                }
            )
        )
        page = self.page(now=NOW)
        self.assertIn("WAF findings not collected (ssh)", page)
        self.assertIn("last collected 2.0 h ago", page)
        meta = self.root / "alpha--node-a.meta.json"
        meta.write_text(meta.read_text().replace('"ssh"', '"behind"'))
        self.assertIn("WAF findings behind", self.page(now=NOW))

    def test_the_warning_is_drawn_alone_for_the_page_to_ask_again(self) -> None:
        #
        # The page asks /logs/warning every 15 s (26-10-12); it answers the
        # same warning the page draws, from the freshness files.
        #
        (self.root / "alpha--node-a.meta.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "last_attempt": NOW.isoformat(),
                    "last_success": NOW.isoformat(),
                    "outcome": "ok",
                    "current_complete": False,
                    "remaining_bytes": 4321,
                }
            )
        )
        warning = self.page(now=NOW, path="/logs/warning", query="?cluster=alpha")
        listed = self.page(now=NOW, path="/logs")

        self.assertIn('data-log-warning="/logs/warning?cluster=alpha"', warning)
        self.assertIn("4321 bytes remaining", warning)
        self.assertNotIn("<html", warning)
        self.assertIn('data-log-warning="/logs/warning"', listed)
        self.assertIn("4321 bytes remaining", listed)

    def test_a_cluster_id_longer_than_32_characters_is_not_cut_short(self) -> None:
        """Code review 26-10-30 again, S6: the filter was cut to 32 characters, so the
        cluster was no longer one of those listed."""

        long = "c" * 40
        (self.root / f"{long}--node-a.meta.json").write_text(
            json.dumps({"schema_version": 1, "outcome": "unreachable"})
        )

        page = self.page(clusters=(long,), query=f"?cluster={long}")

        self.assertEqual(self.asked[-1]["cluster"], long)
        self.assertIn(
            "node-a", self.page(clusters=(long,), path="/logs/warning", query=f"?cluster={long}")
        )
        self.assertIn(long, page)

    def test_a_caught_up_node_leaves_the_slot_empty(self) -> None:
        self.healthy_meta()

        warning = self.page(path="/logs/warning")

        self.assertIn("data-log-warning", warning)
        self.assertNotIn("log-warning-popover", warning)

    def test_the_warning_names_no_cluster_the_reader_may_not_list(self) -> None:
        (self.root / "beta--node-b.meta.json").write_text(
            json.dumps({"schema_version": 1, "outcome": "unreachable"})
        )

        warning = self.page(path="/logs/warning", query="?cluster=beta")

        self.assertNotIn("node-b", warning)

    def test_backlog_keeps_the_age_of_a_previous_success_visible(self) -> None:
        for age, shown in (
            (timedelta(minutes=10), "10 min ago"),
            (timedelta(hours=9), "9.0 h ago"),
        ):
            for complete in (False, True):
                with self.subTest(age=age, current_complete=complete):
                    stamp = (NOW - age).isoformat()
                    (self.root / "alpha--node-a.meta.json").write_text(
                        json.dumps(
                            {
                                "schema_version": 1,
                                "last_attempt": stamp,
                                "last_success": stamp,
                                "outcome": "ok",
                                "current_complete": complete,
                                "remaining_bytes": 0 if complete else 1234,
                                "pending_days": 2,
                            }
                        )
                    )
                    page = self.page(now=NOW)
                    self.assertIn(f"last success {shown}", page)
                    self.assertIn("2 older days pending", page)
                    if not complete:
                        self.assertIn("1234 bytes remaining", page)

    def host_zone(self, name: str) -> None:
        """Run this test as if the machine stood somewhere in particular.

        Without it a runner already on UTC would compare UTC against UTC and
        the assertion would pass while proving nothing.
        """

        previous = os.environ.get("TZ")
        os.environ["TZ"] = name
        time.tzset()

        def restore() -> None:
            if previous is None:
                del os.environ["TZ"]
            else:
                os.environ["TZ"] = previous
            time.tzset()

        self.addCleanup(restore)

    def page(
        self,
        *,
        enabled: bool = True,
        clusters: tuple[str, ...] = ("alpha",),
        objects: tuple[ClusterObjects, ...] = (),
        query: str = "",
        now: datetime | None = None,
        path: str = "/logs",
        retention_days: int = 14,
        writes: bool = False,
    ) -> str:
        """The page, optionally rendered as if the machine's clock read `now`.

        The view judges a chosen time against the retention window from its
        own clock. A test that names a date therefore has to name the clock
        too, or it passes for fourteen days and then fails on a calendar it
        never mentioned - which is exactly what happened on 2026-09-22.
        """
        config = replace(
            configuration(),
            clusters=clusters,
            management_writes=writes,
            traffic_logs=TrafficLogs(
                enabled=enabled,
                directory=self.root,
                max_lines=500,
                retention_days=retention_days,
            ),
        )
        client = self.client(config)
        if self.browser_zone is not None:
            client.cookies.set(ZONE_COOKIE, self.browser_zone)
        self.sign_in(client)

        def stored(
            _connection: object, directory: Path, named: tuple[str, ...], **kwargs: Any
        ) -> Reading:
            #
            # What the page asked for, and the real reader over every stored
            # row: the conditions are PostgreSQL's (`StoredRows`).
            #
            self.asked.append(kwargs)
            return read_database(StoredRows(directory), directory, named, **kwargs)  # type: ignore[arg-type]

        frozen = now

        class Clock(datetime):
            @classmethod
            def now(cls, tz: Any = None) -> Any:
                return frozen if frozen is not None else datetime.now(tz)

        with (
            patch("haprion_ui.db.cluster_objects", return_value=list(objects)),
            patch("haprion_ui.traffic_logs.read_database", side_effect=stored),
            patch("haprion_ui.views.datetime", Clock),
            patch("haprion_ui.pages.traffic.datetime", Clock),
        ):
            response = client.get(f"{path}{query}")

        self.assertEqual(response.status_code, 200)
        return str(response.text)

    def healthy_meta(self, node: str = "node-a") -> None:
        now = datetime.now(UTC)
        (self.root / f"alpha--{node}.meta.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "cluster": "alpha",
                    "node": node,
                    "last_attempt": now.isoformat(),
                    "last_success": now.isoformat(),
                    "outcome": "ok",
                }
            )
        )

    def test_the_waf_page_shows_only_rule_hits_with_the_rule(self) -> None:
        """Fas 21: stored once in the traffic log, shown on a page of its own."""

        self.healthy_meta()
        with (self.root / "alpha--node-a.jsonl").open("wb") as mirror:
            mirror.write(record(request=2, path="/admin", status=403, rule="admin-post:deny"))
            mirror.write(record(request=3, path="/scan", rule="scanner:log"))

        with (
            patch("haprion_ui.db.cluster_objects", return_value=[]),
            patch("haprion_ui.db.waf_findings", return_value=[]),
            patch("haprion_ui.db.waf_verdicts", return_value={}),
            patch("haprion_ui.db.waf_observed", return_value={}),
            patch("haprion_ui.db.waf_request_count", return_value=2),
            patch("haprion_ui.db.waf_counted", return_value={}),
            patch("haprion.crs.installed_catalog", return_value={}),
        ):
            waf = self.page(path="/waf", query="?view=requests")

        # O1-06: an observed request was neither logged nor refused.
        self.assertIn("met or refused", waf)
        self.assertNotIn("logged or refused", waf)
        # The same three figures as on the other two tabs (mock round 7).
        self.assertIn("Findings <b>0</b>", waf)
        self.assertIn("Requests <b>2</b>", waf)
        # Only the requests a rule met: asked of the database, which the
        # integration suite holds to it (`rule <> ''`).
        self.assertEqual(self.asked[-1]["waf"], "hits")
        # B557: Show narrows to what an observed level logged, or to the rest.
        for show, asked in (("observed", "observed"), ("blocking", "crs"), ("x", "hits")):
            with (
                self.subTest(show=show),
                patch("haprion_ui.db.cluster_objects", return_value=[]),
                patch("haprion_ui.db.waf_findings", return_value=[]),
                patch("haprion_ui.db.waf_verdicts", return_value={}),
                patch("haprion_ui.db.waf_observed", return_value={}),
                patch("haprion_ui.db.waf_request_count", return_value=2),
                patch("haprion_ui.db.waf_counted", return_value={}),
                patch("haprion.crs.installed_catalog", return_value={}),
            ):
                shown = self.page(path="/waf", query=f"?view=requests&show={show}")
                self.assertEqual(self.asked[-1]["waf"], asked)
                self.assertEqual(
                    f'name="show" value="{show}"' in shown, show in ("observed", "blocking")
                )
        self.assertIn(">/admin<", waf)
        self.assertIn(">admin-post</span>", waf)
        self.assertIn('status-badge-critical">admin-post', waf)
        self.assertIn('status-badge-warning">scanner', waf)
        self.assertIn('aria-current="page"><svg', waf.split(">WAF logs</a>")[0][-400:])
        self.assertIn('href="/waf?view=requests&amp;sort=', waf)
        self.assertIn('<input type="hidden" name="view" value="requests">', waf)
        self.assertNotIn('name="waf"', waf)
        # What the export carries (review 26-10-24, 04-09).
        self.assertIn('data-log-kind="waf"', waf)
        self.assertIn('data-export-rule="admin-post" data-export-mode="denied"', waf)
        self.assertIn('data-export-rule="scanner" data-export-mode="logged"', waf)

    def test_an_observed_request_is_exported_and_titled_observed_not_logged(self) -> None:
        """Review 2026-12-06 R06: `crs:observe` read as the `log` mode in the export and the cell."""

        self.healthy_meta()
        with (self.root / "alpha--node-a.jsonl").open("wb") as mirror:
            mirror.write(record(request=2, path="/q", rule="crs:observe"))
        with (
            patch("haprion_ui.db.cluster_objects", return_value=[]),
            patch("haprion_ui.db.waf_findings", return_value=[]),
            patch("haprion_ui.db.waf_verdicts", return_value={}),
            patch("haprion_ui.db.waf_observed", return_value={}),
            patch("haprion_ui.db.waf_request_count", return_value=1),
            patch("haprion_ui.db.waf_counted", return_value={}),
            patch("haprion.crs.installed_catalog", return_value={}),
        ):
            waf = self.page(path="/waf", query="?view=requests")
        self.assertIn('data-export-rule="crs" data-export-mode="observed"', waf)
        self.assertIn('<td title="crs — observed">', waf)
        everything = self.page()
        self.assertIn('data-export-mode="observed"', everything)
        self.assertIn("Served; only an observed WAF level found something, crs:observe", everything)

    def test_show_counts_the_requests_tab_and_keeps_the_filters_and_the_tabs(self) -> None:
        """Review 2026-12-06 R04, R05: the tab's figure follows Show, and Show's links keep the filters."""

        self.healthy_meta()
        with (
            patch("haprion_ui.db.cluster_objects", return_value=[]),
            patch("haprion_ui.db.waf_findings", return_value=[]),
            patch("haprion_ui.db.waf_verdicts", return_value={}),
            patch("haprion_ui.db.waf_observed", return_value={}),
            patch("haprion_ui.db.waf_request_count", return_value=12) as counted,
            patch("haprion_ui.db.waf_counted", return_value={}),
            patch("haprion.crs.installed_catalog", return_value={}),
        ):
            page = self.page(
                path="/waf",
                query="?view=requests&show=observed&cluster=alpha&object=shop&q=admin&status=2xx",
            )
        self.assertEqual(counted.call_args.kwargs["waf"], "observed")
        self.assertIn("Requests <b>12</b>", page)
        carried = "&amp;cluster=alpha&amp;status=2xx&amp;q=admin&amp;object=shop"
        self.assertIn(f'href="/waf?view=requests&amp;show=blocking{carried}"', page)
        self.assertIn('href="/waf?view=requests&amp;cluster=alpha&amp;status=2xx', page)
        self.assertIn(f'href="/waf?view=requests&amp;show=observed{carried}"', page)
        # The tabs keep Show, so the figure on a tab leads to the page it counted.
        self.assertIn('href="/waf?view=findings&amp;show=observed&amp;cluster=alpha"', page)

    def test_a_card_s_blocked_figure_lists_the_engine_s_requests_on_the_object(self) -> None:
        """26-12-22: not an access rule's, and by the object the engine named."""

        self.healthy_meta()
        with (
            patch("haprion_ui.db.cluster_objects", return_value=[]),
            patch("haprion_ui.db.waf_findings", return_value=[]),
            patch("haprion_ui.db.waf_verdicts", return_value={}),
            patch("haprion_ui.db.waf_observed", return_value={}),
            patch("haprion_ui.db.waf_request_count", return_value=12),
            patch("haprion_ui.db.waf_counted", return_value={}),
            patch("haprion.crs.installed_catalog", return_value={}),
        ):
            whole = "?view=requests&cluster=alpha&object=shop&judged=1"
            page = self.page(path="/waf", query=whole)
            asked = self.asked[-1]
            self.assertEqual(
                (asked["waf"], asked["waf_object"], asked["owned"]), ("judged", "shop", None)
            )
            self.assertIn("Only what the WAF counted as blocking on <strong>shop</strong>", page)
            self.assertIn('<input type="hidden" name="judged" value="1">', page)
            everything = re.search(r'<a href="([^"]+)">All proxies</a>', page)
            self.assertNotIn("judged", everything[1] if everything else "judged")
            # Another Show, or no object, is the page as it was.
            for query in (
                whole + "&show=blocking",
                whole.replace("&object=shop", ""),
            ):
                with self.subTest(query=query):
                    self.assertNotIn('name="judged"', self.page(path="/waf", query=query))
                    self.assertNotEqual(self.asked[-1]["waf"], "judged")
                    self.assertEqual(self.asked[-1]["waf_object"], "")

    def test_a_client_that_left_is_labelled_where_the_name_is_shown(self) -> None:
        """26-11-01: the node's name stays in the title and the export; the page says what it means."""

        self.healthy_meta()
        with (self.root / "alpha--node-a.jsonl").open("wb") as mirror:
            mirror.write(
                record(request=2, path="/thumb", status=0, rule="waf-engine/interrupted:deny")
            )

        label = "The client cancelled the request before the WAF had answered; nothing reached the server"
        everything = self.page()
        # The request column is narrow: the short label there, the whole one in its title.
        # Grey, not red: no rule decided anything (B434, 26-11-02).
        self.assertIn('status-badge-unknown">Cancelled</span>', everything)
        self.assertIn(f'title="{label}, waf-engine/interrupted:deny — ', everything)
        # No response was sent: the status is stored as 0 and shown as a grey dash.
        self.assertIn('status-badge-unknown">–</span>', everything)
        self.assertIn('data-export-rule="waf-engine/interrupted"', everything)
        # The export says the same as the page: an empty cell, not a 0 (26-11-01).
        self.assertIn('data-export-status=""', everything)

    def test_virtual_patching_s_rules_are_labelled_where_the_name_is_shown(self) -> None:
        """B628: `vpatch` is the node's name for it; the page says what it means."""

        self.healthy_meta()
        with (self.root / "alpha--node-a.jsonl").open("wb") as mirror:
            mirror.write(record(request=1, path="/.env", status=403, rule="vpatch:deny"))
            mirror.write(record(request=2, path="/late", rule="waf-engine/virtual-patching:log"))

        page = self.page()
        self.assertIn(">Virtual patch</span>", page)
        self.assertIn('title="A virtual patch matched, vpatch:deny — ', page)
        self.assertIn(">waf-engine</span>", page)
        self.assertIn(
            'title="The virtual patching engine gave no answer, waf-engine/virtual-patching:log — ',
            page,
        )
        self.assertIn('data-export-rule="vpatch"', page)

    def test_a_request_no_server_took_shows_a_dash_not_haproxy_s_marker(self) -> None:
        self.healthy_meta()
        with (self.root / "alpha--node-a.jsonl").open("wb") as mirror:
            mirror.write(
                record(request=1, path="/refused", server="<NOSRV>", rule="waf-engine/x:deny")
            )

        for path in ("/logs", "/waf"):
            with self.subTest(path=path):
                with (
                    patch("haprion_ui.db.cluster_objects", return_value=[]),
                    patch("haprion_ui.db.waf_findings", return_value=[]),
                    patch("haprion_ui.db.waf_verdicts", return_value={}),
                    patch("haprion_ui.db.waf_observed", return_value={}),
                    patch("haprion_ui.db.waf_request_count", return_value=1),
                    patch("haprion_ui.db.waf_counted", return_value={}),
                    patch("haprion.crs.installed_catalog", return_value={}),
                ):
                    page = self.page(path=path, query="?view=requests" if path == "/waf" else "")
                self.assertNotIn("NOSRV", page)
                self.assertIn('data-export-destination="—"', page)
                self.assertIn('<span title="Not forwarded">—</span>', page)

    def test_a_cancelled_request_that_was_let_through_does_not_say_nothing_reached_the_server(
        self,
    ) -> None:
        """26-11-02: `waf-engine/interrupted:log` is passed on uninspected (generate.py)."""

        self.healthy_meta()
        with (self.root / "alpha--node-a.jsonl").open("wb") as mirror:
            mirror.write(
                record(request=2, path="/thumb", status=200, rule="waf-engine/interrupted:log")
            )

        page = self.page()

        self.assertIn('status-badge-unknown">Cancelled</span>', page)
        self.assertIn(
            'title="The client cancelled the request before the WAF had answered; '
            "it was passed on uninspected, waf-engine/interrupted:log — ",
            page,
        )
        self.assertNotIn("nothing reached the server", page)

    def test_the_traffic_page_filters_on_rule_hits_and_keeps_the_filter(self) -> None:
        self.healthy_meta()
        with (self.root / "alpha--node-a.jsonl").open("wb") as mirror:
            mirror.write(record(request=1, path="/plain"))
            mirror.write(record(request=2, path="/admin", rule="admin-post:deny"))

        hits = self.page(query="?waf=hits")
        self.page(query="?waf=none")
        everything = self.page(query="?waf=nonsense")

        # What the database is asked; `rule <> ''` and `rule = ''` are its own.
        self.assertEqual([asked["waf"] for asked in self.asked], ["hits", "none", ""])
        self.assertIn(">/plain<", everything)
        self.assertIn(">/admin<", everything)
        #
        # Without the filter a hit is still marked on its own row.
        #
        self.assertIn('status-badge-critical">admin-post</span>', everything)
        self.assertEqual(everything.count("log-rule"), 1)
        self.assertIn('href="/logs?waf=hits&amp;sort=', hits)

    def test_one_object_is_its_backends_and_its_names_before_any(self) -> None:
        self.healthy_meta()
        reading = object_reading()
        entry = dict(
            reading.result["objects"][0], runtime_backends=["sample"], frontends=["mgd-main-https"]
        )
        objects = (replace(reading, result=dict(reading.result, objects=[entry])),)
        (self.root / "alpha--node-a.jsonl").write_bytes(record(path="/served", backend="sample"))

        page = self.page(objects=objects, query="?cluster=alpha&object=sample-proxy")
        self.page(objects=objects, query="?cluster=alpha&object=gone")
        self.page(objects=objects, query="?object=sample-proxy")

        # Its backends and its names, what the database is asked to match
        # (the integration suite holds the match); an object the cluster
        # lacks matches nothing; a name without its cluster is no object.
        self.assertEqual(
            [asked["owned"] for asked in self.asked],
            [
                [
                    traffic_logs.Claim(
                        "alpha",
                        ("sample",),
                        ("sample",),
                        (("mgd-main-https", ("service.example.com",)),),
                    )
                ],
                [],
                None,
            ],
        )
        self.assertIn('<input type="hidden" name="object" value="sample-proxy">', page)
        self.assertIn('Only <strong>sample-proxy</strong> · <a href="/logs?cluster=alpha">', page)
        self.assertIn('href="/logs?cluster=alpha&amp;object=sample-proxy&amp;sort=', page)

    def test_a_row_opens_its_proxy_and_the_setting_its_rule_answers_to(self) -> None:
        """B550: first in the row's detail line, where the owner is certain; in the export too."""

        self.healthy_meta()
        reading = object_reading()
        entry = dict(
            reading.result["objects"][0], runtime_backends=["sample"], frontends=["mgd-main-https"]
        )
        objects = (replace(reading, result=dict(reading.result, objects=[entry])),)
        with (self.root / "alpha--node-a.jsonl").open("wb") as mirror:
            mirror.write(record(request=1, path="/served", backend="sample"))
            mirror.write(
                record(
                    request=2,
                    path="/admin",
                    status=403,
                    frontend="mgd-main-https",
                    backend="mgd-main-https",
                    server="<NOSRV>",
                    host="Service.example.com:443",
                    rule="admin-only:deny",
                )
            )
            mirror.write(
                record(
                    request=3,
                    path="/gone",
                    status=503,
                    frontend="mgd-main-https",
                    backend="mgd-main-https",
                    server="<NOSRV>",
                    host="removed.example.com",
                )
            )

        def detail(page: str, path: str) -> str:
            return page.split(f">{path}<")[1].split('class="log-timings"')[1].split("</tr>")[0]

        admin = self.page(objects=objects, writes=True)
        reader = self.page(objects=objects)
        link = (
            '<em>Proxy</em><a class="text-link" href="/proxies/alpha/sample-proxy">sample-proxy</a>'
        )
        self.assertIn(link, detail(admin, "/served"))
        self.assertNotIn("Edit ", detail(admin, "/served"))
        self.assertIn(link, detail(admin, "/admin"))
        self.assertIn(
            '<a class="text-link" href="/proxies/alpha/sample-proxy/edit?open=access">Edit Access</a>',
            detail(admin, "/admin"),
        )
        # Whoever may not change the object gets the proxy, not the form.
        self.assertIn(link, detail(reader, "/admin"))
        self.assertNotIn("/edit?open=", reader)
        # A host no object claims today links to nothing, and says nothing.
        self.assertNotIn("log-owner", detail(admin, "/gone"))
        self.assertEqual(admin.count('data-export-proxy="sample-proxy"'), 2)
        self.assertEqual(admin.count('data-export-proxy=""'), 1)

    def test_a_heading_reorders_the_rows_and_keeps_the_filter(self) -> None:
        self.healthy_meta()
        with (self.root / "alpha--node-a.jsonl").open("wb") as mirror:
            mirror.write(record(request=1, path="/small", bytes=10))
            mirror.write(record(request=2, path="/large", bytes=9000))
            mirror.write(record(request=3, path="/middle", bytes=500))

        newest = self.page(query="?status=2xx&sort=time")
        largest = self.page(query="?status=2xx&sort=bytes")

        def order(page: str) -> list[str]:
            paths = ["/small", "/large", "/middle"]
            return sorted(paths, key=lambda path: page.index(f">{path}<"))

        self.assertEqual(order(newest), ["/middle", "/large", "/small"])
        self.assertEqual(order(largest), ["/large", "/middle", "/small"])
        self.assertIn('href="/logs?status=2xx&amp;sort=-bytes"', largest)
        self.assertIn('aria-sort="descending"', largest)

    def test_a_value_cut_to_its_column_is_whole_on_hover(self) -> None:
        client = "2001:db8:85a3::8a2e:370:7334"
        (self.root / "alpha--node-a.jsonl").write_bytes(record(client=client, bytes=1234567890))

        page = self.page()

        self.assertIn(f'<code title="{client}">{client}</code>', page)
        self.assertIn('<td title="1234567890">1234567890</td>', page)

    def test_a_hostile_path_reaches_the_browser_as_text(self) -> None:
        hostile = "/<script>alert(1)</script>"
        (self.root / "alpha--node-a.jsonl").write_bytes(record(path=hostile))

        page = self.page()

        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)

    def test_an_invalid_search_is_shown_as_the_form_s_error(self) -> None:
        # 26-10-03: it was drawn with classes no rule styled, as plain text.
        (self.root / "alpha--node-a.jsonl").write_bytes(record())

        page = self.page(query="?q=api+AND")

        self.assertIn(
            '<p class="preview-notice form-problem" role="alert">'
            '<span class="status-orb status-critical" aria-hidden="true"></span>'
            "<strong>The search expression ends with an operator.</strong></p>",
            page,
        )

    def test_a_network_with_a_zone_is_the_form_s_error_not_a_failure(self) -> None:
        (self.root / "alpha--node-a.jsonl").write_bytes(record())

        page = self.page(query="?q=fe80%3A%3A%25eth0%2F64")

        self.assertIn("cannot name an interface zone", page)

    def test_the_page_shows_the_configured_destination_instead_of_s3(self) -> None:
        (self.root / "alpha--node-a.jsonl").write_bytes(
            record(backend="primary-backend", server="s3")
        )

        page = self.page(objects=(object_reading(),))

        self.assertIn("app-three.example.net:8080", page)
        self.assertNotIn(">s3<", page)

    def test_how_a_session_ended_is_said_on_its_status(self) -> None:
        """0106: HAProxy's two letters, in words; a normal ending says nothing."""

        with (self.root / "alpha--node-a.jsonl").open("wb") as mirror:
            mirror.write(record(path="/gone", status=400, termination="CD"))
            mirror.write(record(path="/fine", status=200, termination="--"))
        page = self.page()

        gone = page.split(">/gone<")[1].split("</tr>")[0]
        fine = page.split(">/fine<")[1].split("</tr>")[0]
        self.assertIn('title="The client ended it while the data was sent"', gone)
        self.assertNotIn("ended it", fine)

    def test_the_timings_say_the_protocol_and_the_request_id(self) -> None:
        """0123, B523: how the client spoke and the ID, in the request's timing line; an older row says neither."""

        request_id = "01a1f943-7a70-7013-b09e-89c4f2706ed9"
        with (self.root / "alpha--node-a.jsonl").open("wb") as mirror:
            mirror.write(record(path="/new", request_id=request_id, tls="TLSv1.3", http="2.0"))
            mirror.write(record(path="/older"))
        page = self.page()

        new = page.split(">/new<")[1].split('class="log-timings"')[1].split("</tr>")[0]
        older = page.split(">/older<")[1].split('class="log-timings"')[1].split("</tr>")[0]
        self.assertIn("<span>HTTP/2 · TLS 1.3</span>", new)
        self.assertIn(f'<em>ID</em><span class="log-request-id">{request_id}</span>', new)
        self.assertNotIn("HTTP/", older)
        self.assertNotIn("<em>ID</em>", older)
        self.assertIn(f'data-export-request-id="{request_id}"', page)

    def test_the_protocol_reads_as_its_name(self) -> None:
        def entry(http: str, tls: str) -> traffic_logs.Entry:
            return parse(record(http=http, tls=tls), "alpha", "node-a")

        self.assertEqual(entry("1.0", "").protocol, "HTTP/1.0")
        self.assertEqual(entry("1.1", "").protocol, "HTTP/1.1")
        self.assertEqual(entry("2.0", "TLSv1.2").protocol, "HTTP/2 · TLS 1.2")
        self.assertEqual(entry("3.0", "TLSv1.3").protocol, "HTTP/3 · TLS 1.3")
        self.assertEqual(entry("", "").protocol, "")

    def test_a_protocol_term_names_its_column(self) -> None:
        match = traffic_logs.protocol_match
        for term, said in (
            ("TLS1.2", ("tls", "TLSv1.2")),
            ("tlsv1.3", ("tls", "TLSv1.3")),
            ("TLS 1.0", ("tls", "TLSv1.0")),
            ("HTTP/2", ("http", "2.0")),
            ("http/3.0", ("http", "3.0")),
            ("HTTP/1.1", ("http", "1.1")),
        ):
            with self.subTest(term=term):
                self.assertEqual(match(term), said)
        for nothing in ("TLS", "TLS1.4", "HTTP/4", "http2", "shop.example.com"):
            with self.subTest(nothing=nothing):
                self.assertIsNone(match(nothing))

    def test_the_two_letters_read_as_a_sentence(self) -> None:
        said = traffic_logs.ended_in_words
        self.assertEqual(said("SH"), "The server ended it while waiting for the server's headers")
        self.assertEqual(said("PR"), "The proxy ended it while the request came in")
        self.assertEqual(said("L-"), "The proxy answered it itself")
        for nothing in ("--", "", "XX", "C"):
            with self.subTest(nothing=nothing):
                self.assertEqual(said(nothing), "")

    def test_every_ending_haproxy_names_is_said_timeouts_included(self) -> None:
        """26-11-08: `c` and `s` - a side's timeout ran out - were silently left unsaid.

        The first letters are configuration.txt's, "Session state at
        disconnection", lowercase included; a timeout is the ending a reader
        most needs told.
        """

        said = traffic_logs.ended_in_words
        for who in "CSPLRIDUKcs":
            with self.subTest(who=who):
                self.assertTrue(said(who + "H"), who)
        self.assertEqual(
            said("sH"), "The server's timeout ran out while waiting for the server's headers"
        )
        self.assertEqual(said("cR"), "The client's timeout ran out while the request came in")

    def test_a_request_s_timings_wait_under_its_row_with_a_dash_for_a_step_not_reached(
        self,
    ) -> None:
        """B496, 1: the five times in HAProxy's order; -1 is a step never reached, not zero."""

        with (self.root / "alpha--node-a.jsonl").open("wb") as mirror:
            mirror.write(
                record(
                    path="/slow",
                    status=504,
                    termination="SH",
                    request_time=4,
                    queue_time=0,
                    connect_time=1,
                    response_time=-1,
                    total_time=30_002,
                )
            )
        page = self.page()

        row, after = page.split(">/slow<")[1].split("</tr>", 1)
        self.assertIn('data-log-open aria-expanded="false" aria-controls="log-timings-1"', page)
        timings = after.split("</tr>")[0]
        self.assertIn('id="log-timings-1" data-log-timings hidden', timings)
        for label, value in (
            ("Request received", "4 ms"),
            ("Queue", "0 ms"),
            ("Connect", "1 ms"),
            ("Server response", "–"),
            ("Transfer", "–"),
            ("Total", "30.0 s"),
        ):
            with self.subTest(label=label):
                self.assertIn(f"<span><em>{label}</em>{value}</span>", timings)
        self.assertIn(
            '<span class="log-ended">The server ended it while waiting for the server&#39;s headers</span>',
            timings,
        )
        self.assertNotIn("log-timings", row)

    def test_the_transfer_makes_the_steps_add_up_to_the_total(self) -> None:
        """26-11-17: 2 + 0 + 0 + 4 is not 19; the other 13 ms carried the body (HAProxy's Td)."""

        with (self.root / "alpha--node-a.jsonl").open("wb") as mirror:
            mirror.write(
                record(
                    path="/page",
                    request_time=2,
                    queue_time=0,
                    connect_time=0,
                    response_time=4,
                    total_time=19,
                )
            )
        timings = self.page().split(">/page<")[1].split("</tr>", 2)[1]
        self.assertIn(
            "<span><em>Server response</em>4 ms</span><span><em>Transfer</em>13 ms</span>"
            "<span><em>Total</em>19 ms</span>",
            timings,
        )

    def test_a_normal_ending_adds_nothing_to_the_timings(self) -> None:
        (self.root / "alpha--node-a.jsonl").write_bytes(record(path="/fine", termination="--"))

        timings = self.page().split("data-log-timings hidden>")[1].split("</tr>")[0]

        self.assertIn("<span><em>Total</em>3 ms</span>", timings)
        self.assertNotIn("log-ended", timings)

    def test_a_duration_reads_as_milliseconds_then_seconds(self) -> None:
        shown = traffic_logs.shown_duration
        for milliseconds, text in (
            (-1, "–"),
            (0, "0 ms"),
            (999, "999 ms"),
            (1000, "1.00 s"),
            (2950, "2.95 s"),
            (9994, "9.99 s"),
            (9995, "10.0 s"),
            (10_000, "10.0 s"),
            (30_002, "30.0 s"),
        ):
            with self.subTest(milliseconds=milliseconds):
                self.assertEqual(shown(milliseconds), text)

    def test_the_normal_page_has_no_live_badge_or_node_status_strip(self) -> None:
        (self.root / "alpha--node-a.jsonl").write_bytes(record())
        self.healthy_meta()

        page = self.page()

        self.assertNotIn("Log warning", page)
        self.assertNotIn(">Live<", page)
        self.assertNotIn("log-freshness", page)

    def test_only_the_short_log_description_is_shown(self) -> None:
        page = self.page()

        self.assertIn("Recent HTTP requests, mirrored from each node.", page)
        self.assertNotIn("Query strings are removed", page)

    def test_each_request_is_one_row_without_backend_or_timers(self) -> None:
        (self.root / "alpha--node-a.jsonl").write_bytes(record())

        page = self.page()

        self.assertNotIn("Backend / server", page)
        self.assertNotIn("Timers (ms)", page)
        self.assertNotIn("be-app", page)
        self.assertNotIn("1/0/0/2/3", page)
        self.assertIn('href="/logs?sort=destination">Destination</a></th>', page)
        self.assertIn('<td class="log-request"', page)

    def test_a_hostile_host_header_reaches_the_browser_as_text(self) -> None:
        (self.root / "alpha--node-a.jsonl").write_bytes(record(host='x"><img src=x onerror=1>'))

        page = self.page()

        self.assertNotIn("<img src=x", page)
        self.assertIn("&lt;img", page)

    def test_a_silent_node_is_named_on_the_page(self) -> None:
        (self.root / "alpha--node-b.meta.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "cluster": "alpha",
                    "node": "node-b",
                    "last_attempt": datetime.now(UTC).isoformat(),
                    "last_success": None,
                    "outcome": "unreachable",
                }
            )
        )

        page = self.page()

        self.assertIn("node-b", page)
        self.assertIn("never reached", page)
        self.assertIn("unreachable", page)

    def test_a_failed_attempt_after_success_is_not_hidden_by_the_success_age(self) -> None:
        now = datetime.now(UTC)
        (self.root / "alpha--node-a.meta.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "cluster": "alpha",
                    "node": "node-a",
                    "last_attempt": now.isoformat(),
                    "last_success": (now - timedelta(minutes=10)).isoformat(),
                    "outcome": "ssh",
                }
            )
        )

        page = self.page()

        # The view reads its own clock, so the seconds since the attempt depend
        # on how slow the runner is; only the outcome and the old success matter.
        self.assertRegex(page, r"last try \d+ s ago — failed \(ssh\)")
        self.assertIn("last success 10 min ago", page)

    def test_a_record_and_time_pickers_use_the_host_s_clock_without_a_zone_label(self) -> None:
        """One clock across the interface, and the page says which one it is.

        The card already prints the host's zone so its times line up against a
        journal; a log page on UTC beside it would be two clocks in one product.
        The machine-readable attribute stays UTC - that is what a later
        per-reader zone would be rendered from.
        """

        self.host_zone("Europe/Stockholm")
        (self.root / "alpha--node-a.jsonl").write_bytes(record())

        page = self.page()

        # The record is stored as 12:00 UTC and read on a host two hours ahead.
        self.assertIn("26-09-08 14:00:00", page)
        self.assertIn('href="/logs?sort=-time">Time <span', page)
        self.assertNotIn("Time (CEST)", page)
        self.assertNotIn("26-09-08 12:00:00", page)
        self.assertIn(f'datetime="{NOW.isoformat()}"', page)
        self.assertIn('name="from" value="" maxlength="14"', page)
        self.assertIn('name="to" value="" maxlength="14"', page)
        self.assertIn('placeholder="yy-mm-dd HH:mm"', page)
        self.assertNotIn('type="datetime-local"', page)
        self.assertLess(page.index("<span>Mon</span>"), page.index("<span>Sun</span>"))
        self.assertIn("logs.js", page)

    def test_a_browser_s_zone_is_read_and_filtered_in(self) -> None:
        """The browser's zone, not the host's, on every time and every filter (B190)."""

        self.host_zone("Europe/Stockholm")
        self.browser_zone = "America/New_York"
        (self.root / "alpha--node-a.jsonl").write_bytes(record())

        page = self.page(
            query="?from=26-09-08%2007:59&to=26-09-08%2008:00", now=NOW + timedelta(hours=1)
        )

        # 12:00 UTC is 08:00 in New York in September, and 14:00 on the host.
        self.assertEqual(self.asked[-1]["from_at"], NOW - timedelta(minutes=1))
        self.assertIn("26-09-08 08:00:00", page)
        self.assertNotIn("26-09-08 14:00:00", page)
        self.assertIn("app.example.com", page)
        self.assertIn(f'datetime="{NOW.isoformat()}"', page)

    def test_a_zone_the_host_does_not_know_reads_the_host_s_clock(self) -> None:
        self.host_zone("Europe/Stockholm")
        self.browser_zone = "Nowhere/Atlantis"
        (self.root / "alpha--node-a.jsonl").write_bytes(record())

        page = self.page()

        self.assertIn("26-09-08 14:00:00", page)

    def test_a_cookie_that_is_not_a_zone_name_reads_the_host_s_clock(self) -> None:
        self.host_zone("Europe/Stockholm")
        self.browser_zone = "../../etc/localtime"
        (self.root / "alpha--node-a.jsonl").write_bytes(record())

        self.assertIn("26-09-08 14:00:00", self.page())

    def test_a_reader_s_zone_ends_with_the_request(self) -> None:
        """A context variable per request: the next reader starts on the host's clock."""

        self.host_zone("Europe/Stockholm")
        self.browser_zone = "America/New_York"
        (self.root / "alpha--node-a.jsonl").write_bytes(record())
        self.assertIn("26-09-08 08:00:00", self.page())

        self.browser_zone = None
        self.assertIn("26-09-08 14:00:00", self.page())
        self.assertEqual(metrics.shown(NOW).utcoffset(), timedelta(hours=2))

    def test_malformed_records_are_silently_discarded_from_the_page(self) -> None:
        (self.root / "alpha--node-a.jsonl").write_bytes(b"not json\n" + record())

        page = self.page()

        self.assertNotIn("Ignored 1 malformed record", page)
        self.assertIn("app.example.com", page)

    def test_local_from_and_to_values_filter_utc_records(self) -> None:
        self.host_zone("Europe/Stockholm")
        (self.root / "alpha--node-a.jsonl").write_bytes(record())

        page = self.page(
            query="?from=26-09-08%2013:59&to=26-09-08%2014:00", now=NOW + timedelta(hours=1)
        )

        # The host's 13:59-14:00 asked of the table in UTC, the whole last minute in.
        self.assertEqual(self.asked[-1]["from_at"], NOW - timedelta(minutes=1))
        self.assertEqual(self.asked[-1]["to_at"], NOW + timedelta(minutes=1, microseconds=-1))
        self.assertIn("app.example.com", page)
        self.assertIn('value="26-09-08 13:59"', page)

    def test_to_includes_the_complete_selected_minute(self) -> None:
        self.host_zone("Europe/Stockholm")
        stamp = NOW + timedelta(seconds=45)
        (self.root / "alpha--node-a.jsonl").write_bytes(record(at=int(stamp.timestamp())))

        page = self.page(query="?to=26-09-08%2014:00", now=NOW + timedelta(hours=1))

        self.assertGreater(self.asked[-1]["to_at"], stamp)
        self.assertIn("app.example.com", page)

    def test_a_time_before_the_window_names_the_real_retention(self) -> None:
        """Review 2026-10-30, E5: the page said 14 days whatever the database kept."""

        page = self.page(query="?from=26-09-01%2012:00", now=NOW, retention_days=7)

        self.assertIn("within the last 7 days", page)
        self.assertNotIn("14 days", page)
        page = self.page(query="?from=26-09-07%2012:00", now=NOW, retention_days=1)
        self.assertIn("within the last 1 day.", page)

    def test_a_reversed_time_range_is_explained_instead_of_showing_all_records(self) -> None:
        (self.root / "alpha--node-a.jsonl").write_bytes(record())

        page = self.page(
            query="?from=26-09-09%2012:00&to=26-09-08%2012:00", now=NOW + timedelta(days=1)
        )

        self.assertIn("From must be earlier than To.", page)
        self.assertNotIn("app.example.com</strong>", page)

    def test_rows_offer_one_selection_checkbox_and_complete_csv_fields(self) -> None:
        long_path = "/" + "part/" * 80
        (self.root / "alpha--node-a.jsonl").write_bytes(record(path=long_path))

        page = self.page()

        self.assertIn("Export selected (.csv)", page)
        self.assertIn("data-log-select-all", page)
        self.assertEqual(page.count("data-log-select aria-label="), 1)
        self.assertIn(f'data-export-path="{long_path}"', page)
        self.assertNotIn("data-export-backend", page)
        self.assertNotIn("data-export-timers", page)

    def test_export_is_in_the_heading_and_filters_support_still_navigation(self) -> None:
        (self.root / "alpha--node-a.jsonl").write_bytes(record())

        page = self.page()

        self.assertLess(page.index("Export selected (.csv)"), page.index("data-log-filters"))
        self.assertIn("data-log-region", page)
        self.assertIn("data-log-clear-filters", page)

    def test_the_page_offers_compact_client_side_pagination(self) -> None:
        (self.root / "alpha--node-a.jsonl").write_bytes(record())

        page = self.page()

        self.assertIn("data-log-page-size", page)
        self.assertIn('<option value="25">25</option>', page)
        self.assertIn('<option value="50" selected>50</option>', page)
        self.assertIn('<option value="100">100</option>', page)
        self.assertIn("data-log-page-previous disabled", page)
        self.assertIn("data-log-page-next disabled", page)

    def test_disabled_says_so_instead_of_showing_an_empty_table(self) -> None:
        (self.root / "alpha--node-a.jsonl").write_bytes(record(path="/hidden"))

        page = self.page(enabled=False)

        self.assertIn("Traffic logging is off", page)
        self.assertNotIn("/hidden", page)

    def test_signing_out_is_required(self) -> None:
        config = replace(
            configuration(),
            clusters=("alpha",),
            traffic_logs=TrafficLogs(enabled=True, directory=self.root, max_lines=500),
        )
        response = self.client(config).get("/logs", follow_redirects=False)

        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["location"], "/login")


class ASubdomainOwnsItsLabelsButNotTheNamesItYields(unittest.TestCase):
    """B278: what a subdomain object asks for; the database's match is held in the integration suite."""

    def test_one_label_under_it_less_the_yielded_names(self) -> None:
        owned = traffic_logs.owned_hosts(
            ("*.apps.example.com",), ("grafana.apps.example.com", "shop.example.com")
        )
        self.assertEqual(owned, ("*.apps.example.com", "!grafana.apps.example.com"))


def owner_entry(**overrides: object) -> traffic_logs.Entry:
    return parse(record(**overrides), "alpha", "node-a")


class TheRowKnowsItsObjectOnlyWhenCertain(unittest.TestCase):
    """B550: the owner by backend, else by hostname in a generated frontend; never a guess."""

    def owners(
        self,
        *claims: tuple[str, tuple[str, ...], tuple[str, ...]],
        frontends: Mapping[str, tuple[str, ...]] | None = None,
    ) -> traffic_logs.Owners:
        """Objects as `(name, pools, hostnames)`; each is in `mgd-main-https` unless `frontends` says."""

        backends: dict[tuple[str, str], str] = {}
        hostnames: dict[tuple[str, str, str], str] = {}
        for name, pools, names in claims:
            for pool in pools:
                traffic_logs.claim(backends, ("alpha", pool), name)
            for frontend in (frontends or {}).get(name, ("mgd-main-https",)):
                for hostname in names:
                    traffic_logs.claim(hostnames, ("alpha", frontend, hostname.lower()), name)
        return traffic_logs.Owners(backends, hostnames)

    def refused(self, host: str, frontend: str = "mgd-main-https") -> traffic_logs.Entry:
        return owner_entry(frontend=frontend, backend=frontend, server="<NOSRV>", host=host)

    def test_a_request_that_reached_a_backend_is_its_objects(self) -> None:
        owners = self.owners(("shop", ("shop-web",), ("shop.example.com",)))
        self.assertEqual(
            owners.of(owner_entry(backend="shop-web", host="other.example.net")), "shop"
        )
        # In another cluster the same name is somebody else's.
        self.assertEqual(owners.of(parse(record(backend="shop-web"), "beta", "node-a")), "")

    def test_a_refused_request_is_the_objects_that_claims_its_host(self) -> None:
        owners = self.owners(("shop", ("shop-web",), ("shop.example.com",)))
        self.assertEqual(owners.of(self.refused("shop.example.com")), "shop")
        self.assertEqual(owners.of(self.refused("SHOP.example.com:8443")), "shop")
        self.assertEqual(owners.of(self.refused("")), "")
        # A frontend the generator did not write routes by rules nobody here read.
        self.assertEqual(owners.of(self.refused("shop.example.com", frontend="fe-https")), "")

    def test_a_wildcard_owns_one_label_and_not_the_names_others_claim(self) -> None:
        owners = self.owners(
            ("apps", (), ("*.apps.example.com",)),
            ("grafana", ("grafana-web",), ("grafana.apps.example.com",)),
        )
        self.assertEqual(owners.of(self.refused("wiki.apps.example.com")), "apps")
        self.assertEqual(owners.of(self.refused("grafana.apps.example.com")), "grafana")
        self.assertEqual(owners.of(self.refused("a.b.apps.example.com")), "")
        self.assertEqual(owners.of(self.refused("apps.example.com")), "")

    def test_a_removed_object_and_a_shared_claim_own_nothing(self) -> None:
        owners = self.owners(
            ("one", ("web",), ("shared.example.com",)),
            ("two", ("web",), ("shared.example.com",)),
        )
        self.assertEqual(owners.of(self.refused("removed.example.com")), "")
        self.assertEqual(owners.of(self.refused("shared.example.com")), "")
        # A backend two objects claim is nobody's, and the host is not asked instead.
        self.assertEqual(owners.of(owner_entry(backend="web", host="shared.example.com")), "")

    def test_a_name_is_looked_up_in_the_frontend_the_row_names(self) -> None:
        """B553: W has `*.example.com` on v1, X has `a.example.com` on v2; HAProxy decides per frontend."""

        owners = self.owners(
            ("w", ("w-pool",), ("*.example.com",)),
            ("x", ("x-pool",), ("a.example.com",)),
            frontends={"w": ("mgd-v1-https",), "x": ("mgd-v2-https",)},
        )
        denied = owner_entry(
            frontend="mgd-v1-https",
            backend="mgd-v1-https",
            server="<NOSRV>",
            host="a.example.com",
            rule="office-only:deny",
        )
        # Not X's: X is not on v1, so W's wildcard takes the name there.
        self.assertEqual(owners.of(denied), "w")
        self.assertEqual(
            owners.of(replace(denied, frontend="mgd-v2-https", backend="mgd-v2-https")), "x"
        )
        # The search for X does not find the row `of` gives W.
        (claim,) = owners.claims(lambda name: name == "x")
        self.assertEqual(claim.frontends, (("mgd-v2-https", ("a.example.com",)),))

    def test_an_http_row_is_an_objects_only_where_it_has_a_frontend_there(self) -> None:
        """B553: X serves https only; the port-80 frontend of v1 holds the redirects of others."""

        owners = self.owners(
            ("x", ("x-pool",), ("a.example.com",)),
            frontends={"x": ("mgd-v1-https",)},
        )
        unknown = owner_entry(
            frontend="mgd-v1-http", backend="mgd-v1-http-unknown", host="a.example.com"
        )
        self.assertEqual(owners.of(unknown), "")
        redirected = self.owners(
            ("x", ("x-pool",), ("a.example.com",)),
            frontends={"x": ("mgd-v1-https", "mgd-v1-http")},
        )
        self.assertEqual(redirected.of(unknown), "x")

    def test_exact_before_wildcard_is_decided_within_one_frontend(self) -> None:
        owners = self.owners(
            ("apps", (), ("*.apps.example.com",)),
            ("grafana", (), ("grafana.apps.example.com",)),
            frontends={"apps": ("mgd-v1-https",), "grafana": ("mgd-v2-https",)},
        )
        row = self.refused("grafana.apps.example.com", frontend="mgd-v1-https")
        self.assertEqual(owners.of(row), "apps")
        (claim,) = owners.claims(lambda name: name == "apps")
        self.assertEqual(claim.frontends, (("mgd-v1-https", ("*.apps.example.com",)),))

    def test_a_hostname_in_unicode_case_is_not_the_objects(self) -> None:
        """R12: HAProxy's `lower` folds ASCII only; the Kelvin sign is not a K to it."""

        owners = self.owners(("kube", (), ("kube.example.com",)))
        self.assertEqual(owners.of(self.refused("\u212aube.example.com")), "")
        self.assertEqual(owners.of(self.refused("KUBE.Example.com:8443")), "kube")


class EveryRuleTheGeneratorNamesHasItsSetting(unittest.TestCase):
    """B550: a name the generator writes on a record answers to one group, or deliberately to none."""

    def test_the_table_is_the_models_reserved_names(self) -> None:
        self.assertEqual(set(traffic_logs.RULE_GROUPS), set(RESERVED_RULE_NAMES))
        self.assertLessEqual(set(RESERVED_RULE_PREFIXES), set(traffic_logs.RULE_GROUPS))

    def test_each_group_is_a_form_group_or_the_blocked_card_or_none(self) -> None:
        self.assertLessEqual(set(traffic_logs.RULE_GROUPS.values()), set(GROUPS) | {"blocked", ""})

    def test_each_name_finds_its_group(self) -> None:
        group = traffic_logs.rule_group
        for expected, names in {
            "access": ("deny-from", "deny-paths", "query-chars"),
            "limits": ("body-limit", "body-unbounded", "path-length", "query-length"),
            "waf": ("crs", "waf-body", "waf-engine"),
            "blocked": ("dynamic-block",),
            "": ("path-dots", "path-chars"),
        }.items():
            for name in names:
                with self.subTest(name=name):
                    self.assertEqual(group(f"{name}:deny"), expected)
                    if expected in ("access", "limits"):
                        self.assertEqual(
                            rule_setting(f"{name}:deny", True),
                            (f"Edit {expected.title()}", f"/edit?open={expected}"),
                        )
                        self.assertIsNone(rule_setting(f"{name}:deny", False))
        self.assertEqual(group(""), "")
        self.assertEqual(group("admin-only:deny"), "access")
        self.assertEqual(group("deny-from:log"), "access")
        self.assertEqual(group("deny-from/crowdsec:deny"), "access")
        self.assertEqual(
            rule_setting("deny-from/crowdsec:deny", True),
            ("Edit blocklist", "/settings/blocklists/crowdsec/edit"),
        )
        self.assertIsNone(rule_setting("deny-from/crowdsec:deny", False))
        self.assertEqual(group("body-limit:deny"), "limits")
        self.assertEqual(group("crs:deny"), "waf")
        self.assertEqual(group(f"{WAF_INTERRUPTED}:deny"), "waf")
        self.assertEqual(group("dynamic-block:deny"), "blocked")
        self.assertEqual(group("dynamic-block/paths:deny"), "blocked")
        self.assertEqual(group("path-dots:deny"), "")
        self.assertEqual(group("unknown/reason:deny"), "")

    def test_the_link_is_the_form_for_who_may_edit_and_the_blocks_for_everyone(self) -> None:
        self.assertEqual(
            rule_setting("admin-only:deny", True), ("Edit Access", "/edit?open=access")
        )
        self.assertEqual(
            rule_setting("body-limit:deny", True), ("Edit Limits", "/edit?open=limits")
        )
        self.assertEqual(rule_setting("crs:log", True), ("Edit WAF", "/edit?open=waf"))
        self.assertIsNone(rule_setting("admin-only:deny", False))
        self.assertIsNone(rule_setting("path-chars:deny", True))
        self.assertEqual(
            rule_setting("dynamic-block:deny", False), ("Blocked addresses", "#blocked")
        )


class TheConnectionErrorView(LoginTestCase):
    """*Show: Connection errors* (B570, mock v2): its own table, and what a filter means there."""

    def setUp(self) -> None:
        super().setUp()
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.asked: list[dict[str, Any]] = []

    def page(self, query: str = "?show=errors", *, reading: Reading | None = None) -> str:
        from tests.test_api_connection_errors import failed

        config = replace(
            configuration(),
            clusters=("alpha",),
            traffic_logs=TrafficLogs(enabled=True, directory=self.root, max_lines=500),
        )
        client = self.client(config)
        self.sign_in(client)
        shown = reading or Reading(
            (),
            (),
            0,
            False,
            errors=(
                failed(),
                failed(client_port=2, name="", tls_error="", handshake_time=-1, offered_versions="",
                       offered_ciphers="", error="Timeout during SSL handshake"),
                failed(client_port=3, name="<script>x</script>", error="Success", error_code=0,
                       tls_error="", status=400, offered_versions="", offered_ciphers=""),
            ),
            dropped=1412,
        )  # fmt: skip

        def read(*_args: Any, **kwargs: Any) -> Reading:
            self.asked.append(kwargs)
            return shown

        with (
            patch("haprion_ui.db.cluster_objects", return_value=[]),
            patch("haprion_ui.traffic_logs.read_connection_errors", side_effect=read),
            patch("haprion_ui.traffic_logs.read_database", side_effect=AssertionError("requests")),
        ):
            response = client.get(f"/logs{query}")
        self.assertEqual(response.status_code, 200)
        return str(response.text)

    def test_show_comes_first_and_applies_at_once(self) -> None:
        page = self.page()
        form = page[page.index("data-log-filters") :]
        self.assertLess(form.index('name="show"'), form.index('name="cluster"'))
        self.assertIn('<select name="show" data-log-submit-on-change>', page)
        self.assertIn('<option value="errors" selected>Connection errors</option>', page)
        self.assertIn("Connections refused before a request, mirrored from each node.", page)

    def test_status_and_waf_are_greyed_and_not_asked(self) -> None:
        page = self.page("?show=errors&status=5xx&waf=hits")
        self.assertIn('<select name="status" class="field-idle" disabled>', page)
        self.assertIn('<select name="waf" class="field-idle" disabled>', page)
        self.assertNotIn("status", self.asked[0])
        self.assertNotIn("waf", self.asked[0])
        # A heading keeps the view, and leaves the filters this view does not take.
        self.assertIn('href="/logs?show=errors&amp;sort=', page)
        self.assertNotIn("status=5xx", page)

    def test_each_row_says_the_vip_the_name_and_what_happened(self) -> None:
        page = self.page()
        self.assertIn(">main · 443</td>", page)
        self.assertIn('<code title="shop.example.com">shop.example.com</code>', page)
        self.assertIn('<span class="log-none">none sent</span>', page)
        self.assertIn(">SSL handshake failure · no shared cipher</td>", page)
        self.assertIn(">Timeout during SSL handshake</td>", page)
        self.assertIn(">400 Bad Request</td>", page)
        # What the client wrote is text, never markup.
        self.assertNotIn("<script>x</script>", page)
        self.assertIn("&lt;script&gt;x&lt;/script&gt;", page)

    def test_the_details_are_the_handshake_and_what_the_hello_offered(self) -> None:
        page = self.page()
        self.assertIn("<em>Handshake</em>3 ms", page)
        self.assertIn("<em>Offered</em>TLS 1.3, TLS 1.2", page)
        self.assertIn("<em>Ciphers offered</em>NULL-SHA256, AES128-SHA", page)
        self.assertIn("<em>Handshake</em>never completed", page)
        self.assertEqual(page.count("no client hello"), 1)
        # A request HAProxy could not read had no handshake to tell.
        self.assertEqual(page.count("<em>Handshake</em>"), 2)

    def test_what_was_not_kept_is_said_and_only_when_something_was(self) -> None:
        self.assertIn(
            "At most 600 a minute per node are kept; 1412 in this range were not.", self.page()
        )
        self.assertNotIn("log-kept", self.page(reading=Reading((), (), 0, False)))

    def exported(self, page: str) -> list[list[str]]:
        """The table's export columns, and that each row carries a value for every one."""

        found = re.search(r"data-log-export-columns='([^']*)'", page)
        if found is None:
            self.fail("the table names no export columns")
        columns: list[list[str]] = json.loads(found.group(1).replace("&#34;", '"'))
        rows = re.findall(r"<tr data-log-row([^>]*)>", page)
        self.assertTrue(rows)
        for _, field in columns:
            attribute = "data-export-" + re.sub(r"[A-Z]", lambda m: "-" + m.group(0).lower(), field)
            for row in rows:
                with self.subTest(field=field):
                    self.assertIn(f" {attribute}=", row)
        return columns

    def test_the_export_takes_this_view_s_columns(self) -> None:
        from haprion_ui.traffic_log_table import ERROR_EXPORT_COLUMNS, EXPORT_COLUMNS
        from tests.test_api_traffic import entry

        self.assertEqual(self.exported(self.page()), [list(pair) for pair in ERROR_EXPORT_COLUMNS])
        config = replace(
            configuration(),
            clusters=("alpha",),
            traffic_logs=TrafficLogs(enabled=True, directory=self.root, max_lines=500),
        )
        client = self.client(config)
        self.sign_in(client)
        with (
            patch("haprion_ui.db.cluster_objects", return_value=[]),
            patch(
                "haprion_ui.traffic_logs.read_database",
                return_value=Reading((entry(),), (), 0, False),
            ),
        ):
            page = client.get("/logs").text
        self.assertEqual(self.exported(page), [list(pair) for pair in EXPORT_COLUMNS])

    def test_an_empty_view_says_what_it_searched(self) -> None:
        page = self.page(reading=Reading((), (), 0, False))
        self.assertIn("No matching connection errors", page)

    def test_requests_stay_the_default(self) -> None:
        config = replace(
            configuration(),
            clusters=("alpha",),
            traffic_logs=TrafficLogs(enabled=True, directory=self.root, max_lines=500),
        )
        client = self.client(config)
        self.sign_in(client)
        with (
            patch("haprion_ui.db.cluster_objects", return_value=[]),
            patch("haprion_ui.traffic_logs.read_database", return_value=Reading((), (), 0, False)),
            patch(
                "haprion_ui.traffic_logs.read_connection_errors",
                side_effect=AssertionError("errors"),
            ),
        ):
            page = client.get("/logs").text
        self.assertIn(
            '<option value="">Requests</option><option value="errors">Connection errors</option>',
            page,
        )
        self.assertNotIn("field-idle", page)
        self.assertIn("Recent HTTP requests, mirrored from each node.", page)


class TheErrorSearchIsTheIndexedExpression(unittest.TestCase):
    """0130's trigram index serves the search only for the same expression, byte for byte."""

    def test_the_migration_indexes_what_the_reader_asks(self) -> None:
        migration = (
            Path(__file__).resolve().parents[1] / "migrations/versions/0130_connection_errors.py"
        ).read_text()
        # Quoted once more inside the migration's `format` string.
        quoted = traffic_logs.ERROR_SEARCHABLE.replace("'", "''")
        self.assertIn(
            f"using gin ({quoted} gin_trgm_ops)", migration.replace("'\n            '", "")
        )
