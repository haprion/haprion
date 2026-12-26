"""The object page's Servers card and its buttons (Fas 20, B263).

Three things are pinned here. What a node says about a server is read with
drain and maintenance first, because `show stat` says DOWN for a drained
server whose check fails. A server taken out on purpose is not a fault, so
the listing's lamp does not turn amber for it. And the buttons queue exactly
the job the worker runs, for an admin, with the servers named by address.
"""

from __future__ import annotations

import html
import unittest
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any
from unittest import mock
from uuid import uuid4

from haprion.proxy_model import load_proxy

from haprion_ui import auth, db, demo, health, refusals, server_card
from haprion_ui.db import ClusterStatus
from tests.test_login import configuration
from tests.test_object_health import object_health
from tests.test_object_page import DraftReading
from tests.test_queue_route import queued

OBSERVED = datetime(2026, 10, 9, 12, 0, tzinfo=UTC)

DOCUMENT = """schema: 1
name: shop
hostnames:
  - shop.example.com
listen:
  protocol: https
  certificate: shop-example-com
routes:
  - path: /
    backend: web
backends:
  web:
    balance: roundrobin
    health:
      type: tcp
    servers:
      - host: 192.0.2.12
        port: 8080
      - host: 192.0.2.10
        port: 8080
        weight: 50
      - host: 192.0.2.11
        port: 8080
        backup: true
"""


def member(server: str, status: str, admin: str | None = None, scur: int = 0) -> dict[str, Any]:
    row: dict[str, Any] = {
        "backend": "web",
        "server": server,
        "status": status,
        "counters": {"scur": scur},
    }
    if admin is not None:
        row["admin"] = admin
    return row


def reading(*nodes: tuple[str, list[dict[str, Any]]], cluster: str = "alpha") -> ClusterStatus:
    return ClusterStatus(
        cluster=cluster,
        observed_at=OBSERVED,
        outcome="done",
        result={
            "nodes": [
                {"name": name, "status": {"servers": servers, "vip": {"owner": index == 0}}}
                for index, (name, servers) in enumerate(nodes)
            ]
        },
        warnings=[],
        error=None,
        poll_error=None,
    )


class TheCard(unittest.TestCase):
    def setUp(self) -> None:
        self.proxy = load_proxy("shop", DOCUMENT.encode())

    def build(
        self, *nodes: tuple[str, list[dict[str, Any]]], current: bool = True
    ) -> server_card.ServerCard:
        card = server_card.build(self.proxy, [reading(*nodes)], cluster="alpha", current=current)
        if card is None:
            self.fail("an https object with servers has a card")
        return card

    def test_one_row_per_server_in_alphabetical_order_with_its_weight(self) -> None:
        card = self.build(("node-a", []))

        self.assertEqual(
            [row.shown for row in card.rows],
            ["192.0.2.10:8080", "192.0.2.11:8080", "192.0.2.12:8080"],
        )
        self.assertEqual([row.weight for row in card.rows], [50, 1, 1])
        self.assertEqual([row.backup for row in card.rows], [False, True, False])
        self.assertEqual(card.rows[0].target, "web/192.0.2.10:8080")

    def test_a_drained_server_whose_check_fails_reads_drained(self) -> None:
        """`show stat` says DOWN; the admin state is what somebody set."""

        card = self.build(
            ("node-a", [member("s1", "DOWN", "drain"), member("s2", "UP", "ready", scur=4)]),
            ("node-b", [member("s1", "MAINT", "maint"), member("s2", "DOWN", "ready", scur=1)]),
        )
        rows = {row.shown: row for row in card.rows}

        self.assertEqual(card.nodes, ("node-a", "node-b"))
        drained = rows["192.0.2.12:8080"].cells
        self.assertEqual((drained[0].label, drained[0].tone), ("DRAIN", "warning"))
        self.assertEqual((drained[1].label, drained[1].tone), ("MAINT", "unknown"))
        second = rows["192.0.2.10:8080"]
        self.assertEqual([cell.label for cell in second.cells], ["UP", "DOWN"])
        self.assertEqual(second.sessions, 5)

    def test_an_older_node_is_read_from_its_status_column(self) -> None:
        card = self.build(("node-a", [member("s1", "DRAIN"), member("s2", "MAINT (resolution)")]))
        rows = {row.shown: row for row in card.rows}

        self.assertEqual(rows["192.0.2.12:8080"].cells[0].label, "DRAIN")
        #
        # A failed name resolution is HAProxy's verdict, not anybody's choice.
        #
        failed = rows["192.0.2.10:8080"].cells[0]
        self.assertEqual((failed.label, failed.tone), ("DNS FAILED", "critical"))
        self.assertEqual(failed.beside, "")

    def test_a_server_the_node_did_not_report_is_a_dash(self) -> None:
        card = self.build(("node-a", [member("s1", "UP")]))
        rows = {row.shown: row for row in card.rows}

        self.assertEqual(rows["192.0.2.11:8080"].cells[0].label, "—")
        self.assertIsNone(rows["192.0.2.11:8080"].sessions)

    def test_nothing_is_drawn_from_positions_the_nodes_may_not_run(self) -> None:
        """An undeployed edit can reorder the pool; `s1` is then another server."""

        card = self.build(("node-a", [member("s1", "DOWN", "drain", scur=7)]), current=False)

        self.assertTrue(all(cell.label == "—" for row in card.rows for cell in row.cells))
        self.assertTrue(all(row.sessions is None for row in card.rows))

    def test_a_sourced_object_reads_standby_where_the_vip_is_not(self) -> None:
        """26-10-09 in production: the other node's check cannot bind the address.

        It said DOWN, which read as a node in trouble; it is a node whose check
        has nothing to send from.
        """

        nodes = (
            ("node-a", [member("s1", "UP"), member("s2", "UP")]),
            ("node-b", [member("s1", "DOWN"), member("s2", "DOWN", "drain")]),
        )
        rows = server_card.build(
            self.proxy, [reading(*nodes)], cluster="alpha", current=True, sourced=True
        )
        if rows is None:
            self.fail("an https object with servers has a card")
        found = {row.shown: [cell.label for cell in row.cells] for row in rows.rows}

        self.assertEqual(found["192.0.2.12:8080"], ["UP", "STANDBY"])
        # Its drain is set on every node, and said on every node.
        self.assertEqual(found["192.0.2.10:8080"], ["UP", "DRAIN"])

    def test_an_object_without_a_source_keeps_each_nodes_check(self) -> None:
        card = self.build(("node-a", [member("s1", "UP")]), ("node-b", [member("s1", "DOWN")]))
        rows = {row.shown: row for row in card.rows}

        self.assertEqual([cell.label for cell in rows["192.0.2.12:8080"].cells], ["UP", "DOWN"])

    def test_a_named_server_has_the_address_each_node_sends_to(self) -> None:
        """B635: beside the state, on every node that said it, and only for a name."""

        def on(address: str | None, status: str = "UP", **row: Any) -> dict[str, Any]:
            return {**member("s1", status, "ready"), "address": address, **row}

        def shown(*rows: dict[str, Any], sourced: bool = False, current: bool = True) -> list[Any]:
            proxy = load_proxy("shop", DOCUMENT.replace("192.0.2.12", "app-1.example.com").encode())
            nodes = tuple((f"node-{index}", [row]) for index, row in enumerate(rows))
            card = server_card.build(
                proxy, [reading(*nodes)], cluster="alpha", current=current, sourced=sourced
            )
            if card is None:
                self.fail("an https object with servers has a card")
            self.assertTrue(card.named)
            row = next(row for row in card.rows if row.shown == "app-1.example.com:8080")
            return [(cell.label, cell.tone, cell.beside) for cell in row.cells]

        up = ("UP", "healthy", "192.0.2.11")

        def failed(admin: str = "ready") -> dict[str, Any]:
            return on(None, "MAINT (resolution)", admin=admin, resolution_failed=True)

        self.assertEqual(
            shown(on("192.0.2.11"), on("192.0.2.12")), [up, ("UP", "healthy", "192.0.2.12")]
        )
        self.assertEqual(
            shown(on("192.0.2.11"), on("192.0.2.11", "DOWN"), sourced=True),
            [up, ("STANDBY", "unknown", "192.0.2.11")],
        )
        self.assertEqual(
            shown(on("192.0.2.11", admin="drain"), on("192.0.2.11", "DOWN")),
            [("DRAIN", "warning", "192.0.2.11"), ("DOWN", "critical", "192.0.2.11")],
        )
        # An older node says neither, and the cell is what it was.
        self.assertEqual(shown(member("s1", "UP")), [("UP", "healthy", "")])
        # A lookup fails on the node that makes it, whoever holds the VIP.
        self.assertEqual(
            shown(failed(), failed(), sourced=True),
            [("DNS FAILED", "critical", "")] * 2,
        )
        self.assertEqual(
            shown(failed("drain"), failed("maint")),
            [("DRAIN", "warning", "DNS failed"), ("MAINT", "unknown", "DNS failed")],
        )
        self.assertEqual(shown(on("192.0.2.11"), current=False), [("—", "unknown", "")])

    def test_a_server_written_as_an_address_has_none_beside_it(self) -> None:
        card = self.build(("node-a", [{**member("s1", "UP"), "address": "192.0.2.12"}]))

        self.assertFalse(card.named)
        self.assertEqual({cell.beside for row in card.rows for cell in row.cells}, {""})

    def test_a_kept_state_the_node_could_not_put_back_is_lost(self) -> None:
        """Review 26-10-09, F1: a reload said `done` and the server took traffic."""

        from haprion.guid import server_guid

        server = next(s for s in self.proxy.backends["web"].servers if s.host == "192.0.2.12")
        guid = server_guid("shop", "web", server)
        status = reading(("node-a", [member("s1", "UP", "ready")]), ("node-b", []))
        status.result["nodes"][0]["status"]["server_state_unapplied"] = {guid: "drain"}

        for current in (True, False):
            card = server_card.build(self.proxy, [status], cluster="alpha", current=current)
            if card is None:
                self.fail("an https object with servers has a card")
            row = next(row for row in card.rows if row.shown == "192.0.2.12:8080")
            self.assertEqual((row.cells[0].label, row.cells[0].tone), ("DRAIN LOST", "critical"))
            self.assertNotEqual(row.cells[1].label, "DRAIN LOST")

    def test_a_lost_state_keeps_what_the_node_said_of_the_name(self) -> None:
        from haprion.guid import server_guid

        proxy = load_proxy("shop", DOCUMENT.replace("192.0.2.12", "app-1.example.com").encode())
        server = next(s for s in proxy.backends["web"].servers if s.host == "app-1.example.com")
        guid = server_guid("shop", "web", server)
        for said, beside in (
            ({"address": "192.0.2.11"}, "192.0.2.11"),
            ({"address": None, "resolution_failed": True}, "DNS failed"),
        ):
            status = reading(("node-a", [{**member("s1", "UP", "ready"), **said}]))
            status.result["nodes"][0]["status"]["server_state_unapplied"] = {guid: "drain"}
            for current, expected in ((True, beside), (False, "")):
                with self.subTest(said=said, current=current):
                    card = server_card.build(proxy, [status], cluster="alpha", current=current)
                    if card is None:
                        self.fail("an https object with servers has a card")
                    row = next(row for row in card.rows if row.shown == "app-1.example.com:8080")
                    self.assertEqual(
                        (row.cells[0].label, row.cells[0].beside), ("DRAIN LOST", expected)
                    )

    def test_two_pools_name_the_pool_on_each_row(self) -> None:
        proxy = load_proxy(
            "shop",
            DOCUMENT.replace(
                "routes:\n  - path: /\n    backend: web\n",
                "routes:\n  - path: /\n    backend: web\n  - path: /api\n    backend: api\n",
            )
            .replace(
                "backends:\n",
                "backends:\n  api:\n    balance: roundrobin\n    health:\n      type: tcp\n    servers:\n      - host: 192.0.2.20\n        port: 9000\n",
            )
            .encode(),
        )
        card = server_card.build(proxy, [], cluster="alpha", current=True)

        if card is None:
            self.fail("an object with two pools has a card")
        self.assertEqual(card.pools, ("api", "web"))
        self.assertEqual(card.rows[0].shown, "api/192.0.2.20:9000")

    def test_a_dns_object_has_no_card(self) -> None:
        proxy = load_proxy(
            "resolver",
            b"schema: 1\nname: resolver\nlisten: {protocol: dns, port: 53}\nbackend: resolver\n"
            b"backends:\n  resolver:\n    balance: roundrobin\n"
            b"    servers: [{host: 192.0.2.53, port: 53}]\n    health: {type: dns}\n",
        )

        self.assertIsNone(server_card.build(proxy, [], cluster="alpha", current=True))


class TheLamp(unittest.TestCase):
    """A server taken out on purpose is not a fault (B263)."""

    def lamp(self, *servers: dict[str, Any]) -> health.ObjectHealth:
        return object_health(
            [reading(("node-a", list(servers)))],
            cluster="alpha",
            obj="shop",
            owners={"web": "shop"},
        )

    def test_a_drained_server_does_not_turn_the_lamp_amber(self) -> None:
        lamp = self.lamp(member("s1", "UP"), member("s2", "DOWN", "drain"))

        self.assertEqual(lamp.tone, "healthy")
        self.assertIn("1 drained or in maintenance", lamp.detail)

    def test_every_server_held_is_said_as_such(self) -> None:
        lamp = self.lamp(member("s1", "MAINT", "maint"), member("s2", "DRAIN"))

        self.assertEqual((lamp.tone, lamp.label), ("warning", "Held"))

    def test_a_failed_resolution_is_still_a_fault(self) -> None:
        lamp = self.lamp(member("s1", "UP"), member("s2", "MAINT (resolution)"))

        self.assertEqual(lamp.tone, "warning")

    def test_the_editor_card_does_not_call_a_drained_server_failing(self) -> None:
        found = health.backend_health(
            [reading(("node-a", [member("s1", "DOWN", "drain")]))],
            cluster="alpha",
            obj="shop",
            backend="web",
        )

        self.assertEqual(found.failing, ())


KEY = str(uuid4())


class TheButtons(DraftReading):
    def setUp(self) -> None:
        super().setUp()
        self.queued: list[dict[str, Any]] = []
        self.audited: list[dict[str, Any]] = []

        def queue(_c: object, **fields: Any) -> db.Job:
            self.queued.append(fields)
            return queued(operation="server_state", cluster="edge-demo")

        def audit(_c: object, **fields: Any) -> None:
            self.audited.append(fields)

        for patch in (
            mock.patch("haprion_ui.db.queue_job", side_effect=queue),
            mock.patch("haprion_ui.db.record_audit_event", side_effect=audit),
            mock.patch("haprion_ui.db.recent_jobs", return_value=[]),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def writing_client(self, *, role: str = "admin") -> Any:
        self.account = replace(self.account, role=role)
        client = self.client(
            replace(
                configuration(),
                demo_fixture=True,
                management_writes=True,
                clusters=demo.CLUSTERS,
            )
        )
        self.sign_in(client)
        return client

    def post(self, client: Any, **fields: Any) -> Any:
        form: dict[str, Any] = {
            "idempotency_key": KEY,
            auth.CSRF_FIELD: auth.csrf_token(client.cookies[auth.SESSION_COOKIE]),
            "state": "drain",
            "server": ["web/192.0.2.10:8080", "web/192.0.2.12:8080"],
        }
        form.update(fields)
        return client.post(
            "/proxies/edge-demo/public-web/servers", data=form, follow_redirects=False
        )

    def test_the_page_draws_each_node_and_the_buttons(self) -> None:
        page = self.writing_client().get("/proxies/edge-demo/public-web")

        self.assertEqual(page.status_code, 200)
        self.assertIn("<h3>Servers</h3>", page.text)
        self.assertIn(">edge-a</th>", page.text)
        self.assertIn('value="web/192.0.2.12:8080"', page.text)
        self.assertIn("DRAIN", page.text)
        self.assertIn('name="state" value="maint"', page.text)

    def test_read_only_draws_no_boxes_to_tick(self) -> None:
        """Review 26-10-09, F5: a box with no button behind it offers nothing."""

        self.account = replace(self.account, role="admin")
        client = self.client(replace(configuration(), demo_fixture=True, management_writes=False))
        self.sign_in(client)
        page = client.get("/proxies/edge-demo/public-web")

        self.assertIn("<h3>Servers</h3>", page.text)
        self.assertNotIn('name="server"', page.text)
        self.assertNotIn("data-select-rows", page.text)

    def test_the_last_change_is_said_as_it_ended(self) -> None:
        """Review 26-10-09, F7: a refusal is not a node that missed it."""

        for outcome, said in (
            ("partial", "Not every node took the last change."),
            ("failed", "The last change was not made."),
            ("done", None),
        ):
            with self.subTest(outcome):
                job = replace(
                    queued(operation="server_state", cluster="edge-demo"),
                    state=outcome,
                    outcome=outcome,
                    payload={
                        "object": "public-web",
                        "servers": ["web/192.0.2.10:8080"],
                        "state": "drain",
                    },
                )
                with mock.patch("haprion_ui.db.recent_jobs", return_value=[job]):
                    page = self.writing_client().get("/proxies/edge-demo/public-web")
                for sentence in (
                    "Not every node took the last change.",
                    "The last change was not made.",
                ):
                    if sentence == said:
                        self.assertIn(sentence, page.text)
                    else:
                        self.assertNotIn(sentence, page.text)

    def test_a_job_in_flight_replaces_the_buttons(self) -> None:
        running = replace(queued(operation="deploy", cluster="edge-demo"), state="running")
        with mock.patch("haprion_ui.db.recent_jobs", return_value=[running]):
            page = self.writing_client().get("/proxies/edge-demo/public-web")

        self.assertIn('data-busy="edge-demo"', page.text)
        self.assertNotIn('name="state" value="drain"', page.text)

    def test_the_ticked_servers_are_queued_by_address(self) -> None:
        answer = self.post(self.writing_client())

        self.assertEqual(answer.status_code, 303)
        self.assertEqual(answer.headers["location"], "/proxies/edge-demo/public-web")
        self.assertEqual(len(self.queued), 1)
        self.assertEqual(self.queued[0]["operation"], "server_state")
        self.assertEqual(self.queued[0]["cluster"], "edge-demo")
        self.assertEqual(
            self.queued[0]["payload"],
            {
                "object": "public-web",
                "servers": ["web/192.0.2.10:8080", "web/192.0.2.12:8080"],
                "state": "drain",
            },
        )
        queued_audit = [entry for entry in self.audited if entry["action"] == "queue_job"]
        self.assertEqual(queued_audit[0]["detail"]["state"], "drain")

    def test_no_server_ticked_queues_nothing(self) -> None:
        answer = self.post(self.writing_client(), server=[])

        self.assertEqual(answer.headers["location"], "/proxies/edge-demo/public-web?servers=none")
        self.assertEqual(self.queued, [])

    def test_a_busy_cluster_is_said_on_the_page(self) -> None:
        client = self.writing_client()
        with mock.patch("haprion_ui.db.queue_job", side_effect=db.ClusterBusy()):
            answer = self.post(client)

        self.assertEqual(answer.headers["location"], "/proxies/edge-demo/public-web?servers=busy")
        page = client.get(answer.headers["location"])
        self.assertIn("This cluster is already running a job.", page.text)

    def test_a_cluster_held_by_a_job_that_does_not_finish_says_so(self) -> None:
        """Review 26-10-29, A3: "try again when it has finished" of a held job."""

        client = self.writing_client()
        held = replace(queued(state="pending"), held_since=datetime.now(UTC))
        with mock.patch("haprion_ui.db.queue_job", side_effect=db.ClusterBusy(active=held)):
            answer = self.post(client)
        self.assertEqual(answer.headers["location"], "/proxies/edge-demo/public-web?servers=held")
        page = html.unescape(client.get(answer.headers["location"]).text)
        self.assertIn(refusals.HELD_BUSY, page)
        self.assertNotIn("when it has finished", page)

    def test_a_state_the_worker_does_not_run_is_refused(self) -> None:
        answer = self.post(self.writing_client(), state="disable")

        self.assertEqual(answer.status_code, 400)
        self.assertEqual(self.queued, [])

    def test_only_an_admin_may_press_them(self) -> None:
        answer = self.post(self.writing_client(role="operator"))

        self.assertEqual(answer.status_code, 403)
        self.assertEqual(self.queued, [])

    def test_a_forged_request_is_refused(self) -> None:
        answer = self.post(self.writing_client(), **{auth.CSRF_FIELD: "forged"})

        self.assertEqual(answer.status_code, 403)
        self.assertEqual(self.queued, [])

    def test_a_cluster_not_configured_is_not_found(self) -> None:
        client = self.writing_client()
        form = {
            "idempotency_key": KEY,
            auth.CSRF_FIELD: auth.csrf_token(client.cookies[auth.SESSION_COOKIE]),
            "state": "drain",
            "server": ["web/192.0.2.10:8080"],
        }
        answer = client.post("/proxies/gamma/public-web/servers", data=form)

        self.assertEqual(answer.status_code, 404)
        self.assertEqual(self.queued, [])


if __name__ == "__main__":
    unittest.main()


#
# How each busy word is drawn: a held job as the certificate forms and
# Events → Jobs draw it, no worker as critical, a busy queue as it was
# (review 26-10-29, rig).
#
NOTICE_MARKUP = {
    "held": '<p class="preview-notice notice-warning"><span class="status-orb status-warning"'
    ' aria-hidden="true"></span><strong>',
    "no-worker": '<p class="preview-notice form-problem"><span class="status-orb status-critical"'
    ' aria-hidden="true"></span><strong>',
    "busy": '<p class="preview-notice form-problem">',
}


class TheNoticeHasTheToneOfWhatHoldsTheQueue(DraftReading):
    def test_held_is_a_warning_no_worker_critical_and_busy_as_it_was(self) -> None:
        client = self.client(
            replace(
                configuration(), demo_fixture=True, management_writes=True, clusters=demo.CLUSTERS
            )
        )
        self.sign_in(client)
        for word, drawn in NOTICE_MARKUP.items():
            with self.subTest(word=word):
                page = client.get(f"/proxies/edge-demo/public-web?servers={word}").text
                own = html.unescape(page.split("<h3>Servers</h3>")[1].split("<table")[0])
                self.assertIn(drawn + refusals.BUSY_NOTICES[word], own)
