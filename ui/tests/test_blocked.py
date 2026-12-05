"""Dynamic blocking on the object page and the dashboard (B271).

The card lists what each node's status says its blocked table holds, a box per
address and *Unblock* for an admin on an installation that writes; the
dashboard says how many per cluster, with the objects linked where the person
may open them. The job is the engine's `dynamic_unblock`.
"""

from __future__ import annotations

import html
import json
import unittest
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock
from uuid import uuid4

from haprion.generate import BLOCK_REASONS

from haprion_ui import auth, blocked, db, demo, refusals
from haprion_ui.db import ClusterStatus
from haprion_ui.form_groups import form_groups
from tests.test_busy_clusters import BadgeReading, held_job, workerless_job
from tests.test_login import configuration
from tests.test_object_page import DraftReading
from tests.test_queue_route import queued
from tests.test_server_card import NOTICE_MARKUP

OBSERVED = datetime(2026, 10, 10, 12, 0, tzinfo=UTC)
KEY = str(uuid4())
STALE_AFTER = timedelta(minutes=2)


def reading(*nodes: tuple[str, dict[str, Any] | None], cluster: str = "alpha") -> ClusterStatus:
    return ClusterStatus(
        cluster=cluster,
        observed_at=OBSERVED,
        outcome="done",
        result={
            "nodes": [
                {"name": name, "status": {} if held is None else {"blocked": held}}
                for name, held in nodes
            ]
        },
        warnings=[],
        error=None,
        poll_error=None,
    )


def held(count: int, *addresses: tuple[str, int]) -> dict[str, Any]:
    return {
        "count": count,
        "addresses": [{"address": address, "expires_in_ms": left} for address, left in addresses],
    }


def _walk(node: Any) -> Iterator[dict[str, Any]]:
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from _walk(value)
    elif isinstance(node, list):
        for value in node:
            yield from _walk(value)


class EveryReasonIsSaid(unittest.TestCase):
    def test_each_reason_the_generator_stores_has_its_words(self) -> None:
        """A reason added to the generator alone would be shown as no reason at all (B517, 10)."""

        self.assertEqual(set(blocked.REASON_TEXT), set(BLOCK_REASONS.values()))

    def test_each_schema_that_carries_a_reason_names_every_one(self) -> None:
        """The node's status and the API's blocks both say the reason (26-11-24).

        The API's list lacked `rule` from 1.3.0 until this test, so an answer
        about a rule's block broke its own contract.
        """

        root = Path(__file__).resolve().parents[2]
        documents = {
            "status": root / "schemas/v1/haprion-status.schema.json",
            "api": root / "ui/src/haprion_ui/api/schemas/object_blocks.schema.json",
        }
        wanted = {*BLOCK_REASONS.values(), None}
        for name, path in documents.items():
            found = [
                node["enum"]
                for node in _walk(json.loads(path.read_text(encoding="utf-8")))
                if isinstance(node.get("enum"), list) and "manual" in node["enum"]
            ]
            with self.subTest(schema=name):
                self.assertEqual(len(found), 1)
                self.assertEqual(set(found[0]), wanted)

    def test_the_manual_names_every_reason_the_api_can_answer(self) -> None:
        """The API reference lacked `rule` and `paths` (review 26-11-24, PW12)."""

        manual = Path(__file__).resolve().parents[2] / "docs" / "user-manual.md"
        rows = [
            line
            for line in manual.read_text(encoding="utf-8").splitlines()
            if line.startswith("| `/clusters/{cluster}/objects/{name}/blocks`")
        ]
        self.assertEqual(len(rows), 1)
        for reason in BLOCK_REASONS.values():
            with self.subTest(reason=reason):
                self.assertIn(f"`{reason}`", rows[0])

    def test_each_reason_fits_its_column_on_one_line(self) -> None:
        """The Reason column is 220 px at 13 px type (26-11-22): a longer text ran into Nodes.

        24 characters is the longest that fits there, measured at 1280 px. The column
        also cuts with an ellipsis, so this keeps the words whole rather than the
        table from overlapping.
        """

        for reason, text in blocked.REASON_TEXT.items():
            with self.subTest(reason=reason):
                self.assertLessEqual(len(text), 24, text)


class TheCard(unittest.TestCase):
    def test_one_row_per_address_with_the_nodes_holding_it(self) -> None:
        card = blocked.object_card(
            [
                reading(
                    ("node-a", {"shop": held(2, ("192.0.2.10", 60_000), ("192.0.2.7", 1_800_000))}),
                    ("node-b", {"shop": held(1, ("192.0.2.7", 1_200_000))}),
                )
            ],
            cluster="alpha",
            name="shop",
            now=OBSERVED,
        )
        if card is None:
            self.fail("an object holding blocked addresses has a card")
        self.assertEqual(card.count, 2)
        self.assertEqual(
            [(row.address, row.nodes) for row in card.addresses],
            [("192.0.2.7", ("node-a", "node-b")), ("192.0.2.10", ("node-a",))],
        )
        self.assertEqual(card.addresses[0].until, OBSERVED + timedelta(minutes=30))

    def test_a_row_says_which_limit_placed_it_and_nothing_where_unsaid(self) -> None:
        def entry(address: str, left: int, **extra: Any) -> dict[str, Any]:
            return {"address": address, "expires_in_ms": left, **extra}

        card = blocked.object_card(
            [
                reading(
                    (
                        "node-a",
                        {
                            "shop": {
                                "count": 4,
                                "addresses": [
                                    entry("192.0.2.1", 1000, reason="requests"),
                                    entry("192.0.2.2", 1000, reason="manual"),
                                    entry("192.0.2.3", 1000),
                                    entry("192.0.2.4", 1000, reason="gibberish"),
                                ],
                            }
                        },
                    ),
                    # The node with the most time left placed or renewed the block last.
                    (
                        "node-b",
                        {
                            "shop": {
                                "count": 1,
                                "addresses": [entry("192.0.2.1", 5000, reason="errors")],
                            }
                        },
                    ),
                )
            ],
            cluster="alpha",
            name="shop",
            now=OBSERVED,
        )
        if card is None:
            self.fail("an object holding blocked addresses has a card")
        self.assertEqual(
            [(row.address, row.reason, row.reason_text) for row in card.addresses],
            [
                ("192.0.2.1", "errors", "Too many errors"),
                ("192.0.2.2", "manual", "Blocked through the API"),
                ("192.0.2.3", None, ""),
                ("192.0.2.4", None, ""),
            ],
        )

    def test_a_tcp_objects_reason_says_new_connections_as_the_form_does(self) -> None:
        self.assertEqual(blocked.REASON_TEXT["connections"], "Too many new connections")

    def test_the_count_beyond_the_listed_hundred_is_kept(self) -> None:
        card = blocked.object_card(
            [reading(("node-a", {"shop": held(250, ("192.0.2.7", 1000))}))],
            cluster="alpha",
            name="shop",
            now=OBSERVED,
        )
        if card is None:
            self.fail("an object holding blocked addresses has a card")
        self.assertEqual((card.count, card.more), (250, 249))

    def test_an_address_in_two_tables_counts_once_and_its_node_is_named_once(self) -> None:
        """Review 26-11-21, U02: the node lists an address once for every table that holds it."""

        card = blocked.object_card(
            [
                reading(
                    ("node-a", {"shop": held(2, ("192.0.2.7", 600000), ("192.0.2.7", 3000000))}),
                    ("node-b", {"shop": held(2, ("192.0.2.7", 600000), ("192.0.2.8", 5000))}),
                )
            ],
            cluster="alpha",
            name="shop",
            now=OBSERVED,
        )
        if card is None:
            self.fail("blocked addresses have a card")
        self.assertEqual(
            [(row.address, row.nodes) for row in card.addresses],
            [("192.0.2.7", ("node-a", "node-b")), ("192.0.2.8", ("node-b",))],
        )
        self.assertEqual((card.count, card.more), (2, 0))

    def test_one_node_holding_an_address_in_two_tables_counts_it_once(self) -> None:
        """Review 26-11-21, UU02: the node's count is per table; a full listing is counted anew."""

        rows = [
            reading(
                ("node-a", {"shop": held(2, ("192.0.2.7", 600000), ("192.0.2.7", 3000000))}),
            )
        ]

        card = blocked.object_card(rows, cluster="alpha", name="shop", now=OBSERVED)
        if card is None:
            self.fail("a blocked address has a card")
        self.assertEqual((card.count, card.more), (1, 0))
        self.assertEqual(blocked.cluster_counts(rows, cluster="alpha", now=OBSERVED), {"shop": 1})

    def test_past_the_listing_limit_the_nodes_sum_stays_the_upper_bound(self) -> None:
        card = blocked.object_card(
            [
                reading(
                    ("node-a", {"shop": held(250, ("192.0.2.7", 1000), ("192.0.2.7", 2000))}),
                )
            ],
            cluster="alpha",
            name="shop",
            now=OBSERVED,
        )
        if card is None:
            self.fail("blocked addresses have a card")
        self.assertEqual((card.count, card.more), (250, 249))

    def test_a_block_whose_time_ran_out_is_ending_until_the_next_reading(self) -> None:
        """Faded and still counted, never dropped and brought back (26-10-10)."""

        rows = [
            reading(
                ("node-a", {"shop": held(2, ("192.0.2.7", 60_000), ("192.0.2.8", 600_000))}),
            )
        ]
        later = OBSERVED + timedelta(minutes=2)

        card = blocked.object_card(rows, cluster="alpha", name="shop", now=later)
        if card is None:
            self.fail("a block ending is still on the card")
        self.assertEqual(
            [(row.address, row.ending) for row in card.addresses],
            [("192.0.2.7", True), ("192.0.2.8", False)],
        )
        self.assertEqual(card.count, 2)
        self.assertEqual(blocked.cluster_counts(rows, cluster="alpha", now=later), {"shop": 2})
        #
        # The one ending waits for the next reading; the redraw is for the other.
        #
        self.assertEqual(blocked.next_change(rows, ("alpha",), now=later), 480.0)

    def test_the_page_is_drawn_again_a_second_after_the_first_block_ends(self) -> None:
        rows = [reading(("node-a", {"shop": held(1, ("192.0.2.7", 12_500))}))]

        change = blocked.next_change(rows, ("alpha",), now=OBSERVED)
        self.assertEqual(change, 12.5)
        self.assertEqual(blocked.live_seconds(20, change), 14)
        self.assertEqual(blocked.live_seconds(20, 300.0), 20)
        self.assertEqual(blocked.live_seconds(20, None), 20)
        self.assertEqual(blocked.live_seconds(20, -3.0), 1)

    def test_nothing_blocked_or_an_older_node_has_no_card(self) -> None:
        for nodes in (
            (("node-a", None),),
            (("node-a", {"shop": held(0)}),),
            (("node-a", {"other": held(3, ("192.0.2.7", 1000))}),),
        ):
            with self.subTest(nodes=nodes):
                self.assertIsNone(
                    blocked.object_card([reading(*nodes)], cluster="alpha", name="shop")
                )

    def test_nothing_is_blocked_only_when_every_node_has_said_so_lately(self) -> None:
        soon = OBSERVED + timedelta(minutes=1)
        for nodes, said in (
            ((("node-a", None),), False),
            ((("node-a", None), ("node-b", {})), False),
            ((("node-a", {}), ("node-b", None)), False),
            ((("node-a", {}), ("node-b", {})), True),
            ((("node-a", {"other": held(3, ("192.0.2.7", 1000))}), ("node-b", {})), True),
            ((), False),
        ):
            with self.subTest(nodes=nodes):
                self.assertEqual(
                    blocked.is_read(
                        [reading(*nodes)], cluster="alpha", now=soon, stale_after=STALE_AFTER
                    ),
                    said,
                )
        silent = {"name": "node-b", "status": None}
        row = reading(("node-a", {}))
        row.result["nodes"].append(silent)
        self.assertFalse(blocked.is_read([row], cluster="alpha", now=soon, stale_after=STALE_AFTER))
        self.assertFalse(blocked.is_read([], cluster="alpha", now=soon, stale_after=STALE_AFTER))
        self.assertFalse(
            blocked.is_read(
                [reading(("node-a", {}))], cluster="beta", now=soon, stale_after=STALE_AFTER
            )
        )

    def test_an_old_or_failed_reading_is_not_read(self) -> None:
        row = reading(("node-a", {}), ("node-b", {}))
        later = OBSERVED + STALE_AFTER
        self.assertTrue(blocked.is_read([row], cluster="alpha", now=later, stale_after=STALE_AFTER))
        self.assertFalse(
            blocked.is_read(
                [row], cluster="alpha", now=later + timedelta(seconds=1), stale_after=STALE_AFTER
            )
        )
        failed = replace(row, poll_error="timed out")
        self.assertFalse(
            blocked.is_read([failed], cluster="alpha", now=OBSERVED, stale_after=STALE_AFTER)
        )

    def test_the_cluster_counts_name_each_object_once(self) -> None:
        rows = [
            reading(
                ("node-a", {"shop": held(2), "db": held(1), "idle": held(0)}),
                ("node-b", {"shop": held(3)}),
            )
        ]
        self.assertEqual(blocked.cluster_counts(rows, cluster="alpha"), {"db": 1, "shop": 3})

    def test_time_left_reads_as_minutes_and_hours(self) -> None:
        now = OBSERVED
        for left, said in (
            (timedelta(seconds=30), "< 1 min"),
            (timedelta(minutes=27, seconds=40), "27 min"),
            (timedelta(hours=1, minutes=5), "1 h 5 min"),
            (timedelta(hours=2), "2 h"),
        ):
            with self.subTest(said):
                self.assertEqual(blocked.time_left(now + left, now), said)
        self.assertEqual(blocked.time_left(None), "—")


class TheFormSaysHowManyAreBlocked(unittest.TestCase):
    """The mock's line (B271, review 26-10-10 F2): the count after the settings."""

    def test_the_count_ends_the_group_line(self) -> None:
        form = {
            "protocol": "http",
            "block_requests": "300",
            "block_window": "10s",
            "block_for": "30m",
        }

        self.assertEqual(
            form_groups(form, 2)["blocking"].summary,
            "300 requests / 10s → blocked 30m, 404 · 2 blocked",
        )
        self.assertNotIn("blocked ·", form_groups(form)["blocking"].summary)


class TheObjectPageAndTheDashboard(DraftReading, BadgeReading):
    def setUp(self) -> None:
        super().setUp()
        self.queued: list[dict[str, Any]] = []
        self.audited: list[dict[str, Any]] = []

        def queue(_c: object, **fields: Any) -> db.Job:
            self.queued.append(fields)
            return queued(operation="dynamic_unblock", cluster="edge-demo")

        def audit(_c: object, **fields: Any) -> None:
            self.audited.append(fields)

        for patch in (
            mock.patch("haprion_ui.db.queue_job", side_effect=queue),
            mock.patch("haprion_ui.db.record_audit_event", side_effect=audit),
            mock.patch("haprion_ui.db.recent_jobs", return_value=[]),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def writing_client(self, *, role: str = "admin", writes: bool = True) -> Any:
        self.account = replace(self.account, role=role)
        client = self.client(
            replace(
                configuration(),
                demo_fixture=True,
                management_writes=writes,
                clusters=demo.CLUSTERS,
            )
        )
        self.sign_in(client)
        return client

    def post(self, client: Any, **fields: Any) -> Any:
        form: dict[str, Any] = {
            "idempotency_key": KEY,
            auth.CSRF_FIELD: auth.csrf_token(client.cookies[auth.SESSION_COOKIE]),
            "address": ["198.51.100.23", "2001:db8:44::17"],
        }
        form.update(fields)
        return client.post(
            "/proxies/edge-demo/public-web/unblock", data=form, follow_redirects=False
        )

    def test_the_card_lists_the_addresses_with_boxes_and_the_button(self) -> None:
        page = self.writing_client().get("/proxies/edge-demo/public-web")

        card = page.text.split('id="blocked"')[1].split("</article>")[0]
        self.assertIn("<h3>Blocked addresses</h3>", card)
        self.assertIn("2 blocked<", card)
        self.assertIn('value="2001:db8:44::17"', card)
        self.assertIn("edge-a, edge-b", card)
        self.assertIn(">Unblock</button>", card)
        #
        # B424: each row says which limit placed the block, in plain words.
        #
        self.assertIn(">Reason</th>", card)
        self.assertIn('class="reason-column" data-label="Reason">Too many requests</td>', card)
        self.assertIn('class="reason-column" data-label="Reason">Too many errors</td>', card)

    def test_read_only_lists_them_without_boxes(self) -> None:
        page = self.writing_client(writes=False).get("/proxies/edge-demo/public-web")

        card = page.text.split('id="blocked"')[1].split("</article>")[0]
        self.assertIn("198.51.100.23", card)
        self.assertNotIn('name="address"', card)
        self.assertNotIn("Unblock", card)

    def test_the_last_unblock_is_said_as_it_ended(self) -> None:
        for outcome, said in (
            ("partial", "Not every node lifted the last unblock."),
            ("failed", "The last unblock was not made."),
        ):
            with self.subTest(outcome):
                job = replace(
                    queued(operation="dynamic_unblock", cluster="edge-demo"),
                    state=outcome,
                    outcome=outcome,
                    payload={"object": "public-web", "addresses": ["198.51.100.23"]},
                )
                with mock.patch("haprion_ui.db.recent_jobs", return_value=[job]):
                    page = self.writing_client().get("/proxies/edge-demo/public-web")
                self.assertIn(said, page.text)

    def test_an_unblock_in_flight_spins_on_its_own_card_only(self) -> None:
        """Both cards lose their buttons; only the one the job is for says so (26-10-10)."""

        for operation, spinning, still in (
            ("dynamic_unblock", 'id="blocked"', "<h3>Servers</h3>"),
            ("server_state", "<h3>Servers</h3>", 'id="blocked"'),
        ):
            with self.subTest(operation):
                running = replace(queued(operation=operation, cluster="edge-demo"), state="running")
                with mock.patch("haprion_ui.db.recent_jobs", return_value=[running]):
                    page = self.writing_client().get("/proxies/edge-demo/public-web").text
                own = page.split(spinning)[1].split("</header>")[0]
                other = page.split(still)[1].split("</header>")[0]
                self.assertIn('data-busy="edge-demo"', own)
                self.assertNotIn("data-busy", other)
                self.assertNotIn(">Unblock</button>", page)
                self.assertNotIn('name="state" value="drain"', page)

    def test_a_reader_is_shown_the_running_job_and_no_button(self) -> None:
        """The page is drawn again when the job ends only if it says one runs."""

        for operation, spinning in (
            ("dynamic_unblock", 'id="blocked"'),
            ("server_state", "<h3>Servers</h3>"),
        ):
            with self.subTest(operation):
                running = replace(queued(operation=operation, cluster="edge-demo"), state="running")
                with mock.patch("haprion_ui.db.recent_jobs", return_value=[running]):
                    page = (
                        self.writing_client(role="reader").get("/proxies/edge-demo/public-web").text
                    )
                self.assertIn(
                    'data-busy="edge-demo"', page.split(spinning)[1].split("</header>")[0]
                )
                self.assertNotIn('class="action-buttons"', page)

    def test_the_rows_a_running_change_is_about_stay_ticked(self) -> None:
        """The page draws itself again once the job is queued; the choice stays (26-10-31)."""

        first = self.writing_client().get("/proxies/edge-demo/public-web").text
        server = first.split('name="server" value="')[1].split('"')[0]
        for operation, key, chosen, field in (
            ("dynamic_unblock", "addresses", "198.51.100.23", "address"),
            ("server_state", "servers", server, "server"),
        ):
            with self.subTest(operation):
                running = replace(
                    queued(operation=operation, cluster="edge-demo"),
                    state="running",
                    payload={"object": "public-web", key: [chosen]},
                )
                with mock.patch("haprion_ui.db.recent_jobs", return_value=[running]):
                    page = self.writing_client().get("/proxies/edge-demo/public-web").text
                boxes = [
                    box.split(">")[0]
                    for box in page.split(f'<input type="checkbox" name="{field}" ')[1:]
                ]
                held = [box for box in boxes if f'value="{chosen}"' in box]
                self.assertEqual(len(held), 1)
                self.assertIn("checked disabled", held[0])
                others = [box for box in boxes if f'value="{chosen}"' not in box]
                self.assertTrue(others or field == "server")
                for box in others:
                    self.assertNotIn("checked", box)

    def test_a_job_that_does_not_finish_by_itself_does_not_spin_on_its_card(self) -> None:
        """Review 26-10-29 (rig): Held and No worker spun as the operation does."""

        for operation, card in (
            ("dynamic_unblock", 'id="blocked"'),
            ("server_state", "<h3>Servers</h3>"),
        ):
            for stuck in (held_job, workerless_job):
                with self.subTest(operation, state=stuck.__name__):
                    row = stuck(queued(operation=operation, cluster="edge-demo"))
                    with mock.patch("haprion_ui.db.recent_jobs", return_value=[row]):
                        page = self.writing_client().get("/proxies/edge-demo/public-web").text
                    self.assert_not_working(
                        page.split(card)[1].split("</header>")[0], cluster="edge-demo"
                    )

    def test_the_ticked_addresses_are_queued(self) -> None:
        answer = self.post(self.writing_client())

        self.assertEqual(answer.status_code, 303)
        self.assertEqual(answer.headers["location"], "/proxies/edge-demo/public-web")
        self.assertEqual(
            (self.queued[0]["operation"], self.queued[0]["cluster"], self.queued[0]["payload"]),
            (
                "dynamic_unblock",
                "edge-demo",
                {"object": "public-web", "addresses": ["198.51.100.23", "2001:db8:44::17"]},
            ),
        )
        audit = [entry for entry in self.audited if entry["action"] == "queue_job"]
        self.assertEqual(audit[0]["detail"]["operation"], "dynamic_unblock")

    def test_nothing_ticked_queues_nothing(self) -> None:
        answer = self.post(self.writing_client(), address=[])

        self.assertEqual(answer.headers["location"], "/proxies/edge-demo/public-web?blocked=none")
        self.assertEqual(self.queued, [])

    def test_a_busy_cluster_is_said_on_the_page(self) -> None:
        client = self.writing_client()
        with mock.patch("haprion_ui.db.queue_job", side_effect=db.ClusterBusy()):
            answer = self.post(client)

        self.assertEqual(answer.headers["location"], "/proxies/edge-demo/public-web?blocked=busy")
        page = client.get(answer.headers["location"])
        self.assertIn("This cluster is already running a job.", page.text)

    def test_the_notice_has_the_tone_of_what_holds_the_queue(self) -> None:
        """Review 26-10-29 (rig): a held job's notice was drawn as a problem."""

        client = self.writing_client()
        for word, drawn in NOTICE_MARKUP.items():
            with self.subTest(word=word):
                page = client.get(f"/proxies/edge-demo/public-web?blocked={word}").text
                own = html.unescape(page.split('id="blocked"')[1].split("<table")[0])
                self.assertIn(drawn + refusals.BUSY_NOTICES[word], own)

    def test_only_an_admin_with_a_valid_form_may_unblock(self) -> None:
        self.assertEqual(self.post(self.writing_client(role="reader")).status_code, 403)
        client = self.writing_client()
        self.assertEqual(self.post(client, **{auth.CSRF_FIELD: "forged"}).status_code, 403)
        self.assertEqual(self.queued, [])

    def test_the_page_keeps_itself_current_while_the_object_blocks(self) -> None:
        """A block comes and goes on its own time; the card follows it once per poll."""

        from haprion_ui import reading as page_reading

        original = page_reading.read_source

        def demo_rows(request: Any, config: Any, source: Any) -> Any:
            return original(request, replace(config, demo_fixture=True), source)

        self.account = replace(self.account, role="admin")
        config = replace(configuration(), management_writes=True, clusters=demo.CLUSTERS)
        client = self.client(config)
        self.sign_in(client)
        with (
            mock.patch("haprion_ui.pages.proxies.read_source", side_effect=demo_rows),
            mock.patch("haprion_ui.object_reading.read_source", side_effect=demo_rows),
        ):
            page = client.get("/proxies/edge-demo/public-web").text
            with mock.patch.object(demo, "BLOCKED", {}):
                quiet = client.get("/proxies/edge-demo/public-web").text

        self.assertIn(
            f'<meta name="haproxy-live" content="{config.poller.interval_seconds}">', page
        )
        self.assertNotIn('<meta name="haproxy-live"', quiet)

    def test_a_page_whose_object_blocks_by_a_rule_keeps_itself_current_too(self) -> None:
        """Review 26-11-21, U06: a new rule block shows without a reload."""

        from haprion.proxy_model import load_proxy as real_load

        from haprion_ui import reading as page_reading

        original = page_reading.read_source

        def demo_rows(request: Any, config: Any, source: Any) -> Any:
            return original(request, replace(config, demo_fixture=True), source)

        def with_a_block_rule(name: str, document: bytes) -> Any:
            proxy = real_load(name, document)
            rule = real_load(
                "shop",
                b"schema: 1\nname: shop\nhostnames: [shop.example.com]\n"
                b"listen: {protocol: http}\nroutes:\n  - {path: /, backend: web}\n"
                b"backends:\n  web: {balance: roundrobin,"
                b" servers: [{host: 198.51.100.10, port: 80}]}\n"
                b"deny_rules:\n  - {name: scan, mode: block, path: /.env, block_for: 30m}\n",
            ).deny_rules
            return replace(proxy, dynamic_block=None, deny_rules=rule)

        self.account = replace(self.account, role="admin")
        config = replace(configuration(), management_writes=True, clusters=demo.CLUSTERS)
        client = self.client(config)
        self.sign_in(client)
        with (
            mock.patch("haprion_ui.pages.proxies.read_source", side_effect=demo_rows),
            mock.patch("haprion_ui.object_reading.read_source", side_effect=demo_rows),
            mock.patch.object(demo, "BLOCKED", {}),
        ):
            plain = client.get("/proxies/edge-demo/public-web").text
            with mock.patch("haprion_ui.pages.proxies.load_proxy", side_effect=with_a_block_rule):
                ruled = client.get("/proxies/edge-demo/public-web").text

        self.assertNotIn('<meta name="haproxy-live"', plain)
        self.assertIn('<meta name="haproxy-live"', ruled)

    def test_an_object_that_blocks_has_the_card_when_nothing_is_blocked(self) -> None:
        """A log row links to `#blocked`; the anchor is there when the block has ended."""

        from haprion.proxy_model import load_proxy as real_load

        from haprion_ui import reading as page_reading

        original = page_reading.read_source

        def demo_rows(request: Any, config: Any, source: Any) -> Any:
            return original(request, replace(config, demo_fixture=True), source)

        def blocking(name: str, document: bytes) -> Any:
            proxy = real_load(name, document)
            dynamic = real_load(
                "shop",
                b"schema: 1\nname: shop\nhostnames: [shop.example.com]\n"
                b"listen: {protocol: http}\nroutes:\n  - {path: /, backend: web}\n"
                b"backends:\n  web: {balance: roundrobin,"
                b" servers: [{host: 198.51.100.10, port: 80}]}\n"
                b"dynamic_block: {max_requests: 100, block_for: 2h}\n",
            ).dynamic_block
            return replace(proxy, dynamic_block=dynamic, deny_rules=(), deny_paths=None)

        def plain(name: str, document: bytes) -> Any:
            proxy = real_load(name, document)
            return replace(proxy, dynamic_block=None, deny_rules=(), deny_paths=None)

        self.account = replace(self.account, role="admin")
        config = replace(configuration(), management_writes=True, clusters=demo.CLUSTERS)
        client = self.client(config)
        self.sign_in(client)
        with (
            mock.patch("haprion_ui.pages.proxies.read_source", side_effect=demo_rows),
            mock.patch("haprion_ui.object_reading.read_source", side_effect=demo_rows),
            mock.patch.object(demo, "BLOCKED", {}),
        ):
            with mock.patch("haprion_ui.pages.proxies.load_proxy", side_effect=blocking):
                held = client.get("/proxies/edge-demo/public-web").text
            with mock.patch("haprion_ui.pages.proxies.load_proxy", side_effect=plain):
                none = client.get("/proxies/edge-demo/public-web").text

        self.assertIn('id="blocked"', held)
        card = held.split('id="blocked"')[1].split("</article>")[0]
        self.assertIn("<h3>Blocked addresses</h3>", card)
        self.assertIn("Nothing is blocked now", card)
        self.assertNotIn("Unblock", card)
        self.assertNotIn('id="blocked"', none)

    def blocking_page(
        self, *, blocked: Any, query: str = "", recent: list[db.Job] | None = None
    ) -> str:
        """The page of an object that blocks, the nodes reporting `blocked` as given (None: not at all)."""

        from haprion.proxy_model import load_proxy as real_load

        from haprion_ui import reading as page_reading

        original = page_reading.read_source

        def demo_rows(request: Any, config: Any, source: Any) -> Any:
            return original(request, replace(config, demo_fixture=True), source)

        def blocking(name: str, document: bytes) -> Any:
            proxy = real_load(name, document)
            dynamic = real_load(
                "shop",
                b"schema: 1\nname: shop\nhostnames: [shop.example.com]\n"
                b"listen: {protocol: http}\nroutes:\n  - {path: /, backend: web}\n"
                b"backends:\n  web: {balance: roundrobin,"
                b" servers: [{host: 198.51.100.10, port: 80}]}\n"
                b"dynamic_block: {max_requests: 100, block_for: 2h}\n",
            ).dynamic_block
            return replace(proxy, dynamic_block=dynamic, deny_rules=(), deny_paths=None)

        client = self.writing_client()
        with (
            mock.patch("haprion_ui.pages.proxies.read_source", side_effect=demo_rows),
            mock.patch("haprion_ui.object_reading.read_source", side_effect=demo_rows),
            mock.patch.object(demo, "BLOCKED", blocked),
            mock.patch("haprion_ui.pages.proxies.load_proxy", side_effect=blocking),
            mock.patch("haprion_ui.db.recent_jobs", return_value=recent or []),
        ):
            return str(client.get("/proxies/edge-demo/public-web" + query).text)

    def test_the_empty_card_says_nothing_is_blocked_only_for_a_status_that_was_read(self) -> None:
        """A node that does not report `blocked` (an older one) has said nothing about it."""

        read = self.blocking_page(blocked={}).split('id="blocked"')[1].split("</article>")[0]
        unread = self.blocking_page(blocked=None).split('id="blocked"')[1].split("</article>")[0]

        self.assertIn("Nothing is blocked now", read)
        self.assertNotIn("Nothing is blocked now", unread)
        self.assertIn("Not read yet", unread)

    def test_the_empty_card_still_says_how_the_last_unblock_ended(self) -> None:
        """The block can be gone by the time the reading is drawn; the notice is not lost with it."""

        page = self.blocking_page(blocked={}, query="?blocked=none")
        self.assertIn(
            "Tick the addresses first.", page.split('id="blocked"')[1].split("</article>")[0]
        )
        for outcome, said in (
            ("partial", "Not every node lifted the last unblock."),
            ("failed", "The last unblock was not made."),
        ):
            with self.subTest(outcome):
                job = replace(
                    queued(operation="dynamic_unblock", cluster="edge-demo"),
                    state="done",
                    outcome=outcome,
                    payload={"object": "public-web", "addresses": []},
                )
                page = self.blocking_page(blocked={}, recent=[job])
                self.assertIn(said, page.split('id="blocked"')[1].split("</article>")[0])

    def test_a_page_whose_object_blocks_by_denied_paths_keeps_itself_current_too(self) -> None:
        """Review 26-11-24, PW05: the object's own `blocks_on_match`, not the rules alone."""

        from haprion.proxy_model import load_proxy as real_load

        from haprion_ui import reading as page_reading

        original = page_reading.read_source

        def demo_rows(request: Any, config: Any, source: Any) -> Any:
            return original(request, replace(config, demo_fixture=True), source)

        def with_blocked_paths(name: str, document: bytes) -> Any:
            proxy = real_load(name, document)
            denied = real_load(
                "shop",
                b"schema: 1\nname: shop\nhostnames: [shop.example.com]\n"
                b"listen: {protocol: http}\nroutes:\n  - {path: /, backend: web}\n"
                b"backends:\n  web: {balance: roundrobin,"
                b" servers: [{host: 198.51.100.10, port: 80}]}\n"
                b"deny_paths: {mode: block, paths: [/.env]}\n",
            ).deny_paths
            return replace(proxy, dynamic_block=None, deny_rules=(), deny_paths=denied)

        self.account = replace(self.account, role="admin")
        config = replace(configuration(), management_writes=True, clusters=demo.CLUSTERS)
        client = self.client(config)
        self.sign_in(client)
        with (
            mock.patch("haprion_ui.pages.proxies.read_source", side_effect=demo_rows),
            mock.patch("haprion_ui.object_reading.read_source", side_effect=demo_rows),
            mock.patch.object(demo, "BLOCKED", {}),
            mock.patch("haprion_ui.pages.proxies.load_proxy", side_effect=with_blocked_paths),
        ):
            denied = client.get("/proxies/edge-demo/public-web").text

        self.assertIn('<meta name="haproxy-live"', denied)

    def test_the_dashboard_links_the_objects_for_an_admin(self) -> None:
        page = self.writing_client().get("/")

        self.assertIn(
            '2 addresses blocked dynamically: <a href="/proxies/edge-demo/public-web#blocked"',
            page.text,
        )

    def test_a_reader_is_given_the_same_links_as_an_admin(self) -> None:
        page = self.writing_client(role="reader").get("/")

        self.assertIn(
            '2 addresses blocked dynamically: <a href="/proxies/edge-demo/public-web#blocked"',
            page.text,
        )

    def test_a_reader_is_told_a_deploy_is_stopped_on_certificates(self) -> None:
        stop = SimpleNamespace(
            headline="Deploy blocked: node-b is missing example-net", sentence="s"
        )
        with mock.patch("haprion_ui.jobs.certificate_blocks", return_value={"edge-demo": stop}):
            page = self.writing_client(role="reader").get("/").text

        self.assertIn("Deploy blocked: node-b is missing example-net", page)
        self.assertNotIn("Deploy certificates", page)

    def test_a_readers_count_is_on_the_operations_line_not_in_the_header(self) -> None:
        """The header's line ran its traffic figures under it at 1280 px (26-10-12)."""

        page = self.writing_client(role="reader").get("/").text
        card = page.split('class="cluster-header"', 1)[1].split("</article>", 1)[0]
        header, rest = card.split("</header>", 1)

        self.assertNotIn("blocked dynamically", header)
        operations = rest.split('class="operations-line"', 1)[1].split("</footer>", 1)[0]
        self.assertIn("2 addresses blocked dynamically: <a", operations)


if __name__ == "__main__":
    unittest.main()
