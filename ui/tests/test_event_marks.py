"""The VIP's moves and the servers' outages, marked in the traffic graph (26-12-27)."""

from __future__ import annotations

import re
import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest import mock
from zoneinfo import ZoneInfo

from haprion_ui import event_marks, metrics
from haprion_ui.db import EarlierName, NodeEvent
from tests.test_cluster_traffic import ReadingACluster
from tests.test_login import configuration
from tests.test_node_events import node, reading, server

#
# On a ten-minute edge, as `test_deploy_bands` has it, and in one day of the
# reader's clock, which is UTC here.
#
END = datetime(2026, 11, 8, 12, 0, tzinfo=UTC)
START = END - timedelta(hours=24)
BUCKET = timedelta(minutes=10)


def at(clock: str) -> datetime:
    hour, minute, second = (int(part) for part in clock.split(":"))
    return datetime(2026, 11, 8, hour, minute, second, tzinfo=UTC)


def event(
    what: str, when: datetime, subject: str = "web/s2", *, cluster: str = "alpha", **fields: Any
) -> NodeEvent:
    holder = str(fields.pop("node", "node-a"))
    return NodeEvent(1, when, cluster, holder, what, subject, dict(fields))


def moved(when: datetime, to: str, source: str, *, cluster: str = "alpha") -> NodeEvent:
    return NodeEvent(1, when, cluster, to, "vip_moved", "", {"from": source})


def status(verdict: str, *, cluster: str = "alpha", **fields: Any) -> Any:
    """The cluster's newest reading, with `web/s2` in that state."""

    found = reading(node("node-a", owner=True, servers=[server("web", "s2", verdict, **fields)]))
    return SimpleNamespace(cluster=cluster, result=found)


def drawing(*found: NodeEvent, rows: tuple[Any, ...] = ()) -> event_marks.Drawing:
    return event_marks.Drawing.of(found, rows, start=START, end=END, bucket=BUCKET)


def said(*found: NodeEvent, rows: tuple[Any, ...] = ()) -> list[tuple[str, str]]:
    return [
        (mark.heading, mark.detail) for mark in drawing(*found, rows=rows).marks("alpha", "web")
    ]


class InUtc(unittest.TestCase):
    def setUp(self) -> None:
        super().setUp()
        zone = metrics._READER_ZONE.set(ZoneInfo("UTC"))
        self.addCleanup(metrics._READER_ZONE.reset, zone)


class WhatAnOutageSays(InUtc):
    def test_an_outage_is_the_time_between_its_two_events(self) -> None:
        (mark,) = drawing(
            event("server_down", at("03:12:31"), address="192.0.2.11"),
            event("server_up", at("04:21:07"), address="192.0.2.11"),
        ).marks("alpha", "web")

        self.assertEqual((mark.heading, mark.detail), ("s2 (192.0.2.11) down", "03:12:31–04:21:07"))
        #
        # 03:10 to 04:30 of a window from noon to noon: 91 to 99 of 144 buckets.
        #
        self.assertAlmostEqual(mark.x, 91 / 144 * 1000)
        self.assertAlmostEqual(mark.width, 8 / 144 * 1000)
        self.assertEqual(
            mark.events_link,
            "/jobs?view=nodes&cluster=alpha&from=26-11-08+03%3A12&to=26-11-08+04%3A21",
        )

    def test_a_server_whose_address_was_not_kept_is_named_by_its_place(self) -> None:
        self.assertEqual(
            said(event("server_down", at("03:12:31")), event("server_up", at("03:30:00"))),
            [("s2 down", "03:12:31–03:30:00")],
        )

    def test_one_that_began_before_the_window_begins_with_it(self) -> None:
        (mark,) = drawing(event("server_up", at("04:21:07"))).marks("alpha", "web")

        self.assertEqual((mark.heading, mark.detail), ("s2 down", "until 04:21:07"))
        self.assertEqual(mark.left, 0.0)

    def test_one_with_no_end_lasts_only_while_the_reading_says_so(self) -> None:
        """A server taken out of the pool never comes back up, and is not down for ever."""

        down = event("server_down", at("03:12:31"))

        (lasting,) = drawing(down, rows=(status("DOWN"),)).marks("alpha", "web")
        self.assertEqual((lasting.heading, lasting.detail), ("s2 down", "since 03:12:31"))
        self.assertEqual(lasting.right, 100.0)
        self.assertNotIn("&to=", lasting.events_link)
        for rows in ((), (status("UP"),), (status("DOWN", cluster="beta"),)):
            with self.subTest(rows=rows):
                (gone,) = drawing(down, rows=rows).marks("alpha", "web")
                self.assertEqual((gone.heading, gone.detail), ("s2 went down", "03:12:31"))
                self.assertAlmostEqual(gone.width, 1000 / 144)

    def test_a_server_that_took_the_place_over_ends_nobody_else_s_outage(self) -> None:
        old, new = {"address": "192.0.2.11"}, {"address": "192.0.2.99"}
        found = (
            event("server_down", at("02:00:05"), **old),
            event("server_up", at("03:00:05"), **new),
            event("server_down", at("06:00:05"), **new),
        )
        gone = ("s2 (192.0.2.11) went down", "02:00:05")
        self.assertEqual(said(*found), [gone, ("s2 (192.0.2.99) went down", "06:00:05")])
        # The reading's `s2` is at 192.0.2.99 or at another address: whose outage it is follows.
        for address, last in (
            ("192.0.2.99", ("s2 (192.0.2.99) down", "since 06:00:05")),
            ("192.0.2.12", ("s2 (192.0.2.99) went down", "06:00:05")),
        ):
            with self.subTest(address):
                self.assertEqual(
                    said(*found, rows=(status("DOWN", address=address),)), [gone, last]
                )

    def test_a_server_that_goes_up_and_down_is_one_mark_with_a_count(self) -> None:
        flapping = [
            event(what, at("00:41:12") + timedelta(minutes=20 * turn + late))
            for turn in range(14)
            for what, late in (("server_down", 0), ("server_up", 3))
        ]

        self.assertEqual(said(*flapping), [("s2 went down 14 times", "00:41:12–05:04:12")])

    def test_outages_far_apart_are_marks_of_their_own(self) -> None:
        self.assertEqual(
            said(
                event("server_down", at("01:00:00")),
                event("server_up", at("01:01:00")),
                event("server_down", at("02:00:00")),
                event("server_up", at("02:01:00")),
            ),
            [("s2 down", "01:00:00–01:01:00"), ("s2 down", "02:00:00–02:01:00")],
        )

    def test_an_outage_between_two_readings_is_counted(self) -> None:
        self.assertEqual(
            said(event("server_dipped", at("01:00:00"), times="1", now="up")),
            [("s2 went down", "01:00:00")],
        )
        self.assertEqual(
            said(
                event("server_dipped", at("01:00:00"), times="2", now="up"),
                event("server_down", at("01:05:00")),
                event("server_dipped", at("01:06:00"), times="1", now="down"),
                event("server_up", at("01:09:00")),
            ),
            [("s2 went down 4 times", "01:00:00–01:09:00")],
        )

    def test_a_server_down_before_the_window_that_dipped_is_down_since_before(self) -> None:
        """26-12-27: the return was dropped after a dip, and an outage of hours was one moment."""

        dip = event("server_dipped", at("01:00:00"), times="1", now="down")
        later = event("server_dipped", at("05:00:00"), times="2", now="down")
        back = event("server_up", at("06:00:05"))
        for found, rows, expected in (
            ((dip, back), (), ("s2 went down 2 times", "until 06:00:05")),
            ((dip,), (status("DOWN"),), ("s2 went down 2 times", "still down")),
            ((dip,), (), ("s2 went down", "01:00:00")),
            ((dip, later), (), ("s2 went down 3 times", "01:00:00–05:00:00")),
            # The same reading's own `server_down` comes after the dip: it was up before.
            (
                (dip, event("server_down", at("01:00:00")), back),
                (),
                ("s2 went down 2 times", "01:00:00–06:00:05"),
            ),
        ):
            with self.subTest(expected):
                self.assertEqual(said(*found, rows=rows), [expected])

    def test_servers_down_over_the_same_buckets_are_one_mark(self) -> None:
        self.assertEqual(
            said(
                *(event("server_down", at(f"03:12:0{n}"), f"web/s{n}") for n in range(1, 6)),
                *(event("server_up", at(f"03:15:0{n}"), f"web/s{n}") for n in range(1, 6)),
            ),
            [("5 servers down", "s1, s2, s3 and 2 more · 03:12:01–03:15:05")],
        )


class WhoseMarksACardHas(InUtc):
    def test_a_backend_has_its_own_servers_under_its_earlier_names_too(self) -> None:
        found = drawing(
            *(
                event(
                    what,
                    at(clock),
                    f"{pool}/s1",
                    address={"web": "192.0.2.1", "api": "192.0.2.2", "old": "192.0.2.3"}[pool],
                )
                for pool, down, up in (
                    ("web", "01:00:00", "01:05:00"),
                    ("api", "02:00:00", "02:05:00"),
                    ("old", "03:00:00", "03:05:00"),
                )
                for what, clock in (("server_down", down), ("server_up", up))
            )
        )
        earlier = [EarlierName("old", at("04:00:00"))]
        taken = [EarlierName("old", at("02:30:00"))]

        def headings(*asked: Any) -> list[str]:
            return [mark.heading for mark in found.marks("alpha", *asked)]

        self.assertEqual(headings("web"), ["s1 (192.0.2.1) down"])
        self.assertEqual(headings("web", earlier), ["s1 (192.0.2.1) down", "s1 (192.0.2.3) down"])
        self.assertEqual(headings("web", taken), ["s1 (192.0.2.1) down"])
        self.assertEqual(headings(), [])
        self.assertEqual(found.marks("beta", "web"), ())

    def test_the_vip_s_moves_are_on_every_card(self) -> None:
        found = drawing(moved(at("03:12:08"), "node-b", "node-a"))

        for asked in ((), ("web",)):
            with self.subTest(asked=asked):
                (mark,) = found.marks("alpha", *asked)
                self.assertEqual(
                    (mark.kind, mark.heading, mark.detail),
                    ("vip", "VIP moved to node-b", "from node-a · 03:12:08"),
                )
                self.assertAlmostEqual(mark.x, (15 * 3600 + 12 * 60 + 8) / 86400 * 1000)
                self.assertLess(mark.left, mark.x / 10)
                self.assertGreater(mark.right, mark.x / 10)

    def test_moves_within_one_bucket_are_one_line(self) -> None:
        self.assertEqual(
            said(
                moved(at("03:12:08"), "node-b", "node-a"),
                moved(at("03:14:00"), "node-a", "node-b"),
                moved(at("03:21:00"), "node-b", "node-a"),
            ),
            [
                ("VIP moved 2 times", "last to node-a · 03:12:08–03:14:00"),
                ("VIP moved to node-b", "from node-a · 03:21:00"),
            ],
        )

    def test_more_than_is_read_begins_where_the_reading_does(self) -> None:
        """An end whose beginning was not read is not drawn from the window's start."""

        found = [
            moved(at("03:00:00"), "node-b", "node-a"),
            event("server_up", at("04:00:00")),
        ]
        with mock.patch.object(event_marks, "TRAFFIC_EVENTS_BOUND", 2):
            marks = drawing(*found).marks("alpha", "web")

        self.assertEqual(marks[0].left, round(90 / 144 * 100, 2))


class ThePagesDrawThem(ReadingACluster):
    def setUp(self) -> None:
        super().setUp()
        now = datetime.now(UTC)
        self.asked: dict[str, Any] = {}
        self.happened = [
            event("server_down", now - timedelta(hours=3), "mgd-shop-web/s2", cluster="edge-demo"),
            event("server_up", now - timedelta(hours=2), "mgd-shop-web/s2", cluster="edge-demo"),
            moved(now - timedelta(hours=1), "edge-b", "edge-a", cluster="edge-demo"),
        ]
        patch = mock.patch("haprion_ui.db.traffic_events", side_effect=self._happened)
        patch.start()
        self.addCleanup(patch.stop)

    def _happened(self, _connection: object, **asked: Any) -> list[NodeEvent]:
        self.asked = asked
        return self.happened

    def test_the_cluster_s_page_marks_each_card_with_its_own(self) -> None:
        page = self.page().text  # type: ignore[attr-defined]
        cards = page.split('<div class="traffic-card">')[1:]

        self.assertEqual(self.asked["clusters"], ["edge-demo"])
        self.assertEqual(self.asked["until"] - self.asked["since"], timedelta(hours=24))
        self.assertGreater(len(cards), 3)
        self.assertEqual(sum('class="down-bands"' in card for card in cards), 1)
        self.assertTrue(all(card.count('class="vip-line"') == 1 for card in cards))
        (card,) = (card for card in cards if 'class="down-bands"' in card)
        told = re.findall(r"<p data-start=[^>]* hidden>(.*?)</p>", card)
        self.assertEqual(len(told), 2)
        self.assertIn("<strong>s2 down</strong>", told[0])
        self.assertIn("<strong>VIP moved to edge-b</strong> · from edge-a", told[1])
        self.assertIn('<a href="/jobs?view=nodes&amp;cluster=edge-demo&amp;from=', told[0])

    def test_a_proxy_s_page_has_only_its_own_servers(self) -> None:
        now = datetime.now(UTC)
        for pool, expected in (("web", 1), ("somebody-elses", 0)):
            with self.subTest(pool=pool):
                self.happened = [
                    event(
                        "server_down", now - timedelta(hours=1), f"{pool}/s2", cluster="edge-demo"
                    )
                ]
                with mock.patch("haprion_ui.db.read_draft", return_value=None):
                    client = self.client(replace(configuration(), demo_fixture=True))
                    self.sign_in(client)
                    page = client.get("/proxies/edge-demo/public-web").text
                self.assertEqual(page.count('class="down-bands"'), expected)


if __name__ == "__main__":
    unittest.main()
