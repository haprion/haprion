"""*Proxies > No traffic*: who is listed, what a row says, and what is said while the history is short."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from unittest import TestCase, mock

from haprion_ui import no_traffic
from haprion_ui.db import ClusterObjects, PoolRequest, ReviewView
from haprion_ui.proxies import ProxyView
from tests.test_editor_page import OBJECTS, EditorTestCase
from tests.test_protection_review_page import inventory

NOW = datetime(2027, 7, 1, 12, 0, tzinfo=UTC)
START = NOW - timedelta(days=200)


def ago(days: float) -> datetime:
    return NOW - timedelta(days=days)


def log(days: float, client: str = "198.51.100.23") -> PoolRequest:
    return PoolRequest("log", START, None, ago(days), client)


def counter(days: float | None, *, since: datetime = START) -> PoolRequest:
    if days is None:
        return PoolRequest("counter", since)
    return PoolRequest("counter", since, ago(days) - timedelta(minutes=1), ago(days))


def proxy(name: str, *pools: str, hosts: Sequence[str] = (), port: int = 443) -> ProxyView:
    return ProxyView(name, "https", False, True, tuple(hosts), (port,), len(pools), pools)


def seen(
    proxies: Sequence[ProxyView], pools: Mapping[str, Sequence[PoolRequest]], days: int = 90
) -> no_traffic.View:
    return no_traffic.view(
        [("alpha", 0, "healthy")], {}, {"alpha": proxies}, {"alpha": pools}, days=days, now=NOW
    )


class WhenAProxyWasLastAsked(TestCase):
    def test_the_log_s_visitor_is_named_when_the_counters_saw_the_same_request(self) -> None:
        found = no_traffic.last_request([(log(97), counter(97))])

        self.assertEqual(found, no_traffic.LastRequest(START, ago(97), "198.51.100.23"))

    def test_a_request_the_log_does_not_hold_has_no_visitor(self) -> None:
        """`Not logged from`: the counters saw it, the log's own newest is long before."""

        found = no_traffic.last_request([(log(97), counter(3))])

        self.assertEqual(found, no_traffic.LastRequest(START, ago(3), None))

    def test_the_newest_of_a_proxy_s_pools_is_the_proxy_s(self) -> None:
        found = no_traffic.last_request([(log(97), counter(97)), (log(5, "192.0.2.5"), counter(5))])

        self.assertEqual(found, no_traffic.LastRequest(START, ago(5), "192.0.2.5"))

    def test_nothing_known_is_not_nothing_asked(self) -> None:
        self.assertIsNone(no_traffic.last_request([]))
        self.assertEqual(no_traffic.last_request([(counter(None),)]), no_traffic.LastRequest(START))


class WhoIsListed(TestCase):
    def test_those_quiet_for_the_whole_choice_by_name(self) -> None:
        proxies = [
            proxy("wiki", "wiki", hosts=("wiki.example.com", "docs.example.com")),
            proxy("busy", "busy"),
            proxy("ldap", "ldap", port=636),
            proxy("never", "never"),
            proxy("young", "young"),
            proxy("unknown"),
        ]
        pools = {
            "wiki": (log(97), counter(97)),
            "busy": (log(89.9), counter(89.9)),
            "ldap": (counter(131),),
            "never": (counter(None),),
            "young": (counter(None, since=ago(89)),),
        }

        (alpha,) = seen(proxies, pools).shown

        self.assertEqual([row.name for row in alpha.rows], ["ldap", "never", "wiki"])
        self.assertEqual(alpha.detail, "3 of 6 proxies")
        self.assertEqual(
            [row.hosts for row in alpha.rows][::2], ["636", "wiki.example.com, docs.example.com"]
        )
        self.assertEqual([row.days for row in alpha.rows][::2], [131, 97])

    def test_a_shorter_history_points_at_nobody_and_says_when_it_is_long_enough(self) -> None:
        reading = seen([proxy("never", "never")], {"never": (counter(None),)}, days=365)

        self.assertEqual(reading.shown, ())
        self.assertEqual(
            reading.notices, (no_traffic.Notice(("alpha",), START, START + timedelta(days=365)),)
        )
        self.assertEqual(
            seen([proxy("new", "new")], {}).notices, (no_traffic.Notice(("alpha",), None, None),)
        )

    def test_a_cluster_without_proxies_waits_for_nothing(self) -> None:
        reading = seen([], {})

        self.assertEqual([cluster.detail for cluster in reading.shown], ["No proxies"])
        self.assertEqual(reading.notices, ())

    def test_an_address_with_another_choice_is_the_usual_one(self) -> None:
        self.assertEqual(
            [no_traffic.chosen_days(asked) for asked in ("30", "365", "", "31", "x")],
            [30, 365, 90, 90, 90],
        )


class ThePage(EditorTestCase):
    def page(self, pools: Mapping[str, Sequence[PoolRequest]], address: str = "") -> str:
        with (
            mock.patch("haprion_ui.db.review_state", return_value=({}, ReviewView())),
            mock.patch("haprion_ui.db.cluster_inventories", return_value=[inventory("by-hand")]),
            mock.patch("haprion_ui.db.cluster_objects", return_value=[self.stored()]),
            mock.patch("haprion_ui.db.read_pool_requests", return_value=pools),
        ):
            answer = self.editor().get(f"/proxies/no-traffic{address}")
        self.assertEqual(answer.status_code, 200)
        return str(answer.text)

    @staticmethod
    def stored() -> ClusterObjects:
        """alpha's `shop`, with the name its pool has on the nodes."""

        entry = {**OBJECTS.result["objects"][0], "runtime_backends": ["web"]}
        return replace(OBJECTS, result={**OBJECTS.result, "objects": [entry]})

    def test_a_row_opens_its_proxy_and_says_when_and_who(self) -> None:
        now = datetime.now(UTC)
        at = now - timedelta(days=97, hours=1)
        known = PoolRequest("log", now - timedelta(days=300), None, at, "203.0.113.77")
        page = self.page({"web": (known,)})

        row = re.search(r'<tr data-href="/proxies/alpha/shop">.*?</tr>', page, re.S)
        if row is None:
            self.fail("shop is not listed")
        self.assertIn("97 days ago", row[0])
        self.assertIn("203.0.113.77", row[0])
        self.assertIn("shop.example.com", row[0])
        self.assertIn('<a href="/proxies/no-traffic?days=90" class="is-current"', page)
        self.assertNotIn("preview-notice", page)
        self.assertNotIn("days ago", self.page({"web": (known,)}, "?days=180"))

    def test_none_says_since_when(self) -> None:
        since = datetime.now(UTC) - timedelta(days=120)
        page = self.page({"web": (PoolRequest("counter", since),)})

        self.assertIn('data-label="Last request">None<', page)
        self.assertIn(f"since {since:%y-%m}", page)

    def test_a_short_history_is_one_line_and_no_table(self) -> None:
        page = self.page({"web": (PoolRequest("counter", datetime.now(UTC)),)})

        self.assertIn("Requests are counted from ", page)
        self.assertIn("90 days is reached on ", page)
        self.assertNotIn("no-traffic-table", page)
        self.assertIn("No requests are counted yet.", self.page({}))
