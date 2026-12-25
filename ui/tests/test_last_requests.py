"""*Proxies > Last request*: the order, what a row says, and the pages of a long list."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from unittest import TestCase, mock

from haprion_ui import last_requests, proxies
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
    listed: Sequence[ProxyView],
    pools: Mapping[str, Sequence[PoolRequest]],
    sort: str = last_requests.TABLE.default,
    page: int = 1,
) -> last_requests.Cluster:
    (alpha,) = last_requests.view(
        [("alpha", 0, "healthy")],
        {},
        {"alpha": listed},
        {"alpha": pools},
        now=NOW,
        sort=sort,
        paging={"alpha": page},
    )
    return alpha


class WhenAProxyWasLastAsked(TestCase):
    def test_the_log_s_visitor_is_named_when_the_counters_saw_the_same_request(self) -> None:
        found = last_requests.last_request([(log(97), counter(97))])

        self.assertEqual(found, last_requests.LastRequest(START, ago(97), "198.51.100.23"))

    def test_a_request_the_log_does_not_hold_has_no_visitor(self) -> None:
        """`Not logged from`: the counters saw it, the log's own newest is long before."""

        found = last_requests.last_request([(log(97), counter(3))])

        self.assertEqual(found, last_requests.LastRequest(START, ago(3), None))

    def test_the_newest_of_a_proxy_s_pools_is_the_proxy_s(self) -> None:
        found = last_requests.last_request(
            [(log(97), counter(97)), (log(5, "192.0.2.5"), counter(5))]
        )

        self.assertEqual(found, last_requests.LastRequest(START, ago(5), "192.0.2.5"))

    def test_nothing_known_is_not_nothing_asked(self) -> None:
        self.assertIsNone(last_requests.last_request([]))
        self.assertEqual(
            last_requests.last_request([(counter(None),)]), last_requests.LastRequest(START)
        )


class TheList(TestCase):
    LISTED = (
        proxy("busy", "busy", hosts=("busy.example.com",)),
        proxy("fresh", "fresh"),
        proxy("ldap", "ldap", port=636),
        proxy("never", "never"),
        proxy("wiki", "wiki", hosts=("wiki.example.com", "docs.example.com")),
    )
    POOLS: Mapping[str, Sequence[PoolRequest]] = {
        "wiki": (log(97), counter(97)),
        "busy": (log(0, "192.0.2.9"), counter(0)),
        "ldap": (counter(1),),
        "never": (counter(None),),
    }

    def names(self, sort: str) -> list[str]:
        return [row.name for row in seen(self.LISTED, self.POOLS, sort).rows]

    def test_everybody_is_listed_the_longest_without_a_request_first(self) -> None:
        """One never asked has been without since the day it is counted from; one not counted is last."""

        alpha = seen(self.LISTED, self.POOLS)

        self.assertEqual(
            [(row.name, row.last) for row in alpha.rows],
            [
                ("never", "None"),
                ("wiki", "97 days ago"),
                ("ldap", "1 day ago"),
                ("busy", "Today"),
                ("fresh", ""),
            ],
        )
        self.assertEqual(alpha.detail, "5 proxies")

    def test_every_column_sorts_and_turns_round_with_a_missing_value_last(self) -> None:
        self.assertEqual(self.names("-last"), ["busy", "ldap", "wiki", "never", "fresh"])
        self.assertEqual(self.names("time"), ["never", "wiki", "ldap", "busy", "fresh"])
        self.assertEqual(self.names("-name"), ["wiki", "never", "ldap", "fresh", "busy"])
        self.assertEqual(self.names("hosts")[-2:], ["busy", "wiki"])
        self.assertEqual(self.names("from")[:2], ["busy", "wiki"])
        self.assertEqual(self.names("-from")[:2], ["wiki", "busy"])

    def test_the_days_are_the_calendar_s(self) -> None:
        """Eleven at night yesterday is not today, ten hours later."""

        local = NOW.astimezone()
        evening = local.replace(hour=23, minute=0) - timedelta(days=1)
        morning = local.replace(hour=9, minute=0)
        (row,) = last_requests.view(
            [("alpha", 0, "healthy")],
            {},
            {"alpha": [proxy("late", "late")]},
            {"alpha": {"late": (PoolRequest("log", START, None, evening, "192.0.2.5"),)}},
            now=morning,
        )[0].rows

        self.assertEqual(row.last, "1 day ago")

    def test_a_long_list_has_pages(self) -> None:
        listed = [proxy(f"p{number:03}", "none") for number in range(proxies.PAGE_SIZE + 5)]

        second = seen(listed, {}, page=2)

        self.assertEqual((second.page, second.pages, second.first), (2, 2, proxies.PAGE_SIZE + 1))
        self.assertEqual([row.name for row in second.rows][0], f"p{proxies.PAGE_SIZE:03}")
        self.assertEqual(len(second.rows), 5)
        self.assertEqual(seen(listed, {}, page=9).page, 2)

    def test_a_cluster_without_proxies_says_so(self) -> None:
        self.assertEqual(seen([], {}).detail, "No proxies")


class ThePage(EditorTestCase):
    def page(self, pools: Mapping[str, Sequence[PoolRequest]], address: str = "") -> str:
        with (
            mock.patch("haprion_ui.db.review_state", return_value=({}, ReviewView())),
            mock.patch("haprion_ui.db.cluster_inventories", return_value=[inventory("by-hand")]),
            mock.patch("haprion_ui.db.cluster_objects", return_value=[self.stored()]),
            mock.patch("haprion_ui.db.read_pool_requests", return_value=pools),
        ):
            answer = self.editor().get(f"/proxies/last-request{address}")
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
        self.assertNotIn("preview-notice", page)

    def test_none_says_since_when(self) -> None:
        since = datetime.now(UTC) - timedelta(days=12)
        page = self.page({"web": (PoolRequest("counter", since),)})

        self.assertIn('data-label="Last request">None<', page)
        self.assertIn(f"since {since:%y-%m}", page)

    def test_each_heading_sorts_and_the_chosen_one_carries_the_arrow(self) -> None:
        page = self.page({})

        self.assertIn(
            '<th aria-sort="descending"><a class="sort-link" href="/proxies/last-request?sort=-last">',
            page,
        )
        for column in ("name", "hosts", "time", "from"):
            self.assertIn(f'href="/proxies/last-request?sort={column}"', page)
        self.assertIn('aria-sort="ascending"', self.page({}, "?sort=name"))
