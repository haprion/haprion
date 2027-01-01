"""The headings over the racks: what each orders the rows by, and what is remembered of it."""

from __future__ import annotations

import re
from html import unescape
from types import SimpleNamespace
from typing import Any
from unittest import mock

from haprion_ui import objects, panel, proxies
from haprion_ui.db import ReviewView
from tests.panel_world import RESTRICTED, document
from tests.test_panel import PanelTestCase
from tests.test_panel_editor import TCP
from tests.test_panel_proxy_browser import ENGINE

SITE = "manager.example.com"
SERVED = "listen:\n  protocol: https\n"


def at(name: str, vip: str = "", *, servers: int = 1, extra: str = "") -> str:
    text = document(name, servers=servers, extra=extra)
    return text.replace(SERVED, f"{SERVED}  vip: {vip}\n") if vip else text


def waf(mode: str) -> str:
    return f"waf: {{mode: {mode}}}\n"


def limit(requests: int) -> str:
    return f"rate_limit: {{max_requests: {requests}, window: 10s}}\n"


class TheHeadingsOfARack(PanelTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.alpha.waf = ENGINE
        self.alpha.vips = {"near": "192.0.2.9", "far": "192.0.2.100"}
        self.alpha.versions[6] = {
            "ant": at("ant", "far", extra=waf("log") + limit(100)),
            "bee": at("bee", servers=2, extra=RESTRICTED + waf("block") + limit(20)),
            "cat": at("cat", "near"),
            "dog": at("dog", extra="maintenance: {message: Back soon}\n" + waf("block")),
            "elk": at("elk", "near", extra=waf("block")),
            "stream": TCP,
        }

    def order(self, query: str = "", client: Any = None, cluster: str = "alpha") -> list[str]:
        html = str((client or self.chosen()).get(f"/panel{query}").text)
        rack = html.partition(f'data-panel-rack="{cluster}"')[2].partition("</section>")[0]
        return re.findall(r'data-panel-row="([^"]+)"', rack)

    def test_the_address_is_the_order_without_a_choice_and_turns_round(self) -> None:
        plain = ["ant", "bee", "cat", "dog", "elk", "stream"]
        self.assertEqual(self.order(), plain)
        self.assertEqual(self.order("?sort=address"), plain)
        self.assertEqual(self.order("?sort=-address"), plain[::-1])

    def test_a_vip_is_ordered_as_a_number_and_drawn_on_the_row(self) -> None:
        found = self.order("?sort=vip")
        self.assertEqual(found[:2], ["cat", "elk"])
        self.assertEqual(found[-1], "ant")
        self.assertEqual(self.order("?sort=-vip")[0], "ant")
        rows = self.rows(self.page("?sort=vip"))
        self.assertIn('<span class="panel-vip" title="VIP near">192.0.2.9</span>', rows["cat"])
        self.assertIn('title="VIP main (default)">192.0.2.20</span>', rows["bee"])

    def test_a_protection_begins_with_those_without_it(self) -> None:
        # `dog` is out of service and `stream` can have none: no box is drawn for either.
        self.assertEqual(self.order("?sort=waf"), ["cat", "ant", "bee", "elk", "dog", "stream"])
        self.assertEqual(self.order("?sort=-waf"), ["bee", "elk", "ant", "cat", "dog", "stream"])
        found = self.order("?sort=limits")
        self.assertEqual([one for one in found if one in ("ant", "bee")], ["bee", "ant"])
        self.assertEqual(found[0], "cat")
        self.assertEqual(found[-1], "dog")
        self.assertEqual(self.order("?sort=-access")[0], "bee")

    def test_health_begins_with_those_that_no_server_answers_for(self) -> None:
        self.alpha.down = {"elk"}
        self.assertEqual(self.order("?sort=health")[0], "elk")
        self.assertEqual(self.order("?sort=-health")[-1], "elk")
        # An earlier version has no lamps: its rows, and those that came since, stand by address.
        self.assertEqual(
            self.order("?time=-1&sort=health"),
            sorted({*self.alpha.versions[5], *self.alpha.versions[6]}),
        )

    def test_one_written_by_hand_has_only_its_address(self) -> None:
        by_hand = SimpleNamespace(
            name="legacy",
            hostnames=("zzz.example.com",),
            protocol="https",
            ports=(443,),
            backends=(),
        )
        with mock.patch.object(objects, "unmanaged_only", return_value=(by_hand,)):
            self.assertEqual(self.order()[-1], "legacy")
            self.assertEqual(self.order("?sort=-address")[0], "legacy")
            for heading in panel.HEADINGS:
                if heading != "address":
                    for sort in (heading, f"-{heading}"):
                        with self.subTest(sort):
                            self.assertEqual(self.order(f"?sort={sort}")[-1], "legacy")

    def test_what_next_takes_away_has_no_protection_to_be_ordered_by(self) -> None:
        self.alpha.save("cat", None)
        self.assertEqual(self.order("?time=next&sort=waf")[-3:], ["cat", "dog", "stream"])
        self.alpha.save("bee", at("bee"))
        self.assertEqual(self.order("?time=next&sort=waf")[0], "bee", "as the row is drawn")
        self.assertEqual(self.order("?sort=waf")[0], "cat", "and Now has it as it runs")

    def test_every_page_is_of_the_whole_rack_in_that_order(self) -> None:
        with mock.patch.object(proxies, "PAGE_SIZE", 2):
            whole = ["cat", "ant", "bee", "elk", "dog", "stream"]
            html = self.page("?sort=waf&page-alpha=2")
            self.assertEqual(list(self.rows(html)), whole[2:4])
            self.assertIn("/panel?page-alpha=3&amp;sort=waf", html)
            # Another order is read from its beginning.
            heading = re.search(r'href="([^"]+)" data-panel-sort="vip"', html)
            self.assertEqual(unescape(heading[1]) if heading else "", "/panel?sort=vip")

    def test_the_choice_is_remembered_and_what_keeps_a_page_current_is_none(self) -> None:
        client = self.chosen()
        kept = panel.SORTS.cookie
        self.order("?sort=vip", client)
        self.assertEqual(client.cookies.get(kept), "vip")
        self.assertEqual(self.order("", client)[:2], ["cat", "elk"])
        answer = client.get("/panel?sort=-waf", headers={"X-Haprion-Refresh": "1"})
        self.assertIn('aria-label="WAF, descending"', answer.text)
        self.assertEqual(client.cookies.get(kept), "vip")
        self.order("?sort=nonsense", client)
        self.assertEqual(client.cookies.get(kept), "vip")
        self.assertEqual(self.order("?sort=address", client)[0], "ant")
        self.assertEqual(client.cookies.get(kept), "address")
        client.cookies.set(kept, "nonsense", domain=SITE, path="/panel")
        self.assertEqual(client.get("/panel").status_code, 200)

    def test_it_is_kept_to_a_proxy_and_back(self) -> None:
        html = self.page("?sort=vip&q=c")
        self.assertIn('href="/panel/alpha/cat?q=c&amp;sort=vip"', html)
        opened = str(self.chosen().get("/panel/alpha/cat?q=c&sort=vip").text)
        self.assertIn("/panel?q=c&amp;sort=vip&amp;at=alpha%2Fcat", opened)

    def test_every_order_of_the_classic_list_has_its_place(self) -> None:
        """A heading that is added there is to be thought of here."""

        here = {
            "name": "address",
            "hosts": "address",
            "address": "vip",
            "health": "health",
            # On the tape (`tcp 5432`), and the band of one that is written by hand.
            "protocol": None,
            "ownership": None,
        }
        self.assertEqual({column.name for column in proxies.TABLE.columns}, set(here))
        self.assertLessEqual({name for name in here.values() if name}, set(panel.HEADINGS))

    def test_a_heading_says_what_is_drawn_under_it(self) -> None:
        html = self.page()
        headings = html.partition('data-panel-live="columns"')[2].partition("data-panel-rows")[0]
        self.assertEqual(
            re.findall(r">([^<>]+)(?:<span aria-hidden=\"true\">.</span>)?</a>", headings),
            list(panel.HEADINGS.values()),
        )


class TheTabsOverTheProxies(PanelTestCase):
    def setUp(self) -> None:
        super().setUp()
        for name, value in (("review_state", ({}, ReviewView())), ("read_pool_requests", {})):
            patch = mock.patch(f"haprion_ui.db.{name}", return_value=value)
            patch.start()
            self.addCleanup(patch.stop)

    def test_the_heading_and_the_tabs_are_the_panel_s_in_all_three(self) -> None:
        client = self.chosen()
        for path, current in (
            ("/panel", "All proxies"),
            ("/proxies/review", "Protection review"),
            ("/proxies/last-request", "Last request"),
        ):
            with self.subTest(path):
                html = str(client.get(path).text).partition("<main")[2]
                self.assertEqual(re.findall("<h1>(.*?)</h1>", html), ["Panel"])
                self.assertEqual(html.count('aria-label="Proxy views"'), 1)
                chosen = re.findall(r'aria-current="true"><span>([^<]+?) ?<', html)
                self.assertEqual(chosen, [current])
                self.assertEqual(
                    re.findall(r'<a href="(/panel|/proxies/[a-z-]+)"[^>]*><span>', html),
                    ["/panel", "/proxies/review", "/proxies/last-request"],
                )

    def test_the_classic_pages_have_their_own(self) -> None:
        client = self.open()
        for path in ("/proxies", "/proxies/review", "/proxies/last-request"):
            with self.subTest(path):
                html = str(client.get(path).text)
                self.assertEqual(re.findall("<h1>(.*?)</h1>", html), ["Proxies"])
                self.assertNotIn("panel-tabs", html)
