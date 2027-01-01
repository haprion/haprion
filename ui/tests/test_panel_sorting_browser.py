"""The headings of a rack and the tabs over it, in a browser."""

from __future__ import annotations

from typing import Any
from unittest import mock

from haprion_ui import panel
from haprion_ui.db import ReviewView
from tests.panel_world import document
from tests.test_panel_browser import SITE, PanelBrowserCase
from tests.test_panel_proxy_browser import ENGINE

HEADING = "#cluster-alpha [data-panel-sort$={}]"
FIRST = "#cluster-alpha [data-panel-row]"


class SortingInABrowser(PanelBrowserCase):
    def setUp(self) -> None:
        super().setUp()
        self.alpha.waf = ENGINE
        self.alpha.versions[5]["app-30"] = document("app-30", extra="waf: {mode: block}\n")
        for name, value in (("review_state", ({}, ReviewView())), ("read_pool_requests", {})):
            patch = mock.patch(f"haprion_ui.db.{name}", return_value=value)
            patch.start()
            self.addCleanup(patch.stop)

    def first(self, page: Any) -> str:
        return str(page.locator(FIRST).first.get_attribute("data-panel-row"))

    def test_a_click_orders_the_rows_where_they_are(self) -> None:
        page = self.open()
        self.chosen(page, lambda: page.click(HEADING.format("waf")))
        self.chosen(page, lambda: page.click(HEADING.format("waf")))
        self.assertEqual(self.first(page), "app-30")
        self.assertEqual(
            page.locator(HEADING.format("waf")).get_attribute("aria-label"), "WAF, descending"
        )
        self.assertTrue(page.url.endswith("/panel?sort=-waf"))
        self.assertEqual(len(self.gone), 1, "the page was never left")
        self.assertEqual(self.app.cookies.get(panel.SORTS.cookie), "-waf")
        # Under the keyboard still, and with the filter.
        self.assertEqual(page.evaluate("document.activeElement.dataset.panelSort"), "waf")
        self.chosen(page, lambda: page.fill(".panel-filter [name=q]", "app-3"))
        self.assertEqual(self.first(page), "app-30")
        # Written as the panel writes it: the way back is told from it.
        asked = panel.asked([("sort", "-waf"), ("q", "app-3")])
        self.assertEqual(page.url.removeprefix(SITE), asked.address)
        page.reload()
        self.assertEqual(self.first(page), "app-30")

    def test_another_tab_s_choice_moves_nothing_here(self) -> None:
        page = self.open()
        other = self.open("/panel?sort=-waf")
        self.assertEqual(self.first(other), "app-30")
        self.chosen(
            page, lambda: page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        )
        self.assertEqual(self.first(page), "app-00")
        self.assertEqual(self.app.cookies.get(panel.SORTS.cookie), "-waf", "and it is remembered")

    def test_next_keeps_its_order_until_it_is_shown(self) -> None:
        page = self.open("/panel?time=next&sort=-waf")
        self.alpha.save("app-07", document("app-07", extra="waf: {mode: block}\n"), by="anna")
        self.chosen(
            page, lambda: page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        )
        rows = page.locator(FIRST)
        self.assertEqual(rows.nth(1).get_attribute("data-panel-row"), "app-00")
        page.click("[data-panel-show]")
        self.assertEqual(rows.nth(0).get_attribute("data-panel-row"), "app-07")

    def test_the_way_back_finds_the_place_in_an_order_that_was_remembered(self) -> None:
        self.app.cookies.set(
            panel.SORTS.cookie, "-waf", domain="manager.example.com", path="/panel"
        )
        page = self.open(height=600)
        page.evaluate("window.scrollTo(0, 420)")
        row = page.locator('#cluster-alpha [data-panel-row="app-12"]')
        stood = row.bounding_box()["y"]
        row.locator('[data-panel-part="name"]').click()
        page.wait_for_selector("[data-open]")
        page.click("[data-panel-live=back] a")
        page.wait_for_selector("#cluster-alpha [data-panel-row=app-13]")
        self.assertIn("sort=-waf", page.url)
        self.assertAlmostEqual(row.bounding_box()["y"], stood, delta=1)

    def test_next_by_health_follows_the_servers(self) -> None:
        page = self.open("/panel?time=next&sort=health")
        self.assertEqual(self.first(page), "app-00")
        self.alpha.down.add("app-07")
        self.poll(page)
        self.assertEqual(self.first(page), "app-07")
        self.assertEqual(page.locator("[data-panel-show]").count(), 0, "no setting has changed")
        # With something to be shown, the rows stand until it is.
        self.alpha.save("app-09", document("app-09", extra="waf: {mode: block}\n"), by="anna")
        self.alpha.down.add("app-02")
        self.poll(page)
        self.assertEqual(self.first(page), "app-07")
        page.click("[data-panel-show]")
        self.assertEqual(self.first(page), "app-02")

    def test_the_tabs_stand_still(self) -> None:
        page = self.window(width=1280)
        places = []
        for path in ("/panel", "/proxies/review", "/proxies/last-request"):
            page.goto(f"{SITE}{path}")
            page.evaluate("document.fonts.ready")
            places.append(
                [
                    page.locator(part).bounding_box()
                    for part in (".page-heading h1", "[aria-label='Proxy views']")
                ]
            )
        self.assertEqual(places[1], places[0])
        self.assertEqual(places[2], places[0])
