"""Work that goes through several places of the panel view, and back to where it began (B642)."""

from __future__ import annotations

from typing import Any
from unittest import mock

from haprion_ui import db, view_choice
from tests.panel_world import document
from tests.test_panel_browser import SITE, PanelBrowserCase
from tests.test_panel_logs import logged


class ChainCase(PanelBrowserCase):
    def setUp(self) -> None:
        super().setUp()
        self.app = logged(self)
        self.app.cookies.set(view_choice.COOKIE, view_choice.PANEL, domain="manager.example.com")
        self.queued: list[dict[str, Any]] = []

        def queue(_connection: Any, **values: Any) -> db.Job:
            self.queued.append(values)
            cluster = self.world.clusters[values["cluster"]]
            cluster.job("running", values["operation"])
            return cluster.jobs[0]

        for name, value in {
            "queue_job": queue,
            "record_audit_event": mock.Mock(),
            "deploys_carrying": mock.Mock(return_value={}),
        }.items():
            self.enterContext(mock.patch.object(db, name, value))


class FromAProxyAndBack(ChainCase):
    def test_a_finding_is_allowed_and_published_and_the_proxy_is_still_open(self) -> None:
        page = self.open("/panel?time=next&q=cluster:alpha+shop")
        page.click('[data-panel-row=shop] a[href*="/panel/alpha/shop"]')
        page.wait_for_url("**/panel/alpha/shop?*")
        there = page.url
        page.click('main a[href^="/waf?"]')
        page.click('.waf-views a[href*="view=findings"]')
        page.wait_for_url("**/waf?view=findings&*")
        page.click('.finding-card a[href^="/waf/allow"]')
        page.fill('dialog[open] input[name="reason"]', "Search")
        page.click('dialog button[type="submit"]')
        page.wait_for_selector(".notice-done")
        self.assertIn("reason: Search", self.alpha.layers[0].yaml)

        page.click(".frame-changes")
        page.fill("dialog[open] [name=comment]", "Allow the search")
        page.click("dialog >> text=/Publish 1 change/")
        page.wait_for_selector("dialog[open]", state="detached")
        (sent,) = self.queued
        self.assertEqual(sent["operation"], "changes_publish")
        self.assertEqual(sent["payload"]["comment"], "Allow the search")
        self.alpha.publish("operator", shop=self.alpha.layers[0].yaml)
        self.alpha.layers = []
        self.alpha.job("done", "changes_publish")

        page.wait_for_selector(".frame-tabs")
        page.click('main a[href^="/panel/alpha/shop"]')
        page.wait_for_selector(".panel-open")
        self.assertEqual(page.url, there)


class ByTheKeyboard(ChainCase):
    def test_a_drawer_is_opened_used_and_closed_and_the_keyboard_is_back(self) -> None:
        self.alpha.save("app-01", document("app-01", port=9090))
        page = self.window()
        page.goto(SITE + "/history")
        page.wait_for_load_state()
        review = ".pending-line a[data-drawer]"
        page.locator(review).focus()
        page.keyboard.press("Enter")
        page.wait_for_selector("dialog[open] .change-publish")
        self.assertTrue(page.evaluate("!!document.activeElement.closest('dialog')"))
        page.locator("dialog [data-close]").focus()
        page.keyboard.press("Enter")
        page.wait_for_selector(f"{review}:focus")
        self.assertEqual(page.url, SITE + "/history")

        page.keyboard.press("Enter")
        page.locator("dialog[open] [name=comment]").focus()
        page.keyboard.press("Control+A")
        page.keyboard.type("A new port")
        page.keyboard.press("Enter")
        page.wait_for_selector("dialog[open]", state="detached")
        self.assertEqual(self.queued[0]["payload"]["comment"], "A new port")
        self.assertEqual(page.url.partition("?")[0], SITE + "/history")

    def test_a_link_in_the_drawer_leads_on(self) -> None:
        self.alpha.save("app-01", document("app-01", port=9090))
        page = self.window()
        page.goto(SITE + "/history")
        page.wait_for_load_state()
        page.click(".pending-line a[data-drawer]")
        page.locator('dialog[open] a[href^="/proxies/alpha/app-01/edit"]').focus()
        page.keyboard.press("Enter")
        page.wait_for_url("**/proxies/alpha/app-01/edit*")
        page.wait_for_selector("#object-form")
