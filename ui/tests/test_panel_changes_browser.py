"""Reviewing, publishing and deploying in the drawer, without leaving the page (B642)."""

from __future__ import annotations

from typing import Any
from unittest import mock

from haprion_ui import db
from tests.panel_world import document
from tests.test_panel_browser import SITE, PanelBrowserCase


class ChangesInTheDrawer(PanelBrowserCase):
    def setUp(self) -> None:
        super().setUp()
        self.app.cookies.set("haprion_ui_view", "panel", domain="manager.example.com")
        self.queued: list[dict[str, Any]] = []

        def queue(_connection: Any, **values: Any) -> db.Job:
            self.queued.append(values)
            cluster = self.world.clusters[values["cluster"]]
            cluster.job("running", values["operation"])
            return cluster.jobs[0]

        for name, value in {"queue_job": queue, "record_audit_event": mock.Mock()}.items():
            patch = mock.patch.object(db, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def test_publish_and_deploy_from_the_rack(self) -> None:
        self.alpha.save("app-01", document("app-01", port=9090))
        page = self.open("/panel?time=next&q=app-0")
        page.click("[data-panel-rack=alpha] .panel-rack-actions >> text=Review 1")
        page.wait_for_selector("dialog[open] .change-publish")
        self.assertIn("8080", page.inner_text("dialog .node-table"))
        self.assertTrue(page.input_value("dialog [name=comment]"))
        page.click("dialog >> text=Publish & deploy")
        page.wait_for_selector("[data-panel-rack=alpha] .panel-chip >> text=/ing/")
        self.assertEqual(page.url, SITE + "/panel?time=next&q=app-0")
        self.assertTrue(self.queued[0]["payload"]["deploy"])
        self.assertFalse(page.locator("dialog[open]").count())

    def test_the_header_leads_back_to_any_page(self) -> None:
        self.alpha.nodes = {
            name: (self.alpha.newest - 1, vip) for name, (_v, vip) in self.alpha.nodes.items()
        }
        self.alpha.versions.setdefault(
            self.alpha.newest - 1, self.alpha.versions[self.alpha.newest]
        )
        page = self.window()
        page.goto(SITE + "/settings?place=access")
        page.click(".frame-changes")
        page.click(f"dialog[open] >> text=Deploy v{self.alpha.newest}")
        page.wait_for_selector("main #users")
        self.assertEqual(page.url, SITE + "/settings?place=access")
        self.assertEqual(self.queued[0]["operation"], "deploy")

    def test_a_list_that_moved_is_refused_with_the_way_back(self) -> None:
        self.alpha.save("app-01", document("app-01", port=9090))
        page = self.open("/panel?q=app-0")
        page.click(".frame-changes")
        page.wait_for_selector("dialog[open] .change-publish")
        self.alpha.save("app-02", document("app-02", port=9090))
        page.click("dialog >> text=/Publish 1 change/")
        page.wait_for_selector(".refusal-card")
        self.assertEqual(self.queued, [])
        page.click("text=Open Panel fresh")
        page.wait_for_selector("[data-panel-rack=alpha]")
        self.assertEqual(page.url, SITE + "/panel?q=app-0")
