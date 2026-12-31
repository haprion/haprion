"""*Settings* in the panel view: a rack for each cluster, and its forms in the drawer."""

import re
from typing import Any

from haprion_ui import view_choice
from tests.panel_world import document
from tests.test_panel import PanelTestCase, words
from tests.test_panel_browser import SITE, PanelBrowserCase

HOST = "form[action='/settings/nodes/alpha/host']"


class Racks(PanelTestCase):
    def settings(self, place: str, view: str = "panel") -> str:
        client = self.open()
        client.cookies.set(view_choice.COOKIE, view, domain="manager.example.com")
        return str(client.get(f"/settings?place={place}").text).partition("<main")[2]

    def test_a_rack_shows_its_nodes_and_what_they_run(self) -> None:
        self.alpha.nodes["node-a"] = (5, True)
        html = self.settings("nodes")
        rows = [words(row) for row in re.findall(r"<tr>.*?</tr>", html, re.S)]
        self.assertTrue(any("node-a" in row and "Owner v5" in row for row in rows), rows)
        self.assertTrue(any("node-b" in row and "Standby v6" in row for row in rows), rows)
        self.assertEqual(html.count('id="nodes"'), 1)
        self.assertIn('href="/settings/new-cluster"', html)

    def test_the_classic_page_is_as_it_was(self) -> None:
        html = self.settings("nodes", "classic")
        self.assertNotIn("data-drawer", html)
        self.assertNotIn("data-place", html)
        self.assertIn("settings-nodes-table", html)


class Drawer(PanelBrowserCase):
    def settings(self, place: str) -> Any:
        self.app.cookies.set(view_choice.COOKIE, "panel", domain="manager.example.com")
        page = self.window(width=1280)
        page.goto(f"{SITE}/settings?place={place}")
        return page

    def test_a_question_is_asked_in_the_drawer_and_cancelled_there(self) -> None:
        page = self.settings("nodes")
        address = page.url
        page.locator(f"{HOST} button").first.click()
        page.wait_for_selector("dialog[open] input[name=host]")
        self.assertIn("Change host", page.inner_text("dialog[open]"))
        self.assertFalse(page.is_visible("dialog .node-list-card"))
        page.click("dialog >> text=Cancel")
        page.wait_for_selector("dialog[open]", state="detached")
        self.assertEqual(page.url, address)
        self.assertTrue(page.evaluate("document.activeElement.textContent") == "Change host")

    def test_a_row_opens_where_its_link_does(self) -> None:
        page = self.settings("lists")
        page.locator(".tls-profile-table tbody tr").first.locator("td").nth(2).click()
        page.wait_for_selector("dialog[open] form[data-tls-profile-form]")
        self.assertIn("place=lists", page.url)

    def test_the_drawer_stays_through_a_redraw(self) -> None:
        page = self.settings("access")
        page.click("text=Add user")
        page.fill("dialog [name=username]", "casey")
        self.alpha.save("app-01", document("app-01"))
        page.evaluate("window.haproxyUi.redraw()")
        page.wait_for_timeout(300)
        self.assertEqual(page.input_value("dialog [name=username]"), "casey")

    def test_nothing_runs_past_the_edge(self) -> None:
        for place in view_choice.PLACES:
            page = self.settings(place)
            for width in (1200, 1280, 1920):
                page.set_viewport_size({"width": width, "height": 800})
                with self.subTest(place=place, width=width):
                    self.assertLessEqual(
                        page.evaluate(
                            "Math.max(...[...document.querySelectorAll('html,.table-scroll')]"
                            ".map(e=>e.scrollWidth-e.clientWidth))"
                        ),
                        0,
                    )
            page.close()
