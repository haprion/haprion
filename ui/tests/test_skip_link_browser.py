"""In Chromium: the first Tab offers a way past the header (review 26-12-01, U4).

The shared header comes before every page's content, and reaching the content
took sixteen presses of Tab on the dashboard at 1280 px. The pages are the
server's own, signed in as an admin.
"""

from __future__ import annotations

import os
from dataclasses import replace
from typing import Any, ClassVar

from haprion_ui.templates import STATIC_DIRECTORY
from tests.test_login import LoginTestCase, configuration

if not os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
    raise RuntimeError(
        "set PLAYWRIGHT_BROWSERS_PATH to the directory holding the Playwright browsers"
    )

from playwright.sync_api import sync_playwright

ORIGIN = "https://manager.example.com"


class TheFirstTabSkipsTheHeader(LoginTestCase):
    playwright: ClassVar[Any]
    browser: ClassVar[Any]

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls.playwright = sync_playwright().start()
        cls.browser = cls.playwright.chromium.launch()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.browser.close()
        cls.playwright.stop()
        super().tearDownClass()

    def tab_on(self, address: str) -> Any:
        client = self.client(replace(configuration(), management_writes=True))
        self.sign_in(client)
        body = client.get(address).text
        context = self.browser.new_context(viewport={"width": 1280, "height": 900})
        self.addCleanup(context.close)
        tab = context.new_page()
        tab.route(
            f"{ORIGIN}{address}",
            lambda route: route.fulfill(content_type="text/html", body=body),
        )
        tab.route(
            f"{ORIGIN}/static/**",
            lambda route: route.fulfill(
                path=str(STATIC_DIRECTORY / route.request.url.split("/static/")[1].split("?")[0])
            ),
        )
        tab.goto(f"{ORIGIN}{address}")
        return tab

    def test_tab_then_enter_lands_in_the_page_and_the_next_tab_on_its_first_control(self) -> None:
        for address in ("/", "/proxies", "/jobs"):
            with self.subTest(page=address):
                tab = self.tab_on(address)
                link = tab.locator(".skip-link")
                self.assertLess(link.bounding_box()["y"], 0)  # off the page until it has focus
                tab.keyboard.press("Tab")
                self.assertEqual(tab.evaluate("document.activeElement.className"), "skip-link")
                self.assertGreaterEqual(link.bounding_box()["y"], 0)
                tab.keyboard.press("Enter")
                self.assertEqual(tab.evaluate("document.activeElement.id"), "content")
                tab.keyboard.press("Tab")
                self.assertTrue(
                    tab.evaluate(
                        "document.querySelector('main').contains(document.activeElement)"
                        " && document.activeElement !== document.querySelector('main')"
                    )
                )
