"""The form's *Observe* follows the strictness as it is chosen, in Chromium (review 2026-12-06 R03).

The page is the real object form from the editor; the script's half is what
is proved here. The server keeps refusing a level at or below the strictness
(`test_waf_form`), so what the browser greys out is a convenience.
"""

from __future__ import annotations

import os
import unittest
from typing import Any, ClassVar
from unittest import mock

from haprion_ui.templates import STATIC_DIRECTORY
from tests import browser_policy
from tests.test_editor_page import EditorTestCase
from tests.test_waf_form import STATUS, VERSIONS, objects_with, stored

if not os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
    raise RuntimeError(
        "set PLAYWRIGHT_BROWSERS_PATH to the directory holding the Playwright browsers"
    )

from playwright.sync_api import sync_playwright

ORIGIN = "https://manager.example.com"


class TheObserveChoice(EditorTestCase):
    playwright: ClassVar[Any]
    browser: ClassVar[Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.playwright = sync_playwright().start()
        cls.browser = cls.playwright.chromium.launch()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.browser.close()
        cls.playwright.stop()

    def form(self, block: str) -> Any:
        """The real form for an object that says `block`, with the script it loads."""

        with (
            mock.patch(
                "haprion_ui.db.cluster_objects",
                return_value=[objects_with(stored(block), VERSIONS)],
            ),
            mock.patch("haprion_ui.db.cluster_statuses", return_value=[STATUS]),
        ):
            text = self.editor().get("/proxies/alpha/shop/edit?open=waf").text
        self.posted: list[str] = []

        def route(request: Any) -> None:
            if "/object-form.js" in request.request.url:
                request.fulfill(
                    content_type="text/javascript",
                    body=(STATIC_DIRECTORY / "object-form.js").read_text(),
                )
            elif request.request.method == "POST":
                self.posted.append(request.request.post_data or "")
                request.fulfill(status=200, content_type="text/html", body="saved")
            elif request.request.url.startswith(f"{ORIGIN}/proxies/"):
                request.fulfill(content_type="text/html", body=text)
            else:
                request.fulfill(status=200, body="")

        page = self.browser.new_page()
        browser_policy.watch(self, page)
        self.addCleanup(page.close)
        page.route("**/*", route)
        page.goto(f"{ORIGIN}/proxies/alpha/shop/edit?open=waf")
        return page

    def offered(self, page: Any) -> dict[str, bool]:
        found: dict[str, bool] = page.evaluate(
            """() => Object.fromEntries(Array.from(
                document.querySelector("select[name=waf_observe]").options
            ).map((option) => [option.value, !option.disabled]))"""
        )
        return found

    def idle(self, page: Any) -> bool:
        found: bool = page.evaluate(
            "() => document.querySelector('select[name=waf_observe]').classList.contains('field-idle')"
        )
        return found

    def test_lowering_the_strictness_offers_the_levels_it_freed(self) -> None:
        page = self.form("waf:\n  mode: block\n  paranoia: 3\n")
        self.assertEqual(self.offered(page), {"": True, "2": False, "3": False, "4": True})
        page.select_option("select[name=waf_paranoia]", "1")
        self.assertEqual(self.offered(page), {"": True, "2": True, "3": True, "4": True})
        page.select_option("select[name=waf_observe]", "2")
        with page.expect_navigation():
            page.click("button[name=action][value=save]")
        self.assertEqual(len(self.posted), 1)
        self.assertIn("waf_paranoia=1", self.posted[0])
        self.assertIn("waf_observe=2", self.posted[0])

    def test_raising_the_strictness_greys_what_it_took_and_keeps_the_choice(self) -> None:
        page = self.form("waf:\n  mode: block\n  paranoia: 1\n  observe: 2\n")
        self.assertEqual(self.offered(page), {"": True, "2": True, "3": True, "4": True})
        self.assertFalse(self.idle(page))
        page.select_option("select[name=waf_paranoia]", "2")
        # Nothing is emptied behind the person's back: still chosen, and it says it is idle.
        self.assertEqual(page.input_value("select[name=waf_observe]"), "2")
        self.assertTrue(self.idle(page))
        self.assertEqual(self.offered(page)["2"], True, "a chosen option is still submitted")
        # Choosing another level lets the old one go grey.
        page.select_option("select[name=waf_observe]", "3")
        self.assertFalse(self.idle(page))
        self.assertEqual(self.offered(page), {"": True, "2": False, "3": True, "4": True})


if __name__ == "__main__":
    unittest.main()
