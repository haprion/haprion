"""Leaving the editor after a change asks first, in Chromium (B336).

The page arrives right from the server; this is the script's half: a change
not sent makes leaving ask, sending the form does not, and an untouched form
lets the page go without a word.
"""

from __future__ import annotations

import os
import unittest
from typing import Any, ClassVar

from haprion_ui.templates import STATIC_DIRECTORY

if not os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
    raise RuntimeError(
        "set PLAYWRIGHT_BROWSERS_PATH to the directory holding the Playwright browsers"
    )

from playwright.sync_api import sync_playwright

ORIGIN = "https://manager.example.com"
PAGE = """<!doctype html>
<script src="/object-form.js"></script>
<form method="post" action="/sent" class="preview-form">
  <input name="description">
  <button type="submit">Save</button>
</form>"""


class LeavingTheEditor(unittest.TestCase):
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

    def page(self, body: str = PAGE) -> Any:
        page = self.browser.new_page()
        page.route(
            f"{ORIGIN}/object-form.js",
            lambda route: route.fulfill(
                path=str(STATIC_DIRECTORY / "object-form.js"), content_type="text/javascript"
            ),
        )
        page.route(
            f"{ORIGIN}/editor", lambda route: route.fulfill(body=body, content_type="text/html")
        )
        page.goto(f"{ORIGIN}/editor")
        self.addCleanup(page.close)
        return page

    @staticmethod
    def leaving_asks(page: Any) -> bool:
        """Whether the page holds a departure back, as the browser asks it to.

        The event the browser fires itself: headless Chromium never draws the
        dialog for a closed page, but it draws it exactly when this is true.
        """

        return bool(
            page.evaluate(
                "(() => { const event = new Event('beforeunload', {cancelable: true});"
                " window.dispatchEvent(event); return event.defaultPrevented; })()"
            )
        )

    def test_a_change_not_sent_asks_before_the_page_goes(self) -> None:
        page = self.page()
        page.fill("input[name='description']", "changed")
        self.assertTrue(self.leaving_asks(page))

    def test_sending_the_form_is_not_leaving(self) -> None:
        page = self.page()
        page.fill("input[name='description']", "changed")
        page.evaluate(
            "document.addEventListener('submit', (sent) => {"
            " const event = new Event('beforeunload', {cancelable: true});"
            " window.dispatchEvent(event); window.asked = event.defaultPrevented;"
            " sent.preventDefault(); })"
        )
        page.click("button[type='submit']")
        self.assertFalse(page.evaluate("window.asked"))
        # Answered in place, and not sent: what is written is as unsaved as before.
        self.assertTrue(self.leaving_asks(page))

    def test_a_form_drawn_again_unsaved_asks(self) -> None:
        """Validate, and a Save that was refused, answer with a page nobody has written in."""

        page = self.page(PAGE.replace("<form ", "<form data-changed "))
        self.assertTrue(self.leaving_asks(page))

    def test_an_untouched_form_lets_the_page_go(self) -> None:
        page = self.page()
        page.click("input[name='description']")
        self.assertFalse(self.leaving_asks(page))

    def test_what_the_browser_writes_back_before_the_page_is_ready_asks(self) -> None:
        """Firefox's order; Chromium's own Back is tried on the whole editor."""

        back = "<script>document.querySelector('input').value = 'changed'</script>"
        self.assertTrue(self.leaving_asks(self.page(PAGE + back)))
