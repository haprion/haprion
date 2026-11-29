"""page.js in a real browser: what the markup asks for by attribute.

The page suite reads the HTML the server draws; this runs the script on it.
`data-submit-when-changed` (26-11-29): *Save certificate* on a BMC did nothing
when the choice was the certificate the BMC carried, and was not greyed.
"""

from __future__ import annotations

import unittest
from pathlib import Path
from typing import ClassVar

from playwright.sync_api import Browser, Page, Playwright, Route

from tests.test_traffic_browser import sync_playwright

PAGE_JS = Path(__file__).resolve().parents[1] / "src/haprion_ui/static/page.js"

ORIGIN = "http://page-js.test"

FORM = """<!doctype html><html><head><script defer src="/page.js"></script></head><body>
<form data-submit-when-changed>
  <select name="certificate" required>{options}</select>
  <button type="submit" disabled>Save certificate</button>
</form>
</body></html>"""


class SubmitWhenChanged(unittest.TestCase):
    _playwright: ClassVar[Playwright]
    _browser: ClassVar[Browser]

    @classmethod
    def setUpClass(cls) -> None:
        cls._playwright = sync_playwright().start()
        cls._browser = cls._playwright.chromium.launch()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._browser.close()
        cls._playwright.stop()

    def drawn(self, options: str) -> Page:
        page = self._browser.new_page()
        self.addCleanup(page.close)
        html = FORM.format(options=options)

        def serve(route: Route) -> None:
            if route.request.url.endswith("/page.js"):
                route.fulfill(body=PAGE_JS.read_text(), content_type="text/javascript")
            else:
                route.fulfill(body=html, content_type="text/html")

        page.route(f"{ORIGIN}/**", serve)
        page.goto(f"{ORIGIN}/")
        return page

    def greyed(self, page: Page) -> bool:
        return bool(page.eval_on_selector("button", "button => button.disabled"))

    def test_the_choice_it_carries_keeps_the_button_greyed(self) -> None:
        page = self.drawn(
            '<option value="">Choose…</option><option selected>a</option><option>b</option>'
        )
        self.assertTrue(self.greyed(page))

        page.select_option("select", "b")
        self.assertFalse(self.greyed(page))

        page.select_option("select", "a")
        self.assertTrue(self.greyed(page))

    def test_a_required_field_left_empty_keeps_it_greyed(self) -> None:
        page = self.drawn('<option value="" selected>Choose…</option><option>a</option>')
        self.assertTrue(self.greyed(page))

        page.select_option("select", "a")
        self.assertFalse(self.greyed(page))

        page.select_option("select", "")
        self.assertTrue(self.greyed(page))


if __name__ == "__main__":
    unittest.main()
