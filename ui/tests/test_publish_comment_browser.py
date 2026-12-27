"""In Chromium: the filled-in comment is selected when it is reached, and typing takes its place."""

from __future__ import annotations

import contextlib
import os
from collections.abc import Iterator
from dataclasses import replace
from typing import Any, ClassVar
from unittest import mock

from tests import browser_policy, live_server, shared_app
from tests.test_editor_page import SHOP, EditorTestCase, writing_configuration
from tests.test_login import PASSWORD
from tests.test_package import row

if not os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
    raise RuntimeError(
        "set PLAYWRIGHT_BROWSERS_PATH to the directory holding the Playwright browsers"
    )

from playwright.sync_api import sync_playwright

SAVED = SHOP.replace("shop.example.com", "store.example.com")
SUGGESTED = "shop: Hostnames"


class TheCommentIsFilledIn(EditorTestCase):
    _playwright: ClassVar[Any]
    _browser: ClassVar[Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls._playwright = sync_playwright().start()
        cls._browser = cls._playwright.chromium.launch()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._browser.close()
        cls._playwright.stop()

    def setUp(self) -> None:
        super().setUp()
        rows = [row(yaml=SAVED)]
        for target, effect in (
            ("cluster_drafts", lambda _c, _cluster: list(rows)),
            ("cluster_changes", lambda _c, _cluster: {}),
        ):
            patch = mock.patch(f"haprion_ui.db.{target}", side_effect=effect)
            patch.start()
            self.addCleanup(patch.stop)
        self.account = replace(self.account, role="admin")
        self.port = live_server.serve(self, shared_app.borrow(self, writing_configuration()))

    @contextlib.contextmanager
    def signed_in(self, path: str) -> Iterator[Any]:
        page = self._browser.new_page(viewport={"width": 1280, "height": 900})
        browser_policy.watch(self, page)
        try:
            page.goto(f"http://127.0.0.1:{self.port}/login")
            page.fill("input[name=username]", "operator")
            page.fill("input[name=password]", PASSWORD)
            page.click("button[type=submit]")
            page.wait_for_url(f"http://127.0.0.1:{self.port}/")
            page.goto(f"http://127.0.0.1:{self.port}{path}")
            yield page
        finally:
            page.close()

    def replaced(self, page: Any) -> None:
        field = page.locator("input[name=comment]")
        self.assertEqual(field.input_value(), SUGGESTED)
        page.keyboard.type("Moved")
        self.assertEqual(field.input_value(), "Moved")
        #
        # Their own words are not selected again: a second visit adds to them.
        #
        field.blur()
        field.focus()
        page.keyboard.press("End")
        page.keyboard.type(" it")
        self.assertEqual(field.input_value(), "Moved it")

    def test_on_versions_by_click_and_by_keyboard(self) -> None:
        for reach in ("click", "focus"):
            with self.subTest(reach=reach), self.signed_in("/history") as page:
                getattr(page.locator("input[name=comment]"), reach)()
                self.replaced(page)

    def test_in_the_dashboards_dialog(self) -> None:
        with self.signed_in("/") as page:
            page.click("[data-open-dialog='publish-alpha']")
            self.replaced(page)
