"""In Chromium: a list form that waits for a certificate job is ready when it ends (review 26-12-01, U2).

The pages are the server's own, drawn once with the job in progress and then
without it; the browser follows the first by the page's own marker, as it
would on a manager, and what was typed stays in the form that comes back.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from typing import Any, ClassVar
from unittest import mock

from haprion_ui import jobs
from haprion_ui.templates import STATIC_DIRECTORY
from tests.test_blocklist_view import BlocklistRouteTestCase, blocklist_row
from tests.test_path_list_view import PathListRouteTestCase

if not os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
    raise RuntimeError(
        "set PLAYWRIGHT_BROWSERS_PATH to the directory holding the Playwright browsers"
    )

from playwright.sync_api import sync_playwright

ORIGIN = "https://manager.example.com"
RUNNING = jobs.InFlight("Issuing certificate")


class Browser:
    playwright: ClassVar[Any]
    browser: ClassVar[Any]

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()  # type: ignore[misc]
        cls.playwright = sync_playwright().start()
        cls.browser = cls.playwright.chromium.launch()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.browser.close()
        cls.playwright.stop()
        super().tearDownClass()  # type: ignore[misc]

    def follow(self, address: str, draw: Callable[[jobs.InFlight | None], str]) -> Any:
        """A tab on `address`: drawn with the job in progress, then, every time after, without."""

        pages = [draw(RUNNING), draw(None)]
        context = self.browser.new_context()
        self.addCleanup(context.close)  # type: ignore[attr-defined]
        tab = context.new_page()
        served = iter(pages + [pages[-1]] * 10)
        tab.route(
            f"{ORIGIN}{address}",
            lambda route: route.fulfill(content_type="text/html", body=next(served)),
        )
        tab.route(
            f"{ORIGIN}/static/**",
            lambda route: route.fulfill(
                path=str(STATIC_DIRECTORY / route.request.url.split("/static/")[1].split("?")[0])
            ),
        )
        tab.goto(f"{ORIGIN}{address}")
        return tab


class APathListFormWaitsAndIsReady(Browser, PathListRouteTestCase):
    def draw(self, working: jobs.InFlight | None) -> str:
        with mock.patch("haprion_ui.jobs.certificate_in_flight", return_value=working):
            return str(self.admin().get("/settings/path-lists/new").text)

    def test_save_is_ready_with_what_was_typed(self) -> None:
        tab = self.follow("/settings/path-lists/new", self.draw)
        save = tab.locator("button[value=save]")
        self.assertTrue(save.is_disabled())
        tab.fill("input[name=name]", "scanners")
        tab.fill("textarea[name=paths]", "/.env\n/.git")
        tab.evaluate("document.activeElement.blur()")
        tab.wait_for_function(
            "!document.querySelector('button[value=save]').disabled", timeout=8000
        )
        self.assertEqual(tab.input_value("input[name=name]"), "scanners")
        self.assertEqual(tab.input_value("textarea[name=paths]"), "/.env\n/.git")
        self.assertEqual(tab.locator("meta[name=haproxy-live]").count(), 0)


class ABlocklistFormKeepsItsPassword(Browser, BlocklistRouteTestCase):
    def draw(self, working: jobs.InFlight | None) -> str:
        with mock.patch("haprion_ui.jobs.certificate_in_flight", return_value=working):
            return str(self.admin().get("/settings/blocklists/community/edit").text)

    def test_save_is_ready_with_the_password_typed(self) -> None:
        self.blocklists = [blocklist_row(auth="basic", username="svc-app", key_id="0" * 16)]
        tab = self.follow("/settings/blocklists/community/edit", self.draw)
        self.assertTrue(tab.locator("button[value=save]").is_disabled())
        tab.fill("input[name=secret]", "typed-not-sent")
        tab.evaluate("document.activeElement.blur()")
        tab.wait_for_function(
            "!document.querySelector('button[value=save]').disabled", timeout=8000
        )
        self.assertEqual(tab.input_value("input[name=secret]"), "typed-not-sent")
