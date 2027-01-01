"""The advanced config dialog in a real browser (Fas 17, review F3).

The route is tested next door; this is the part only a browser can show: the
button opens the dialog, Check and Save draw their answer inside it, a Save
that went through stays open with every line's fate, and closing it lands on
the page with the draft.
"""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace
from typing import Any, ClassVar
from unittest import mock
from uuid import uuid4

from playwright.sync_api import Browser, Playwright

from haprion_ui.db import ProxyDraft
from tests import browser_policy, live_server, shared_app
from tests.test_editor_page import OBSERVED
from tests.test_login import PASSWORD, configuration
from tests.test_object_page import DraftReading
from tests.test_traffic_browser import sync_playwright

WRITTEN_POOL = """schema: 1
name: public-web
hostnames:
- app.demo.example
listen:
  protocol: http
routes:
- path: /
  backend: web
backends:
  web:
    servers: []
advanced: |
  balance leastconn
  option httpchk GET /health
  server app1 192.0.2.30:8080 check
"""


class TheDialogInABrowser(DraftReading):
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

    def setUp(self) -> None:
        super().setUp()
        self.draft = self.stored_draft = ProxyDraft(
            cluster="edge-demo",
            object_id="public-web",
            yaml=WRITTEN_POOL,
            base_version=1,
            base_hash="a" * 40,
            revision=4,
            updated_by="operator",
            updated_at=OBSERVED,
            deleted=False,
            stage="saved",
        )
        self.saved: list[dict[str, Any]] = []
        self.queued: list[dict[str, Any]] = []
        for name, effect in (
            ("save_change", self._save),
            ("queue_job", self._queue),
            ("lock_cluster_changes", lambda _connection, _cluster: None),
        ):
            patch = mock.patch(f"haprion_ui.db.{name}", side_effect=effect)
            patch.start()
            self.addCleanup(patch.stop)
        config = replace(
            configuration(cookie_secure=False), demo_fixture=True, management_writes=True
        )
        self.port = live_server.serve(self, shared_app.borrow(self, config))

    def _save(self, _c: object, **values: Any) -> ProxyDraft:
        self.saved.append(values)
        drafted = replace(
            self.draft or self.stored_draft,
            yaml=values["yaml"],
            revision=values["saved_revision"] + 1,
        )
        self.draft = drafted
        return drafted

    def _queue(self, _c: object, **values: Any) -> Any:
        self.queued.append(values)
        return SimpleNamespace(id=7, request_id=uuid4())

    def open_page(self) -> Any:
        page = self._browser.new_page(viewport={"width": 1280, "height": 900})
        browser_policy.watch(self, page)
        self.addCleanup(page.close)
        page.goto(f"http://127.0.0.1:{self.port}/login")
        page.fill("input[name=username]", "operator")
        page.fill("input[name=password]", PASSWORD)
        page.click("button[type=submit]")
        page.wait_for_url(f"http://127.0.0.1:{self.port}/")
        page.goto(f"http://127.0.0.1:{self.port}/proxies/edge-demo/public-web")
        page.click("[data-advanced-open]")
        page.wait_for_selector("[data-advanced-dialog][open]")
        return page

    def signed_in(self, path: str) -> Any:
        page = self._browser.new_page(viewport={"width": 1280, "height": 900})
        browser_policy.watch(self, page)
        self.addCleanup(page.close)
        page.goto(f"http://127.0.0.1:{self.port}/login")
        page.fill("input[name=username]", "operator")
        page.fill("input[name=password]", PASSWORD)
        page.click("button[type=submit]")
        page.wait_for_url(f"http://127.0.0.1:{self.port}/")
        page.goto(f"http://127.0.0.1:{self.port}{path}")
        return page

    def test_a_link_opens_the_dialog(self) -> None:
        """A mark on *Protection review* (B517, 12) links here with `?open=advanced`."""

        page = self.signed_in("/proxies/edge-demo/public-web?open=advanced")

        page.wait_for_selector("[data-advanced-dialog][open]")

    def test_a_link_into_the_form_focuses_its_field(self) -> None:
        """B517, 12: `?open=limits&focus=rate_limit` opens Limits and puts the cursor there."""

        page = self.signed_in("/proxies/edge-demo/public-web/edit?open=limits&focus=rate_limit")

        page.wait_for_function(
            "document.activeElement && document.activeElement.name === 'rate_limit'"
        )
        self.assertTrue(page.locator("input[name=rate_limit]").is_visible())

    def test_check_draws_each_line_in_the_dialog(self) -> None:
        page = self.open_page()

        page.click("[data-advanced-form] button[value=check]")
        page.wait_for_selector("[data-advanced-answer] table")

        fates = page.eval_on_selector_all(
            "[data-advanced-answer] tbody tr td:nth-child(2)",
            "cells => cells.map(c => c.innerText)",
        )
        self.assertEqual(fates, ["placed", "placed", "placed"])
        self.assertEqual(self.saved, [])

    def test_save_goes_to_the_page_with_the_draft_as_the_editor_does(self) -> None:
        page = self.open_page()
        page.uncheck("input[name=handwritten_pool]")

        page.click("[data-advanced-form] button[value=save]")
        page.wait_for_url("**/proxies/edge-demo/public-web?saved=1")

        self.assertEqual(len(self.saved), 1)
        self.assertEqual(self.saved[0]["saved_revision"], 4)
        #
        # The card says it, once (B330).
        #
        self.assertIn("Saved, not published", page.inner_text("main"))
        self.assertNotIn("Saved.", page.inner_text("main"))

    def test_what_was_written_outlives_the_session(self) -> None:
        """Nothing is sent once it has ended; signed in again in another tab, it is."""

        page = self.open_page()
        page.uncheck("input[name=handwritten_pool]")
        page.context.clear_cookies()

        page.click("[data-advanced-form] button[value=save]")
        page.get_by_text("You have been signed out").wait_for()
        self.assertEqual(self.saved, [])

        with page.context.expect_page() as opened:
            page.click("[data-advanced-form] [data-unsent] a")
        tab = opened.value
        tab.fill("input[name=username]", "operator")
        tab.fill("input[name=password]", PASSWORD)
        tab.click("button[type=submit]")
        tab.wait_for_url(f"http://127.0.0.1:{self.port}/")
        page.click("[data-advanced-form] button[value=save]")
        page.wait_for_url("**/proxies/edge-demo/public-web?saved=1")

        self.assertEqual(len(self.saved), 1)

    def test_the_buttons_are_the_editors(self) -> None:
        page = self.open_page()

        labels = page.eval_on_selector_all(
            "[data-advanced-form] .form-actions button", "buttons => buttons.map(b => b.innerText)"
        )
        self.assertEqual(labels, ["Close", "Validate the proxy", "Save"])
        page.click("[data-advanced-close]")
        self.assertFalse(page.is_visible("[data-advanced-dialog]"))

    def test_a_lost_answer_after_the_save_does_not_say_nothing_was_saved(self) -> None:
        """CR-11: the server saved; only the answer was lost on the way back."""

        page = self.open_page()
        text = "balance leastconn\nserver app1 192.0.2.30:8080 check\nretries 5\n"
        page.fill("textarea[name=advanced]", text)

        def lose_the_answer(route: Any) -> None:
            route.fetch()
            route.abort("connectionreset")

        page.route("**/advanced", lose_the_answer)
        page.click("[data-advanced-form] button[value=save]")
        page.wait_for_selector("[data-advanced-answer] .advanced-waiting:has-text('No answer')")

        shown = page.inner_text("[data-advanced-answer]")
        self.assertEqual(len(self.saved), 1)
        self.assertEqual(self.queued, [])
        self.assertNotIn("Nothing was saved", shown)
        self.assertIn("Check the object and Jobs before trying again", shown)
        self.assertEqual(page.input_value("textarea[name=advanced]"), text)
