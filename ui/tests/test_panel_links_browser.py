"""Straight to the part: from the rack, to a field, and *Accept* without leaving the form."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from unittest import mock

from haprion_ui import auth
from haprion_ui.db import ReviewAck, ReviewView
from tests.panel_world import World
from tests.test_panel_back import earlier
from tests.test_panel_browser import SITE, PanelBrowserCase

AT = datetime(2026, 8, 31, 12, 0, tzinfo=UTC)
LEVER = ".panel-lever [value='{}']"
ROW = "#cluster-alpha [data-panel-row={}] [data-panel-part={}]"
#
# Where a field lies between the bar that stays and the window's lower edge.
#
IN_SIGHT = """(name) => {
  const field = document.querySelector(`[name=${name}]`).getBoundingClientRect();
  const bar = document.querySelector('.bench-head').getBoundingClientRect();
  return field.top >= bar.bottom && field.bottom <= innerHeight;
}"""


class StraightToThePart(PanelBrowserCase):
    def setUp(self) -> None:
        def world() -> World:
            return earlier()

        with mock.patch("tests.test_panel_browser.clusters", world):
            super().setUp()
        self.app.cookies.set("haprion_ui_view", "panel", domain="manager.example.com")
        self.reviewed: dict[tuple[str, str], ReviewAck] = {}
        for target, does in (
            ("review_state", lambda _c: (dict(self.reviewed), ReviewView())),
            ("accept_review", self._accept),
            (
                "undo_review",
                lambda _c, *, cluster, subject: bool(self.reviewed.pop((cluster, subject))),
            ),
            ("record_audit_event", lambda _c, **_values: None),
        ):
            patch = mock.patch(f"haprion_ui.db.{target}", side_effect=does)
            patch.start()
            self.addCleanup(patch.stop)

    def window(self, **size: int) -> Any:
        page = super().window(**size)
        page.set_default_timeout(4_000)
        return page

    def _answer(self, route: Any) -> None:
        """A background post is led on by the browser, which cannot ask the test's own server twice."""

        asked = route.request
        if asked.method != "POST" or asked.is_navigation_request():
            super()._answer(route)
            return
        path = asked.url.removeprefix(SITE)
        instead = self.answering(path)
        if instead is not None:
            route.fulfill(status=instead[0], content_type="text/html", body=instead[1])
            return
        answer = self.app.post(
            path,
            content=asked.post_data_buffer,
            headers={"content-type": asked.headers["content-type"]},
            follow_redirects=True,
        )
        route.fulfill(status=answer.status_code, content_type="text/html", body=answer.content)

    def _accept(
        self, _c: object, *, cluster: str, subject: str, weaknesses: list[str], actor: str
    ) -> None:
        self.reviewed[cluster, subject] = ReviewAck(frozenset(weaknesses), actor, AT)

    def test_a_part_of_an_earlier_version_opens_over_the_rack(self) -> None:
        page = self.open("/panel?time=-1")
        page.click(ROW.format("shop", "limits"))
        drawer = page.locator(".frame-drawer[open]")
        drawer.locator(".panel-reading").wait_for()
        self.assertIn("v4", drawer.inner_text())
        self.assertIn("100", drawer.inner_text())
        self.chosen(page, lambda: page.click(LEVER.format("-3")))
        drawer.get_by_text("Not set").first.wait_for()
        self.assertIn("v2", drawer.inner_text())
        self.assertEqual(len(self.gone), 1, "the rack is still there")
        page.keyboard.press("Escape")
        page.click(ROW.format("shop", "name"))
        page.wait_for_selector(".panel-open")

    def test_a_link_to_a_field_lands_on_it(self) -> None:
        page = self.window(height=600)
        for asked, field in (
            ("focus=servers", "servers"),
            ("open=limits&focus=rate_limit", "rate_limit"),
            ("focus=max_connections", "max_connections"),
        ):
            with self.subTest(asked):
                page.goto(f"{SITE}/proxies/alpha/shop/edit?{asked}")
                page.wait_for_selector(".panel-editor.is-ready")
                self.assertTrue(page.evaluate(IN_SIGHT, field))
                self.assertEqual(page.evaluate("document.activeElement.name"), field)
        page.goto(f"{SITE}/proxies/alpha/shop/edit?open=backend")
        page.wait_for_selector(".panel-editor.is-ready")
        self.assertEqual(page.evaluate("window.scrollY"), 0)

    def editing(self, part: str) -> Any:
        page = self.window()
        page.goto(f"{SITE}/proxies/alpha/docs/edit?open={part}")
        page.wait_for_selector(".panel-editor.is-ready")
        return page

    def test_accept_and_undo_leave_what_is_written(self) -> None:
        page = self.editing("limits")
        page.fill("[name=rate_limit]", "250")
        line = page.locator('[data-review="limits"]')
        box = page.locator('.panel-box[data-target="limits"]')
        line.get_by_role("button", name="Accept").click()
        line.get_by_role("button", name="Undo").wait_for()
        self.assertIn("Accepted by operator", line.inner_text())
        self.assertIn("is-accepted", box.get_attribute("class"))
        self.assertIn("no-rate-limit", self.reviewed["alpha", "docs"].weaknesses)
        self.assertEqual(page.input_value("[name=rate_limit]"), "250")
        self.assertEqual(page.inner_text("span[data-unsaved]"), "1 unsaved change")
        line.get_by_role("button", name="Undo").click()
        line.get_by_role("button", name="Accept").wait_for()
        self.assertNotIn("is-accepted", box.get_attribute("class"))
        self.assertEqual(self.reviewed, {})
        self.assertEqual(len(self.gone), 1, "the form was never left")

    def test_accept_after_the_session_ended_accepts_nothing(self) -> None:
        page = self.editing("limits")
        page.fill("[name=rate_limit]", "250")
        self.app.cookies.delete(auth.SESSION_COOKIE)
        line = page.locator('[data-review="limits"]')
        line.get_by_role("button", name="Accept").click()
        page.get_by_text("You have been signed out").wait_for()
        self.assertEqual(self.reviewed, {})
        self.sign_in(self.app)
        line.get_by_role("button", name="Accept").click()
        line.get_by_role("button", name="Undo").wait_for()
        self.assertFalse(page.get_by_text("You have been signed out").is_visible())
        self.assertEqual(page.input_value("[name=rate_limit]"), "250")
        self.assertEqual(len(self.gone), 1, "the form was never left")

    def test_accept_that_cannot_be_answered_here_is_sent_as_a_page(self) -> None:
        page = self.editing("limits")
        failed: list[str] = []

        def once(path: str) -> tuple[int, str] | None:
            if path.startswith("/proxies/review/accept") and not failed:
                failed.append(path)
                return 503, "no"
            return None

        self.answering = once
        page.click('[data-review="limits"] button')
        page.get_by_role("button", name="Undo").first.wait_for()
        self.assertEqual(len(self.reviewed), 1)
        self.assertEqual(page.get_attribute("[aria-current][data-target]", "data-target"), "limits")
