"""The change between the panel and the classic pages, in the middle of work (B641, pass 53).

Pass 53's test 1 across a change of view, both ways, before and after each
event: the same proxy, *Next*, the filter and the draft, and what has happened
is still said. And its widths: a narrow window opens the classic view, and a
page that is open never changes view by itself.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from haprion_ui import db, view_choice
from tests.panel_world import document
from tests.test_panel_browser import LIMITED, PLACES
from tests.test_panel_proxy_browser import EVENTS, OPEN, ProxyBrowserCase, nodes


class ViewBrowserCase(ProxyBrowserCase):
    def classic(self, page: Any, to: str = ".page-heading") -> None:
        self.followed(
            page, page.locator(".view-button").click, f"body:not(:has([data-panel])) {to}"
        )

    def panel(self, page: Any, to: str = "[data-panel-row]") -> None:
        self.followed(page, page.locator(".view-button").click, to)

    def pressed(self, page: Any, link: str) -> None:
        """From the keyboard: a mouse has to scroll to the header first, and is then at the top."""

        page.evaluate(f"document.querySelector({link!r}).focus({{ preventScroll: true }})")
        self.followed(page, lambda: page.keyboard.press("Enter"), "body:not(:has([data-panel]))")

    def visit(self, path: str, width: int = 1280) -> Any:
        """Any page of Haprion, where `open` waits for the panel's."""

        page = self.window(width=width)
        page.goto(f"https://manager.example.com{path}")
        page.wait_for_selector(".page-heading", state="visible")
        page.wait_for_load_state()
        return page


class AcrossTheChange(ViewBrowserCase):
    def through(self, act: Callable[[Any, Callable[[], object]], None]) -> None:
        for name, (happens, news, *_more) in EVENTS.items():
            with self.subTest(name):
                self.again()
                self.alpha.save("app-23", document("app-23", extra=LIMITED), stage=db.DRAFT)
                page = self.opened()
                address = page.url
                act(page, lambda happens=happens: happens(self.alpha))  # type: ignore[misc]
                self.assertEqual(page.url, address)
                self.assertEqual(page.input_value("#panel-path"), "/half")
                told = self.news(page).get("alpha", "")
                for part in news.split(" … ") if news else ():
                    self.assertIn(part, told)
                self.assertEqual(bool(told), bool(news), told)
                self.to_the_rack(page)
                self.assertTrue(page.url.endswith("/panel?time=next&q=app&with=nowaf"), page.url)
                self.assertGreater(page.evaluate("window.scrollY"), 0)
                self.assertEqual(
                    self.part(page, "limits", "app-23").get_attribute("class").count("is-draft"), 1
                )
                page.close()

    def test_what_happens_in_the_classic_view_is_said_when_the_panel_is_back(self) -> None:
        def act(page: Any, happens: Callable[[], object]) -> None:
            self.classic(page)
            self.assertIn("/proxies/alpha/app-20", page.url)
            happens()
            self.panel(page, "[data-panel]")

        self.through(act)

    def test_what_was_said_before_the_change_is_still_said_after_it(self) -> None:
        def act(page: Any, happens: Callable[[], object]) -> None:
            happens()
            self.poll(page)
            before = self.news(page)
            self.classic(page)
            self.panel(page, "[data-panel]")
            self.assertEqual(sorted(self.news(page)), sorted(before))

        self.through(act)

    def test_the_rack_comes_back_as_it_was_left(self) -> None:
        page = self.open("/panel?time=next&q=app&with=nowaf", height=700)
        page.evaluate("window.scrollTo(0, 500)")
        before, address = page.evaluate(PLACES), page.url
        self.pressed(page, ".view-button")
        self.assertEqual(page.evaluate("location.pathname + location.search"), "/")
        self.panel(page)
        self.assertEqual((page.url, page.evaluate(PLACES)), (address, before))
        #
        # By the menu too, from a page that has no proxy of its own.
        #
        self.pressed(page, ".primary-nav a[href='/history']")
        self.followed(page, page.locator(".primary-nav a").first.click)
        self.assertEqual((page.url, page.evaluate(PLACES)), (address, before))
        #
        # And the menu's entry on the panel itself is the panel from the start.
        #
        self.followed(page, page.locator(".primary-nav a").first.click)
        self.assertTrue(page.url.endswith("/panel"), page.url)

    def test_the_last_word_of_the_filter_comes_with_it(self) -> None:
        page = self.open("/panel?time=next")
        page.evaluate(
            "() => { document.querySelector('.panel-filter [name=q]').value = 'app-2';"
            " document.querySelector('.panel-filter [name=q]')"
            ".dispatchEvent(new Event('input', { bubbles: true }));"
            " document.querySelector('.view-button').click(); }"
        )
        page.wait_for_selector("body:not(:has([data-panel])) .page-heading")
        self.panel(page)
        self.assertTrue(page.url.endswith("/panel?time=next&q=app-2"), page.url)
        self.assertEqual(self.news(page), {})

    def test_a_path_that_was_cleared_stays_cleared(self) -> None:
        page = self.opened("now")
        self.tries(page, "/api/users")
        page.locator("#panel-path").fill("")
        self.classic(page)
        self.panel(page, ".panel-open")
        self.assertEqual(page.input_value("#panel-path"), "")

    def test_now_and_the_path_that_was_tested_come_back(self) -> None:
        page = self.opened("now")
        answer = self.tries(page, "/api/users")
        settings, address = page.evaluate(OPEN), page.url
        self.classic(page)
        self.panel(page)
        self.assertEqual((page.url, page.evaluate(OPEN)), (address, settings))
        self.assertEqual(self.answer(page), answer)

    def test_unsaved_work_in_the_editor_is_asked_about_before_the_change(self) -> None:
        page = self.open("/panel/alpha/app-20?time=next&q=app", height=700)
        rack = page.url
        self.followed(page, self.part(page, "frontend").click, "#object-form")
        there = page.url
        page.locator("[name=description]").press_sequentially("half a wo")
        asked: list[str] = []

        def stay(dialog: Any) -> None:
            asked.append(dialog.type)
            dialog.dismiss()

        page.once("dialog", stay)
        page.locator(".view-button").click()
        page.wait_for_timeout(300)
        self.assertEqual(asked, ["beforeunload"])
        self.assertEqual(page.input_value("[name=description]"), "half a wo")
        self.assertEqual([one for one in self.gone if one.startswith("/view/")], [])
        page.once("dialog", lambda dialog: dialog.accept())
        self.panel(page, "#object-form")
        self.assertEqual(page.url, there)
        self.followed(page, lambda: page.locator(".back-button").first.click(), ".panel-open")
        self.assertEqual(page.url, rack)

    def test_a_proxy_chosen_in_the_classic_view_is_the_one_the_panel_opens(self) -> None:
        self.nodes((4, True), (4, False))
        page = self.open("/panel?time=next&q=app")
        self.classic(page)
        page.goto("https://manager.example.com/proxies/beta/wiki")
        self.panel(page, ".panel-open")
        self.assertTrue(page.url.endswith("/panel/beta/wiki?time=next&q=app"), page.url)


class HowWideTheWindowIs(ViewBrowserCase):
    def test_a_narrow_window_opens_the_classic_view(self) -> None:
        for path, classic in (
            ("/panel?time=next&q=app", "/?narrow=1"),
            ("/panel/alpha/app-20", "/proxies/alpha/app-20?narrow=1"),
        ):
            for width, panel in ((1199, False), (1200, True), (1280, True)):
                with self.subTest(path=path, width=width):
                    page = self.visit(path, width)
                    page.wait_for_timeout(100)
                    self.assertEqual(page.locator("[data-panel]").count(), int(panel))
                    self.assertTrue(page.url.endswith(path if panel else classic), page.url)
                    self.assertEqual("1200 pixels" in page.inner_text("main"), not panel)
                    page.close()

    def test_the_panel_can_be_shown_anyway(self) -> None:
        page = self.visit("/panel/alpha/app-20?time=next", 1199)
        self.followed(
            page, page.get_by_role("link", name="Show the panel anyway").click, ".panel-open"
        )
        self.assertTrue(page.url.endswith("/panel/alpha/app-20?time=next"), page.url)
        #
        # And stays the view of this tab, until the other one is asked for.
        #
        page.reload()
        page.wait_for_selector(".panel-open")
        self.to_the_rack(page)
        self.classic(page)
        page.goto("https://manager.example.com/panel")
        page.wait_for_url("**/?narrow=1")

    def test_an_open_panel_stays_whatever_becomes_of_the_window(self) -> None:
        page = self.opened()
        before = page.url
        page.set_viewport_size({"width": 1000, "height": 700})
        nodes((5, False), (5, True))(self.alpha)
        self.poll(page)
        self.assertEqual((page.url, page.input_value("#panel-path")), (before, "/half"))
        page.reload()
        page.wait_for_selector(".panel-open")
        self.assertEqual(page.url, before)
        self.followed(page, self.part(page, "waf").click, "#object-form")
        self.followed(page, lambda: page.locator(".back-button").first.click(), ".panel-open")
        self.assertEqual(page.url, before)

    def test_the_button_fits_each_header(self) -> None:
        """The classic header wraps at 1200. The panel header stays on one row."""

        places = """() => [...document.querySelectorAll('.app-header .view-button, .theme-toggle, .account-menu, .header-search')]
          .map((one) => { const at = one.getBoundingClientRect(); return [Math.round(at.x), Math.round(at.y), Math.round(at.width)]; })"""
        rows = "() => new Set([...document.querySelectorAll('.primary-nav a')].map((one) => one.offsetTop)).size"
        for width in (1200, 1280, 1920):
            with self.subTest(width=width):
                self.app.cookies.set(view_choice.COOKIE, "classic", domain="manager.example.com")
                page = self.visit("/history", width)
                classic, lines = page.evaluate(places), page.evaluate(rows)
                self.assertEqual((len(classic), lines), (4, 2 if width == 1200 else 1))
                page.goto("https://manager.example.com/panel")
                page.wait_for_selector("[data-panel-row]")
                self.assertEqual(page.locator(".view-button").bounding_box()["width"], 40)
                self.assertEqual(page.evaluate(rows), 1)
                page.close()

    def test_a_small_screen_is_not_offered_the_panel(self) -> None:
        page = self.visit("/", 390)
        self.assertFalse(page.locator(".view-button").is_visible())
        self.assertLessEqual(page.evaluate("document.documentElement.scrollWidth"), 390)


del ProxyBrowserCase
