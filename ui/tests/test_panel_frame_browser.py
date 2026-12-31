"""The panel frame at the widths it serves."""

from typing import Any

from tests.panel_world import document
from tests.test_panel_browser import SITE, PanelBrowserCase


class FrameBrowser(PanelBrowserCase):
    def setUp(self) -> None:
        super().setUp()
        self.app.cookies.set("haprion_ui_view", "panel", domain="manager.example.com")

    def test_one_row(self) -> None:
        for width in (1200, 1280, 1920):
            page = self.window(width=width)
            for path in ("/panel", "/history", "/certificates", "/logs", "/settings"):
                page.goto(SITE + path)
                for theme in ("light", "dark"):
                    with self.subTest(width=width, path=path, theme=theme):
                        self.assertEqual(page.get_attribute("html", "data-theme"), theme)
                        self.assertEqual(page.locator(".app-header").bounding_box()["height"], 63)
                        self.assertLessEqual(
                            page.evaluate("document.documentElement.scrollWidth"), width
                        )
                        self.assertTrue(
                            page.evaluate(
                                """[...document.querySelectorAll('.app-header a, .app-header summary, .app-header button')].every(e=>!e.checkVisibility({contentVisibilityAuto:true})||e.closest('.account-popover')||e.getBoundingClientRect().bottom<=63)"""
                            )
                        )
                        page.click("[data-theme-toggle]")
            page.close()

    def test_drawer_and_search(self) -> None:
        page = self.open()
        page.click("[data-drawer]")
        page.wait_for_selector("dialog[open] h1")
        self.alpha.save("app-01", document("app-01"))
        self.poll(page)
        self.assertTrue(page.is_visible("dialog[open] h1"))
        self.assertIn("1 saved", page.inner_text("[data-drawer]"))
        page.keyboard.press("Escape")
        page.wait_for_selector("[data-drawer]:focus")
        page.click("[data-drawer]")
        page.click(".frame-drawer [data-close]")
        page.wait_for_selector("[data-drawer]:focus")
        page.click('.app-header a[href="/search"]')
        self.assertTrue(page.locator(".app-header input:focus").count())
        page.keyboard.press("Escape")
        self.assertFalse(page.locator(".frame-search input").is_visible())
        page.goto(SITE + "/settings#users", wait_until="commit")
        page.wait_for_selector("#users")

    def test_a_form_in_the_drawer_has_its_scripts(self) -> None:
        page = self.window(width=1280)
        page.goto(SITE + "/settings?place=access")
        page.evaluate(
            """for(const name of ['settings/tls-profiles/new','settings/new-user']){
            const link=document.createElement('a');link.href='/'+name;link.dataset.drawer='';
            link.textContent=name;document.querySelector('main').append(link);}"""
        )
        loaded = "document.querySelectorAll('script[src*=\"tls-profile-form\"]').length"
        for _ in range(2):
            page.click("text=settings/tls-profiles/new")
            page.wait_for_selector("dialog[open] [data-tls-versions]")
            suite = page.locator("dialog [data-tls-group=tls13] input").first
            self.assertTrue(suite.is_enabled())
            page.select_option("dialog [data-tls-versions]", "tls12")
            self.assertFalse(suite.is_enabled())
            self.assertEqual(page.evaluate(loaded), 1)
            # What is written is not lost to a key.
            page.keyboard.press("Escape")
            self.assertTrue(page.is_visible("dialog[open] [data-tls-versions]"))
            page.click(".frame-drawer [data-close]")
        page.click("text=settings/new-user")
        page.wait_for_selector("dialog[open] [name=repeat_password]")
        page.fill("dialog [name=new_password]", "one long password")
        page.fill("dialog [name=repeat_password]", "another long password")
        self.assertFalse(
            page.evaluate("document.querySelector('dialog [name=repeat_password]').validity.valid")
        )
        self.assertEqual(page.url, SITE + "/settings?place=access")

    def test_the_views_of_the_list_have_one_height(self) -> None:
        height = "bar => bar.getBoundingClientRect().height"
        for view in ("classic", "panel"):
            with self.subTest(view=view):
                self.app.cookies.set("haprion_ui_view", view, domain="manager.example.com")
                page = self.window()
                page.goto(SITE + "/proxies/review")
                bar = page.locator(".waf-views")
                counted = bar.evaluate(height)
                counts = bar.locator(".status-badge")
                self.assertGreater(counts.count(), 0)
                counts.evaluate_all("all => all.forEach((one) => one.remove())")
                self.assertEqual(bar.evaluate(height), counted)

    def test_a_job_at_work_turns(self) -> None:
        self.alpha.job("running")
        for path in ("/panel", "/panel/alpha/shop", "/proxies/alpha/shop/edit"):
            with self.subTest(path=path):
                page = self.window()
                page.goto(SITE + path)
                self.assertEqual(page.locator(".panel-chip .badge-spinner").count(), 1)

    def late(self, *, closed: bool) -> tuple[list[str], str]:
        """What the drawer shows when an earlier page's script comes, and what it showed before."""

        page = self.open()
        held: list[Any] = []
        page.route("**/static/tls-profile-form*", lambda route: held.append(route))
        page.evaluate(
            """const link=document.createElement('a');link.dataset.drawer='';
            link.href='/settings/tls-profiles/new';link.textContent='late';
            document.querySelector('main').append(link);"""
        )
        with page.expect_request("**/static/tls-profile-form*"):
            page.click("text=late")
        page.click(".app-header [data-drawer]")
        heading = page.locator("dialog[open] h1")
        said = heading.inner_text()
        if closed:
            page.click(".frame-drawer [data-close]")
        with page.expect_response("**/static/tls-profile-form*"):
            self._answer(held[0])
        page.wait_for_timeout(300)
        return heading.all_inner_texts(), said

    def test_a_page_that_is_late_does_not_come_back(self) -> None:
        shown, said = self.late(closed=False)
        self.assertEqual(shown, [said])
        shown, _ = self.late(closed=True)
        self.assertEqual(shown, [])

    def test_answered_page_is_never_reloaded(self) -> None:
        page = self.window(width=1100)
        html = self.app.get("/panel").text.replace("<html ", "<html data-answered ", 1)
        self.answering = lambda path: (200, html) if path == "/panel" else None
        page.goto(SITE + "/panel")
        page.wait_for_selector("[data-panel]")
        self.assertEqual(self.gone, ["/panel"])

    def test_width_at_navigation(self) -> None:
        page = self.window(width=1100)
        page.goto(SITE + "/history", wait_until="commit")
        page.wait_for_selector("html:not([data-view]) .primary-nav")
        page.set_viewport_size({"width": 1280, "height": 800})
        self.assertIsNone(page.get_attribute("html", "data-view"))
        page.reload(wait_until="commit")
        page.wait_for_selector('html[data-view="panel"] .primary-nav')
        self.assertEqual(self.gone, ["/history"] * 4)

    def test_refused_cookie(self) -> None:
        page = self.window(width=1100)
        page.add_init_script("Object.defineProperty(document,'cookie',{get:()=>'',set:()=>{}})")
        page.goto(SITE + "/history")
        page.wait_for_timeout(300)
        self.assertEqual(self.gone, ["/history"])
