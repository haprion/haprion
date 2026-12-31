"""Keyboard paths through Logs in the panel."""

from urllib.parse import parse_qs, urlsplit

from tests.test_panel_browser import SITE, PanelBrowserCase
from tests.test_panel_logs import logged


class PanelLogsBrowser(PanelBrowserCase):
    def setUp(self) -> None:
        super().setUp()
        self.app = logged(self)
        self.app.cookies.set("haprion_ui_view", "panel", domain="manager.example.com")

    def test_widths(self) -> None:
        for width in (1200, 1280, 1920):
            page = self.window(width=width)
            for path in (
                "/logs",
                "/waf",
                "/waf?view=requests",
                "/waf?view=exceptions",
                "/metrics",
                "/jobs",
                "/jobs?view=nodes",
                "/jobs?view=audit",
            ):
                page.goto(SITE + path)
                page.wait_for_selector('main > [data-place="Logs"]')
                for theme in ("light", "dark"):
                    with self.subTest(width=width, path=path, theme=theme):
                        self.assertEqual(page.get_attribute("html", "data-theme"), theme)
                        self.assertTrue(
                            page.evaluate("""[document.documentElement,
                            ...document.querySelectorAll('.table-scroll')].every(
                            e => e.scrollWidth <= e.clientWidth)""")
                        )
                        page.click("[data-theme-toggle]")
            page.close()

    def test_request_and_filter(self) -> None:
        page = self.window()
        page.goto(SITE + "/logs?back=%2Fpanel")
        page.select_option('main select[name="cluster"]', "alpha")
        page.fill('main input[name="q"]', "shop")
        page.press('main input[name="q"]', "Enter")
        page.wait_for_selector('.frame-tabs a[href*="cluster=alpha"]')
        request = page.locator(".log-request a").first
        request.press("Enter")
        page.wait_for_selector("dialog[open] .request-cable")
        self.assertIn("Server response", page.inner_text("dialog .slowest"))
        page.keyboard.press("Escape")
        page.wait_for_selector(".log-request a:focus")
        page.click('.frame-tabs a[href^="/metrics"], .frame-tabs a[href^="/clusters/"]')
        self.assertEqual(page.input_value(".metrics-strip select"), "alpha")
        page.select_option(".metrics-strip select", "beta")
        page.wait_for_url("**/clusters/beta/metrics?*")
        page.click('.frame-tabs a[href^="/jobs"]')
        self.assertEqual(
            parse_qs(urlsplit(page.url).query),
            {"view": ["nodes"], "cluster": ["beta"], "back": ["/panel"]},
        )

    def test_allow_and_review(self) -> None:
        page = self.open("/panel/alpha/shop")
        page.click('main a[href^="/waf?"]')
        page.click('.waf-views a[href*="view=findings"]')
        # Before the page's scripts are there the link leads to the form's own page.
        page.wait_for_url("**/waf?view=findings&*")
        allow = page.locator('.finding-card a[href^="/waf/allow"]')
        allow.press("Enter")
        page.wait_for_selector("dialog[open] .allow-dialog")
        page.keyboard.press("Escape")
        page.wait_for_selector('.finding-card a[href^="/waf/allow"]:focus')
        allow.press("Enter")
        page.fill('dialog input[name="reason"]', "Search")
        page.press('dialog button[type="submit"]', "Enter")
        page.click(".notice-done [data-drawer]")
        page.wait_for_selector("dialog[open] .change-group")
        self.assertIn("shop", page.inner_text("dialog[open]"))
        page.keyboard.press("Escape")
        page.wait_for_selector(".notice-done [data-drawer]:focus")
        page.click('.notice-done a[href="/panel/alpha/shop?time=next"]')
        page.wait_for_selector('[data-panel-row="shop"]')
