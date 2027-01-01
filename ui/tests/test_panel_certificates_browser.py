"""Selection, keyboard paths and the forms opened under the certificate rack."""

from unittest import mock

from haprion_ui import jobs
from tests.test_external_certificates import DEVICE
from tests.test_panel_browser import SITE, PanelBrowserCase
from tests.test_panel_certificates import inventory
from tests.test_view_coverage import everything


class CertificateDrawer(PanelBrowserCase):
    def setUp(self) -> None:
        super().setUp()
        inventory(self)
        self.app.cookies.set("haprion_ui_view", "panel", domain="manager.example.com")
        self.page = self.window()
        self.page.goto(SITE + "/certificates")
        self.drawer = self.page.locator(".frame-drawer[open]")

    def test_widths_and_keyboard(self) -> None:
        page = self.page
        for width in (1200, 1280, 1920):
            page.set_viewport_size({"width": width, "height": 850})
            for theme in ("light", "dark"):
                with self.subTest(width=width, theme=theme):
                    self.assertEqual(page.get_attribute("html", "data-theme"), theme)
                    self.assertTrue(
                        page.evaluate("""[document.documentElement,
                    ...document.querySelectorAll('.table-scroll')].every(
                    e => e.scrollWidth <= e.clientWidth)""")
                    )
                    page.click("[data-theme-toggle]")
        link = page.locator('.certificate-rack a[href$="open=example.com"]')
        link.press("Enter")
        self.drawer.locator(".certificate-detail").wait_for()
        self.assertEqual(self.drawer.locator(".certificate-rack").count(), 0)
        page.keyboard.press("Escape")
        page.wait_for_selector(".certificate-rack a:focus")
        link.press("Enter")
        self.drawer.locator("[data-single-submit]").press("Enter")
        self.drawer.locator('form[action="/certificates/renew/confirm"]').wait_for()

    def test_a_certificate_in_many_proxies_keeps_its_buttons_in_reach(self) -> None:
        """Ten lines and a scroll of their own, however many there are."""

        page = self.page
        page.locator('.certificate-rack a[href$="open=example.com"]').click()
        self.drawer.locator(".certificate-detail").wait_for()
        high = page.evaluate(
            """() => {
              const list = document.querySelector('.frame-drawer .detail-list');
              const line = list.firstElementChild;
              const before = list.scrollHeight <= list.clientHeight;
              for (let at = 0; at < 50; at += 1) list.append(line.cloneNode(true));
              return [before, list.clientHeight, line.offsetHeight, list.scrollHeight > list.clientHeight];
            }"""
        )
        self.assertEqual((high[0], high[3]), (True, True))
        self.assertGreaterEqual(high[1], 10 * high[2])
        self.assertLess(high[1], 13 * high[2])
        box = self.drawer.bounding_box()
        for button in self.drawer.locator("button:visible, a.secondary-button:visible").all():
            self.assertLessEqual(
                button.bounding_box()["y"] + button.bounding_box()["height"],
                box["y"] + box["height"],
            )

    def test_selection_and_sort(self) -> None:
        page = self.page
        for name in ("beta.example.com", "example.com"):
            page.check(f'[data-delete-pick][value="{name}"]')
        page.click('a[href="?view=clusters"]')
        page.wait_for_url("**/certificates?view=clusters")
        count = "2 selected, 1 hidden by the filter"
        self.assertEqual(page.inner_text("[data-delete-count]"), count)
        page.click('.certificate-rack a[href*="sort=-certificate"]')
        page.wait_for_url("**/*sort=-certificate")
        self.assertEqual(page.inner_text("[data-delete-count]"), count)
        for action in ("Publish to…", "Remove from…", "Delete selected…"):
            page.get_by_role("button", name=action, exact=True).click()
            self.drawer.locator(".deletion-table").wait_for()
            for name in ("beta.example.com", "example.com"):
                self.drawer.get_by_text(name, exact=True).first.wait_for()
            if action == "Publish to…":
                self.assertTrue(self.drawer.locator("[data-target-submit]").is_disabled())
                self.drawer.locator("[data-target-pick]:enabled").first.check()
                self.assertTrue(self.drawer.locator("[data-target-submit]").is_enabled())
            self.drawer.locator("[data-close]").click()
        page.click("[data-show-picks]")
        page.wait_for_url("**/certificates?view=registry")
        names = page.locator(".certificate-rack a[data-drawer]").all_inner_texts()
        self.assertEqual(names, sorted(names, reverse=True))
        self.assertEqual(page.locator("[data-delete-pick]:visible:checked").count(), 2)
        page.click("[data-clear-picks]")
        self.assertEqual(page.locator("[data-delete-pick]:checked").count(), 0)

    def test_issue_import_and_receivers(self) -> None:
        page = self.page
        for path in ("new", "import", "new"):
            page.click(f'main a[href="/certificates/{path}"]')
            if path == "new":
                self.drawer.locator("[name=method][value=csr]").check()
                self.drawer.locator("select[name=key_type]").wait_for()
                self.assertTrue(self.drawer.locator("select[name=dns_profile]").is_disabled())
            self.drawer.locator("[data-receiver-option] input[type=checkbox]").first.check()
            self.assertIn("1 selected", self.drawer.locator("[data-receiver-count]").inner_text())
            if path == "import":
                self.drawer.locator("input[name=name]").fill("alpha")
                self.drawer.locator("[value=authority]").check()
                self.drawer.locator("[data-authority-file]").wait_for()
                self.assertEqual(self.drawer.locator("input[name=name]").input_value(), "alpha")
            self.drawer.locator("[data-close]").click()
        self.assertEqual(page.locator('script[src*="/certificate-form.js"]').count(), 1)
        page.click('main a[href*="?commands="]')
        self.drawer.locator(".receiver-command").first.wait_for()
        self.drawer.locator("[data-close]").click()
        page.click('main a[href="/certificates/receivers/new"]')
        self.drawer.locator("[value=https]").check()
        self.drawer.locator("[data-allow-field]").wait_for()
        self.assertTrue(self.drawer.locator("[data-key-field]").is_hidden())
        self.drawer.locator("[data-close]").click()
        page.click('main a[href="/certificates/receivers/bmc/new"]')
        self.drawer.locator("input[name=bmc_username]").fill("alpha")
        self.drawer.locator("[data-close]").click()
        page.click('main a[href="/certificates/receivers"]')
        page.wait_for_url("**/certificates/receivers")
        page.click('main a[href*="/receivers/key?"]')
        self.drawer.locator("textarea[name=public_key]").fill("alpha")

    def test_a_form_waits_for_the_job_and_keeps_what_was_written(self) -> None:
        page = self.page
        running = mock.patch(
            "haprion_ui.jobs.certificate_in_flight",
            return_value=jobs.InFlight("Issuing certificate"),
        )
        running.start()
        self.addCleanup(mock.patch.stopall)
        self.enterContext(
            mock.patch(
                "haprion_ui.pages.certificates.read_dns_public_key",
                return_value=mock.Mock(key_id="alpha"),
            )
        )
        page.click('main a[href="/certificates/import"]')
        button = self.drawer.locator("button.deploy-button")
        button.wait_for()
        self.assertTrue(button.is_disabled())
        chosen = self.drawer.locator("input[type=file]:enabled").first
        chosen.set_input_files({"name": "shop.pfx", "mimeType": "x", "buffer": b"abc"})
        self.drawer.locator("input[name=name]").fill("shop.example.net")
        running.stop()
        page.evaluate("document.activeElement.blur()")
        page.wait_for_selector(".frame-drawer button.deploy-button:enabled")
        self.assertEqual(self.drawer.locator("input[name=name]").input_value(), "shop.example.net")
        self.assertEqual(chosen.evaluate("field => field.files[0].name"), "shop.pfx")
        self.assertEqual(page.url, SITE + "/certificates")

    def test_a_closed_drawer_is_no_longer_followed(self) -> None:
        with mock.patch(
            "haprion_ui.jobs.certificate_in_flight",
            return_value=jobs.InFlight("Issuing certificate"),
        ):
            self.page.click('main a[href="/certificates/new"]')
            self.drawer.locator("h1").wait_for()
            self.drawer.locator("[data-close]").click()
            self.page.wait_for_timeout(3500)
        self.assertEqual(self.page.locator(".frame-drawer h1").count(), 0)

    def test_the_other_view_has_the_filter_that_was_chosen_here(self) -> None:
        page = self.page
        page.click('a[href="?view=clusters"]')
        page.wait_for_url("**/certificates?view=clusters")
        page.click(".view-button")
        page.wait_for_url("**/certificates?view=clusters")
        page.wait_for_selector("html:not([data-view])")

    def test_export(self) -> None:
        self.page.click(f'main a[href$="open={DEVICE}"]')
        self.drawer.locator("[data-export-submit]").click()
        self.drawer.locator(".certificate-export").wait_for()

    def test_profiles_and_challenge(self) -> None:
        fixture, self.app = everything(self.addCleanup, self.enterContext)
        fixture.sign_in(self.app)
        self.app.cookies.set("haprion_ui_view", "panel", domain="manager.example.com")
        self.enterContext(
            mock.patch(
                "haprion_ui.pages.profiles.read_dns_public_key",
                return_value=mock.Mock(key_id="alpha"),
            )
        )
        self.enterContext(
            mock.patch(
                "haprion_ui.pages.profiles._ndes_server_listing",
                return_value=([{"endpoint": "https://alpha.example.com"}], ""),
            )
        )
        for path, target, field in (
            ("/dns-profiles", "/dns-profiles/new", "provider"),
            ("/ndes-profiles", "/ndes-profiles/servers/new", "endpoint"),
            ("/ndes-profiles", "/ndes-profiles/new", "profile_id"),
            ("/http01", "/http01/edge-demo", "acme_address"),
        ):
            with self.subTest(path=target):
                self.page.goto(SITE + path)
                self.page.click(f'main a[href="{target}"]')
                self.drawer.locator(f'[name="{field}"]').focus()
                if field == "provider":
                    self.drawer.locator("select[name=provider]").select_option(index=1)
                    self.drawer.locator("[name=profile_id]").wait_for()
                self.drawer.locator("[data-close]").click()
