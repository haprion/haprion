"""In Chromium: a form that is redrawn while a certificate job runs still works (review 26-12-03, U5).

`live.js` swaps in the page's content, and a script that wired the old
elements once is dead on the new ones. The pages are the server's own, drawn
with the job in progress and then without it, as in `test_job_notice_browser`.
"""

from __future__ import annotations

from typing import Any

from tests.test_blocklist_view import BlocklistRouteTestCase
from tests.test_certificate_form import CertificateFormRouteTestCase
from tests.test_certificate_import_page import ImportPageTestCase
from tests.test_job_notice_browser import Browser, jobs, mock


def redrawn_once(tab: Any) -> None:
    tab.evaluate(
        "() => { window.__redrawn = 0;"
        " document.addEventListener('haprion:redrawn', () => { window.__redrawn += 1; }); }"
    )
    tab.evaluate("document.activeElement && document.activeElement.blur()")
    tab.wait_for_function("window.__redrawn >= 1", timeout=9000)


class TheCertificateFormAfterARedraw(Browser, CertificateFormRouteTestCase):
    def draw(self, working: jobs.InFlight | None) -> str:
        with mock.patch("haprion_ui.jobs.certificate_in_flight", return_value=working):
            return str(self.writing_client().get("/certificates/new").text)

    def test_the_profile_stays_hidden_under_http_01_and_the_method_still_changes_it(self) -> None:
        tab = self.follow("/certificates/new", self.draw)
        profile = tab.locator("select[name='dns_profile']")
        tab.check("input[name='method'][value='http-01']")
        redrawn_once(tab)

        self.assertTrue(tab.is_checked("input[name='method'][value='http-01']"))
        self.assertFalse(profile.is_visible())
        self.assertTrue(profile.is_disabled())
        self.assertEqual(tab.text_content("#profile-field-title"), "Challenge path")

        tab.check("input[name='method'][value='dns-01']")
        self.assertTrue(profile.is_visible())
        self.assertFalse(profile.is_disabled())
        tab.check("input[name='method'][value='http-01']")
        self.assertTrue(profile.is_disabled())


class TheBlocklistFormAfterARedraw(Browser, BlocklistRouteTestCase):
    def draw(self, working: jobs.InFlight | None) -> str:
        with mock.patch("haprion_ui.jobs.certificate_in_flight", return_value=working):
            return str(self.admin().get("/settings/blocklists/new").text)

    def test_basic_keeps_its_username_and_password_and_they_are_sent(self) -> None:
        tab = self.follow("/settings/blocklists/new", self.draw)
        tab.select_option("select[data-blocklist-auth]", "basic")
        tab.fill("input[name=username]", "svc-app")
        tab.fill("[data-for-auth=basic] input[name=secret]", "typed-not-sent")
        redrawn_once(tab)

        self.assertEqual(tab.input_value("select[data-blocklist-auth]"), "basic")
        self.assertTrue(tab.locator("input[name=username]").is_visible())
        self.assertTrue(tab.locator("[data-for-auth=basic] input[name=secret]").is_visible())
        sent = tab.evaluate(
            "Object.fromEntries(new FormData(document.querySelector('form[data-blocklist-form]')))"
        )
        self.assertEqual(sent["username"], "svc-app")
        self.assertEqual(sent["secret"], "typed-not-sent")

        tab.select_option("select[data-blocklist-auth]", "none")
        self.assertFalse(tab.locator("input[name=username]").is_visible())


class TheImportPageWithAFileChosen(Browser, ImportPageTestCase):
    def draw(self, working: jobs.InFlight | None) -> str:
        with mock.patch("haprion_ui.jobs.certificate_in_flight", return_value=working):
            return str(self.writing_client().get("/certificates/import").text)

    def test_a_chosen_file_holds_the_redraw_and_is_not_lost_to_a_reload(self) -> None:
        tab = self.follow("/certificates/import", self.draw)
        tab.evaluate("window.__stayed = true")
        tab.set_input_files(
            "input[type=file]", files=[{"name": "shop.pfx", "mimeType": "x", "buffer": b"abc"}]
        )
        tab.fill("input[name=name]", "shop.example.net")
        tab.evaluate("document.activeElement && document.activeElement.blur()")
        tab.wait_for_timeout(5000)

        self.assertTrue(tab.evaluate("window.__stayed === true"))
        self.assertEqual(tab.evaluate("document.querySelector('input[type=file]').files.length"), 1)
        self.assertEqual(tab.input_value("input[name=name]"), "shop.example.net")
