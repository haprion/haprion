"""In Chromium: a form that is redrawn while a certificate job runs still works (review 26-12-03, U5).

`live.js` swaps in the page's content, and a script that wired the old
elements once is dead on the new ones. The pages are the server's own, drawn
with the job in progress and then without it, as in `test_job_notice_browser`.
"""

from __future__ import annotations

from typing import Any
from unittest import mock

from haprion_ui import jobs
from tests.test_blocklist_view import BlocklistRouteTestCase
from tests.test_certificate_form import CertificateFormRouteTestCase
from tests.test_certificate_import_page import ImportPageTestCase
from tests.test_job_notice_browser import ORIGIN, Browser
from tests.test_node_restores import VERSION, RestoreRouteTestCase, job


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

    def test_a_chosen_file_goes_with_the_redraw_and_the_button_wakes(self) -> None:
        tab = self.follow("/certificates/import", self.draw)
        tab.evaluate("window.__stayed = true")
        button = tab.locator("button.deploy-button").first
        self.assertTrue(button.is_disabled())
        tab.set_input_files(
            "input[type=file]", files=[{"name": "shop.pfx", "mimeType": "x", "buffer": b"abc"}]
        )
        tab.fill("input[name=name]", "shop.example.net")
        redrawn_once(tab)

        self.assertTrue(tab.evaluate("window.__stayed === true"))
        self.assertFalse(button.is_disabled())
        self.assertEqual(
            tab.evaluate("document.querySelector('input[type=file]').files[0].name"), "shop.pfx"
        )
        self.assertEqual(tab.input_value("input[name=name]"), "shop.example.net")
        self.assertEqual(tab.locator("input[type=file]").count(), 1)


class TheRestoreFormWhenItsJobEnds(Browser, RestoreRouteTestCase):
    path = f"/backups/restore/new?cluster=alpha&node=node-a&archive={VERSION}"

    def draw(self, working: jobs.InFlight | None) -> str:
        rows = [job("node_restore_status", "pending")] if working else []
        with mock.patch("haprion_ui.db.recent_jobs", return_value=rows):
            return str(self.writing_client().get(self.path).text)

    def test_the_button_wakes_with_the_target_and_the_mode_kept(self) -> None:
        tab = self.follow(self.path, self.draw)
        button = tab.locator("button.deploy-button")
        self.assertTrue(button.is_disabled())
        tab.fill("input[name=target]", "192.0.2.77")
        tab.check("input[name=mode][value=test]")
        tab.evaluate("document.activeElement.blur()")
        tab.wait_for_function(
            "!document.querySelector('button.deploy-button').disabled", timeout=9000
        )

        self.assertEqual(tab.input_value("input[name=target]"), "192.0.2.77")
        self.assertTrue(tab.is_checked("input[name=mode][value=test]"))
        self.assertEqual(tab.locator("meta[name=haproxy-live]").count(), 0)


class TheBlocklistTestWhileItsAnswerIsOnTheWay(Browser, BlocklistRouteTestCase):
    """A fetch in progress holds the redraw until its answer is shown (review 26-12-03, N1)."""

    address = "/settings/blocklists/new"

    def draw(self, working: jobs.InFlight | None) -> str:
        with mock.patch("haprion_ui.jobs.certificate_in_flight", return_value=working):
            return str(self.admin().get(self.address).text)

    def test_the_answer_is_shown_and_the_page_is_redrawn_afterwards(self) -> None:
        tab = self.follow(self.address, self.draw)
        held: list[Any] = []

        def slow(route: Any) -> None:
            if route.request.method == "POST":
                held.append(route)
            else:
                route.fallback()

        tab.route(f"{ORIGIN}{self.address}", slow)
        tab.evaluate(
            "() => { window.__redrawn = 0;"
            " document.addEventListener('haprion:redrawn', () => { window.__redrawn += 1; });"
            " document.querySelector('form[data-blocklist-form]').dataset.same = 'yes'; }"
        )
        tab.click("button[data-blocklist-test]")
        tab.wait_for_timeout(5500)

        self.assertEqual(len(held), 1)
        self.assertEqual(tab.evaluate("window.__redrawn"), 0)
        self.assertEqual(tab.get_attribute("form[data-blocklist-form]", "aria-busy"), "true")
        held[0].fulfill(
            content_type="application/json", body='{"tone": "healthy", "answer": "12 entries"}'
        )
        tab.wait_for_function(
            "document.querySelector('[data-test-answer]').textContent.includes('12 entries')",
            timeout=3000,
        )
        self.assertIsNone(tab.get_attribute("form[data-blocklist-form]", "aria-busy"))
        tab.wait_for_function("window.__redrawn >= 1", timeout=9000)
        self.assertEqual(tab.locator("form[data-blocklist-form][data-same]").count(), 0)
