"""Work on one proxy without leaving its cable."""

from __future__ import annotations

from typing import Any
from unittest import mock

from haprion_ui import auth, probe
from tests.panel_world import document
from tests.test_panel_browser import SITE
from tests.test_panel_editor import TCP
from tests.test_panel_proxy_browser import ProxyBrowserCase
from tests.test_setting_changes import FULL, RESOLVER

PROXY = "/panel/alpha/app-20"


class PanelEditorBrowser(ProxyBrowserCase):
    def editor(self, part: str = "frontend") -> Any:
        page = self.open(PROXY)
        self.followed(page, self.part(page, part).click, "#object-form")
        return page

    def test_only_save_asks_the_server(self) -> None:
        page = self.editor("limits")
        requests: list[str] = []
        page.on("request", lambda request: requests.append(request.url))
        count = page.locator("[data-unsaved]")
        self.assertEqual(count.inner_text(), "Nothing unsaved")
        page.fill("[name=rate_limit]", "100")
        self.part(page, "access").click()
        self.assertIn("open=access", page.url)
        self.assertEqual(count.inner_text(), "1 unsaved change")
        self.assertIn("is-unsaved", self.part(page, "limits").get_attribute("class"))
        self.part(page, "limits").click()
        self.assertEqual(page.input_value("[name=rate_limit]"), "100")
        page.fill("[name=rate_limit]", "")
        self.assertEqual(count.inner_text(), "Nothing unsaved")
        page.fill("[name=rate_limit]", "100")
        self.assertEqual(requests, [])
        self.followed(page, lambda: page.click("button[value=save]"), ".panel-open")
        self.assertEqual(page.url, SITE + PROXY + "?time=next")
        self.assertIn("is-changed", self.part(page, "limits").get_attribute("class"))

    def test_invalid_field_in_another_part(self) -> None:
        page = self.editor()
        page.fill("[name=name]", "")
        self.part(page, "limits").click()
        page.click("button[value=save]")
        self.assertTrue(page.locator("[name=name]:invalid:focus").is_visible())
        self.assertEqual(self.part(page, "frontend").get_attribute("aria-current"), "true")
        self.assertEqual(self.alpha.layers, [])

    def test_add_and_remove_a_pool_then_route_to_another(self) -> None:
        page = self.editor("route-0")
        page.click("[data-add-pool]")
        page.click("[data-remove-pool]")
        self.assertEqual(page.locator('[data-target="pool-1-backend"]').count(), 0)
        page.click("[data-add-pool]")
        page.fill("[name=pool-2-backend]", "api")
        page.fill("[name=pool-2-servers]", "192.0.2.90:8080")
        self.part(page, "route-0").click()
        page.click("[data-add-route]")
        page.fill("[name=route_path]", "/api")
        page.select_option("[name=route_to]", "pool:2")
        self.followed(page, lambda: page.click("button[value=save]"), ".panel-open")
        self.assertIn("/api", page.locator(".panel-branches").inner_text())
        self.assertIn("backend: api", self.alpha.layers[0].yaml)

    def test_two_routes_of_one_path_are_told_apart(self) -> None:
        moved = (
            "routes:\n- path: /\n  match: exact\n  redirect:\n"
            "    location: https://shop.example.com/start\n    status: 301\n"
        )
        self.alpha.publish("anna", app_20=document("app-20").replace("routes:\n", moved, 1))
        page = self.open(PROXY + "?time=next")
        said = [self.part(page, f"route-{at}").inner_text().split() for at in (0, 1)]
        self.assertEqual(said, [["/", "exact"], ["everything", "else"]])
        fits = "e => [...e.children].every(one => one.scrollWidth <= one.clientWidth)"
        for width in (1200, 1280, 1920):
            page.set_viewport_size({"width": width, "height": 800})
            for at in (0, 1):
                self.assertTrue(self.part(page, f"route-{at}").evaluate(fits), (width, at))
        self.followed(page, self.part(page, "route-0").click, "#object-form")
        self.assertEqual(page.evaluate("window.scrollY"), 0)
        cards = page.locator("[data-routes] .rule-card")
        chosen = page.locator("[data-routes] .rule-card[aria-current]")
        # In the cable's order, and the one that was pressed is framed.
        self.assertIn("301 to", cards.first.locator("summary").inner_text())
        self.assertIn("everything else", cards.last.locator("summary").inner_text())
        self.assertEqual(chosen.count(), 1)
        self.assertIn("301 to", chosen.locator("summary").inner_text())
        self.part(page, "route-1").click()
        self.assertEqual(chosen.count(), 1)
        self.assertIn("everything else", chosen.locator("summary").inner_text())
        self.part(page, "limits").click()
        self.assertEqual(chosen.count(), 0)
        self.part(page, "route-1").click()
        page.fill("[name=default_server]", "/app")
        self.followed(page, lambda: page.click("button[value=save]"), ".panel-open")
        self.assertIn("add_prefix: /app", self.alpha.layers[0].yaml)

    def test_health_is_answered_in_place(self) -> None:
        page = self.editor("to-0")
        before = list(self.gone)
        page.fill("[name=health_interval]", "15s")
        report = probe.ProbeReport(False, "", (), problem="No reading")
        with (
            mock.patch("haprion_ui.probe.run", return_value=report),
            mock.patch("haprion_ui.db.wake_poller"),
        ):
            page.click("button[value=recheck]")
            page.locator(".node-health").get_by_text("The test did not run: No reading").wait_for()
        self.assertEqual(self.gone, before)
        self.assertEqual(page.input_value("[name=health_interval]"), "15s")
        self.assertEqual(page.locator("[data-unsaved]").inner_text(), "1 unsaved change")

    def leaving_asks(self, page: Any) -> bool:
        return bool(
            page.evaluate(
                "(() => { const event = new Event('beforeunload', {cancelable: true});"
                " window.dispatchEvent(event); return event.defaultPrevented; })()"
            )
        )

    def test_what_is_only_validated_is_not_saved(self) -> None:
        page = self.editor("limits")
        count = page.locator("[data-unsaved]")
        for wrote, answer in (("100", "lines of YAML"), ("many", "refused")):
            with self.subTest(wrote):
                page.fill("[name=rate_limit]", wrote)
                self.followed(
                    page,
                    lambda: page.click(".bench-head [value=check]"),
                    f":text('{answer}')",
                )
                self.assertEqual(page.input_value("[name=rate_limit]"), wrote)
                self.assertEqual(count.inner_text(), "1 unsaved change")
                self.assertIn("is-unsaved", self.part(page, "limits").get_attribute("class"))
                self.assertTrue(self.leaving_asks(page))
        # Written back to what is stored, there is nothing to lose.
        page.fill("[name=rate_limit]", "")
        self.assertEqual(count.inner_text(), "Nothing unsaved")
        self.assertFalse(self.leaving_asks(page))

    def test_back_from_a_refusal_has_the_work_and_says_it_is_not_saved(self) -> None:
        """A name that is taken is answered with a page of its own, and the browser's Back leads here."""

        for view in ("panel", "classic"):
            with self.subTest(view):
                self.app.cookies.set("haprion_ui_view", view, domain="manager.example.com")
                page = self.window()
                page.goto(f"{SITE}/proxies/alpha/app-20/edit?open=frontend")
                page.fill("[name=name]", "app-21")
                page.click("button[value=save]:visible")
                page.get_by_text("already taken").wait_for()
                page.go_back()
                page.wait_for_selector("#object-form")
                page.wait_for_load_state()
                self.assertEqual(page.input_value("[name=name]"), "app-21")
                self.assertEqual(page.locator(".panel-editor").count(), view == "panel")
                if view == "panel":
                    self.assertEqual(page.inner_text("span[data-unsaved]"), "1 unsaved change")
                self.assertTrue(self.leaving_asks(page))

    def test_a_session_that_ended_takes_nothing_with_it(self) -> None:
        for view in ("panel", "classic"):
            with self.subTest(view):
                self.app.cookies.set("haprion_ui_view", view, domain="manager.example.com")
                page = self.window()
                page.goto(f"{SITE}/proxies/alpha/app-20/edit?open=frontend")
                page.fill("[name=description]", f"Long work, {view}")
                before = (list(self.gone), len(self.alpha.layers))
                self.app.cookies.delete(auth.SESSION_COOKIE)
                save = page.locator("button[value=save]:visible")
                save.click()
                page.get_by_text("You have been signed out").wait_for()
                self.assertEqual((self.gone, len(self.alpha.layers)), before, "nothing was sent")
                self.assertEqual(page.input_value("[name=description]"), f"Long work, {view}")
                self.assertTrue(self.leaving_asks(page))
                link = page.locator("[data-unsent] a")
                self.assertEqual(link.get_attribute("target"), "_blank")
                # Signed in again in the other tab, it is the same button once more.
                self.sign_in(self.app)
                self.followed(page, save.click, "body")
                self.assertIn(f"Long work, {view}", self.alpha.layers[-1].yaml)

    def test_what_one_person_wrote_is_not_saved_as_another_s(self) -> None:
        for view in ("panel", "classic"):
            with self.subTest(view):
                self.app.cookies.set("haprion_ui_view", view, domain="manager.example.com")
                page = self.window()
                page.goto(f"{SITE}/proxies/alpha/app-20/edit?open=frontend")
                page.fill("[name=description]", f"Long work, {view}")
                before = (list(self.gone), len(self.alpha.layers))
                self.answering = lambda path: (
                    (200, '{"username": "somebody", "csrf_token": "theirs"}')
                    if path == "/session"
                    else None
                )
                save = page.locator("button[value=save]:visible")
                save.click()
                page.get_by_text("Another account is signed in now").wait_for()
                self.assertEqual((self.gone, len(self.alpha.layers)), before, "nothing was sent")
                self.answering = lambda _path: None
                self.followed(page, save.click, "body")
                self.assertIn(f"Long work, {view}", self.alpha.layers[-1].yaml)

    def test_an_answer_that_does_not_say_who_is_signed_in_sends_nothing(self) -> None:
        for status, body in ((429, "slow down"), (200, "{}")):
            with self.subTest(status):
                page = self.editor()
                page.fill("[name=description]", "Long work")
                answer = (status, body)
                self.answering = {"/session": answer}.get
                page.click("button[value=save]")
                page.get_by_text("Haprion did not answer").wait_for()
                self.assertEqual(self.alpha.layers, [])

    def test_a_manager_that_does_not_answer_is_said_and_tried_again(self) -> None:
        page = self.editor()
        page.fill("[name=description]", "Long work")
        self.answering = lambda path: (502, "no") if path == "/session" else None
        page.click("button[value=save]")
        page.get_by_text("Haprion did not answer").wait_for()
        self.assertEqual(self.alpha.layers, [])
        self.answering = lambda _path: None
        self.followed(page, lambda: page.click("button[value=save]"), ".panel-open")
        self.assertIn("Long work", self.alpha.layers[0].yaml)

    def test_one_change_is_one_whatever_the_proxy_is(self) -> None:
        """Told from the form as it is stored, so the two have to say the same of all the rest."""

        full = FULL.replace("certificate: example.com", "certificate: wildcard")
        for name, text in {"full": full, "stream": TCP, "resolver": RESOLVER}.items():
            self.alpha.versions[self.alpha.newest][name] = text
        page = self.editor()
        for name in ("full", "stream", "resolver"):
            with self.subTest(name):
                page.goto(f"{SITE}/proxies/alpha/{name}/edit")
                page.wait_for_selector(".panel-editor.is-ready")
                page.fill("[name=description]", "Another word")
                self.followed(page, lambda: page.click(".bench-head [value=check]"), ".is-ready")
                self.assertEqual(
                    page.locator("span[data-unsaved]").inner_text(), "1 unsaved change"
                )
                page.evaluate("document.querySelector('#object-form').dataset.dirty = 'false'")

    def test_validating_what_is_stored_changes_nothing(self) -> None:
        page = self.editor("limits")
        self.followed(
            page, lambda: page.click(".bench-head [value=check]"), ":text('lines of YAML')"
        )
        self.assertEqual(page.locator("[data-unsaved]").inner_text(), "Nothing unsaved")
        self.assertFalse(self.leaving_asks(page))

    def test_both_ways_back_ask(self) -> None:
        page = self.editor()
        page.fill("[name=description]", "Work in progress")
        asked = []

        def stay(dialog: Any) -> None:
            asked.append(dialog.type)
            dialog.dismiss()

        page.on("dialog", stay)
        with page.expect_event("dialog"):
            page.click(".back-button")
        with page.expect_event("dialog"):
            page.evaluate("history.back()")
        self.assertEqual(asked, ["beforeunload", "beforeunload"])
        self.assertEqual(page.input_value("[name=description]"), "Work in progress")

    def test_sizes_and_themes(self) -> None:
        page = self.editor()
        for theme in ("light", "dark"):
            page.evaluate("theme => document.documentElement.dataset.theme = theme", theme)
            for width in (1200, 1280, 1920):
                page.set_viewport_size({"width": width, "height": 800})
                for link in page.locator("[data-target]:visible").all():
                    with self.subTest(
                        theme=theme, width=width, part=link.get_attribute("data-target")
                    ):
                        link.click()
                        self.assertEqual(page.locator("[data-part]:visible").count(), 1)
                        self.assertLessEqual(
                            page.evaluate("document.documentElement.scrollWidth"), width
                        )
                        self.assertEqual(link.get_attribute("aria-current"), "true")
