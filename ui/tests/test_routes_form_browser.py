"""Routes and further pools on the object form, in Chromium (B578).

The page is the application's own, on a loopback port, opened on an object with
two pools and three routes. Measured: a route card's fields stay where they
are whatever its *Goes to* says, and the ones it does not use are greyed
`readonly`, never disabled; *Goes to* offers the pools by the names typed for
them; a pool a route goes to cannot be removed; *Add backend* draws a pool
whose fields follow their own choices, not the first pool's; and what is
posted is what the page shows.
"""

from __future__ import annotations

import contextlib
import unittest
from collections.abc import Iterator
from dataclasses import replace
from typing import Any, ClassVar
from unittest import mock

from playwright.sync_api import Browser, Playwright

from haprion_ui.app import create_app
from tests import browser_policy, live_server
from tests.test_editor_page import OBJECTS, SHOP, EditorTestCase, writing_configuration
from tests.test_login import PASSWORD
from tests.test_traffic_browser import sync_playwright

TWO_POOLS = SHOP.replace(
    "- path: /\n  backend: web\n",
    "- path: /\n  backend: web\n"
    "- path: /old\n  redirect:\n    location: https://shop.example.com/new\n    status: 308\n"
    "- path: /streaming\n  backend: streaming\n"
    "- path: /api\n  backend: web\n",
).replace(
    "backends:\n  web:",
    "backends:\n  streaming:\n    balance: leastconn\n"
    "    health:\n      type: http\n      path: /streaming/api/health\n"
    "    servers:\n    - host: 192.0.2.30\n      port: 3000\n  web:",
)
assert "streaming" in TWO_POOLS.split("backends:")[0]  # noqa: S101 - the fixture's own check

#
# Where each field of the first route card sits, as (name, x, y).
#
PLACES = """card => [...card.querySelectorAll("input, select")].map(field => {
  const box = field.getBoundingClientRect();
  return [field.name, Math.round(box.x), Math.round(box.y)];
})"""

#
# The same, for the fields a reader can see or tick: a card's field that only
# carries a box's value is not one.
#
SHOWN_PLACES = PLACES.replace('"input, select"', '"input:not([type=hidden]), select"')

#
# The form's own gap, and the space from each shown card to the next, top-level
# cards only, in page order.
#
GAPS = """() => {
  const form = document.getElementById("object-form");
  const cards = [...form.querySelectorAll(".cluster-card")]
    .filter(card => !card.parentElement.closest(".cluster-card") && card.getClientRects().length);
  const spaces = cards.slice(1).map((card, i) =>
    Math.round(card.getBoundingClientRect().top - cards[i].getBoundingClientRect().bottom));
  return [Math.round(parseFloat(getComputedStyle(form).rowGap)), spaces];
}"""


class RoutesAndPools(EditorTestCase):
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
        self.account = replace(self.account, role="admin")
        objects = replace(
            OBJECTS,
            result={
                **OBJECTS.result,
                "objects": [{**OBJECTS.result["objects"][0], "document": TWO_POOLS}],
            },
        )
        patcher = mock.patch("haprion_ui.db.cluster_objects", lambda _c, **_kw: [objects])
        patcher.start()
        self.addCleanup(patcher.stop)
        self.port = live_server.serve(self, create_app(writing_configuration()))

    @contextlib.contextmanager
    def form_page(self) -> Iterator[Any]:
        page = self._browser.new_page(viewport={"width": 1280, "height": 900})
        browser_policy.watch(self, page)
        try:
            page.goto(f"http://127.0.0.1:{self.port}/login")
            page.fill("input[name=username]", "operator")
            page.fill("input[name=password]", PASSWORD)
            page.click("button[type=submit]")
            page.wait_for_url(f"http://127.0.0.1:{self.port}/")
            page.goto(f"http://127.0.0.1:{self.port}/proxies/alpha/shop/edit")
            page.wait_for_selector("[data-routes]")
            yield page
        finally:
            page.close()

    def test_the_routes_and_pools_are_drawn_from_the_object(self) -> None:
        with self.form_page() as page:
            titles = page.eval_on_selector_all(
                "details[data-route] [data-route-title]", "all => all.map(e => e.textContent)"
            )
            self.assertEqual(titles, ["/api", "/old", "/streaming"])
            self.assertEqual(page.text_content("[data-first-backend]"), "web")
            self.assertEqual(
                page.eval_on_selector_all(
                    "form [data-pool]", "all => all.map(e => e.dataset.pool)"
                ),
                ["0", "1"],
            )
            self.assertEqual(page.input_value("textarea[name='pool-1-servers']"), "192.0.2.30:3000")

    def paste(self, page: Any, pool: str, text: str, *, before: str = "") -> tuple[str, str, str]:
        """The servers, *Backend TLS* and the line under the field after a paste behind `before`."""

        servers = page.locator(f"textarea[name='{pool}servers']")
        servers.fill(text)
        servers.press("Control+a")
        servers.press("Control+x")
        servers.press_sequentially(before)
        servers.press("Control+v")
        note = page.locator(f"[data-pool-prefix='{pool}'] [data-pasted-address]")
        return (
            servers.input_value(),
            page.input_value(f"select[name='{pool}backend_tls']"),
            note.inner_text() if note.is_visible() else "",
        )

    def test_a_pasted_web_address_becomes_a_server(self) -> None:
        """26-12-25: `https://app.example.net:8443/` was refused, and TLS a field of its own."""

        verified = "Backend TLS now verifies the certificate"
        for text, written, tls, said in (
            ("https://app.example.net:8443/", "app.example.net:8443", "system", f"{verified}."),
            ("https://app.example.net", "app.example.net:443", "system", f"{verified}."),
            ("http://app.example.net/", "app.example.net:80", "", ""),
            ("http://192.0.2.7:8080 weight 5", "192.0.2.7:8080 weight 5", "", ""),
            (
                "https://192.0.2.7/",
                "192.0.2.7:443",
                "system",
                f"{verified}, which needs the server's name instead of its address.",
            ),
            (
                "http://someone:hunter2@app.example.net:81/app?token=x#top",
                "app.example.net:81",
                "",
                "The path /app was left out: a route's Rewrite sets it.",
            ),
            ("app.example.net:8443", "app.example.net:8443", "", ""),
            ("https://", "https://", "", ""),
            (
                "https://a.example.net\nhttps://b.example.net:444",
                "a.example.net:443\nb.example.net:444",
                "system",
                f"{verified}.",
            ),
        ):
            with self.subTest(text=text), self.form_page() as page:
                self.assertEqual(self.paste(page, "", text), (written, tls, said))

    def test_a_pasted_address_changes_no_choice_and_no_other_server(self) -> None:
        with self.form_page() as page:
            page.eval_on_selector_all("details", "all => all.forEach(d => { d.open = true; })")
            page.select_option("select[name='backend_tls']", "none")
            self.assertEqual(
                self.paste(page, "", "https://app.example.net"), ("app.example.net:443", "none", "")
            )
            self.assertEqual(
                self.paste(page, "pool-1-", "https://app.example.net", before="192.0.2.30:3000\n"),
                (
                    "192.0.2.30:3000\napp.example.net:443",
                    "",
                    "Backend TLS holds for every server here and is still off.",
                ),
            )
            page.click("[data-add-pool]")
            self.assertEqual(
                self.paste(page, "pool-2-", "https://app.example.net")[:2],
                ("app.example.net:443", "system"),
            )

    def test_an_address_typed_out_is_taken_when_the_field_is_left(self) -> None:
        with self.form_page() as page:
            servers = page.locator("textarea[name='servers']")
            servers.fill("")
            servers.press_sequentially("https://app.example.net")
            self.assertEqual(servers.input_value(), "https://app.example.net")
            page.locator("input[name='name']").focus()
            self.assertEqual(servers.input_value(), "app.example.net:443")

    def test_every_card_has_the_form_s_gap_to_the_next_an_added_pool_s_too(self) -> None:
        #
        # A pool's two cards share a wrapper, which the form's grid gap does not
        # reach inside (26-12-12: Backend and Health check touched).
        #
        with self.form_page() as page:
            page.click("[data-add-pool]")
            gap, spaces = page.evaluate(GAPS)
            self.assertGreater(gap, 0)
            self.assertGreater(len(spaces), 5)
            self.assertEqual(spaces, [gap] * len(spaces))

    def test_a_route_card_shows_what_goes_to_uses_and_nothing_moves(self) -> None:
        """Mock v5: a pool's rewrite or a redirect's fields, in the same place; none disabled."""

        place = (
            "(c, n) => { const b = c.querySelector(`[name=${n}]`).getBoundingClientRect();"
            " return [Math.round(b.x), Math.round(b.y)]; }"
        )
        with self.form_page() as page:
            card = page.locator("details[data-route]").first
            card.locator("summary").click()
            card.locator("[name=route_path]").fill("/old-api")
            card.locator("[name=route_server]").fill("/v2")
            self.assertEqual(
                card.locator("[data-route-pool] .field-title").inner_text(),
                "Rewrite /old-api to (optional)",
            )
            first_row = [card.evaluate(place, n) for n in ("route_path", "route_match", "route_to")]
            rewrite_at = card.evaluate(place, "route_server")

            card.locator("select[data-route-to]").select_option("redirect")

            self.assertEqual(
                [card.evaluate(place, n) for n in ("route_path", "route_match", "route_to")],
                first_row,
            )
            self.assertEqual(card.evaluate(place, "route_location"), rewrite_at)
            self.assertEqual(
                card.evaluate(
                    "c => [...c.querySelectorAll('[data-route-pool], [data-route-redirect]')]"
                    ".map(l => l.hidden)"
                ),
                [True, False, False, False],
            )
            self.assertFalse(
                card.evaluate("c => [...c.querySelectorAll('input, select')].some(f => f.disabled)")
            )
            #
            # The rewrite typed before the change is still there, to come back to.
            #
            self.assertEqual(card.locator("[name=route_server]").input_value(), "/v2")

    def test_goes_to_follows_the_names_and_a_used_pool_cannot_be_removed(self) -> None:
        with self.form_page() as page:
            self.assertTrue(page.is_disabled("[data-pool='1'] [data-remove-pool]"))
            page.fill("input[name='backend']", "main")
            page.fill("input[name='pool-1-backend']", "video")

            options = page.eval_on_selector(
                "details[data-route] select[data-route-to]",
                "s => [...s.options].map(o => o.value + '=' + o.textContent)",
            )
            self.assertEqual(options, ["pool:0=main", "pool:1=video", "redirect=Redirect"])
            self.assertEqual(page.text_content("[data-first-backend]"), "main")
            self.assertEqual(page.text_content("[data-pool='1'] [data-pool-title]"), "video")

    def test_an_added_pool_has_its_own_choices_and_posts_under_its_own_names(self) -> None:
        with self.form_page() as page:
            page.click("[data-add-pool]")
            self.assertEqual(
                page.eval_on_selector_all(
                    "form [data-pool]", "all => all.map(e => e.dataset.pool)"
                ),
                ["0", "1", "2"],
            )
            page.fill("textarea[name='pool-2-servers']", "192.0.2.40:8080")
            page.select_option("select[name='pool-2-health_type']", "tcp")
            self.assertTrue(
                page.evaluate(
                    "document.querySelector('[name=\"pool-2-health_path\"]').closest('label').hidden"
                )
            )
            self.assertFalse(
                page.evaluate(
                    "document.querySelector('[name=\"pool-1-health_path\"]').closest('label').hidden"
                )
            )

            page.click("[data-add-route]")
            route = page.locator("details[data-route]").last
            route.locator("[name=route_path]").fill("/img")
            route.locator("select[data-route-to]").select_option("pool:2")
            self.assertTrue(page.is_disabled("[data-pool='2'] [data-remove-pool]"))

            posted = page.evaluate(
                "[...new FormData(document.querySelector('form.preview-form')).entries()]"
            )
            names = [name for name, _value in posted]
            self.assertIn("pool-2-servers", names)
            self.assertEqual(
                [value for name, value in posted if name == "route_to"],
                ["pool:0", "redirect", "pool:1", "pool:2"],
            )
            self.assertEqual(len({name for name in names if name.startswith("route_")}), 7)
            self.assertEqual([n for n in names if n == "default_server"], ["default_server"])
            for column in (
                "route_path",
                "route_server",
                "route_location",
                "route_status",
                "route_keep",
            ):
                self.assertEqual(len([n for n in names if n == column]), 4, column)

    def test_adding_or_removing_a_card_is_a_change_the_page_warns_about(self) -> None:
        with self.form_page() as page:
            page.locator("details[data-route]").first.locator("summary").click()
            page.locator("details[data-route]").first.locator("[data-remove-route]").click()

            #
            # The event the browser fires itself, as `test_unsaved_browser` asks it.
            #
            self.assertTrue(
                page.evaluate(
                    "(() => { const event = new Event('beforeunload', {cancelable: true});"
                    " window.dispatchEvent(event); return event.defaultPrevented; })()"
                )
            )

    def test_a_route_removed_frees_its_pool_and_a_removed_pool_leaves_goes_to(self) -> None:
        with self.form_page() as page:
            page.locator("details[data-route]").nth(2).locator("summary").click()
            page.locator("details[data-route]").nth(2).locator("[data-remove-route]").click()
            self.assertFalse(page.is_disabled("[data-pool='1'] [data-remove-pool]"))
            page.click("[data-pool='1'] [data-remove-pool]")

            self.assertEqual(
                page.eval_on_selector_all(
                    "form [data-pool]", "all => all.map(e => e.dataset.pool)"
                ),
                ["0"],
            )
            self.assertEqual(
                page.eval_on_selector(
                    "details[data-route] select[data-route-to]",
                    "s => [...s.options].map(o => o.value)",
                ),
                ["pool:0", "redirect"],
            )

    def test_the_cards_carry_the_pool_s_name_only_while_there_are_several(self) -> None:
        #
        # B583: with one pool its cards are Backend and Health check; with more,
        # every card says whose it is, the first's too.
        #
        labels = "[data-pool='0'] [data-pool-label]"
        with self.form_page() as page:
            self.assertEqual(
                page.eval_on_selector_all(labels, "all => all.map(e => !e.hidden)"), [True, True]
            )
            self.assertIn("Backend · web", page.text_content("[data-pool='0'] h3"))
            page.locator("details[data-route]").nth(2).locator("summary").click()
            page.locator("details[data-route]").nth(2).locator("[data-remove-route]").click()
            page.click("[data-pool='1'] [data-remove-pool]")
            self.assertEqual(
                page.eval_on_selector_all(labels, "all => all.map(e => !e.hidden)"), [False, False]
            )
            self.assertEqual(page.inner_text("[data-pool='0'] h3").strip(), "Backend")
            page.click("[data-add-pool]")
            self.assertEqual(
                page.eval_on_selector_all(labels, "all => all.map(e => !e.hidden)"), [True, True]
            )

    def test_an_empty_backend_name_follows_the_proxy_s_name_everywhere(self) -> None:
        with self.form_page() as page:
            page.fill("input[name='backend']", "")
            page.fill("input[name='name']", "romm")
            self.assertEqual(page.get_attribute("input[name='backend']", "placeholder"), "romm")
            self.assertEqual(page.text_content("[data-pool='0'] [data-pool-title]"), "romm")
            self.assertEqual(page.text_content("[data-first-backend]"), "romm")
            self.assertEqual(page.text_content("[data-first-backend-option]"), "romm")
            self.assertEqual(
                page.get_attribute("input[name='pool-1-backend']", "placeholder"), "romm-2"
            )

    def test_everything_else_is_a_card_whose_fields_sit_where_a_route_s_do(self) -> None:
        with self.form_page() as page:
            default = page.locator("details[data-route-default]")
            default.locator("summary").click()
            page.locator("details[data-route]").first.locator("summary").click()
            places = [
                [x for _name, x, _y in card.evaluate(SHOWN_PLACES)]
                for card in (default, page.locator("details[data-route]").first)
            ]
            self.assertEqual(places[0], places[1])
            self.assertEqual(len(places[0]), 7)
            page.fill("input[name='default_server']", "/app")
            self.assertEqual(
                default.locator("summary .form-group-summary").inner_text(),
                "everything else → web · as /app",
            )
            self.assertEqual(
                default.evaluate(
                    "c => [...c.querySelectorAll('input, select')].filter(e => e.name).map(e => e.name)"
                ),
                [
                    "default_to",
                    "default_server",
                    "default_location",
                    "default_status",
                    "default_keep",
                ],
            )

    def test_everything_else_may_redirect_and_the_unused_pool_greys(self) -> None:
        """B584: the first pool's own fields grey while nothing goes to it; the object's stay."""

        with self.form_page() as page:
            pool = page.locator("[data-pool='0']")
            servers = pool.locator("textarea[name='servers']")
            read_only = "e => e.readOnly"
            default = page.locator("details[data-route-default]")
            default.locator("summary").click()
            #
            # /api goes to the first backend too, which keeps it in use.
            #
            page.select_option("select[name='default_to']", "redirect")
            self.assertFalse(servers.evaluate(read_only))
            api = page.locator("details[data-route]").first
            api.locator("summary").click()
            api.locator("select[data-route-to]").select_option("redirect")
            page.fill("input[name='default_location']", "https://example.net/")

            self.assertEqual(
                default.locator("summary .form-group-summary").inner_text(),
                "everything else · 301 to https://example.net/",
            )
            self.assertTrue(servers.evaluate(read_only))
            self.assertTrue(pool.locator("input[name='backend']").evaluate(read_only))
            self.assertTrue(
                pool.locator(":scope > section")
                .nth(1)
                .evaluate("e => e.classList.contains('field-idle-group')")
            )
            self.assertFalse(
                page.locator("select[name='source']").evaluate(
                    "e => e.classList.contains('field-idle')"
                )
            )
            self.assertTrue(
                page.locator("input[name='default_server']").evaluate(
                    "e => e.closest('label').hidden"
                )
            )

            page.select_option("select[name='default_to']", "pool:0")
            self.assertFalse(servers.evaluate(read_only))
            self.assertEqual(pool.locator("[data-unused]").count(), 0)

    def test_an_added_backend_starts_at_its_name(self) -> None:
        with self.form_page() as page:
            page.click("[data-add-pool]")
            self.assertEqual(page.evaluate("document.activeElement.name"), "pool-2-backend")

    def test_a_redirect_keeps_the_path_when_ticked_and_everything_says_whether_else(self) -> None:
        """B586, and "everything" where no other route is (26-12-12)."""

        with self.form_page() as page:
            old = page.locator("details[data-route]").nth(1)
            old.locator("summary").click()
            box = old.locator("input[data-route-keep]")
            box.check()
            self.assertEqual(old.locator("input[name='route_keep']").input_value(), "yes")
            box.uncheck()
            self.assertEqual(old.locator("input[name='route_keep']").input_value(), "")

            summary = page.locator("details[data-route-default] summary .form-group-summary")
            self.assertTrue(summary.inner_text().startswith("everything else → "))
            for _ in range(3):
                card = page.locator("details[data-route]").first
                card.evaluate("c => { c.open = true; }")
                card.locator("[data-remove-route]").click()
            self.assertEqual(summary.inner_text(), "everything → web")

            page.locator("details[data-route-default]").evaluate("c => { c.open = true; }")
            page.select_option("select[name='default_to']", "redirect")
            page.fill("input[name='default_location']", "https://example.net/")
            page.check("input[name='default_keep']")
            self.assertEqual(summary.inner_text(), "everything · 301 to https://example.net/…")


if __name__ == "__main__":
    unittest.main()
