"""The *Servers* card says what the ticked servers leave behind, before a button is pressed (B635, 29).

The rule is the engine's (`tests/test_servers_left.py`); here is what the page
asks, what it does with the answer, and that no answer stops nobody.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from dataclasses import replace
from datetime import timedelta
from typing import Any, ClassVar

from haprion.proxy_model import load_proxy

from haprion_ui import demo, server_card
from haprion_ui.templates import STATIC_DIRECTORY
from tests.test_login import configuration
from tests.test_server_card import DOCUMENT, OBSERVED, TheButtons, member, reading

if not os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
    raise RuntimeError(
        "set PLAYWRIGHT_BROWSERS_PATH to the directory holding the Playwright browsers"
    )

from playwright.sync_api import sync_playwright

ORIGIN = "https://manager.example.com"
PAGE = "/proxies/edge-demo/public-web"
LINE = "No healthy server is left in web on edge-a and edge-b."


class ServersCase(TheButtons):
    """`TheButtons`' signed-in demo, without running its tests again here."""


for inherited in [name for name in dir(TheButtons) if name.startswith("test_")]:
    setattr(ServersCase, inherited, None)
del TheButtons


class TheAnswer(ServersCase):
    def left(self, *servers: str, page: str = PAGE, client: Any = None) -> Any:
        client = client or self.writing_client()
        return client.get(f"{page}/servers/left", params=[("server", one) for one in servers])

    def test_the_engine_s_lines_for_the_servers_named(self) -> None:
        #
        # The demo's third server is drained already, and its edge-b stands by.
        #
        both = self.left("web/192.0.2.10:8080", "web/192.0.2.11:8080")
        self.assertEqual(both.status_code, 200)
        self.assertEqual(
            both.json(),
            {"lines": ["No healthy server is left in web on edge-a and edge-b."]},
        )
        self.assertEqual(self.left("web/192.0.2.10:8080").json(), {"lines": []})

    def test_what_is_not_there_is_refused(self) -> None:
        self.assertEqual(self.left("web/192.0.2.99:1").status_code, 400)
        self.assertEqual(self.left("nonsense").status_code, 400)
        self.assertEqual(self.left().status_code, 400)
        for page in ("/proxies/edge-demo/nowhere", "/proxies/gamma/public-web"):
            self.assertEqual(self.left("web/192.0.2.10:8080", page=page).status_code, 404)

    def test_nobody_signed_out_is_told(self) -> None:
        client = self.client(replace(configuration(), demo_fixture=True, clusters=demo.CLUSTERS))
        self.assertEqual(self.left("web/192.0.2.10:8080", client=client).status_code, 401)

    def test_an_old_reading_is_not_the_servers_now(self) -> None:
        up = [member(name, "UP") for name in ("s1", "s2", "s3")]
        row = reading(("node-a", up))
        row.result["nodes"][0]["status_ok"] = True

        def lines(age: timedelta) -> tuple[str, ...]:
            return server_card.left(
                load_proxy("shop", DOCUMENT.encode()),
                [row],
                ["192.0.2.12:8080"],
                cluster="alpha",
                current=True,
                sourced=False,
                stale_after=timedelta(minutes=5),
                now=OBSERVED + age,
            )

        self.assertEqual(lines(timedelta(minutes=1)), ())
        self.assertEqual(
            lines(timedelta(minutes=6)), ("What is left in web is not known on node-a.",)
        )


class TheCard(ServersCase):
    playwright: ClassVar[Any]
    browser: ClassVar[Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.playwright = sync_playwright().start()
        cls.browser = cls.playwright.chromium.launch()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.browser.close()
        cls.playwright.stop()

    def open(self, answer: Callable[[Any], object], width: int = 1280) -> Any:
        drawn = self.writing_client().get(PAGE).text
        page = self.browser.new_page(viewport={"width": width, "height": 900})
        self.addCleanup(page.close)
        page.route(
            f"{ORIGIN}{PAGE}", lambda route: route.fulfill(body=drawn, content_type="text/html")
        )
        page.route(f"{ORIGIN}{PAGE}/servers/left?*", answer)
        page.route(f"{ORIGIN}/static/**", lambda route: route.fulfill(body=""))
        page.goto(f"{ORIGIN}{PAGE}")
        page.add_style_tag(path=str(STATIC_DIRECTORY / "app.css"))
        page.add_script_tag(path=str(STATIC_DIRECTORY / "ask.js"))
        page.add_script_tag(path=str(STATIC_DIRECTORY / "servers.js"))
        page.evaluate(
            "window.sent = 0; window.addEventListener('submit', (event) => {"
            " window.sent += 1; event.preventDefault(); })"
        )
        return page

    @staticmethod
    def two_are_the_last(route: Any) -> None:
        lines = [LINE] if route.request.url.count("server=") > 1 else []
        route.fulfill(body=json.dumps({"lines": lines}), content_type="application/json")

    @staticmethod
    def tick(page: Any, row: int) -> None:
        """A click on the row, as on the card: the box is ticked by the script."""

        page.locator("#servers tbody tr").nth(row).locator("td.server-column").click()

    def test_it_is_said_as_the_boxes_are_ticked_and_gone_when_they_are_not(self) -> None:
        for width in (1280, 390):
            with self.subTest(width=width):
                page = self.open(self.two_are_the_last, width=width)
                holder = page.locator("#servers .server-left")
                self.tick(page, 0)
                page.wait_for_timeout(100)
                self.assertFalse(holder.is_visible())
                page.locator('#servers input[name="server"]').nth(1).check()
                holder.wait_for(state="visible")
                self.assertEqual(holder.inner_text(), LINE)
                self.assertTrue(
                    page.evaluate(
                        "document.documentElement.scrollWidth <= document.documentElement.clientWidth"
                    )
                )
                self.tick(page, 0)
                holder.wait_for(state="hidden")

    def test_the_line_stands_against_the_table_without_a_gap(self) -> None:
        page = self.open(self.two_are_the_last)
        self.tick(page, 0)
        self.tick(page, 1)
        page.locator("#servers .server-left").wait_for(state="visible")
        gaps = page.evaluate(
            "() => { const box = (s) => document.querySelector('#servers ' + s).getBoundingClientRect();"
            " const line = box('.server-left');"
            " return [line.top - box('header').bottom, box('.table-scroll').top - line.bottom, line.height]; }"
        )
        self.assertLessEqual(gaps[0], 1)
        self.assertLessEqual(gaps[1], 1)
        self.assertLessEqual(gaps[2], 46)

    def test_no_answer_is_said_and_the_buttons_work(self) -> None:
        for answer in (
            lambda route: route.fulfill(status=503, body=""),
            lambda route: route.abort(),
            lambda route: route.fulfill(body="<p>Sign in</p>"),
        ):
            page = self.open(answer)
            self.tick(page, 0)
            page.locator("#servers .server-left").wait_for(state="visible")
            self.assertEqual(
                page.locator("#servers .server-left").inner_text(),
                "What is left could not be read.",
            )
            page.click('#servers button[value="drain"]')
            self.assertEqual(page.evaluate("window.sent"), 1)
