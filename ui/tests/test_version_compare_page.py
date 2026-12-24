"""*Publish this version* says what it changes before it is confirmed (B635).

The page asks the engine's helper over a socket as it is read, and the Versions
page lifts its answer into the question it asks. Going back is what somebody
does when something is broken, so nothing here may stand in its way: every
test of a comparison that fails also publishes.
"""

from __future__ import annotations

import contextlib
import os
from collections.abc import Callable
from dataclasses import replace
from typing import Any, ClassVar
from unittest import mock

from haprion.version_compare_socket import CompareError

from haprion_ui import version_changes
from haprion_ui.templates import STATIC_DIRECTORY
from tests.test_history import reading
from tests.test_login import LoginTestCase, configuration

if not os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
    raise RuntimeError(
        "set PLAYWRIGHT_BROWSERS_PATH to the directory holding the Playwright browsers"
    )

from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import sync_playwright

ORIGIN = "https://manager.example.com"
VERSIONS: list[dict[str, object]] = [
    {
        "version": number,
        "hash": f"{number:040d}",
        "created_at": "2026-08-28T14:02:11+00:00",
        "comment": f"Update proxy objects: Change {number}",
        "current": number == 4,
    }
    for number in range(4, 0, -1)
]


def change(kind: str, name: str, what: str, version: int, detail: str = "") -> dict[str, Any]:
    return {"kind": kind, "name": name, "change": what, "version": version, "detail": detail}


ANSWER: dict[str, Any] = {
    "from": {"version": 4, "hash": f"{4:040d}"},
    "to": {"version": 1, "hash": f"{1:040d}"},
    "changes": [
        change("proxy", "portal", "removed", 2),
        change("proxy", "shop", "changed", 4),
        change("proxy", "old-wiki", "added", 2),
        change("network", "", "changed", 3),
        change("rule_set", "", "changed", 3, "4.25.2 → 4.25.1"),
    ],
    "files": [
        {
            "path": "managed/proxies/portal.yaml",
            "status": "deleted",
            "old_path": None,
            "added": 0,
            "removed": 1,
            "binary": False,
            "lines": ["@@ -1 +0,0 @@", "-name: portal"],
        }
    ],
    "truncated": False,
}
SAME = {**ANSWER, "changes": [], "files": []}


def listing(published: int | None) -> Any:
    """The poller's reading of `VERSIONS`, with `published` as the live one."""

    row = reading(versions=VERSIONS, published=published)
    live = None if published is None else f"{published:040d}"
    return replace(row, result={**(row.result or {}), "published_hash": live, "current_version": 4})


def address(number: int) -> str:
    return f"/history/alpha/versions/{number:040d}/compare"


class CompareCase(LoginTestCase):
    published: int | None = 4

    def get(self, path: str, answer: Any = ANSWER) -> tuple[Any, Any]:
        """The page at `path`, and the mock that stood for the helper."""

        with (
            mock.patch(
                "haprion_ui.db.cluster_histories",
                return_value=[listing(self.published)],
            ),
            mock.patch(
                "haprion_ui.pages.dashboard.ask_comparison",
                side_effect=answer if isinstance(answer, Exception) else None,
                return_value=answer,
            ) as asked,
        ):
            client = self.client(
                replace(configuration(), clusters=("alpha",), management_writes=True)
            )
            self.sign_in(client)
            return client.get(path), asked


class ThePage(CompareCase):
    def test_the_published_version_is_compared_with_the_one_asked_for(self) -> None:
        response, asked = self.get(address(1))

        self.assertEqual(response.status_code, 200)
        asked.assert_called_once_with("alpha", f"{4:040d}", f"{1:040d}")
        for part in (
            '<strong>portal</strong></td><td data-label="What happens">'
            '<span class="status-badge status-badge-critical">Removed</span>',
            '<span class="status-badge status-badge-warning">Changed</span>',
            '<span class="status-badge status-badge-healthy">Comes back</span>',
            "<strong>Network description</strong>",
            "<strong>WAF rule set 4.25.2 → 4.25.1</strong>",
            "v4 · Change 4",
            "Raw config · 1 file",
            '<span class="diff-del">-name: portal</span>',
        ):
            with self.subTest(part=part):
                self.assertIn(part, response.text)

    def test_a_newer_version_adds_and_brings_nothing_back(self) -> None:
        self.published = 1
        response, asked = self.get(address(4))
        asked.assert_called_once_with("alpha", f"{1:040d}", f"{4:040d}")
        self.assertIn(">Added</span>", response.text)
        self.assertNotIn("Comes back", response.text)

    def test_nothing_published_compares_with_the_newest(self) -> None:
        self.published = None
        _, asked = self.get(address(1))
        asked.assert_called_once_with("alpha", f"{4:040d}", f"{1:040d}")

    def test_the_same_configuration_says_so(self) -> None:
        response, _ = self.get(address(3), SAME)
        self.assertIn("The same configuration as v4.", response.text)
        self.assertNotIn("compare-table", response.text)

    def test_a_comparison_that_cannot_be_had_says_why(self) -> None:
        response, _ = self.get(address(1), CompareError("The helper is not running here."))
        self.assertEqual(response.status_code, 200)
        self.assertIn(
            "The comparison could not be read. The helper is not running here.", response.text
        )

    def test_the_changes_are_never_from_another_version_than_the_question_names(self) -> None:
        response, asked = self.get(f"{address(1)}?base={3:040d}")
        self.assertIn("v4 has been published since. Reload the page.", response.text)
        asked.assert_not_called()

        listed, _ = self.get("/history")
        self.assertIn(f'data-confirm-compare="{address(1)}?base={4:040d}"', listed.text)
        response, asked = self.get(f"{address(1)}?base={4:040d}")
        asked.assert_called_once()
        self.assertNotIn("could not be read", response.text)

    def test_only_a_listed_version_of_a_shown_cluster_reaches_the_helper(self) -> None:
        for path in (
            address(9),
            address(1).replace("alpha", "beta"),
            "/history/alpha/versions/HEAD/compare",
        ):
            with self.subTest(path=path):
                response, asked = self.get(path)
                self.assertEqual(response.status_code, 404)
                asked.assert_not_called()

    def test_nobody_signed_out_reaches_the_helper(self) -> None:
        with mock.patch("haprion_ui.pages.dashboard.ask_comparison") as asked:
            client = self.client(replace(configuration(), clusters=("alpha",)))
            response = client.get(address(1), follow_redirects=False)
        self.assertEqual(response.status_code, 303)
        asked.assert_not_called()

    def test_every_change_the_engine_says_has_its_colour(self) -> None:
        from haprion.version_compare import CHANGES

        self.assertEqual(set(version_changes.TONES), set(CHANGES))


class TheQuestion(CompareCase):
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
        """The Versions page, where every comparison is answered by `answer`."""

        versions = self.get("/history")[0].text
        page = self.browser.new_page(viewport={"width": width, "height": 800})
        self.addCleanup(page.close)
        page.route(
            f"{ORIGIN}/history",
            lambda route: route.fulfill(body=versions, content_type="text/html"),
        )
        asked: list[Any] = []

        def compare(route: Any) -> None:
            asked.append(route)
            answer(route)

        def let_go() -> None:
            # One left without an answer on purpose is still waited for by Playwright.
            for route in asked:
                with contextlib.suppress(PlaywrightError):
                    route.abort()

        self.addCleanup(let_go)
        page.route(f"{ORIGIN}/history/alpha/versions/*/compare?base=*", compare)
        page.route(f"{ORIGIN}/static/**", lambda route: route.fulfill(body=""))
        page.goto(f"{ORIGIN}/history")
        page.add_style_tag(path=str(STATIC_DIRECTORY / "app.css"))
        page.add_script_tag(path=str(STATIC_DIRECTORY / "ask.js"))
        page.add_script_tag(path=str(STATIC_DIRECTORY / "versions.js"))
        page.evaluate(
            "window.sent = []; window.addEventListener('submit', (event) => {"
            " if (!event.defaultPrevented) window.sent.push("
            " event.target.querySelector('[name=version]').value); event.preventDefault(); })"
        )
        return page

    def drawn(self, answer: Any = ANSWER, width: int = 1280) -> Any:
        body = self.get(address(1), answer)[0].text
        return self.open(
            lambda route: route.fulfill(body=body, content_type="text/html"), width=width
        )

    @staticmethod
    def ask(page: Any, number: int) -> None:
        page.locator(f"form:has(input[name=version][value='{number}']) button[type=submit]").click()

    def test_it_says_what_changes_and_then_publishes(self) -> None:
        page = self.drawn()
        self.ask(page, 1)
        page.wait_for_selector("#version-confirm .compare-table")

        self.assertEqual(
            page.inner_text("[data-confirm-text]"),
            "It is 3 versions older than the current one. From v4 to v1:",
        )
        self.assertEqual(
            page.eval_on_selector_all(
                "#version-confirm tbody strong", "names => names.map(n => n.textContent)"
            ),
            [
                "portal",
                "shop",
                "old-wiki",
                "Network description",
                "WAF rule set 4.25.2 → 4.25.1",
            ],
        )
        self.assertFalse(page.is_visible("#version-confirm .diff-lines"))
        page.click("#version-confirm summary")
        self.assertTrue(page.is_visible("#version-confirm .diff-lines"))
        page.click("[data-confirm-go]")
        self.assertEqual(page.evaluate("window.sent"), ["1"])

    def test_it_publishes_before_the_answer_and_without_one(self) -> None:
        for name, answer in (
            ("no answer yet", lambda _route: None),
            ("an error", lambda route: route.fulfill(status=503, body="")),
            ("cut off", lambda route: route.abort()),
            ("another page", lambda route: route.fulfill(body="<p>Sign in</p>")),
        ):
            with self.subTest(name):
                page = self.open(answer)
                self.ask(page, 2)
                page.wait_for_function(
                    "text => document.querySelector('[data-confirm-changes]').innerText === text",
                    arg="Reading what it changes…"
                    if name == "no answer yet"
                    else "The comparison could not be read.",
                )
                page.click("[data-confirm-go]")
                self.assertEqual(page.evaluate("window.sent"), ["2"])

    def test_a_late_answer_is_not_drawn_under_another_version(self) -> None:
        held: list[Any] = []
        page = self.open(held.append)
        self.ask(page, 2)
        page.wait_for_timeout(100)
        page.keyboard.press("Escape")
        self.ask(page, 1)
        for _ in range(250):
            if len(held) == 2:
                break
            page.wait_for_timeout(20)
        self.assertEqual(len(held), 2)
        for route, text in ((held[1], "of version 1"), (held[0], "of version 2")):
            # The page may have given up on the first: then nobody is there to answer.
            with contextlib.suppress(PlaywrightError):
                route.fulfill(
                    body=f"<section data-version-compare-body>{text}</section>",
                    content_type="text/html",
                )
        page.wait_for_timeout(300)
        self.assertEqual(page.inner_text("[data-confirm-changes]"), "of version 1")

    def test_the_lines_stand_as_close_as_everywhere_else(self) -> None:
        """26-12-23: a paragraph's own margins came on top of the dialog's gap."""

        page = self.drawn(SAME)
        self.ask(page, 3)
        page.wait_for_selector("#version-confirm [data-version-compare-body]")
        gaps = page.evaluate(
            "() => { const parts = [...document.querySelector('.version-confirm"
            " .publish-dialog-body').children].map(e => e.getBoundingClientRect());"
            " return parts.slice(1).map((box, i) => Math.round(box.top - parts[i].bottom)); }"
        )
        self.assertEqual(set(gaps), {12}, gaps)
        # No room kept for rows that are not there: one line is as high as its text.
        line = page.locator("[data-confirm-changes]").bounding_box()
        text = page.locator("[data-confirm-text]").bounding_box()
        assert line is not None and text is not None  # noqa: S101 - both are drawn
        self.assertAlmostEqual(line["height"], text["height"], delta=4)

        page = self.drawn()
        self.ask(page, 1)
        page.wait_for_selector("#version-confirm .compare-table")
        rows = page.eval_on_selector_all(
            "#version-confirm tbody tr", "rows => rows.map(r => r.getBoundingClientRect().height)"
        )
        self.assertTrue(all(height <= 36 for height in rows), rows)

    def test_the_buttons_stay_in_view_whatever_it_says(self) -> None:
        long = {
            **ANSWER,
            "changes": [change("proxy", f"proxy-{n:03d}", "removed", 2) for n in range(200)],
        }
        for width in (1280, 390):
            with self.subTest(width=width):
                page = self.drawn(long, width=width)
                self.ask(page, 1)
                page.wait_for_selector("#version-confirm .compare-table")
                box = page.locator("[data-confirm-go]").bounding_box()
                assert box is not None  # noqa: S101 - drawn, as the selector above found it
                self.assertLessEqual(box["y"] + box["height"], 800)
                self.assertTrue(
                    page.evaluate(
                        "() => { const box = document.querySelector('[data-confirm-changes]');"
                        " return box.scrollWidth <= box.clientWidth; }"
                    )
                )
