"""What one version changed: the kept diff, its page, and the dialog on Versions (B220)."""

from __future__ import annotations

import contextlib
import os
import unittest
from collections.abc import Callable
from dataclasses import replace
from typing import Any, ClassVar
from unittest import mock

from haprion_ui import version_changes
from haprion_ui.templates import STATIC_DIRECTORY
from tests.panel_world import document
from tests.test_history import reading
from tests.test_login import LoginTestCase, configuration
from tests.test_setting_changes import SITE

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
        "current": number == 2,
    }
    for number in (2, 1)
]
DIFF = {
    "commit": f"{2:040d}",
    "parent": f"{1:040d}",
    "truncated": False,
    "objects": [
        {
            "name": "app",
            "before": SITE + "allow_from: [office]\n",
            "after": SITE,
            "left_out": False,
        },
        {"name": "<b>", "before": None, "after": SITE, "left_out": False},
    ],
    "parts": [{"kind": "network", "name": "", "change": "changed", "detail": ""}],
    "files": [
        {
            "path": "managed/objects/app.yaml",
            "status": "modified",
            "old_path": None,
            "added": 1,
            "removed": 1,
            "binary": False,
            "lines": ["@@ -1,2 +1,2 @@", " name: app", "-port: 80", "+port: 8080"],
        },
        {
            "path": "managed/manifest.json",
            "status": "modified",
            "old_path": None,
            "added": 2,
            "removed": 2,
            "binary": False,
            "lines": [
                "@@ -1 +1 @@",
                '-  "fingerprint": "sha256:aa"',
                '+  "fingerprint": "sha256:bb"',
            ],
        },
        {
            "path": "big.cfg",
            "status": "modified",
            "old_path": None,
            "added": 9000,
            "removed": 0,
            "binary": False,
            "lines": [],
        },
    ],
}


class TheLines(unittest.TestCase):
    def test_each_line_is_marked_by_kind_and_the_counts_are_added_up(self) -> None:
        shown = version_changes.build(DIFF)
        if shown is None:
            self.fail("a kept diff builds a view")
        self.assertEqual(
            [kind for kind, _line in shown.files[0].lines], ["hunk", "ctx", "del", "add"]
        )
        self.assertEqual((shown.added, shown.removed), (9001, 1))
        self.assertTrue(shown.files[1].left_out, "counted, its lines not kept")
        self.assertNotIn(
            "managed/manifest.json",
            [item.path for item in shown.files],
            "bookkeeping, not configuration",
        )
        self.assertIsNone(version_changes.build(None), "not fetched yet")


class ThePage(LoginTestCase):
    def page(self, path: str, *, kept: Any = DIFF) -> Any:
        with (
            mock.patch(
                "haprion_ui.db.cluster_histories",
                return_value=[reading(versions=VERSIONS, published=2)],
            ),
            mock.patch("haprion_ui.db.read_version_diff", return_value=kept) as read,
        ):
            client = self.client(
                replace(configuration(), clusters=("alpha",), management_writes=True)
            )
            self.sign_in(client)
            return client.get(path), read

    def test_the_version_s_changes_are_drawn_with_its_own_words(self) -> None:
        response, read = self.page(f"/history/alpha/versions/{2:040d}")
        self.assertEqual(response.status_code, 200)
        read.assert_called_once()
        text = response.text
        self.assertIn("data-version-changes-body", text)
        self.assertIn(
            '<span class="diff-del">-port: 80</span><span class="diff-add">+port: 8080</span>', text
        )
        self.assertIn('<span class="version-comment">Change 2</span>', text)
        self.assertIn("Too large to show", text)

    def test_the_settings_come_first_by_the_form_s_names_and_the_files_are_folded(self) -> None:
        response, _ = self.page(f"/history/alpha/versions/{2:040d}")
        text = " ".join(response.text.split())
        self.assertIn(
            '<tr><td data-label="Proxy"><strong>app</strong></td>'
            '<td data-label="Setting">Reachable from</td>'
            '<td data-label="Change"><span class="was">office</span> '
            '<span class="arrow">→</span> <strong>Everywhere</strong></td>'
            '<td><span class="status-badge status-badge-warning">Less protected</span></td></tr>',
            text,
        )
        self.assertEqual(text.count("Less protected"), 1)
        self.assertIn("<strong>&lt;b&gt;</strong>", text)
        self.assertIn("Network description", text)
        self.assertIn(
            '</span>Raw config · 2 files <span class="diff-added">+9001</span> '
            '<span class="diff-removed">−1</span></summary>',
            text,
        )
        self.assertNotIn('<details class="compare-files" open', text)
        self.assertLess(text.index("Reachable from"), text.index("Raw config"))
        head = text.split('<header class="version-changes-head">')[1].split("</header>")[0]
        self.assertNotIn("9001", head, "the counts are the files'")

    def test_a_version_with_no_setting_changed_or_none_read_says_which(self) -> None:
        path = f"/history/alpha/versions/{2:040d}"
        response, _ = self.page(path, kept={**DIFF, "objects": [], "parts": []})
        self.assertIn("No setting was changed.", response.text)
        self.assertIn("Raw config · 2 files", response.text)
        bare = {key: value for key, value in DIFF.items() if key not in ("objects", "parts")}
        response, _ = self.page(path, kept=bare)
        self.assertIn("The settings of this version were not read.", response.text)
        self.assertNotIn("setting-table", response.text)

    def test_one_proxy_s_alone_with_the_way_to_all_of_it(self) -> None:
        """Asked from that proxy's own page; *Versions* asks for none (B643)."""

        path = f"/history/alpha/versions/{2:040d}"
        objects: Any = DIFF["objects"]
        kept = {
            **DIFF,
            "objects": [*objects, {**objects[0], "name": "site"}],
            "files": [
                {"path": f"managed/proxies/{name}.yaml", "added": 1, "removed": 0, "lines": ["+x"]}
                for name in ("app", "site")
            ],
        }
        every = f'<a class="text-link" href="{path}">All of v2</a>'
        text = self.page(f"{path}?proxy=app", kept=kept)[0].text
        self.assertIn('data-label="Proxy"><strong>app<', text)
        self.assertNotIn('data-label="Proxy"><strong>site<', text)
        self.assertNotIn("Network description", text)
        self.assertIn("Raw config · 1 file", " ".join(text.split()))
        self.assertNotIn("managed/proxies/site.yaml", text)
        self.assertIn(every, text)

        text = self.page(path, kept=kept)[0].text
        self.assertIn('data-label="Proxy"><strong>site<', text)
        self.assertNotIn("All of v2", text)

        for nobody in ("none", "<b>x</b>", "Cluster-x"):
            text = self.page(f"{path}?proxy={nobody}", kept=kept)[0].text
            self.assertIn("This version did not change the proxy.", text)
            self.assertNotIn("setting-table", text)
            self.assertIn(every, text)
            self.assertNotIn(f"{nobody} ", text)

        # Without the documents nobody knows whose a change is: all of it is there.
        bare = {key: value for key, value in kept.items() if key not in ("objects", "parts")}
        text = self.page(f"{path}?proxy=app", kept=bare)[0].text
        self.assertIn("The settings of this version were not read.", text)
        self.assertIn("managed/proxies/site.yaml", text)
        text = self.page(f"{path}?proxy=app", kept=None)[0].text
        self.assertIn("Not fetched yet", text)

    def test_a_proxy_under_a_new_name_has_the_files_of_both(self) -> None:
        objects = [
            {"name": name, "before": before, "after": after, "left_out": False}
            for name, before, after in (
                ("shop", document("shop"), None),
                ("store", None, document("shop").replace("name: shop", "name: store")),
            )
        ]
        files = [
            {"path": f"managed/proxies/{name}.yaml", "added": 1, "removed": 0, "lines": ["+x"]}
            for name in ("shop", "store", "other")
        ]
        text = self.page(
            f"/history/alpha/versions/{2:040d}?proxy=store",
            kept={"files": files, "objects": objects, "parts": []},
        )[0].text
        self.assertIn('<span class="was">shop</span>', text)
        self.assertIn("managed/proxies/shop.yaml", text)
        self.assertIn("managed/proxies/store.yaml", text)
        self.assertNotIn("managed/proxies/other.yaml", text)

    def test_a_diff_not_fetched_yet_says_so(self) -> None:
        response, _ = self.page(f"/history/alpha/versions/{2:040d}", kept=None)
        self.assertIn("Not fetched yet", response.text)

    def test_only_a_listed_version_of_a_shown_cluster(self) -> None:
        for path in (
            f"/history/alpha/versions/{3:040d}",
            f"/history/beta/versions/{2:040d}",
            "/history/alpha/versions/HEAD",
        ):
            with self.subTest(path=path):
                response, read = self.page(path)
                self.assertEqual(response.status_code, 404)
                read.assert_not_called()

    def test_a_reader_is_shown_the_changes_and_no_button_that_publishes(self) -> None:
        """A reader reads the difference as an admin does; the publish forms are the admin's."""

        admin, _ = self.page("/history")
        self.assertIn('action="/operations"', admin.text)

        self.account = replace(self.account, role="reader")
        response, read = self.page(f"/history/alpha/versions/{2:040d}")
        self.assertEqual(response.status_code, 200)
        read.assert_called()

        response, _ = self.page("/history")
        self.assertEqual(response.status_code, 200)
        self.assertIn("data-version-changes", response.text)
        self.assertNotIn('action="/operations"', response.text)
        self.assertNotIn("Publish this version", response.text)

    def test_every_row_has_changes_left_of_publish(self) -> None:
        response, _ = self.page("/history")
        self.assertIn(
            f'<a class="secondary-button" href="/history/alpha/versions/{1:040d}" '
            'data-version-changes>Diff</a><form method="post" action="/operations" ',
            response.text,
        )


class TheDialog(LoginTestCase):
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

    def test_changes_opens_in_a_dialog_and_escape_closes_it(self) -> None:
        with (
            mock.patch(
                "haprion_ui.db.cluster_histories",
                return_value=[reading(versions=VERSIONS, published=2)],
            ),
            mock.patch("haprion_ui.db.read_version_diff", return_value=DIFF),
        ):
            client = self.client(replace(configuration(), clusters=("alpha",)))
            self.sign_in(client)
            versions = client.get("/history").text
            changes = client.get(f"/history/alpha/versions/{2:040d}").text

        page = self.browser.new_page()
        self.addCleanup(page.close)
        origin = ORIGIN
        page.route(
            f"{origin}/history",
            lambda route: route.fulfill(body=versions, content_type="text/html"),
        )
        page.route(
            f"{origin}/history/alpha/versions/*",
            lambda route: route.fulfill(body=changes, content_type="text/html"),
        )
        page.route(f"{origin}/static/**", lambda route: route.fulfill(body=""))
        page.goto(f"{origin}/history")
        page.add_script_tag(path=str(STATIC_DIRECTORY / "ask.js"))
        page.add_script_tag(path=str(STATIC_DIRECTORY / "versions.js"))

        page.click(f'a[href="/history/alpha/versions/{2:040d}"]')
        page.wait_for_selector("dialog[open] [data-version-changes-body]")
        self.assertIn("Reachable from", page.inner_text("dialog[open] .setting-table"))
        self.assertFalse(page.is_visible("dialog[open] .diff-lines"))
        page.click("dialog[open] summary")
        self.assertIn("+port: 8080", page.inner_text("dialog[open] .diff-lines"))
        self.assertEqual(page.url, f"{origin}/history", "the list stays where it was")

        page.keyboard.press("Escape")
        page.wait_for_selector("dialog[open]", state="detached")
        self.assertFalse(page.evaluate("document.querySelector('dialog').open"))

    def test_a_long_name_stays_on_one_line_where_there_is_room(self) -> None:
        """26-12-24: a name was broken in two beside a thousand empty pixels."""

        name = "a-long-name-of-forty_characters-in-total"
        self.assertEqual(len(name), 40)
        hosts = ", ".join(f"host-{number}.example.com" for number in range(30))
        long_change = SITE.replace("hostnames: [site.example.com]", f"hostnames: [{hosts}]")
        diff = {
            **DIFF,
            "objects": [
                {"name": name, "before": None, "after": SITE, "left_out": False},
                {"name": "app", "before": SITE, "after": long_change, "left_out": False},
            ],
        }
        with (
            mock.patch(
                "haprion_ui.db.cluster_histories",
                return_value=[reading(versions=VERSIONS, published=2)],
            ),
            mock.patch("haprion_ui.db.read_version_diff", return_value=diff),
        ):
            client = self.client(replace(configuration(), clusters=("alpha",)))
            self.sign_in(client)
            changes = client.get(f"/history/alpha/versions/{2:040d}").text
        page = self.browser.new_page()
        self.addCleanup(page.close)
        page.route(
            f"{ORIGIN}/changes",
            lambda route: route.fulfill(body=changes, content_type="text/html"),
        )
        page.route(f"{ORIGIN}/static/**", lambda route: route.fulfill(body=""))
        page.goto(f"{ORIGIN}/changes")
        page.add_style_tag(path=str(STATIC_DIRECTORY / "app.css"))
        measure = """() => {
            const table = document.querySelector(".setting-table");
            const lines = (cell) => {
                const range = document.createRange();
                range.selectNodeContents(cell);
                return new Set([...range.getClientRects()].map((r) => Math.round(r.top))).size;
            };
            const row = [...table.tBodies[0].rows].find((r) => r.textContent.includes("a-long-name"));
            const other = [...table.tBodies[0].rows].find((r) => r.textContent.includes("host-11."));
            return {
                name: lines(row.cells[0]), setting: lines(row.cells[1]),
                value: lines(other.cells[2]),
                over: table.parentElement.scrollWidth - table.parentElement.clientWidth,
                page: document.documentElement.scrollWidth - innerWidth,
            };
        }"""
        for width in (1900, 1280, 1000, 760, 390):
            with self.subTest(width):
                page.set_viewport_size({"width": width, "height": 900})
                found = page.evaluate(measure)
                self.assertLessEqual(max(found["over"], found["page"]), 0, found)
                self.assertGreater(found["value"], 1, "a long value takes the lines it needs")
                if width >= 760:
                    self.assertEqual((found["name"], found["setting"]), (1, 1), found)

    def open(self, answer: Any) -> Any:
        """The list of versions, where every version's page is answered by `answer`."""

        with mock.patch(
            "haprion_ui.db.cluster_histories",
            return_value=[reading(versions=VERSIONS, published=2)],
        ):
            client = self.client(replace(configuration(), clusters=("alpha",)))
            self.sign_in(client)
            versions = client.get("/history").text
        page = self.browser.new_page()
        self.addCleanup(page.close)
        page.route(
            f"{ORIGIN}/history",
            lambda route: route.fulfill(body=versions, content_type="text/html"),
        )
        page.route(f"{ORIGIN}/history/alpha/versions/*", answer)
        page.route(f"{ORIGIN}/static/**", lambda route: route.fulfill(body=""))
        page.goto(f"{ORIGIN}/history")
        page.add_script_tag(path=str(STATIC_DIRECTORY / "ask.js"))
        page.add_script_tag(path=str(STATIC_DIRECTORY / "versions.js"))
        return page

    @staticmethod
    def changes(route: Any, text: str) -> None:
        route.fulfill(
            body=f"<section data-version-changes-body>{text}</section>", content_type="text/html"
        )

    def until(self, page: Any, true: Callable[[], object]) -> None:
        """Let the page go on until `true` is, or fail after ten seconds."""

        for _ in range(500):
            if true():
                return
            page.wait_for_timeout(20)
        self.fail("the page did not ask")

    @staticmethod
    def button(number: int) -> str:
        return f'a[href="/history/alpha/versions/{number:040d}"]'

    def test_a_late_answer_is_not_drawn_under_another_version(self) -> None:
        """Review 26-12-23, F1: version 2's changes were read as version 1's."""

        held: list[Any] = []
        page = self.open(lambda route: held.append(route))
        page.click(self.button(2))
        page.wait_for_selector("dialog[open]")
        self.until(page, lambda: len(held) == 1)
        page.keyboard.press("Escape")
        page.click(self.button(1))
        self.until(page, lambda: len(held) == 2)
        self.changes(held[1], "of version 1")
        page.wait_for_selector("dialog[open] [data-version-changes-body]")
        with contextlib.suppress(PlaywrightError):
            # Given up on by the page, so there may be nobody left to answer.
            self.changes(held[0], "of version 2")
        page.wait_for_timeout(300)

        self.assertEqual(page.inner_text("dialog [data-version-changes-body]"), "of version 1")

    def test_a_dialog_opened_again_at_once_keeps_its_own_request(self) -> None:
        """The browser says `close` after the next version is open, and that ended its reading."""

        held: list[Any] = []
        page = self.open(lambda route: held.append(route))
        page.evaluate(
            """async ([first, second]) => {
                 document.querySelector(first).click();
                 const dialog = document.querySelector("dialog.version-changes-dialog");
                 const closed = new Promise((said) => dialog.addEventListener("close", said));
                 dialog.close();
                 document.querySelector(second).click();
                 await closed; }""",
            [self.button(2), self.button(1)],
        )
        self.until(page, lambda: held and held[-1].request.url.endswith(f"{1:040d}"))
        with contextlib.suppress(PlaywrightError):
            # Without the rule the page has given this one up as well.
            self.changes(held[-1], "of version 1")
        page.wait_for_timeout(300)

        self.assertEqual(
            page.inner_text("dialog[open] [data-version-changes-holder]"), "of version 1"
        )

    def test_changes_that_cannot_be_read_link_to_the_version_s_own_page(self) -> None:
        page = self.open(lambda route: route.fulfill(status=503, body=""))
        page.click(self.button(1))
        page.wait_for_selector("dialog[open] a")

        self.assertEqual(
            page.inner_text("dialog [data-version-changes-holder]"),
            "Could not be read. Open the version's own page.",
        )
        self.assertEqual(
            page.get_attribute("dialog a", "href"),
            f"{ORIGIN}/history/alpha/versions/{1:040d}",
        )


if __name__ == "__main__":
    unittest.main()
