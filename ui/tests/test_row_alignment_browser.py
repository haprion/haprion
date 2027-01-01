"""Small layout slips at 1280, measured in a browser (review 26-10-24, 04-14).

The audit filter's From and To stood 37px against the other fields' 33-34,
and the Network page's DEFAULT SOURCE heading ran past its column while
"whatever routing picks" broke over two lines. Rendered through the real
views and templates, with the real stylesheet, at the width the interface is
checked at.
"""

from __future__ import annotations

import os
import re
from dataclasses import replace
from typing import Any
from unittest import mock
from urllib.parse import urlsplit

from haprion_ui import features
from haprion_ui.db import ReviewAck, ReviewView
from haprion_ui.templates import STATIC_DIRECTORY
from tests.test_certificates import reading as certificate_reading
from tests.test_certificates import registered, with_registry
from tests.test_editor_page import SHOP, EditorTestCase
from tests.test_login import LoginTestCase, configuration
from tests.test_protection_review_page import AT, inventory
from tests.test_virtual_patching_pages import (
    NOW,
    job,
    patch_source,
    patching_state,
    settings,
    switch,
)
from tests.test_virtual_patching_pages import card as patching_card
from tests.test_waf_page import finding, objects

if not os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
    raise RuntimeError(
        "set PLAYWRIGHT_BROWSERS_PATH to the directory holding the Playwright browsers"
    )

from playwright.sync_api import Route, sync_playwright

ROW = """() => Array.from(
    document.querySelectorAll(
        "form.log-filters input:not([type=hidden]), form.log-filters select,"
        + " form.log-filters > button, form.log-filters > a"),
    (element) => element.getBoundingClientRect())
    .filter((box) => box.height > 0)
    .map((box) => [Math.round(box.top), Math.round(box.bottom)])"""

VIPS = """() => ({
    headings: Array.from(document.querySelectorAll(".network-table-vips th"),
        (cell) => cell.scrollWidth - cell.clientWidth),
    empties: Array.from(document.querySelectorAll(".network-table-vips .table-empty"),
        (span) => span.getBoundingClientRect().height),
})"""


def measured(html: str, script: str, width: int = 1280) -> Any:
    """What the script finds on the page, drawn with its own stylesheet and font.

    The page is given an address and its files, not only its text: without the
    font the rows were measured in the system's, a pixel taller (26-12-22).
    """

    def serve(route: Route) -> None:
        path = urlsplit(route.request.url).path
        if path.startswith("/static/"):
            route.fulfill(path=str(STATIC_DIRECTORY / path.removeprefix("/static/")))
        else:
            route.fulfill(body=html, content_type="text/html")

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page(viewport={"width": width, "height": 900})
        page.route("**/*", serve)
        page.goto("https://manager.example.com/page")
        drawn = "document.fonts.ready.then(() => document.fonts.check('13px \"Inter Var\"'))"
        if not page.evaluate(drawn):
            raise AssertionError("the interface's font was not loaded")
        found = page.evaluate(script)
        browser.close()
    return found


class TheExceptionHeadingsHaveRoomForTheirArrow(EditorTestCase):
    """The arrow of the chosen heading ran past Let through and Clients, and Finding was left 36px at 1050."""

    def test_every_heading_at_the_narrowest_table_and_at_1280(self) -> None:
        document = SHOP + "waf:\n  mode: log\n  exceptions:\n  - {rule: 920350}\n"
        with (
            mock.patch("haprion_ui.db.cluster_objects", return_value=objects(document)),
            mock.patch("haprion_ui.db.waf_findings", return_value=[]),
            mock.patch("haprion_ui.db.waf_verdicts", return_value={}),
            mock.patch("haprion_ui.db.waf_observed", return_value={}),
            mock.patch("haprion_ui.db.waf_request_count", return_value=0),
            mock.patch("haprion_ui.db.waf_counted", return_value={}),
        ):
            page = self.editor().get("/waf?view=exceptions").text
        drawn = re.sub(
            r'(<a class="sort-link"[^>]*>[^<]+)</a>',
            r'\1 <span aria-hidden="true">▼</span></a>',
            page,
        )
        self.assertEqual(drawn.count("▼") + drawn.count("▲"), 7)
        script = """() => Array.from(document.querySelectorAll('.exception-table th')).map((cell) => {
          const text = document.createRange();
          text.selectNodeContents(cell);
          const style = getComputedStyle(cell);
          const room = cell.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
          return [cell.innerText, Math.round(room - text.getBoundingClientRect().width)];
        }).filter(([, left]) => left < 0)"""
        for width in (1050, 1280):
            with self.subTest(width=width):
                self.assertEqual(measured(drawn, script, width), [])


class TheFilterRowIsOneLine(LoginTestCase):
    def test_every_field_and_both_actions_share_a_top_and_a_bottom(self) -> None:
        client = self.client()
        self.sign_in(client)
        with mock.patch("haprion_ui.db.audit_events", return_value=[]):
            html = client.get("/jobs?view=audit").text
        boxes = measured(html, ROW)
        self.assertGreaterEqual(len(boxes), 7)
        self.assertEqual(len(set(map(tuple, boxes))), 1, boxes)


class TheNetworkHeadingsFit(LoginTestCase):
    def test_no_heading_runs_over_and_an_empty_source_is_one_line(self) -> None:
        client = self.client(replace(configuration(), demo_fixture=True))
        self.sign_in(client)
        html = client.get("/network").text
        self.assertIn("whatever routing picks", html)
        found = measured(html, VIPS)
        self.assertTrue(found["headings"])
        self.assertEqual([over for over in found["headings"] if over > 0], [])
        self.assertTrue(found["empties"])
        self.assertLessEqual(max(found["empties"]), 20)


ROWS = """() => Array.from(document.querySelectorAll(".proxy-cluster-card tbody tr"), (row) => {
    const name = getComputedStyle(row.querySelector("td strong"));
    const badge = row.querySelector("td .protocol-badge, .review-chips .status-badge");
    const type = badge && getComputedStyle(badge);
    return {
        height: row.getBoundingClientRect().height,
        name: [name.fontFamily, name.fontSize, name.fontWeight],
        badge: type && [type.fontFamily, type.fontSize, type.fontWeight],
    };
})"""


# What stands over the cluster cards, on either view: the room below it, and where the cards start.
ABOVE = """() => {
    const list = document.querySelector(".proxy-cluster-list");
    const top = list.getBoundingClientRect().top;
    const over = document.querySelector(".proxy-summary, .review-bar").getBoundingClientRect();
    return { gap: Math.round(top - over.bottom), top };
}"""


# Per card: how far its cells reach past it, and how far a label runs into its value.
CARDS = """() => Array.from(document.querySelectorAll(".review-table tbody tr"), (row) => {
    const box = row.getBoundingClientRect();
    const cells = Array.from(row.querySelectorAll("td"));
    const canvas = document.createElement("canvas").getContext("2d");
    return {
        below: Math.max(...cells.map((cell) => cell.getBoundingClientRect().bottom)) - box.bottom,
        beside: Math.max(...cells.map((cell) => cell.scrollWidth - cell.clientWidth)),
        label: Math.max(...cells.filter((cell) => cell.dataset.label).map((cell) => {
            const drawn = getComputedStyle(cell, "::before");
            canvas.font = `${drawn.fontWeight} ${drawn.fontSize} ${drawn.fontFamily}`;
            const words = cell.dataset.label.toUpperCase();
            const wide = canvas.measureText(words).width
                + words.length * parseFloat(drawn.letterSpacing);
            const room = getComputedStyle(cell);
            // Beside its value, or above it: it runs into the value only where it does both.
            return Math.min(
                parseFloat(drawn.left) + wide - parseFloat(room.paddingLeft),
                parseFloat(drawn.top) + parseFloat(drawn.height) - parseFloat(room.paddingTop));
        })),
    };
})"""


class ProtectionReviewIsDrawnAsTheProxyList(EditorTestCase):
    """26-12-22: the review's rows were taller than the list's, its marks larger and bolder."""

    def test_the_rows_and_the_type_are_the_same(self) -> None:
        accepted = {
            ("alpha", "shop"): ReviewAck(frozenset({"waf-off", "no-rate-limit"}), "operator", AT)
        }
        with (
            mock.patch("haprion_ui.db.review_state", return_value=(accepted, ReviewView())),
            mock.patch("haprion_ui.db.forget_review_acks"),
            mock.patch("haprion_ui.db.cluster_inventories", return_value=[inventory("by-hand")]),
        ):
            client = self.editor()
            pages = [client.get(path).text for path in ("/proxies", "/proxies/review")]
        listed, review = (measured(page, ROWS) for page in pages)
        above = [measured(page, ABOVE) for page in pages]

        self.assertEqual(above[0]["gap"], above[1]["gap"])
        self.assertAlmostEqual(above[0]["top"], above[1]["top"], delta=0.5)
        served = next(row for row in listed if row["badge"])
        self.assertEqual(len(review), 2)
        for row in review:
            with self.subTest(row):
                self.assertEqual(row["name"], served["name"])
                self.assertEqual(row["badge"], served["badge"])
                self.assertAlmostEqual(row["height"], served["height"], delta=0.6)

    def test_as_cards_no_row_lies_over_the_next(self) -> None:
        """26-12-22: the row's fixed height held below 1050 px too, and the cards were drawn on each other."""

        with (
            mock.patch("haprion_ui.db.review_state", return_value=({}, ReviewView())),
            mock.patch("haprion_ui.db.forget_review_acks"),
            mock.patch("haprion_ui.db.cluster_inventories", return_value=[inventory("by-hand")]),
        ):
            html = self.editor().get("/proxies/review").text

        for width in (1049, 700, 390):
            cards = measured(html, CARDS, width)
            self.assertEqual(len(cards), 2)
            for card in cards:
                with self.subTest(width=width, card=card):
                    self.assertLessEqual(card["below"], 0.6)
                    self.assertLessEqual(card["beside"], 0)
                    self.assertLessEqual(card["label"], 0)


VIEWS = """() => {
    const views = document.querySelector(".page-ranges");
    const style = getComputedStyle(views.querySelector("a"));
    const strip = views.closest(".page-ranges-sticky");
    const box = views.getBoundingClientRect();
    return {
        text: style.fontSize, beside: style.paddingLeft, left: box.left, height: box.height,
        under: strip.nextElementSibling.getBoundingClientRect().top - box.bottom,
        over: box.top - document.querySelector(".page-heading").getBoundingClientRect().bottom,
    };
}"""


class TheViewsOfAPageAreDrawnAlike(EditorTestCase):
    """27-01-01: the views on Certificates and Events were smaller than on Proxies, and closer to what is below."""

    def test_certificates_events_and_proxies(self) -> None:
        reading = with_registry(certificate_reading(), registered())
        with (
            mock.patch("haprion_ui.db.cluster_certificates", return_value=[reading]),
            mock.patch("haprion_ui.db.recent_jobs", return_value=[]),
        ):
            client = self.editor()
            pages = {path: client.get(path).text for path in ("/proxies", "/certificates", "/jobs")}
        for width in (1280, 390):
            drawn = {path: measured(page, VIEWS, width) for path, page in pages.items()}
            for path in ("/certificates", "/jobs"):
                with self.subTest(path=path, width=width):
                    if width == 390:
                        for name in ("text", "beside"):
                            self.assertEqual(drawn[path][name], drawn["/proxies"][name])
                    else:
                        self.assertEqual(drawn[path], drawn["/proxies"])


CELLS = """() => Array.from(
    document.querySelectorAll("#virtual-patching td"), (cell) => {
        const words = document.createRange();
        words.selectNodeContents(cell);
        const style = getComputedStyle(cell);
        const [box, text] = [cell.getBoundingClientRect(), words.getBoundingClientRect()];
        const room = box.width - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
        return { left: box.left, over: text.width - room, says: cell.textContent.trim(),
                 height: cell.parentElement.getBoundingClientRect().height };
    })"""


class TheVirtualPatchingCards(LoginTestCase):
    """26-12-22, both seen on the first installation."""

    def setUp(self) -> None:
        super().setUp()
        self.switches = {features.VIRTUAL_PATCHING: switch()}
        self.vpatch_state = patching_state()

    def admin(self) -> Any:
        client = self.client(replace(configuration(), management_writes=True, clusters=("alpha",)))
        self.assertEqual(self.sign_in(client).status_code, 303)
        return client

    def test_no_cell_is_cut_off_and_no_column_moves_with_what_the_row_says(self) -> None:
        """*None yet* was cut to "None …", and *Apply again* had more buttons than room."""

        held = patching_state(
            patch_source(held_at=NOW, held_version="17.9", held_patches=1238, patches=1224)
        )
        failed = [job(settings(), state="failed")]
        late = patch_source(attempted_at=NOW, failed_at=NOW, failure="rules", error="x")
        two = switch(cves={}, wordpress={"url": f"https://{'long-' * 12}name.example.com/"})
        many = {"alpha": tuple(f"proxy-{number}" for number in range(128))}
        starts, heights = set(), set()
        for name, row in (
            ("never fetched", patching_card(state=None)),
            ("in step", patching_card(used=many)),
            ("held", patching_card(state=held, used=many)),
            ("apply failed", patching_card(applied=failed, used=many)),
            ("rules refused", patching_card(state=patching_state(late))),
            ("one more, with a long host", patching_card(switch=two)),
        ):
            with mock.patch("haprion_ui.vpatch_form.card", return_value=row):
                html = self.admin().get("/settings").text
            cells = measured(html, CELLS)
            self.assertEqual(len(cells), 6 * len(row.rows))
            heights |= {round(cell["height"]) for cell in cells}
            for at in range(0, len(cells), 6):
                starts.add(tuple(round(cell["left"]) for cell in cells[at : at + 6]))
            for cell in cells:
                if "long-" in cell["says"]:  # cut short, with the address as its title
                    continue
                with self.subTest(state=name, cell=cell["says"]):
                    self.assertLessEqual(cell["over"], 0.6)
        self.assertEqual(len(starts), 1, starts)
        self.assertEqual(len(heights), 1, "a badge made its row taller")

    def test_the_waf_page_s_row_stays_inside_the_window_with_every_choice(self) -> None:
        """The row did not fold, so a phone got a page wider than itself (26-12-22)."""

        with (
            mock.patch("haprion_ui.db.cluster_objects", return_value=[]),
            mock.patch("haprion_ui.db.waf_findings", return_value=[]),
            mock.patch("haprion_ui.db.waf_verdicts", return_value={}),
            mock.patch("haprion_ui.db.waf_observed", return_value={}),
            mock.patch("haprion_ui.db.waf_request_count", return_value=1297),
            mock.patch("haprion_ui.db.waf_counted", return_value={}),
            mock.patch("haprion.crs.installed_catalog", return_value={}),
        ):
            html = self.admin().get("/waf").text
        self.assertIn(">Virtual patches<", html)
        #
        # Nothing in the row moves with the figures' digits (26-12-22): Show and
        # Cluster went sideways each time a tab passed 9, 99 or 999.
        #
        row = """() => Array.from(document.querySelectorAll(".waf-strip a, .waf-strip select"),
            (item) => item.getBoundingClientRect().left)"""
        placed = []
        for figure in ("2", "27", "1297", "123456"):
            tabs = figure if len(figure) < 5 else "1500"
            shown = re.sub(r"<b>0</b>", f"<b>{tabs}</b>", html).replace(
                "<b>1297</b>", f"<b>{figure}</b>"
            )
            self.assertIn(f"Requests <b>{figure}</b>", shown)
            placed.append(measured(shown, row))
        for moved in placed[1:]:
            self.assertEqual(len(moved), len(placed[0]))
            for here, before in zip(moved, placed[0], strict=True):
                self.assertAlmostEqual(here, before, delta=0.5)
        over = "() => document.documentElement.scrollWidth - document.documentElement.clientWidth"
        for width in (360, 390, 700, 1050, 1280):
            with self.subTest(width=width):
                self.assertLessEqual(measured(html, over, width), 0)

    def test_a_finding_card_s_figures_never_lie_over_the_proxy_s_name(self) -> None:
        """At 1280 px every mark at once was wider than the card (26-12-22)."""

        document = SHOP + (
            "waf:\n  mode: block\n  observe: 3\n  virtual_patching: block\n"
            "  application: nextcloud\n  exceptions: [{rule: 942100}]\n"
        )
        rows = [finding(), finding(920350, "")]
        counted = {("alpha", "shop"): (12420, 310)}
        with (
            mock.patch("haprion_ui.db.cluster_objects", return_value=objects(document)),
            mock.patch("haprion_ui.db.waf_findings", return_value=rows),
            mock.patch("haprion_ui.db.waf_verdicts", return_value=counted),
            mock.patch("haprion_ui.db.waf_observed", return_value=counted),
            mock.patch("haprion_ui.db.waf_request_count", return_value=1297),
            mock.patch("haprion_ui.db.waf_counted", return_value={}),
            mock.patch("haprion.crs.installed_catalog", return_value={}),
        ):
            html = self.admin().get("/waf").text
        html = html.replace("<h3>shop</h3>", "<h3>a-proxy-with-a-long-name_user-access</h3>")
        self.assertIn("1 finding now excepted", html)
        apart = """() => {
            const box = (name) => document.querySelector(".finding-card " + name).getBoundingClientRect();
            const [card, name, state] = [
                box(".cluster-header"), box(".cluster-identity"), box(".cluster-state")];
            const beside = state.left >= name.right, below = state.top >= name.bottom;
            const inside = Array.from(document.querySelectorAll(".finding-card .cluster-state > *"))
                .every((item) => item.getBoundingClientRect().right <= card.right);
            return (beside || below) && inside;
        }"""
        for width in (390, 680, 681, 1050, 1280, 1920):
            with self.subTest(width=width):
                self.assertTrue(measured(html, apart, width))
