"""Small layout slips at 1280, measured in a browser (review 26-10-24, 04-14).

The audit filter's From and To stood 37px against the other fields' 33-34,
and the Network page's DEFAULT SOURCE heading ran past its column while
"whatever routing picks" broke over two lines. Rendered through the real
views and templates, with the real stylesheet, at the width the interface is
checked at.
"""

from __future__ import annotations

import os
from dataclasses import replace
from typing import Any
from unittest import mock

from haprion_ui import features
from haprion_ui.db import ReviewAck, ReviewView
from haprion_ui.templates import STATIC_DIRECTORY
from tests.test_editor_page import EditorTestCase
from tests.test_login import LoginTestCase, configuration
from tests.test_protection_review_page import AT, inventory
from tests.test_virtual_patching_pages import NOW, job, patching_state, switch
from tests.test_virtual_patching_pages import card as patching_card

if not os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
    raise RuntimeError(
        "set PLAYWRIGHT_BROWSERS_PATH to the directory holding the Playwright browsers"
    )

from playwright.sync_api import sync_playwright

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
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page(viewport={"width": width, "height": 900})
        page.set_content(html)
        page.add_style_tag(path=str(STATIC_DIRECTORY / "app.css"))
        found = page.evaluate(script)
        browser.close()
    return found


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
            listed = measured(client.get("/proxies").text, ROWS)
            review = measured(client.get("/proxies/review").text, ROWS)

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


NOTICE = """() => {
    const notice = document.querySelector("#features .settings-notice");
    const card = document.querySelector("#features");
    const [a, b] = [notice.getBoundingClientRect(), card.getBoundingClientRect()];
    const next = notice.nextElementSibling.getBoundingClientRect();
    return {
        left: a.left - b.left, right: b.right - a.right, below: next.top - a.bottom,
        bold: notice.querySelector("strong").textContent,
        ground: getComputedStyle(notice).backgroundColor !== getComputedStyle(card).backgroundColor,
        weight: Number(getComputedStyle(notice).fontWeight),
    };
}"""


CELLS = """() => Array.from(
    document.querySelectorAll("#virtual-patching td"), (cell) => {
        const words = document.createRange();
        words.selectNodeContents(cell);
        const style = getComputedStyle(cell);
        const [box, text] = [cell.getBoundingClientRect(), words.getBoundingClientRect()];
        const room = box.width - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
        return { left: box.left, over: text.width - room, says: cell.textContent.trim() };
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

    def test_the_line_is_inset_and_only_its_first_sentence_is_bold(self) -> None:
        """`.preview-notice`, later in the stylesheet, took the margin away, so the line lay
        against the card's edges, all of it bold."""

        found = measured(self.admin().get("/settings?switched=virtual_patching-on").text, NOTICE)
        self.assertGreaterEqual(min(found["left"], found["right"]), 20)
        self.assertGreaterEqual(found["below"], 14)
        self.assertEqual(found["bold"], "Virtual patching turned on.")
        self.assertTrue(found["ground"])
        self.assertLess(found["weight"], 600)

    def test_no_cell_is_cut_off_and_no_column_moves_with_what_the_row_says(self) -> None:
        """*None yet* was cut to "None …", and *Apply again* had more buttons than room."""

        held = patching_state(held_at=NOW, held_version="17.9", held_patches=1238, patches=1224)
        failed = [job({"enabled": True, "every_hours": 4}, state="failed")]
        many = {"alpha": tuple(f"proxy-{number}" for number in range(128))}
        starts = set()
        for name, row in (
            ("never fetched", patching_card(state=None)),
            ("in step", patching_card(used=many)),
            ("held", patching_card(state=held, used=many)),
            ("apply failed", patching_card(applied=failed, used=many)),
        ):
            with mock.patch("haprion_ui.vpatch_form.card", return_value=row):
                html = self.admin().get("/settings").text
            cells = measured(html, CELLS)
            self.assertEqual(len(cells), 6)
            starts.add(tuple(round(cell["left"]) for cell in cells))
            for cell in cells:
                with self.subTest(state=name, cell=cell["says"]):
                    self.assertLessEqual(cell["over"], 0.6)
        self.assertEqual(len(starts), 1, starts)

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
        over = "() => document.documentElement.scrollWidth - document.documentElement.clientWidth"
        for width in (360, 390, 700, 1050, 1280):
            with self.subTest(width=width):
                self.assertLessEqual(measured(html, over, width), 0)
