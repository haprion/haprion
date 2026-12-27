"""The traffic chart driven by a real browser.

Everything else in this suite asks the server what it rendered. This asks the
browser what happens when somebody uses it, because the chart's behaviour is
half script: marking a range replaces part of the page instead of reloading it,
a hover writes into the figure row, and the marks live in the address so the
back button walks them back.

**A real browser rather than a stand-in DOM.** The fault this suite was written
after is the shape of the problem: `href` on an SVG `<a>` is an
`SVGAnimatedString`, not a string, so the bucket links navigated to
`/[object SVGAnimatedString]` and the page 404'd. That is valid JavaScript and
perfectly safe - a linter has nothing to say about it, and a stand-in DOM either
implements it correctly by accident or not at all. A test that passes where the
fault is is worse than no test.

The server is the application itself, on a loopback port, with the same
database substitutions the rest of the suite uses. Nothing about the page is
mocked: the figures are computed by `read_backend_totals` exactly as they are in
production, which is the point - the script must not be able to answer a
question the server has not answered.
"""

from __future__ import annotations

import contextlib
import os
import unittest
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar
from unittest import mock
from urllib.parse import urlsplit

from tests import browser_policy, live_server, shared_app
from tests.test_cluster_traffic import ReadingACluster, measurement
from tests.test_login import PASSWORD, configuration

#
# Where the browser is installed is environment-specific and is read from the
# environment, never written here: this repository is meant to be public, and a
# path out of one machine is one more thing that has to be true somewhere else.
#
# Refused rather than skipped, in the same spirit as the interface gate itself.
# A suite that passes because it could not find a browser has not looked at
# anything.
#
if not os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
    raise RuntimeError(
        "set PLAYWRIGHT_BROWSERS_PATH to the directory holding the Playwright browsers; "
        "install them with `playwright install chromium` and keep them outside any home "
        "directory, which ProtectHome hides"
    )

# Re-exported: the other browser suites import it from here, after this guard.
from playwright.sync_api import Browser, Playwright
from playwright.sync_api import sync_playwright as sync_playwright


class TheChartInABrowser(ReadingACluster):
    """One browser for the class, one server per test.

    The database substitutions are per test and process-wide, so the server
    thread sees whatever the test set up. Starting the browser once is what
    keeps the suite to a few seconds rather than a few minutes.
    """

    #
    # A real browser on a real server: the page's own reading and a hover's
    # fetch can be in flight at once, two requests with a connection each.
    # Under the full gate's load they met once (26-11-01) and the peak read 2.
    # A handler that takes a second connection is still refused per thread.
    #
    concurrent_connections = True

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
        #
        # Not a secure cookie: the browser is talking to loopback over http, and
        # a session cookie marked secure is one the browser correctly refuses to
        # send back. The flag itself is covered where it belongs, in the login
        # suite.
        #
        config = replace(configuration(cookie_secure=False), demo_fixture=True)
        self.port = live_server.serve(self, shared_app.borrow(self, config))

    @contextlib.contextmanager
    def signed_in(self) -> Iterator[Any]:
        page = self._browser.new_page()
        browser_policy.watch(self, page)
        try:
            page.goto(f"http://127.0.0.1:{self.port}/login")
            page.fill("input[name=username]", "operator")
            page.fill("input[name=password]", PASSWORD)
            page.click("button[type=submit]")
            page.wait_for_url(f"http://127.0.0.1:{self.port}/")
            page.goto(f"http://127.0.0.1:{self.port}/clusters/edge-demo/metrics")
            page.wait_for_selector(".traffic-pick")
            yield page
        finally:
            page.close()

    @staticmethod
    def stay(page: Any) -> None:
        """A mark on the window, which a page load would take with it."""

        page.evaluate("window.__stayed = true")

    @staticmethod
    def stayed(page: Any) -> bool:
        return bool(page.evaluate("window.__stayed === true"))

    @staticmethod
    def card(page: Any) -> Any:
        """The first card on the page, as the element everything else is read
        from. Selected as an element rather than by a compound selector: the
        cards are wrapped in per-section markup, so `:first-of-type` picks the
        first within each wrapper rather than the first on the page."""

        return page.query_selector(".traffic-card")

    @classmethod
    def figures(cls, page: Any) -> list[str]:
        return [
            (value.text_content() or "").strip()
            for value in cls.card(page).query_selector_all(".traffic-figures dd")
        ]

    @classmethod
    def scope(cls, page: Any) -> str:
        return (cls.card(page).query_selector(".traffic-scope-label").text_content() or "").strip()


class MarkingARange(TheChartInABrowser):
    def test_changing_the_window_keeps_the_readers_scroll_position(self) -> None:
        with self.signed_in() as page:
            page.set_viewport_size({"width": 1000, "height": 420})
            widths = page.evaluate(
                """() => ({
                    row: document.querySelector('.page-ranges-sticky').getBoundingClientRect().width,
                    page: document.querySelector('main.page').getBoundingClientRect().width,
                    controls: document.querySelector('.page-ranges').getBoundingClientRect().width,
                })"""
            )
            self.assertAlmostEqual(widths["row"], widths["page"], delta=1)
            self.assertGreater(widths["row"], widths["controls"])
            page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
            before = page.evaluate("window.scrollY")
            self.assertGreater(before, 0)
            self.stay(page)

            page.evaluate(
                "document.querySelector('.page-ranges a[title=\"the last 7 days\"]').click()"
            )
            page.wait_for_function("() => window.location.search.includes('traffic=7d')")

            self.assertTrue(self.stayed(page), "changing the window reloaded the page")
            self.assertAlmostEqual(page.evaluate("window.scrollY"), before, delta=1)

    def test_choosing_a_cluster_is_one_request_and_no_reload(self) -> None:
        """26-11-14: one cluster or all changed the number of regions; the swap gave up and navigated.

        Each choice was asked for twice - the script's fetch, then the page -
        and the page drawn whole. The list is swapped as one now, with the
        heading, which names the range, and the strip, which marks the choice.
        """

        with self.signed_in() as page:
            asked: list[str] = []
            page.on(
                "request",
                lambda request: asked.append(request.url) if "metrics" in request.url else None,
            )
            self.stay(page)

            page.click(".metrics-clusters a:has-text('All')")
            page.wait_for_function("() => window.location.pathname === '/metrics'")
            page.wait_for_function(
                "() => document.querySelectorAll('[data-traffic-region]').length === 2"
            )
            self.assertTrue(self.stayed(page), "choosing all clusters reloaded the page")
            self.assertEqual(len(asked), 1, asked)
            self.assertEqual(page.text_content(".metrics-clusters a.is-current").strip(), "AllAll")

            page.evaluate(
                "document.querySelector('.page-ranges a[title=\"the last 7 days\"]').click()"
            )
            page.wait_for_function("() => window.location.search.includes('traffic=7d')")
            self.assertIn("the last 7 days", page.text_content(".page-lede"))
            self.assertIn(
                "traffic=7d",
                page.get_attribute(".metrics-clusters a:has-text('service-demo')", "href"),
            )

            asked.clear()
            page.click(".metrics-clusters a:has-text('service-demo')")
            page.wait_for_function(
                "() => window.location.pathname === '/clusters/service-demo/metrics'"
            )
            page.wait_for_function(
                "() => document.querySelectorAll('[data-traffic-region]').length === 1"
            )
            self.assertTrue(self.stayed(page), "choosing one cluster reloaded the page")
            self.assertEqual(len(asked), 1, asked)
            self.assertIn("the last 7 days", page.text_content(".page-lede"))

    def test_the_last_choice_is_the_one_drawn_however_the_answers_arrive(self) -> None:
        """PL10: All, then one cluster; the slower answer for All was drawn after the cluster's."""

        held: list[Any] = []

        def slow_all(route: Any) -> None:
            if urlsplit(route.request.url).path == "/metrics":
                held.append(route)
            else:
                route.continue_()

        with self.signed_in() as page:
            page.route("**/metrics?*", slow_all)
            page.click(".metrics-clusters a:has-text('All')")
            #
            # The route sees the answer for All only once the page has asked for
            # it; a wait that returned at once lost that race on CI's runner
            # (26-11-20). Waiting lets Playwright run the route meanwhile.
            #
            for _ in range(100):
                if held:
                    break
                page.wait_for_timeout(50)
            self.assertEqual(len(held), 1)
            page.click(".metrics-clusters a:has-text('service-demo')")
            page.wait_for_function(
                "() => window.location.pathname === '/clusters/service-demo/metrics'"
            )
            page.wait_for_function(
                "() => document.querySelectorAll('[data-traffic-region]').length === 1"
            )
            for route in held:
                with contextlib.suppress(Exception):  # aborted by the later choice
                    route.continue_()
            page.wait_for_timeout(700)

            self.assertEqual(
                page.evaluate("window.location.pathname"), "/clusters/service-demo/metrics"
            )
            self.assertEqual(
                page.evaluate("document.querySelectorAll('[data-traffic-region]').length"), 1
            )
            self.assertIn(
                "service-demo",
                page.text_content(".metrics-clusters a.is-current") or "",
            )

    def test_a_choice_made_with_the_keyboard_keeps_the_focus_on_the_choice(self) -> None:
        """PL12: the strip was replaced, and focus fell to the page's top."""

        with self.signed_in() as page:
            page.focus(".metrics-clusters a:has-text('All')")
            page.keyboard.press("Enter")
            page.wait_for_function("() => window.location.pathname === '/metrics'")
            page.wait_for_function(
                "() => document.querySelectorAll('[data-traffic-region]').length === 2"
            )
            page.wait_for_function("() => document.activeElement !== document.body")

            focused = page.evaluate(
                """() => ({
                    current: document.activeElement.getAttribute('aria-current'),
                    text: document.activeElement.textContent.trim(),
                })"""
            )
            self.assertEqual(focused["current"], "true")
            self.assertTrue(focused["text"].startswith("All"), focused)

    def test_the_scale_and_the_axis_are_placed_without_inline_style(self) -> None:
        # Review 26-10-13, S2: positions travel as data and page.js places them,
        # also on a card a window change swaps in.
        with self.signed_in() as page:
            placed = "el => el.style.left || el.style.top"
            labels = page.query_selector_all(".traffic-axis span, .traffic-levels span")
            self.assertGreater(len(labels), 0)
            self.assertTrue(all(label.evaluate(placed) for label in labels))
            self.stay(page)
            page.evaluate(
                "document.querySelector('.page-ranges a[title=\"the last 7 days\"]').click()"
            )
            page.wait_for_function("() => window.location.search.includes('traffic=7d')")
            self.assertTrue(self.stayed(page), "the window change reloaded the page")
            again = page.query_selector_all(".traffic-axis span, .traffic-levels span")
            self.assertGreater(len(again), 0)
            self.assertTrue(all(label.evaluate(placed) for label in again))

    def test_a_bucket_link_carries_a_readable_address(self) -> None:
        """The fault this suite exists for: `href` inside SVG is not a string."""

        with self.signed_in() as page:
            self.stay(page)
            page.query_selector(".traffic-pick").click()
            page.wait_for_function("() => window.location.search.includes('from=')")
            self.assertNotIn("SVGAnimatedString", page.url)
            self.assertTrue(self.stayed(page), "the page reloaded instead of replacing its regions")

    def test_two_clicks_mark_a_range_and_the_third_clears_it(self) -> None:
        with self.signed_in() as page:
            picks = page.query_selector_all(".traffic-pick")
            self.stay(page)

            picks[2].click()
            page.wait_for_function("() => window.location.search.includes('from=')")
            page.query_selector_all(".traffic-pick")[8].click()
            page.wait_for_function("() => window.location.search.includes('to=')")
            self.assertTrue(page.query_selector(".traffic-marked"))

            #
            # Outside the drawing, which is the point of it: a reader who has
            # finished with a range clicks it away somewhere on the page.
            #
            page.click(".traffic-section")
            page.wait_for_function("() => !window.location.search.includes('from=')")
            self.assertIsNone(page.query_selector(".traffic-marked"))
            self.assertTrue(self.stayed(page), "clearing reloaded the page")

    def test_the_back_button_walks_the_marks_back(self) -> None:
        with self.signed_in() as page:
            page.query_selector_all(".traffic-pick")[2].click()
            page.wait_for_function("() => window.location.search.includes('from=')")
            self.stay(page)
            page.go_back()
            #
            # Waited for on the band rather than on the address. `popstate`
            # fires with the address already changed, and fetching what the
            # server says about it comes after - so asking about the drawing a
            # moment later asks it before the answer has arrived.
            #
            page.wait_for_selector(".traffic-marked", state="detached")
            self.assertNotIn("from=", page.url)
            self.assertTrue(self.stayed(page), "going back reloaded the page")


class WhatAHoverAnswers(TheChartInABrowser):
    def test_the_browser_tooltip_is_gone_where_the_script_runs(self) -> None:
        with self.signed_in() as page:
            self.assertEqual(page.eval_on_selector_all(".traffic-pick title", "t => t.length"), 0)

    def test_a_bucket_writes_its_own_reading_into_the_row(self) -> None:
        with self.signed_in() as page:
            window = self.scope(page)
            self.card(page).query_selector_all(".traffic-pick")[3].hover()
            page.wait_for_function(
                "label => document.querySelector('.traffic-card .traffic-scope-label')"
                ".textContent.trim() !== label",
                arg=window,
            )

    def test_a_page_redrawn_in_place_still_answers_a_hover(self) -> None:
        """Review 26-10-24, 04-07: after live.js redrew <main> the hover wrote
        nothing and the browser's own tooltips were back."""

        with self.signed_in() as page:
            page.evaluate("window.haproxyUi.redraw().then(() => true)")
            self.assertEqual(page.eval_on_selector_all(".traffic-pick title", "t => t.length"), 0)
            window = self.scope(page)
            self.card(page).query_selector_all(".traffic-pick")[3].hover()
            page.wait_for_function(
                "label => document.querySelector('.traffic-card .traffic-scope-label')"
                ".textContent.trim() !== label",
                arg=window,
                timeout=3000,
            )

    def test_a_bucket_inside_the_mark_keeps_the_range_the_reader_asked_about(self) -> None:
        """The reader marked a stretch to ask about the stretch."""

        with self.signed_in() as page:
            self.card(page).query_selector_all(".traffic-pick")[2].click()
            page.wait_for_function("() => window.location.search.includes('from=')")
            self.card(page).query_selector_all(".traffic-pick")[8].click()
            page.wait_for_function("() => window.location.search.includes('to=')")

            marked = self.figures(page)
            label = self.scope(page)
            inside = self.card(page).query_selector_all(".traffic-pick[data-selected]")
            self.assertTrue(inside, "the range marked no buckets")
            inside[0].hover()
            page.wait_for_timeout(150)

            self.assertEqual(self.figures(page), marked)
            self.assertEqual(self.scope(page), label)

            #
            # And outside it: a marked range stays until the next click or
            # `clear`, wherever the pointer rests (2026-10-05).
            #
            outside = self.card(page).query_selector_all(".traffic-pick:not([data-selected])")
            self.assertTrue(outside, "the range marked every bucket")
            outside[-1].hover()
            page.wait_for_timeout(150)

            self.assertEqual(self.figures(page), marked)
            self.assertEqual(self.scope(page), label)

    def test_a_figure_still_explains_itself_after_a_look_at_the_line(self) -> None:
        """A shortened figure's note was lost once a hover had written the figures back (2026-10-05)."""

        half = measurement()
        half = replace(
            half,
            totals=tuple(
                replace(total, value=1_234_567_890) if total.label == "Requests" else total
                for total in half.totals
            ),
        )
        patch = mock.patch("haprion_ui.db.read_backend_totals", side_effect=lambda *_a, **_k: half)
        patch.start()
        self.addCleanup(patch.stop)
        with self.signed_in() as page:
            card = page.query_selector(".traffic-card:has(.traffic-figures [data-note])")
            self.assertIsNotNone(card, "no card on the demo page carries a figure with a note")
            card.query_selector_all(".traffic-pick")[3].hover()
            page.mouse.move(0, 0)
            said = card.query_selector(".traffic-figures [data-note]")
            expected = said.get_attribute("data-note")
            said.hover()
            self.assertTrue(expected)
            self.assertEqual(
                (card.query_selector(".traffic-scope-note").text_content() or "").strip(), expected
            )
            #
            # Whole, not cut off with an ellipsis: the note row is narrow.
            #
            self.assertTrue(
                card.eval_on_selector(".traffic-scope-note", "n => n.scrollWidth <= n.clientWidth")
            )
            widths = card.eval_on_selector(
                ".traffic-scope-note",
                """(n, texts) => texts.map(t => { n.textContent = t;
                    return n.scrollWidth <= n.clientWidth; })""",
                [
                    "Only 49% measured, not shown",
                    "Nothing measured in this bucket",
                    "Requests: 1 234 567 890 exactly.",
                ],
            )
            self.assertEqual(widths, [True, True, True])


if __name__ == "__main__":
    unittest.main()


class OnAPhone(TheChartInABrowser):
    def test_the_readings_fit_the_card_at_390(self) -> None:
        """Rig 26-10-29: the readings kept 380px and stood 34px out of the card."""

        with self.signed_in() as page:
            page.set_viewport_size({"width": 390, "height": 800})
            page.reload()
            page.wait_for_selector(".traffic-readings")
            sticking_out = page.evaluate(
                """() => Array.from(document.querySelectorAll('.traffic-readings'), (r) => {
                    const card = r.closest('.traffic-card').getBoundingClientRect();
                    return r.getBoundingClientRect().right - card.right;
                })"""
            )
            self.assertTrue(sticking_out)
            self.assertLessEqual(max(sticking_out), 0)
            self.assertLessEqual(
                page.evaluate("document.documentElement.scrollWidth"), 390, "no sideways scroll"
            )


class ADeployBehindTheLine(TheChartInABrowser):
    """B496, 8: pointing at a deploy band shows what it was and leads to it."""

    def setUp(self) -> None:
        super().setUp()
        from tests.test_deploy_bands import deploy_job, deployed

        failed = deploy_job(
            began=self.began(datetime.now(UTC)),
            state="failed",
            result=deployed(("node-a", "updated"), ("node-b", "failed")),
            cluster="edge-demo",
        )
        patch = mock.patch(
            "haprion_ui.db.deploy_jobs",
            side_effect=lambda _c, *, clusters, **_k: [failed] if "edge-demo" in clusters else [],
        )
        patch.start()
        self.addCleanup(patch.stop)

    @staticmethod
    def began(now: datetime) -> datetime:
        """Where in the ten-minute buckets the two-minute deploy falls depends
        on the clock here, so `ADeployAcrossABucketEdge` pins the other case."""

        return now - timedelta(minutes=50)

    @staticmethod
    def wired(page: Any) -> None:
        """`traffic.js` is deferred: a pointer moved before it wires the card meets no listener."""

        page.wait_for_function("() => document.querySelector('.traffic-card[data-wired]')")

    @staticmethod
    def shown(page: Any) -> int:
        return int(page.eval_on_selector_all(".deploy-tip:not([hidden])", "tips => tips.length"))

    def test_the_box_shows_on_the_band_stays_on_the_way_to_it_and_leads_to_the_job(self) -> None:
        with self.signed_in() as page:
            page.set_viewport_size({"width": 1280, "height": 900})
            self.wired(page)
            card = self.card(page)
            card.scroll_into_view_if_needed()
            band = card.query_selector(".deploy-band").bounding_box()
            page.mouse.move(band["x"] + band["width"] / 2, band["y"] + band["height"] / 2)
            page.wait_for_function("() => document.querySelector('.deploy-tip:not([hidden])')")
            tip = card.query_selector(".deploy-tip:not([hidden])")
            self.assertIn("Deploy v25", tip.text_content() or "")
            self.assertIn("failed on node-b", tip.text_content() or "")
            #
            # Right of the middle, so the box stands to the band's left, inside the card.
            #
            box = tip.bounding_box()
            plot = card.query_selector(".traffic-plot").bounding_box()
            self.assertLessEqual(box["x"] + box["width"], band["x"])
            self.assertGreaterEqual(box["x"], plot["x"])
            #
            # Across the line to the box's link: it stays, and the link opens the job.
            #
            page.mouse.move(box["x"] + box["width"] - 12, box["y"] + box["height"] / 2, steps=10)
            page.wait_for_timeout(700)
            self.assertEqual(self.shown(page), 1)
            with page.expect_navigation():
                tip.query_selector("a").click()
            self.assertIn("/jobs?job=41", page.url)

    def test_the_box_goes_when_the_pointer_leaves_the_card(self) -> None:
        with self.signed_in() as page:
            page.set_viewport_size({"width": 1280, "height": 900})
            self.wired(page)
            card = self.card(page)
            card.scroll_into_view_if_needed()
            band = card.query_selector(".deploy-band").bounding_box()
            page.mouse.move(band["x"] + band["width"] / 2, band["y"] + 10)
            page.wait_for_function("() => document.querySelector('.deploy-tip:not([hidden])')")
            page.mouse.move(2, 2)
            page.wait_for_function("() => !document.querySelector('.deploy-tip:not([hidden])')")
            self.assertEqual(self.shown(page), 0)


class ADeployAcrossABucketEdge(ADeployBehindTheLine):
    """A deploy that crossed a bucket edge covers two buckets, and the band's
    middle is the edge between them. The two targets left a tenth between
    them there, and the box never came (26-11-11): the test above met it only
    in the two minutes of every ten when its own deploy crossed an edge."""

    @staticmethod
    def began(now: datetime) -> datetime:
        edge = now.replace(minute=now.minute - now.minute % 10, second=0, microsecond=0)
        return edge - timedelta(minutes=41)


class WhatHappenedBehindTheLine(TheChartInABrowser):
    """26-12-27: an outage, the VIP moving in the middle of it, and a deploy, in one box."""

    def setUp(self) -> None:
        super().setUp()
        from tests.test_deploy_bands import deploy_job, deployed
        from tests.test_event_marks import event, moved

        now = datetime.now(UTC)
        edge = now.replace(minute=now.minute - now.minute % 10, second=0, microsecond=0)
        self.down = [
            event(what, when, "mgd-shop-web/s2", cluster="edge-demo", address="192.0.2.11")
            for what, when in (
                ("server_down", edge - timedelta(hours=9)),
                ("server_up", edge - timedelta(hours=3, seconds=1)),
            )
        ]
        during = edge - timedelta(hours=5, minutes=55)
        happened = [*self.down, moved(during, "edge-b", "edge-a", cluster="edge-demo")]
        deploy = deploy_job(
            began=during,
            result=deployed(("node-a", "updated")),
            cluster="edge-demo",
        )
        for name, found in (("traffic_events", happened), ("deploy_jobs", [deploy])):
            patch = mock.patch(
                f"haprion_ui.db.{name}",
                side_effect=lambda _c, *, clusters, found=found, **_k: found,
            )
            patch.start()
            self.addCleanup(patch.stop)

    @staticmethod
    def told(card: Any) -> list[str]:
        return list(
            card.eval_on_selector_all(
                ".deploy-tip:not([hidden]) p:not([hidden]) strong",
                "all => all.map(e => e.textContent)",
            )
        )

    @contextlib.contextmanager
    def marked(self, width: int = 1280) -> Iterator[tuple[Any, Any]]:
        with self.signed_in() as page:
            page.set_viewport_size({"width": width, "height": 900})
            ADeployBehindTheLine.wired(page)
            card = page.query_selector(".traffic-card:has(.down-bands)")
            card.scroll_into_view_if_needed()
            yield page, card

    def test_the_box_lists_every_mark_over_the_bucket_and_can_be_reached(self) -> None:
        with self.marked() as (page, card):
            line = card.query_selector(".vip-line").bounding_box()
            page.mouse.move(line["x"], line["y"] + 60)
            page.wait_for_function("() => document.querySelector('.deploy-tip:not([hidden])')")
            every = ["s2 (192.0.2.11) down", "Deploy v25", "VIP moved to edge-b"]
            self.assertEqual(sorted(self.told(card)), sorted(every))
            box = card.query_selector(".deploy-tip").bounding_box()
            #
            # On the way to it the pointer crosses buckets with only the outage:
            # the box neither moves nor loses a line, and its link leads on.
            #
            link = card.query_selector(".deploy-tip a[href*='view=nodes']").bounding_box()
            page.mouse.move(link["x"] + 5, link["y"] + 5, steps=25)
            page.wait_for_timeout(700)
            self.assertEqual(sorted(self.told(card)), sorted(every))
            self.assertEqual(card.query_selector(".deploy-tip").bounding_box(), box)
            with page.expect_navigation():
                page.mouse.click(link["x"] + 5, link["y"] + 5)
            self.assertIn("/jobs?view=nodes&cluster=edge-demo&from=", page.url)

    def test_the_box_of_a_long_outage_stands_beside_the_pointer_inside_the_card(self) -> None:
        for width in (1280, 390):
            with self.subTest(width=width), self.marked(width) as (page, card):
                band = card.query_selector(".down-bands rect").bounding_box()
                at = band["x"] + band["width"] / 5
                page.mouse.move(at, band["y"] + 60)
                page.wait_for_function("() => document.querySelector('.deploy-tip:not([hidden])')")
                self.assertEqual(self.told(card), ["s2 (192.0.2.11) down"])
                box = card.query_selector(".deploy-tip").bounding_box()
                plot = card.query_selector(".traffic-plot").bounding_box()
                self.assertGreaterEqual(box["x"], plot["x"] - 1)
                self.assertLessEqual(box["x"] + box["width"], plot["x"] + plot["width"] + 1)
                self.assertLess(abs(box["x"] + box["width"] - at), 20)
                self.assertLessEqual(page.evaluate("document.documentElement.scrollWidth"), width)

    def test_a_frontend_s_card_has_the_vip_and_no_server(self) -> None:
        with self.marked() as (page, _card):
            first = self.card(page)
            self.assertIsNone(first.query_selector(".down-bands"))
            self.assertIsNotNone(first.query_selector(".vip-line"))
