"""The steps back in a real browser (B643): the lever, what it turns off, and the question before a publish."""

from __future__ import annotations

from typing import Any
from unittest import mock

from tests.panel_world import World
from tests.test_panel_back import earlier
from tests.test_panel_browser import SITE, PanelBrowserCase

LEVER = ".panel-lever [value='{}']"
ACROSS = "document.documentElement.scrollWidth - document.documentElement.clientWidth"
#
# Everything with words in the fixed part and the racks' heads that does not show all of them.
#
CLIPPED = """() => [...document.querySelectorAll('.panel-lever button, .panel-fixed h1, .panel-choice span, .version-actions > *, .panel-tag')]
  .filter((one) => one.scrollWidth > one.clientWidth + 1 || one.getBoundingClientRect().right > innerWidth)
  .map((one) => one.textContent.trim())"""


class StepsBack(PanelBrowserCase):
    def setUp(self) -> None:
        def world() -> World:
            return earlier()

        with mock.patch("tests.test_panel_browser.clusters", world):
            super().setUp()

    def step(self, page: Any, time: str) -> None:
        self.chosen(page, lambda: page.click(LEVER.format(time)))

    def test_the_lever_steps_and_stays_where_it_is(self) -> None:
        page = self.open()
        self.step(page, "-1")
        self.assertIn("v4", self.head(page))
        self.assertTrue(page.url.endswith("/panel?time=-1"))
        self.step(page, "-3")
        self.assertIn("v2", self.head(page))
        self.assertEqual(page.locator(".panel-lever [aria-pressed=true]").count(), 1)
        self.step(page, "now")
        self.assertIn("v5", self.head(page))
        self.assertEqual(page.url, f"{SITE}/panel")

    def test_the_lever_is_in_reach_however_far_down(self) -> None:
        self.alpha.versions = {
            number: {
                **proxies,
                **{
                    f"app-{one:02d}": proxies["shop"].replace("shop", f"app-{one:02d}")
                    for one in range(40)
                },
            }
            for number, proxies in self.alpha.versions.items()
        }
        page = self.open()
        page.evaluate("window.scrollTo(0, 900)")
        where = page.locator(".panel-lever").bounding_box()
        self.step(page, "-2")
        self.assertEqual(page.locator(".panel-lever").bounding_box(), where)
        self.assertGreater(page.evaluate("window.scrollY"), 700)

    def test_a_filter_that_is_of_now_is_off_at_once_and_comes_back(self) -> None:
        page = self.open()
        trouble = page.locator("[name=with][value=trouble]")
        waiting = page.locator(".panel-choice span[data-then]")
        self.chosen(page, lambda: page.locator(".panel-choice", has=trouble).click())
        self.step(page, "-1")
        self.assertTrue(trouble.is_disabled())
        self.assertEqual(waiting.inner_text(), "Differs from Now")
        self.assertIn("What runs", waiting.locator("..").get_attribute("title"))
        self.assertNotIn("with=", page.url)
        self.assertTrue(page.locator("[data-panel-clear]").is_hidden())
        self.step(page, "now")
        self.assertFalse(trouble.is_disabled())
        self.assertEqual(waiting.inner_text(), "Not running yet")
        self.assertIn("with=trouble", page.url)

    def test_what_runs_moves_and_the_steps_follow_by_themselves(self) -> None:
        page = self.open("/panel?time=-1")
        self.nodes((6, True), (6, False))
        self.poll(page)
        self.assertIn("v5", self.head(page))

    def test_a_reading_leaves_the_question_and_its_form_alone(self) -> None:
        page = self.open("/panel?time=-1")
        page.click("#cluster-alpha >> text=Publish this version")
        question = page.locator("#version-confirm")
        self.assertIn("Publish v4?", question.inner_text())
        #
        # The head is another one meanwhile: a job runs, and the button is off.
        #
        self.alpha.job("running")
        asked = len(self.asked)
        page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        page.wait_for_timeout(400)
        self.assertEqual(len(self.asked), asked)
        self.assertTrue(question.is_visible())
        self.chosen(page, lambda: question.locator("[data-confirm-cancel]").click())
        self.assertTrue(page.locator("#cluster-alpha .version-actions button").is_disabled())

    def test_the_version_that_was_asked_about_is_the_one_that_is_sent(self) -> None:
        sent: list[str] = []
        page = self.open("/panel?time=-2")
        page.on(
            "request",
            lambda one: (
                sent.append(one.post_data or "") if one.url.endswith("/operations") else None
            ),
        )
        self.poll(page)
        page.click("#cluster-alpha >> text=Publish this version")
        self.answering = lambda path: (200, "sent") if path == "/operations" else None
        page.click("#version-confirm [data-confirm-go]")
        page.wait_for_url("**/operations")
        self.assertEqual(len(sent), 1)
        self.assertIn(f"expected_commit={'3' * 40}", sent[0])
        self.assertIn("operation=revert", sent[0])

    def test_the_yaml_opens_beside_the_proxy(self) -> None:
        page = self.open("/panel/alpha/shop?time=-1")
        page.click("[data-panel-live=tools] >> text=YAML")
        page.wait_for_selector(".frame-drawer .config-block")
        self.assertIn("max_requests: 100", page.locator(".frame-drawer").inner_text())
        self.assertTrue(page.url.endswith("/panel/alpha/shop?time=-1"))

    def test_a_tested_path_keeps_the_step(self) -> None:
        page = self.open("/panel/alpha/survey?time=-2")
        page.fill("#panel-path", "/x")
        self.chosen(page, lambda: page.click("[data-panel-try] button"))
        self.assertIn("time=-2", page.url)
        self.assertIn("survey", page.locator("[data-panel-live=answer]").inner_text())

    def test_it_all_fits_at_every_width(self) -> None:
        for width in (1200, 1280, 1920):
            for path in ("/panel?time=-2", "/panel/alpha/shop?time=-1"):
                with self.subTest(width=width, path=path):
                    page = self.open(path, width=width)
                    self.assertEqual(page.evaluate(ACROSS), 0)
                    self.assertEqual(page.evaluate(CLIPPED), [])

    def test_a_setting_is_read_beside_the_proxy(self) -> None:
        page = self.open("/panel/alpha/shop?time=-1")
        before = page.url
        for part in ("limits", "to-0"):
            page.click(f"[data-panel-part={part}]")
            page.wait_for_selector(".frame-drawer .panel-reading")
            self.assertEqual(page.url, before)
            self.assertEqual(
                page.locator(".frame-drawer .panel-reading :is(input, button)").count(), 0
            )
            self.assertLessEqual(page.evaluate(ACROSS), 0)
            page.keyboard.press("Escape")
            self.assertEqual(page.evaluate("document.activeElement.dataset.panelPart"), part)
