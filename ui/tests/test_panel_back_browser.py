"""The steps back in a real browser (B643): the lever, what it turns off, and the question before a publish."""

from __future__ import annotations

from dataclasses import replace
from typing import Any
from unittest import mock

from tests.panel_world import World, document
from tests.test_login import configuration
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

    # - What is open in the drawer turns with the lever -----------------------

    def turned(self, page: Any, time: str, said: str) -> str:
        """Step, and read the drawer once it says what it is to say."""

        self.step(page, time)
        page.wait_for_function(
            "(said) => document.querySelector('.frame-drawer[open]')?.innerText.includes(said)",
            arg=said,
        )
        return str(page.locator(".frame-drawer").inner_text())

    def shut(self, page: Any, time: str) -> None:
        self.step(page, time)
        page.wait_for_selector(".frame-drawer:not([open])", state="attached")

    def focused(self, page: Any) -> str:
        return str(page.evaluate("document.activeElement.value || document.activeElement.tagName"))

    def test_the_diff_follows_the_version_and_ends_with_it(self) -> None:
        page = self.open("/panel?time=-1")
        page.click("#cluster-alpha >> text=Diff")
        page.wait_for_selector(".frame-drawer .setting-table")
        self.assertIn("v4", page.locator(".frame-drawer").inner_text())
        page.focus(LEVER.format("-2"))
        said = self.turned(page, "-2", "v3")
        self.assertIn("Rate limit", said)
        self.assertNotIn("photos", said)
        self.assertEqual(self.focused(page), "-2")
        self.assertIn("photos", self.turned(page, "-1", "v4"))
        self.shut(page, "next")
        self.assertEqual(self.focused(page), "next")
        self.assertEqual(len(self.gone), 1, "the page itself stays")

    def test_the_diff_of_an_open_proxy_is_its_own_until_all_is_asked_for(self) -> None:
        page = self.open("/panel/alpha/shop?time=-1")
        page.click("#cluster-alpha >> text=Diff")
        drawer = page.locator(".frame-drawer")
        drawer.get_by_text("No setting of this proxy was changed.").wait_for()
        said = self.turned(page, "-2", "v3")
        self.assertIn("Rate limit", said)
        self.turned(page, "-1", "v4")
        drawer.get_by_text("All of v4").click()
        drawer.get_by_text("photos").first.wait_for()
        self.assertIn("survey", self.turned(page, "-3", "v2"))
        self.assertEqual(len(self.gone), 1)

    def test_a_part_that_is_read_is_the_same_part_in_the_next_version(self) -> None:
        page = self.open("/panel/alpha/shop?time=-1")
        page.click("[data-panel-part=limits]")
        page.wait_for_selector(".frame-drawer .panel-reading")
        said = self.turned(page, "-3", "Not set")
        self.assertRegex(said, r"Rate limit\s+Not set → 100")
        marked = page.locator(".frame-drawer .panel-reading .is-since dt")
        self.assertEqual(marked.all_inner_texts(), ["Rate limit", "Rate window"])
        self.turned(page, "now", "100")
        self.assertEqual(marked.count(), 0)
        self.assertNotIn("have changed since", page.locator(".frame-drawer").inner_text())
        page.keyboard.press("Escape")
        page.wait_for_selector(".frame-drawer:not([open])", state="attached")

    def test_a_part_the_version_does_not_have_shuts_it(self) -> None:
        page = self.open("/panel/alpha/photos?time=-1")
        page.click("[data-panel-part=limits]")
        page.wait_for_selector(".frame-drawer .panel-reading")
        self.shut(page, "-2")
        self.assertEqual(len(self.gone), 1, "the page itself stays")

    def test_the_yaml_follows_and_is_shut_where_the_proxy_s_own_page_has_it(self) -> None:
        page = self.open("/panel/alpha/shop?time=-1")
        page.click("[data-panel-live=tools] >> text=YAML")
        page.wait_for_selector(".frame-drawer .config-block")
        self.assertIn("max_requests", page.locator(".frame-drawer").inner_text())
        self.assertNotIn("max_requests", self.turned(page, "-3", "v2"))
        self.shut(page, "now")

    def test_a_reading_or_a_filter_leaves_what_is_open(self) -> None:
        page = self.open("/panel?time=-1")
        page.click("#cluster-alpha >> text=Diff")
        page.wait_for_selector(".frame-drawer .setting-table")
        page.evaluate("document.querySelector('.frame-drawer .setting-table').id = 'mine'")
        self.poll(page)
        self.chosen(page, lambda: page.fill(".panel-filter [name=q]", "shop"))
        self.step(page, "-1")
        page.wait_for_timeout(200)
        self.assertEqual(page.locator("#mine").count(), 1)

    def test_what_is_of_no_version_or_written_in_stays(self) -> None:
        page = self.open("/panel?time=-1")
        page.click("#cluster-alpha h2 a")
        page.wait_for_selector(".frame-drawer[open]")
        before = page.locator(".frame-drawer").inner_text()
        self.step(page, "-2")
        page.wait_for_timeout(200)
        self.assertEqual(page.locator(".frame-drawer").inner_text(), before)
        page.click("#cluster-alpha >> text=Diff")
        page.wait_for_selector(".frame-drawer .setting-table")
        page.evaluate(
            "document.querySelector('[data-drawer-content]')"
            ".dispatchEvent(new Event('input', { bubbles: true }))"
        )
        self.step(page, "-1")
        page.wait_for_timeout(200)
        self.assertIn("v3", page.locator(".frame-drawer").inner_text())

    def test_the_last_step_wins_over_an_answer_that_comes_late(self) -> None:
        page = self.open("/panel?time=-1")
        page.click("#cluster-alpha >> text=Diff")
        page.wait_for_selector(".frame-drawer .setting-table")
        held: list[Any] = []
        page.route(f"**/history/alpha/versions/{'3' * 40}*", lambda route: held.append(route))
        self.step(page, "-2")
        page.wait_for_timeout(200)
        self.assertEqual(len(held), 1)
        self.turned(page, "-3", "v2")
        held[0].fulfill(status=200, content_type="text/html", body="<main>late</main>")
        page.wait_for_timeout(200)
        self.assertIn("v2", page.locator(".frame-drawer").inner_text())
        #
        # Closed while the next one is on its way, it stays closed.
        #
        self.step(page, "-2")
        page.click(".frame-drawer [data-close]")
        held[-1].fulfill(status=200, content_type="text/html", body="<main>late</main>")
        page.wait_for_timeout(200)
        self.assertEqual(page.locator(".frame-drawer[open]").count(), 0)

    def test_an_answer_that_fails_shuts_it_and_leaves_the_page(self) -> None:
        page = self.open("/panel?time=-1")
        page.click("#cluster-alpha >> text=Diff")
        page.wait_for_selector(".frame-drawer .setting-table")
        self.answering = lambda path: (500, "no") if path.startswith("/history/") else None
        self.shut(page, "-2")
        self.assertEqual(len(self.gone), 1)

    def read(self, page: Any, said: str, absent: str = "") -> str:
        """The drawer once it says this by itself, and no longer that."""

        page.wait_for_function(
            "([said, absent]) => { const text = document.querySelector('.frame-drawer[open]')?.innerText;"
            " return text && text.includes(said) && !(absent && text.includes(absent)); }",
            arg=[said, absent],
            timeout=3_000,
        )
        return str(page.locator(".frame-drawer").inner_text())

    def reading(self, path: str, part: str = "access") -> Any:
        """One part open in the drawer, where nothing can be changed and the cable leads to it."""

        self.app = self.client(replace(configuration(), clusters=self.world.names))
        self.sign_in(self.app)
        page = self.open(path)
        page.click(f"[data-panel-part={part}]")
        page.wait_for_selector(".frame-drawer .panel-reading")
        return page

    def test_what_is_read_follows_what_runs_by_itself(self) -> None:
        """The cable and the drawer say one thing, without the lever being touched."""

        unset = "Everywhere"
        self.alpha.versions[6]["shop"] = document("shop")
        for time, runs, before, after in (
            ("now", "v6", "office", unset),
            ("-1", "v5", "Everywhere → office", "office → Everywhere"),
        ):
            with self.subTest(time=time):
                self.nodes((5, True), (5, False))
                page = self.reading(f"/panel/alpha/shop?time={time}")
                self.read(page, before)
                self.nodes((6, True), (6, False))
                self.poll(page)
                self.assertIn(runs, self.head(page))
                said = self.read(page, after)
                self.assertNotIn("have changed since", said)

    def test_what_is_read_in_next_waits_for_show_as_the_row_does(self) -> None:
        unset = "Everywhere"
        page = self.reading("/panel/alpha/shop?time=next")
        self.read(page, "office", unset)
        self.alpha.publish("anna", shop=document("shop"))
        self.poll(page)
        page.wait_for_timeout(200)
        self.assertNotIn(unset, page.locator(".frame-drawer").inner_text())
        page.click("[data-panel-show=alpha]")
        self.read(page, unset)

    def test_what_could_not_be_read_anew_stays_and_is_asked_for_again(self) -> None:
        unset = "Everywhere"
        self.alpha.versions[6]["shop"] = document("shop")
        page = self.reading("/panel/alpha/shop")
        failing = lambda path: (503, "no") if "/settings" in path else None  # noqa: E731
        self.answering = failing
        self.nodes((6, True), (6, False))
        self.poll(page)
        page.wait_for_timeout(200)
        self.assertEqual(page.locator(".frame-drawer[open]").count(), 1)
        self.answering = lambda _path: None
        self.poll(page)
        self.read(page, unset)

    def test_a_proxy_that_is_gone_says_so_where_it_is_read(self) -> None:
        del self.alpha.versions[6]["shop"]
        page = self.reading("/panel/alpha/shop")
        self.nodes((6, True), (6, False))
        self.poll(page)
        self.read(page, "have changed since")

    def test_the_diff_follows_what_runs_by_itself(self) -> None:
        page = self.open("/panel?time=-1")
        page.click("#cluster-alpha >> text=Diff")
        self.read(page, "v4")
        self.nodes((6, True), (6, False))
        self.poll(page)
        self.assertIn("v5", self.head(page))
        self.read(page, "v5")
