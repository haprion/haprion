"""What runs changes while somebody works in *Next* (B641, pass 53's test 1).

The rule the panel is built on: *Now* may change by itself, *Next* never changes
the work in it without a word. So the page is opened in a real browser, set as
somebody at work has it - half a word in the filter, the keyboard there, the
page scrolled - and then the clusters change under it: the VIP moves, a node
goes silent, somebody else publishes, saves or removes, a job ends. After each,
the work must be as it was, and what happened must be said.

One open proxy and the editor stand through the same in `test_panel_proxy_browser`;
the change between the two views joins these cases with part 6.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import replace
from html import escape
from typing import Any, ClassVar, cast

from haprion_ui.templates import STATIC_DIRECTORY
from tests import browser_policy
from tests.panel_world import RESTRICTED, Cluster, World, document
from tests.test_cluster_state import SILENT
from tests.test_login import LoginTestCase, configuration

if not os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
    raise RuntimeError(
        "set PLAYWRIGHT_BROWSERS_PATH to the directory holding the Playwright browsers"
    )

from playwright.sync_api import sync_playwright

SITE = "https://manager.example.com"
LIMITED = "rate_limit:\n  max_requests: 100\n  window: 10s\n"


def clusters() -> World:
    first = {f"app-{number:02d}": document(f"app-{number:02d}") for number in range(40)}
    second = {name: document(name) for name in ("mail", "wiki")}
    return World(
        Cluster(
            "alpha",
            5,
            {4: {**first, "app-20": document("app-20", extra=RESTRICTED)}, 5: first},
            {"node-a": (5, True), "node-b": (5, False)},
        ),
        Cluster("beta", 7, {7: second}, {"node-c": (7, True), "node-d": (7, False)}),
    )


#
# What a row says of its settings, as the reader has it before them: the words
# and the look of each part. Not the lamps, the frames or the traffic, which
# are the machine's.
#
SETTINGS = """() => Object.fromEntries([...document.querySelectorAll('[data-panel-row]')].map((row) => [
  row.closest('[data-panel-rack]').dataset.panelRack + '/' + row.dataset.panelRow,
  [...row.querySelectorAll('.panel-tape, .panel-module, .panel-band')].map((part) =>
    part.textContent.trim() + '|' + (part.className.match(/is-(set|half|none|accepted|gone|closed)/) || [''])[0])
]))"""
#
# Where everything stands in the window: the alarms, the filter and every row.
#
PLACES = """() => Object.fromEntries([
  ...[...document.querySelectorAll('.panel-lever button, [data-panel-alarm], .panel-choice, .panel-filter input[type=search], .panel-box, .panel-try input[name=path]')]
    .map((one, at) => ['control ' + at, one.getBoundingClientRect()]),
  ...[...document.querySelectorAll('[data-panel-row]')]
    .map((row) => [row.closest('[data-panel-rack]').dataset.panelRack + '/' + row.dataset.panelRow, row.getBoundingClientRect()]),
].map(([name, box]) => [name, [Math.round(box.x), Math.round(box.y), Math.round(box.width)]]))"""
KEYBOARD = """() => { const at = document.activeElement; return [at.name || at.dataset.panelPart || at.tagName,
  at.closest('[data-panel-row]')?.dataset.panelRow || '', at.value ?? '', at.selectionStart ?? null, at.selectionEnd ?? null]; }"""


class PanelBrowserCase(LoginTestCase):
    playwright: ClassVar[Any]
    browser: ClassVar[Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.playwright = sync_playwright().start()
        cls.browser = cls.playwright.chromium.launch(ignore_default_args=["--hide-scrollbars"])

    @classmethod
    def tearDownClass(cls) -> None:
        cls.browser.close()
        cls.playwright.stop()

    def setUp(self) -> None:
        super().setUp()
        self.world = clusters()
        for patch in self.world.patches():
            patch.start()
            self.addCleanup(patch.stop)
        self.alpha = self.world.clusters["alpha"]
        self.beta = self.world.clusters["beta"]
        self.app = self.client(
            replace(configuration(), management_writes=True, clusters=self.world.names)
        )
        self.sign_in(self.app)
        #
        # What the server answers with instead, while it is set.
        #
        self.answering: Callable[[str], tuple[int, str] | None] = lambda _path: None
        self.asked: list[str] = []
        #
        # Every page the browser went to.
        #
        self.gone: list[str] = []

    # - The page ------------------------------------------------------------

    def _answer(self, route: Any) -> None:
        path = route.request.url.removeprefix(SITE)
        if path.startswith("/panel"):
            self.asked.append(path)
        if route.request.is_navigation_request():
            self.gone.append(path)
        instead = self.answering(path)
        if instead is not None:
            route.fulfill(status=instead[0], content_type="text/html", body=instead[1])
            return
        asked = route.request
        #
        # The test's client holds the cookies; how wide the window is, only the browser knows.
        #
        narrow = "haprion_ui_narrow=1" in asked.all_headers().get("cookie", "")
        self.app.cookies.set(
            "haprion_ui_narrow", "1" if narrow else "0", domain="manager.example.com"
        )
        if asked.method == "POST":
            sent = {k: v for k, v in asked.headers.items() if k in {"content-type", "referer"}}
            answer = self.app.post(
                path, content=asked.post_data_buffer, headers=sent, follow_redirects=False
            )
        else:
            kept = {k: v for k, v in asked.headers.items() if k == "x-haprion-refresh"}
            answer = self.app.get(path, headers=kept, follow_redirects=False)
        if answer.status_code == 303 and asked.is_navigation_request():
            #
            # The browser does not ask the test for where an answer of the
            # test's own sends it, so it is sent there by a page.
            #
            there = escape(answer.headers["location"])
            onward = f'<meta http-equiv="refresh" content="0;url={there}">'
            route.fulfill(status=200, content_type="text/html", body=onward)
            return
        skipped = {"content-length", "content-encoding", "transfer-encoding"}
        route.fulfill(
            status=answer.status_code,
            headers={key: value for key, value in answer.headers.items() if key not in skipped},
            body=answer.content,
        )

    def window(self, *, width: int = 1280, height: int = 800) -> Any:
        page = self.browser.new_page(viewport={"width": width, "height": height})
        self.addCleanup(page.close)
        page.set_default_timeout(10_000)
        broken: list[str] = []
        page.on("pageerror", lambda error: broken.append(str(error)))
        self.addCleanup(lambda: self.assertEqual(broken, [], "the page raised"))
        browser_policy.watch(self, page)
        page.route("**/*", self._answer)
        return page

    def open(self, path: str = "/panel", *, width: int = 1280, height: int = 800) -> Any:
        page = self.window(width=width, height=height)
        page.goto(f"{SITE}{path}")
        page.wait_for_selector("[data-panel-row]")
        return page

    def at_work(self, time: str = "next") -> Any:
        """The page as somebody has it: a word written, the caret inside it, scrolled down."""

        page = self.open("/panel" + ("?time=next" if time == "next" else ""))
        self.chosen(page, lambda: page.locator(".panel-filter [name=q]").press_sequentially("app"))
        page.evaluate("window.scrollTo(0, 420)")
        page.evaluate("document.querySelector('.panel-filter [name=q]').setSelectionRange(1, 2)")
        return page

    def chosen(self, page: Any, act: Callable[[], object]) -> None:
        """Do what makes the panel ask at once, and wait until its answer is shown."""

        page.evaluate(
            "() => { const root = document.documentElement; delete root.dataset.shown;"
            " if (window.wrapped) return; window.wrapped = true; const old = window.haproxyUi.answered;"
            " window.haproxyUi.answered = () => { old(); root.dataset.shown = 'yes'; }; }"
        )
        act()
        page.wait_for_selector("html[data-shown]", timeout=10_000)

    def poll(self, page: Any) -> None:
        """The readings are asked for again, as they are when the tab is looked at."""

        self.chosen(
            page, lambda: page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        )

    def news(self, page: Any) -> dict[str, str]:
        return {
            line.get_attribute("data-panel-news-of"): line.locator("span").inner_text()
            for line in page.locator("[data-panel-news-of]").all()
        }

    def head(self, page: Any, cluster: str = "alpha") -> str:
        said = page.locator(f"[data-panel-rack={cluster}] [data-panel-live=head]").inner_text()
        return " ".join(said.split())

    def deploy(self, page: Any, cluster: str = "alpha") -> str:
        return str(
            page.locator(f"[data-panel-rack={cluster}] [data-panel-live=deploy]").inner_text()
        )

    def seen(self, page: Any) -> dict[str, Any]:
        return {
            "settings": page.evaluate(SETTINGS),
            "places": page.evaluate(PLACES),
            "keyboard": page.evaluate(KEYBOARD),
            "scroll": page.evaluate("window.scrollY"),
            "address": page.url,
        }

    def nodes(self, a: Any, b: Any) -> None:
        self.alpha.nodes = {"node-a": a, "node-b": b}


class PanelInABrowser(PanelBrowserCase):
    # - Next: the work stands, and what happened is said -----------------------

    def held(
        self, happens: Callable[[], object], *, news: str = "", head: str = "", deploy: str = ""
    ) -> None:
        """`happens` while somebody works in *Next*: the work is as it was, and this is said."""

        page = self.at_work()
        before = self.seen(page)
        happens()
        self.poll(page)
        self.assertEqual(self.seen(page), before)
        told = self.news(page)
        if news:
            self.assertIn(news, told["alpha"])
        else:
            self.assertEqual(told, {})
        self.assertIn(head, self.head(page))
        self.assertIn(deploy, self.deploy(page))
        #
        # The same reading once more says nothing more, and the work still holds.
        #
        self.poll(page)
        self.assertEqual((self.seen(page), self.news(page)), (before, told))

    def test_next_holds_when_the_vip_moves_to_the_same_version(self) -> None:
        self.held(
            lambda: self.nodes((5, False), (5, True)),
            news="the VIP moved from node-a to node-b, which runs v5",
        )

    def test_next_holds_when_the_vip_moves_to_another_version(self) -> None:
        self.held(
            lambda: self.nodes((5, False), (4, True)),
            news="the VIP moved from node-a to node-b, which runs v4",
            head="node-a runs v5",
        )

    def test_the_keyboard_stays_on_its_row_when_the_frames_around_it_change(self) -> None:
        page = self.open("/panel?time=next")
        row = page.locator("[data-panel-row=app-20]")
        row.locator("[data-panel-part=access]").focus()
        before = self.seen(page)
        self.assertEqual(row.locator(".panel-module.is-changed").count(), 0)
        self.nodes((5, False), (4, True))
        self.poll(page)
        self.assertEqual(self.seen(page), before)
        self.assertEqual(row.locator(".panel-module.is-changed").count(), 1)

    def test_next_holds_when_a_node_goes_silent(self) -> None:
        def silent() -> None:
            self.alpha.said_earlier("node-b", 5)
            self.nodes((5, True), (5, SILENT))

        self.held(silent, head="Not every node read: node-b", deploy="A deploy reaches only node-a")

    def test_next_holds_when_a_node_cannot_say_whether_it_has_the_vip(self) -> None:
        self.held(
            lambda: self.nodes((5, True), (5, None)),
            head="VIP owner unknown",
            deploy="Deploy blocked:",
        )

    def test_next_holds_when_two_nodes_have_the_vip(self) -> None:
        self.held(
            lambda: self.nodes((5, True), (5, True)), head="Split brain", deploy="Deploy blocked:"
        )

    def test_next_holds_when_somebody_else_publishes(self) -> None:
        changed = document("app-03", extra=RESTRICTED)
        self.held(
            lambda: self.alpha.publish("anna", app_03=changed),
            news="v6, published by anna",
            head="v6",
        )

    def test_next_holds_when_somebody_else_saves(self) -> None:
        changed = document("app-04", extra=RESTRICTED)
        self.held(
            lambda: self.alpha.save("app-04", changed, by="anna"),
            news="changed: app-04 (anna",
            head="+ 1 saved",
        )

    def test_next_holds_when_somebody_else_removes_a_proxy(self) -> None:
        self.held(
            lambda: self.alpha.save("app-05", None, by="anna"),
            news="removed: app-05 (anna",
            head="+ 1 saved",
        )

    def test_next_holds_when_somebody_else_adds_a_proxy(self) -> None:
        self.held(
            lambda: self.alpha.save("app-99", document("app-99"), by="anna"),
            news="now matches the filter: app-99",
            head="+ 1 saved",
        )

    def test_next_holds_when_a_deploy_ends(self) -> None:
        self.held(lambda: self.alpha.job("done"), news="Deploy configuration: done")

    def test_next_holds_when_a_deploy_fails(self) -> None:
        self.held(
            lambda: self.alpha.job("failed", code="validation_failed"), news="ailed", head="ailed"
        )

    def test_show_gives_the_new_rows_and_the_line_goes(self) -> None:
        self.alpha.save("app-02", document("app-02", extra=LIMITED), by="operator")
        page = self.open("/panel?time=next")
        before = page.evaluate(SETTINGS)
        self.alpha.publish(
            "anna",
            app_03=document("app-03", extra=RESTRICTED),
            app_05=None,
            app_98=document("app-98"),
        )
        self.poll(page)
        self.assertEqual(page.evaluate(SETTINGS), before)
        said = self.news(page)["alpha"]
        for part in ("v6, published by anna", "changed: app-03", "removed: app-05", "new: app-98"):
            self.assertIn(part, said)

        page.click("[data-panel-show=alpha]")

        after = page.evaluate(SETTINGS)
        self.assertIn("alpha/app-98", after)
        self.assertNotEqual(after["alpha/app-03"], before["alpha/app-03"])
        self.assertEqual(after["alpha/app-02"], before["alpha/app-02"])
        self.assertEqual(self.news(page), {})

    def test_what_runs_is_current_in_next_too(self) -> None:
        """The lamps and the frames are the machine's, and follow it."""

        self.alpha.save("app-02", document("app-02", extra=RESTRICTED))
        page = self.open("/panel?time=next")
        row = page.locator("[data-panel-row=app-02]")
        self.assertEqual(row.locator(".is-changed.panel-module").count(), 1)
        before = page.evaluate(SETTINGS)
        self.alpha.down.add("app-02")
        self.poll(page)
        self.assertEqual(row.locator(".panel-lamp.is-down").count(), 1)
        #
        # Somebody saves it once more: the settings stay, the lamp goes on.
        #
        self.alpha.save("app-02", document("app-02"), by="anna")
        self.alpha.down.clear()
        self.poll(page)
        self.assertEqual(row.locator(".panel-lamp.is-up").count(), 1)
        self.assertEqual(page.evaluate(SETTINGS), before)

    def test_two_clusters_are_told_apart(self) -> None:
        page = self.open("/panel?time=next")
        self.alpha.job("done")
        self.beta.publish("anna", wiki=document("wiki", extra=RESTRICTED))
        self.poll(page)
        said = self.news(page)
        self.assertEqual(sorted(said), ["alpha", "beta"])
        self.assertNotIn("anna", said["alpha"])
        page.click("[data-panel-show=alpha]")
        self.assertEqual(sorted(self.news(page)), ["beta"])

    def lever(self, page: Any, name: str) -> Callable[[], object]:
        return lambda: page.get_by_role("button", name=name).click()

    def test_a_change_of_now_and_next_that_fails_is_made_by_the_next_answer(self) -> None:
        """Pressed, and the manager does not answer: what is drawn is told apart from what is asked."""

        self.nodes((4, True), (4, False))
        for first, then in (("now", "Next"), ("next", "Now")):
            with self.subTest(then=then):
                page = self.open(f"/panel?time={first}")
                self.answering = lambda path: (503, "no") if path.startswith("/panel") else None
                self.lever(page, then)()
                page.wait_for_selector("[data-live-stale]")
                self.assertEqual(page.get_attribute("[data-panel]", "data-panel"), first)
                self.answering = lambda _path: None
                self.poll(page)
                self.assertEqual(page.get_attribute("[data-panel]", "data-panel"), then.lower())
                fresh = self.open(f"/panel?time={then.lower()}")
                self.assertEqual(page.evaluate(SETTINGS), fresh.evaluate(SETTINGS))
                self.assertEqual(self.news(page), {})
                page.close()
                fresh.close()

    def test_dismissing_news_does_not_restore_now_when_next_is_unread(self) -> None:
        page = self.open("/panel")
        self.nodes((5, False), (5, True))
        self.poll(page)
        self.assertIn("the VIP moved", self.news(page)["alpha"])
        self.alpha.objects_error = "the helper timed out"
        self.lever(page, "Next")()
        page.wait_for_selector("[data-panel-rack=alpha] .panel-note")
        rows = page.locator("[data-panel-rack=alpha] [data-panel-row]")
        self.assertEqual(rows.count(), 0)
        page.click("[data-panel-show=alpha]")
        self.assertEqual(self.news(page), {})
        self.assertEqual(rows.count(), 0)
        self.alpha.objects_error = ""
        self.poll(page)
        self.assertEqual(rows.count(), 40)

    def test_next_holds_when_the_newest_version_cannot_be_read(self) -> None:
        page = self.at_work()
        before = self.seen(page)
        self.alpha.objects_error = "the helper timed out"
        self.poll(page)
        self.assertEqual((self.seen(page), self.news(page)), (before, {}))
        self.assertIn("Newest version not read", self.head(page))
        #
        # Opened meanwhile, it has nothing to show, and shows it once it is read.
        #
        other = self.window()
        other.goto(f"{SITE}/panel?time=next")
        other.wait_for_selector("[data-panel-rack=alpha] .panel-note")
        self.alpha.objects_error = ""
        for one in (page, other):
            self.poll(one)
            self.assertEqual(self.news(one), {})
        self.assertEqual(self.seen(page), before)
        self.assertEqual(other.locator("[data-panel-rack=alpha] [data-panel-row]").count(), 40)

    def test_a_row_that_went_to_another_page_is_not_said_to_be_gone(self) -> None:
        self.alpha.versions[5] = {f"app-{n:03d}": document(f"app-{n:03d}") for n in range(120)}
        page = self.open("/panel?time=next")
        self.alpha.save("aaa", document("aaa"), by="anna")
        self.poll(page)
        said = self.news(page)["alpha"]
        self.assertIn("this page now lists other proxies", said)
        self.assertNotIn("no longer there", said)
        self.assertEqual(page.locator(".panel-row.is-left").count(), 0)

    def test_the_first_cluster_takes_the_place_of_the_line_that_there_is_none(self) -> None:
        state = cast(Any, self.app.app).state
        some = state.config
        self.addCleanup(setattr, state, "config", some)
        state.config = replace(some, clusters=())
        page = self.window()
        page.goto(f"{SITE}/panel")
        page.wait_for_selector("[data-panel-none]", state="visible")
        state.config = some
        self.poll(page)
        self.assertEqual(page.locator("[data-panel-none]").count(), 0)
        self.assertGreater(page.locator("[data-panel-row]").count(), 0)
        state.config = replace(some, clusters=())
        self.poll(page)
        self.assertEqual(page.locator("[data-panel-rack]").count(), 0)
        self.assertEqual(page.locator("[data-panel-none]").count(), 1)

    def test_a_holder_that_is_unknown_between_two_is_a_move_all_the_same(self) -> None:
        page = self.open("/panel?time=next")
        self.alpha.said_earlier("node-a", 5, held=True)
        self.alpha.nodes = {"node-a": (5, SILENT), "node-b": (5, False)}
        self.poll(page)
        self.assertEqual(self.news(page), {})
        self.alpha.nodes = {"node-a": (5, SILENT), "node-b": (5, True)}
        self.poll(page)
        self.assertIn("the VIP moved from node-a to node-b", self.news(page)["alpha"])

    # - Now: follows by itself -------------------------------------------------

    def test_now_follows_and_the_reader_stays_where_they_were(self) -> None:
        page = self.at_work("now")
        page.locator("[data-panel-row=app-24] [data-panel-part=name]").focus()
        page.evaluate("window.scrollTo(0, 420)")
        before = self.seen(page)
        #
        # A row above the window's top goes: what is looked at stands still.
        #
        self.alpha.publish("anna", app_01=None, app_30=document("app-30", extra=RESTRICTED))
        self.alpha.nodes = {"node-a": (6, True), "node-b": (6, False)}
        self.alpha.job("done")
        self.poll(page)
        after = self.seen(page)
        self.assertNotIn("alpha/app-01", after["settings"])
        self.assertNotEqual(after["settings"]["alpha/app-30"], before["settings"]["alpha/app-30"])
        self.assertEqual(after["keyboard"], before["keyboard"])
        for name in ("alpha/app-24", "alpha/app-30", "control 3", "control 12"):
            self.assertEqual(after["places"][name], before["places"][name], name)
        self.assertIn("v6", self.head(page))
        self.assertIn("Deploy configuration: done", self.news(page)["alpha"])

    # - News that goes by itself ------------------------------------------------

    def told(self, state: str) -> Any:
        """A page whose job has just ended, on a clock of the test's own."""

        page = self.window()
        page.clock.install()
        page.goto(f"{SITE}/panel?time=next")
        page.wait_for_selector("[data-panel-row]")
        self.alpha.job(state)
        self.poll(page)
        return page

    def hide(self, page: Any, hidden: bool) -> None:
        page.evaluate(
            "(hidden) => { Object.defineProperty(document, 'hidden', { value: hidden, configurable: true });"
            " document.dispatchEvent(new Event('visibilitychange')); }",
            hidden,
        )

    def test_a_job_that_is_done_is_said_for_twelve_seconds(self) -> None:
        page = self.told("done")
        page.clock.run_for(10_000)
        self.assertEqual(self.news(page), {"alpha": "Deploy configuration: done"})
        page.clock.run_for(3_000)
        self.assertEqual(self.news(page), {})
        page.reload()
        page.wait_for_selector("[data-panel-row]")
        self.assertEqual(self.news(page), {})

    def test_a_job_that_failed_stands_until_it_is_answered(self) -> None:
        page = self.told("failed")
        self.nodes((5, False), (5, True))
        self.poll(page)
        self.assertIn("the VIP moved", self.news(page)["alpha"])
        page.clock.run_for(60_000)
        self.assertEqual(self.news(page), {"alpha": "Deploy failed"})
        page.click("[data-panel-show=alpha]")
        self.assertEqual(self.news(page), {})

    def test_a_job_that_failed_is_not_taken_away_by_one_that_is_done(self) -> None:
        page = self.told("failed")
        self.alpha.job("done")
        self.poll(page)
        self.assertEqual(self.news(page), {"alpha": "Deploy failed · Deploy configuration: done"})
        page.clock.run_for(13_000)
        self.assertEqual(self.news(page), {"alpha": "Deploy failed"})

    def test_a_second_job_that_is_done_is_said_as_long_as_the_first(self) -> None:
        page = self.told("done")
        page.clock.run_for(10_000)
        self.alpha.job("done")
        self.poll(page)
        page.clock.run_for(10_000)
        self.assertEqual(self.news(page), {"alpha": "Deploy configuration: done"})
        page.clock.run_for(3_000)
        self.assertEqual(self.news(page), {})

    def test_what_is_said_later_is_said_as_long(self) -> None:
        page = self.told("done")
        page.clock.run_for(8_000)
        self.nodes((5, False), (5, True))
        self.poll(page)
        page.clock.run_for(8_000)
        self.assertIn("the VIP moved from node-a to node-b", self.news(page)["alpha"])
        page.clock.run_for(5_000)
        self.assertEqual(self.news(page), {})

    def test_new_rows_and_their_version_stand_until_they_are_shown(self) -> None:
        page = self.told("done")
        self.alpha.publish("anna", app_10=document("app-10", extra=RESTRICTED))
        self.poll(page)
        self.assertIn("Deploy configuration: done", self.news(page)["alpha"])
        page.clock.run_for(60_000)
        said = self.news(page)["alpha"]
        self.assertNotIn("done", said)
        self.assertIn("v6, published by anna", said)
        self.assertIn("changed: app-10", said)
        self.assertEqual(page.locator("[data-panel-show=alpha]").inner_text(), "Show")

    def test_done_waits_for_a_tab_that_is_looked_at(self) -> None:
        page = self.told("done")
        self.hide(page, True)
        page.clock.run_for(60_000)
        self.assertIn("alpha", self.news(page))
        self.hide(page, False)
        page.clock.run_for(8_000)
        self.assertIn("alpha", self.news(page))
        page.clock.run_for(4_000)
        self.assertEqual(self.news(page), {})

    def test_done_does_not_go_from_under_the_pointer_or_the_keyboard(self) -> None:
        page = self.told("done")
        button = page.locator("[data-panel-show=alpha]")
        button.hover()
        page.clock.run_for(40_000)
        self.assertIn("alpha", self.news(page))
        button.focus()
        page.mouse.move(5, 300)
        page.clock.run_for(40_000)
        self.assertIn("alpha", self.news(page))
        button.blur()
        page.clock.run_for(13_000)
        self.assertEqual(self.news(page), {})

    def test_the_versions_that_run_are_said_when_the_vip_moves(self) -> None:
        page = self.open("/panel")
        self.assertIn("v5 · node-a · VIP owner", self.head(page))
        self.nodes((5, False), (4, True))
        self.poll(page)
        self.assertIn("v4 · node-b · VIP owner", self.head(page))
        shown = page.evaluate(SETTINGS)["alpha/app-20"]
        self.assertTrue(any(part.endswith("is-set") for part in shown[2:3]), shown)

    # - The reader's own choices ------------------------------------------------

    def test_a_filter_and_the_change_to_next_are_shown_at_once_and_stand_in_the_address(
        self,
    ) -> None:
        self.alpha.save("app-02", document("app-02", extra=RESTRICTED))
        page = self.open()
        self.chosen(page, lambda: page.get_by_role("button", name="Next").click())
        self.assertTrue(page.url.endswith("/panel?time=next"))
        self.assertEqual(
            page.locator(".panel-lever [aria-pressed=true]").get_attribute("value"), "next"
        )
        self.chosen(page, lambda: page.get_by_label("Not running yet").check())
        self.assertEqual(list(page.evaluate(SETTINGS)), ["alpha/app-02"])
        self.assertEqual(page.inner_text("[data-panel-live=count]"), "1 of 42 proxies")
        self.assertTrue(page.url.endswith("/panel?time=next&with=waiting"))
        page.reload()
        self.assertEqual(list(page.evaluate(SETTINGS)), ["alpha/app-02"])
        self.chosen(page, lambda: page.click("[data-panel-clear]"))
        self.assertEqual(len(page.evaluate(SETTINGS)), 42)
        self.assertTrue(page.url.endswith("/panel?time=next"))

    def test_a_filter_put_on_and_taken_off_leaves_the_page_where_it_is(self) -> None:
        last = "app-38"
        self.alpha.save(last, document(last, extra=RESTRICTED))
        page = self.open("/panel?time=next")
        waiting = page.get_by_label("Not running yet")
        search = page.locator(".panel-filter [name=q]")
        for on, off in (
            (waiting.check, waiting.uncheck),
            (waiting.check, lambda: page.click("[data-panel-clear]")),
            (lambda: search.fill(last), lambda: search.fill("")),
        ):
            self.chosen(page, on)
            self.assertEqual(list(page.evaluate(SETTINGS)), [f"alpha/{last}"])
            self.assertEqual(page.evaluate("window.scrollY"), 0)
            self.chosen(page, off)
            self.assertGreater(len(page.evaluate(SETTINGS)), 40)
            self.assertEqual(page.evaluate("window.scrollY"), 0)

    def test_what_happened_is_said_also_when_the_reader_asked_for_other_rows(self) -> None:
        page = self.open("/panel?time=next")
        self.alpha.publish("anna", app_03=document("app-03", extra=RESTRICTED))
        self.chosen(
            page, lambda: page.locator(".panel-filter [name=q]").press_sequentially("app-03")
        )
        self.assertIn("v6, published by anna", self.news(page)["alpha"])

    def test_neither_a_filter_nor_an_alarm_moves_the_controls(self) -> None:
        page = self.open()
        before = {k: v for k, v in page.evaluate(PLACES).items() if k.startswith("control")}
        acts: tuple[Callable[[], object], ...] = (
            lambda: page.get_by_label("With trouble").check(),
            lambda: page.get_by_label("With trouble").uncheck(),
            lambda: page.get_by_label("Without WAF").check(),
            lambda: page.get_by_role("button", name="Next").click(),
        )
        for act in acts:
            self.chosen(page, act)
            now = {k: v for k, v in page.evaluate(PLACES).items() if k.startswith("control")}
            self.assertEqual(now, before)
        page.click("[data-panel-alarm=servers]")
        self.assertTrue(page.locator("[data-panel-window=servers]").is_visible())
        now = {k: v for k, v in page.evaluate(PLACES).items() if k.startswith("control")}
        self.assertEqual(now, before)
        self.assertIn("alarm=servers", page.url)
        #
        # It stays open through a reading, and closes where it was opened.
        #
        self.poll(page)
        self.assertTrue(page.locator("[data-panel-window=servers]").is_visible())
        page.click("[data-panel-window=servers] [data-panel-close]")
        self.assertFalse(page.locator("#panel-alarm-list").is_visible())
        self.assertNotIn("alarm", page.url)

    def test_the_page_of_a_long_cluster_stands_through_an_alarm_and_a_reading(self) -> None:
        many = {f"app-{number:03d}": document(f"app-{number:03d}") for number in range(130)}
        self.alpha.versions[5] = many
        page = self.open("/panel?time=next&page-alpha=2")
        before = page.evaluate(SETTINGS)
        self.assertIn("alpha/app-129", before)
        page.click("[data-panel-alarm=servers]")
        self.poll(page)
        self.assertEqual((page.evaluate(SETTINGS), self.news(page)), (before, {}))
        self.assertIn("page-alpha=2", page.url)
        self.chosen(page, lambda: page.get_by_label("Without WAF").check())
        self.assertIn("alpha/app-000", page.evaluate(SETTINGS))

    # - When the server does not answer ------------------------------------------

    def test_a_server_that_does_not_answer_leaves_the_page_and_its_time(self) -> None:
        page = self.at_work()
        before = self.seen(page)
        self.answering = lambda path: (503, "") if path.startswith("/panel") else None
        page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        page.wait_for_selector("[data-live-stale]")
        self.assertRegex(page.inner_text("[data-live-stale]"), r"Not updated since \d\d:\d\d:\d\d")
        self.assertEqual(self.seen(page), before)
        self.answering = lambda _path: None
        self.poll(page)
        self.assertEqual(page.locator("[data-live-stale]").count(), 0)

    def test_the_script_is_the_page_s_own(self) -> None:
        """No other script draws the panel's page over it."""

        self.assertNotIn("data-live-refresh", self.app.get("/panel").text)
        self.assertTrue((STATIC_DIRECTORY / "panel.js").is_file())


#
# What does not fit where it is drawn, in words: a text that is cut, two parts
# over each other, a lamp or a label outside its row, a page wider than its window.
#
MISFITS = """() => {
  const found = [], box = (one) => one.getBoundingClientRect(), text = (one) => one.textContent.trim();
  document.querySelectorAll('.panel-rack-head').forEach((head) => {
    const parts = [...head.children].filter((one) => box(one).width);
    parts.forEach((one, at) => {
      if (one.scrollWidth > one.clientWidth + 1) found.push('cut in the head: ' + text(one));
      if (box(one).right > box(head).right + 1) found.push('outside the head: ' + text(one));
      if (at && box(one).left < box(parts[at - 1]).right - 0.5) found.push('over another: ' + text(one));
    });
    if (box(head).height > 42) found.push('a head on two lines');
  });
  document.querySelectorAll('.panel-module.is-set, .panel-module.is-half, .panel-band, .panel-alarms button, .panel-columns span').forEach((one) => {
    if (one.scrollWidth > one.clientWidth + 1) found.push('cut: ' + text(one));
  });
  document.querySelectorAll('.panel-row:not(.panel-columns) .panel-right').forEach((right) => {
    right.querySelectorAll('.panel-lamp, .panel-tag').forEach((one) => {
      if (!box(one).width || box(one).right > box(right).right + 1) found.push('outside its row: ' + text(right));
      if (one.scrollWidth > one.clientWidth + 1 && !one.matches('.is-advanced')) found.push('cut in its row: ' + text(right));
    });
  });
  document.querySelectorAll('.panel-box').forEach((one) => {
    if (one.scrollHeight > one.clientHeight + 1) found.push('too much in a box: ' + text(one));
    one.querySelectorAll('b, span').forEach((line) => {
      if (box(line).right > box(one).right - 3 || line.scrollWidth > line.clientWidth + 1 || line.scrollHeight > line.clientHeight + 1) found.push('cut in a box: ' + text(line));
    });
  });
  document.querySelectorAll('.panel-branch').forEach((one) => {
    const parts = [...one.children];
    parts.forEach((part, at) => {
      if (part.matches('.panel-tape') && part.scrollWidth > part.clientWidth + 1) found.push('cut: ' + text(part));
      if (box(part).right > box(one).right + 1) found.push('outside its route: ' + text(one));
      if (at && box(part).left < box(parts[at - 1]).right - 0.5) found.push('over another: ' + text(one));
    });
    [...one.querySelectorAll('.panel-lamp')].forEach((lamp) => {
      if (box(lamp).right > box(one).right + 1) found.push('a lamp outside its route: ' + text(one));
    });
  });
  document.querySelectorAll('.panel-deploy, .panel-try > *').forEach((one) => {
    if (one.scrollWidth > one.clientWidth + 1) found.push('cut: ' + text(one));
  });
  const root = document.documentElement;
  if (root.scrollWidth > root.clientWidth) found.push('the page is wider than its window');
  return [...new Set(found)];
}"""


class NothingMovesOrIsCut(PanelBrowserCase):
    """Pass 53's test 7, with a scroll bar that takes its room: working order, work under way, a failure."""

    def ordinary(self) -> None:
        guarded = RESTRICTED + "waf:\n  mode: block\n" + LIMITED
        closed = "maintenance:\n  message: Back at noon\n  let_through:\n  - office\n"
        # As much as the boxes are to have room for at the narrowest.
        said = document(
            "app-04",
            extra="waf: {mode: log}\nrate_limit: {max_requests: 1000, window: 10s}\n"
            "dynamic_block: {max_errors: 100, window: 10s, block_for: 30m}\n",
        ).replace("  protocol: https\n", "  protocol: https\n  hsts: {max_age: 31536000}\n")
        for name, text in (
            ("app-00", document("app-00", servers=9, extra=guarded)),
            ("app-01", document("app-01", servers=6, extra=guarded)),
            ("app-02", document("app-02", extra=closed)),
            ("app-03", document("app-03", extra="waf:\n  mode: log\n")),
            ("app-04", said),
        ):
            self.alpha.versions[5][name] = text

    def under_way(self) -> None:
        self.nodes((4, True), (4, False))
        self.alpha.save("app-04", document("app-04", servers=3, extra=LIMITED), by="anna")
        self.alpha.save("app-05", document("app-05", extra=RESTRICTED), stage="draft")
        self.alpha.save("app-06", None)
        self.beta.job("running")

    def half_deployed(self) -> None:
        """Every proxy differs between the nodes, with as many servers as there are lamps for, and one more."""

        for name, servers in (("app-00", 6), ("app-01", 3), ("app-02", 7), ("app-03", 1)):
            self.alpha.versions[4][name] = document(name, servers=servers)
            self.alpha.versions[5][name] = document(name, servers=servers, extra=LIMITED)
        self.nodes((4, True), (5, False))
        self.alpha.save("app-01", document("app-01", servers=6), stage="draft")

    def failure(self) -> None:
        self.alpha.said_earlier("node-a", 4, held=True)
        self.nodes((4, SILENT), (5, False))
        self.beta.said_earlier("node-c", 7, held=True)
        self.beta.nodes = {"node-c": (7, False), "node-d": (7, None)}
        self.beta.job("failed", code="validation_failed")

    def full(self) -> None:
        """app-10 with something in every box and every kind of route; app-11 with more than there is room for."""

        guarded = (
            RESTRICTED
            + LIMITED
            + "max_request_body: 10m\nwaf: {mode: block, virtual_patching: block, paranoia: 1}\n"
            "dynamic_block: {max_errors: 50, window: 10s, block_for: 30m}\n"
            "maintenance: {message: Back at noon, let_through: [office]}\n"
            "headers: {response: {add: {X-A: '1', X-B: '2'}}}\n"
        )
        away = "- path: /shop\n  redirect: {location: 'https://shop.example.com/', status: 301}\n"
        for name, more in (
            ("app-10", away),
            ("app-11", "".join(f"- {{path: /part/{n:02d}, backend: app-11}}\n" for n in range(16))),
        ):
            text = document(name, servers=9 if name == "app-10" else 3, extra=guarded)
            text = text.replace("routes:\n", "routes:\n" + more)
            names = f"- {name}.example.com\n- shop.{name}.example.com\n"
            self.alpha.versions[5][name] = text.replace(f"- {name}.example.com\n", names)

    def drawn(self, width: int, *states: Callable[[], None], path: str = "/panel") -> None:
        for state in states:
            state()
        controls = None
        for time in ("", "?time=next"):
            with self.subTest(width=width, time=time):
                page = self.open(f"{path}{time}", width=width)
                self.assertEqual(page.evaluate(MISFITS), [])
                now = {k: v for k, v in page.evaluate(PLACES).items() if k.startswith("control")}
                controls = controls or now
                self.assertEqual(now, controls)

    def test_in_working_order(self) -> None:
        for width in (1200, 1280, 1920):
            self.drawn(width, self.ordinary)

    def test_with_work_under_way(self) -> None:
        for width in (1200, 1280, 1920):
            self.drawn(width, self.ordinary, self.under_way)

    def test_with_a_deploy_that_reached_one_node(self) -> None:
        for width in (1200, 1280, 1920):
            self.drawn(width, self.half_deployed)

    def test_in_a_failure(self) -> None:
        for width in (1200, 1280, 1920):
            self.drawn(width, self.ordinary, self.failure)

    def test_one_proxy_open(self) -> None:
        for width in (1200, 1280, 1920):
            for name in ("app-10", "app-11"):
                self.drawn(width, self.ordinary, self.full, path=f"/panel/alpha/{name}")

    def test_one_proxy_open_with_work_under_way(self) -> None:
        for width in (1200, 1280, 1920):
            for name in ("app-04", "app-05", "app-06", "app-10"):
                self.drawn(
                    width, self.ordinary, self.full, self.under_way, path=f"/panel/alpha/{name}"
                )

    def test_one_proxy_open_in_a_failure(self) -> None:
        for width in (1200, 1280, 1920):
            self.drawn(width, self.ordinary, self.full, self.failure, path="/panel/alpha/app-10")
