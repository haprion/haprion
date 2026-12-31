"""One proxy open while what runs changes, and the way to the editor and back (B641, pass 53).

The rule is the rack's: *Next* never changes the work in it without a word. Here
the work is an open proxy, with a path half written under it, and the editor
that was opened from it. The same things happen to both.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import urlsplit

from haprion_ui import db
from tests.panel_world import RESTRICTED, Cluster, document
from tests.test_cluster_state import SILENT
from tests.test_panel_browser import LIMITED, PLACES, PanelBrowserCase, clusters

#
# What the page says the proxy is set to: every part's words and look, and the
# lines under it. Not the frames and the lamps, which are the machine's.
#
OPEN = """() => [
  ...[...document.querySelectorAll('.panel-open .panel-box, .panel-open .panel-tape')].map((part) =>
    part.innerText.trim() + '|' + (part.className.match(/is-(set|half|none|accepted|gone|closed)/) || [''])[0]),
  document.querySelector('[data-panel-live=answer]').textContent.trim()]"""
STANDS = """() => [...document.querySelectorAll('.panel-open .panel-box, .panel-open .panel-tape, .panel-try > *, .panel-lever button, [data-panel-alarm]')]
  .map((one) => { const at = one.getBoundingClientRect(); return [Math.round(at.x), Math.round(at.y), Math.round(at.width)]; })"""
WRITING = """() => { const at = document.activeElement;
  return [at.name, at.value, at.selectionStart, at.selectionEnd, Math.round(at.getBoundingClientRect().y), window.scrollY]; }"""
FORM = """() => [...document.querySelector('#object-form').elements].map((one) =>
  [one.name, one.type === 'checkbox' || one.type === 'radio' ? one.checked : one.value])"""

ENGINE = {"engine": "0.9.0-2", "crs": "4.25.1"}


def silent(alpha: Cluster) -> None:
    alpha.said_earlier("node-b", 5)
    alpha.nodes = {"node-a": (5, True), "node-b": (5, SILENT)}


def nodes(a: tuple[int, bool | None], b: tuple[int, bool | None]) -> Callable[[Cluster], object]:
    return lambda alpha: alpha.nodes.update({"node-a": a, "node-b": b})


def published(name: str, text: str | None) -> Callable[[Cluster], object]:
    return lambda alpha: alpha.publish("anna", **{name.replace("-", "_"): text})


CHANGED = document("app-20", extra=LIMITED)
#
# What happens while somebody works with app-20, and what is said of it: at the
# page's lower edge, in the rack's head and beside its buttons.
#
EVENTS: Mapping[str, tuple[Callable[[Cluster], object], str, str, str]] = {
    "the VIP moves to the same version": (
        nodes((5, False), (5, True)),
        "the VIP moved from node-a to node-b, which runs v5",
        "",
        "",
    ),
    "the VIP moves to another version": (
        nodes((5, False), (4, True)),
        "the VIP moved from node-a to node-b, which runs v4",
        "node-a runs v5",
        "",
    ),
    "a node goes silent": (silent, "", "Not every node read: node-b", "reaches only node-a"),
    "a node cannot say": (nodes((5, True), (5, None)), "", "VIP owner unknown", "Deploy blocked:"),
    "two have the VIP": (nodes((5, True), (5, True)), "", "Split brain", "Deploy blocked:"),
    "a deploy ends": (lambda alpha: alpha.job("done"), "Deploy configuration: done", "", ""),
    "a deploy fails": (
        lambda alpha: alpha.job("failed", code="validation_failed"),
        "ailed",
        "ailed",
        "",
    ),
    "another proxy is published": (
        published("app-03", document("app-03", extra=RESTRICTED)),
        "v6, published by anna … which does not change this proxy",
        "v6",
        "",
    ),
    "this proxy is published": (
        published("app-20", CHANGED),
        "v6, published by anna … which changes this proxy · changed: app-20",
        "v6",
        "",
    ),
    "this proxy is removed and published": (
        published("app-20", None),
        "v6, published by anna … which changes this proxy",
        "v6",
        "",
    ),
    "this proxy is saved": (
        lambda alpha: alpha.save("app-20", CHANGED, by="anna"),
        "changed: app-20 (anna",
        "+ 1 saved",
        "",
    ),
    "a draft of this proxy is made": (
        lambda alpha: alpha.save("app-20", CHANGED, by="anna", stage=db.DRAFT),
        "changed: app-20 (anna",
        "",
        "",
    ),
    "this proxy's removal is saved": (
        lambda alpha: alpha.save("app-20", None, by="anna"),
        "removed: app-20 (anna",
        "+ 1 saved",
        "",
    ),
}


class ProxyBrowserCase(PanelBrowserCase):
    def setUp(self) -> None:
        super().setUp()
        self.alpha.waf = ENGINE

    def again(self) -> None:
        """The clusters as they were to begin with."""

        self.world.clusters.update(clusters().clusters)
        self.alpha = self.world.clusters["alpha"]
        self.beta = self.world.clusters["beta"]
        self.alpha.waf = ENGINE

    def followed(self, page: Any, act: Callable[[], object], to: str = "[data-panel-row]") -> None:
        """A click that leaves the page, until the one it leads to is there."""

        page.evaluate("document.documentElement.dataset.left = 'not yet'")
        act()
        page.wait_for_selector(f"html:not([data-left]) {to}", timeout=10_000)
        page.wait_for_load_state()

    def to_the_rack(self, page: Any) -> None:
        self.followed(page, page.locator(".heading-title .back-button").click)

    def part(self, page: Any, part: str, row: str = "app-20") -> Any:
        return page.locator(f"[data-panel-row={row}] [data-panel-part={part}]")

    def opened(self, time: str = "next") -> Any:
        """app-20 opened from a filtered rack, with a path half written and the caret in it."""

        asked = "with=nowaf&q=app" + ("&time=next" if time == "next" else "")
        page = self.open(f"/panel?{asked}", height=420)
        page.evaluate("window.scrollTo(0, 700)")
        self.followed(page, self.part(page, "name").click, ".panel-open")
        self.write(page)
        page.evaluate("window.scrollTo(0, 60)")
        return page

    def write(self, page: Any, text: str = "/half") -> None:
        page.locator("#panel-path").fill("")
        page.locator("#panel-path").press_sequentially(text)
        page.evaluate("document.querySelector('#panel-path').setSelectionRange(2, 4)")

    def tries(self, page: Any, path: str) -> str:
        page.locator("#panel-path").fill(path)
        self.chosen(page, lambda: page.locator("#panel-path").press("Enter"))
        return self.answer(page)

    def answer(self, page: Any) -> str:
        return " ".join(str(page.inner_text("[data-panel-live=answer]")).split())

    def stand(self, page: Any) -> dict[str, Any]:
        return {
            "settings": page.evaluate(OPEN),
            "places": page.evaluate(STANDS),
            "writing": page.evaluate(WRITING),
            "address": page.url,
        }


class AnOpenProxyInNext(ProxyBrowserCase):
    def test_it_stands_whatever_happens_and_what_happened_is_said(self) -> None:
        for name, (happens, news, head, deploy) in EVENTS.items():
            with self.subTest(name):
                self.again()
                page = self.opened()
                before = self.stand(page)
                self.assertEqual(before["writing"][:4], ["path", "/half", 2, 4])
                self.assertGreater(before["writing"][5], 0)
                happens(self.alpha)
                self.poll(page)
                self.assertEqual(self.stand(page), before)
                told = self.news(page)
                for part in news.split(" … "):
                    self.assertIn(part, told.get("alpha", ""))
                self.assertEqual(bool(told), bool(news), told)
                self.assertIn(head, self.head(page))
                self.assertIn(deploy, page.inner_text("[data-panel-live=deploy]"))
                self.poll(page)
                self.assertEqual((self.stand(page), self.news(page)), (before, told))
                page.close()

    def test_a_frame_follows_what_runs(self) -> None:
        page = self.opened()
        self.assertEqual(page.locator(".panel-box.is-changed").count(), 0)
        nodes((5, False), (4, True))(self.alpha)
        self.poll(page)
        self.assertEqual(page.locator(".panel-box.is-changed").count(), 1)

    def test_show_gives_the_new_settings_and_keeps_what_is_half_written(self) -> None:
        self.alpha.save("app-20", document("app-20", extra=RESTRICTED), stage=db.DRAFT)
        page = self.opened()
        before = self.stand(page)
        published("app-20", CHANGED)(self.alpha)
        self.alpha.save("app-20", document("app-20", extra=RESTRICTED + LIMITED), by="anna")
        #
        # The operator's own draft is still the older one, with the publish under it.
        #
        self.poll(page)
        self.assertEqual(self.stand(page), before)
        page.click("[data-panel-show=alpha]")
        self.assertEqual(self.news(page), {})
        self.assertEqual(page.input_value("#panel-path"), "/half")
        self.assertEqual(page.url, before["address"])

    def test_a_publish_under_a_draft_is_said_as_the_editor_says_it(self) -> None:
        self.alpha.save("app-20", document("app-20", extra=RESTRICTED), stage=db.DRAFT)
        page = self.opened()
        before = self.stand(page)
        published("app-20", CHANGED)(self.alpha)
        self.poll(page)
        self.assertEqual(self.stand(page), before)
        self.assertIn("which changes this proxy", self.news(page)["alpha"])
        said = page.inner_text("[data-panel-live=notes]").strip()
        self.assertIn("app-20 was changed by a publish after this draft was saved (v5 → v6)", said)
        self.followed(page, self.part(page, "waf").click, "#object-form")
        self.assertIn(said, page.inner_text(".moved-under"))

    def test_the_lamps_of_a_held_proxy_are_of_the_servers_it_shows(self) -> None:
        page = self.opened()
        lamps = page.locator(".panel-open .panel-lamp")
        self.assertEqual(lamps.count(), 1)
        self.alpha.save("app-20", document("app-20", servers=3), by="anna")
        self.alpha.down.add("app-20")
        self.poll(page)
        self.assertEqual(lamps.count(), 1)
        self.assertEqual(page.locator(".panel-open .panel-lamp.is-down").count(), 1)
        page.click("[data-panel-show=alpha]")
        self.assertEqual(lamps.count(), 3)

    def test_the_buttons_and_the_way_back_follow_now_and_next(self) -> None:
        page = self.opened("now")
        tools = page.locator(".panel-filter a")
        first = tools.all_inner_texts()
        self.assertEqual(first[-2:], ["Duplicate", "Remove"])
        for time, there in (("Next", True), ("Now", False)):
            lever = page.get_by_role("button", name=time)
            self.chosen(page, lever.click)
            self.assertEqual(tools.all_inner_texts(), first)
            back = page.get_attribute(".heading-title .back-button", "href") or ""
            self.assertEqual("time=next" in back, there, back)
        self.assertEqual(page.input_value("#panel-path"), "/half")

    def test_a_proxy_that_is_in_one_of_the_two_only(self) -> None:
        self.alpha.save("fresh", document("fresh"), by="anna")
        page = self.window()
        page.goto("https://manager.example.com/panel/alpha/fresh")
        page.wait_for_selector(".panel-note")
        path, said = page.locator("#panel-path"), page.locator(".panel-said").first
        self.assertFalse(path.is_visible())
        self.chosen(page, page.get_by_role("button", name="Next").click)
        self.assertTrue(path.is_visible())
        self.assertIn("a new proxy", said.inner_text())
        self.assertNotEqual(self.tries(page, "/api"), "")
        self.chosen(page, page.get_by_role("button", name="Now").click)
        self.assertFalse(path.is_visible())
        self.assertEqual(said.inner_text().strip(), "")

    def test_what_a_version_does_to_one_proxy_is_not_said_of_another(self) -> None:
        page = self.opened()
        published("app-20", CHANGED)(self.alpha)
        self.poll(page)
        self.assertIn("published by anna", self.news(page)["alpha"])
        self.assertIn(", which changes this proxy", self.news(page)["alpha"])
        self.to_the_rack(page)
        self.assertNotIn("this proxy", self.news(page)["alpha"])
        self.followed(page, self.part(page, "name", "app-21").click, ".panel-open")
        self.assertIn("published by anna", self.news(page)["alpha"])
        self.assertNotIn("this proxy", self.news(page)["alpha"])

    def test_a_number_of_servers_is_of_the_backend_it_stands_by(self) -> None:
        """Somebody puts a route before it: the backend is another in order, and the same one."""

        many = document("app-20", servers=9)
        self.alpha.versions[5]["app-20"] = many
        page = self.opened()
        self.assertIn("8/9", page.inner_text(".panel-branches"))
        first = "routes:\n- path: /first\n  redirect: {location: 'https://shop.example.com/', status: 302}\n"
        self.alpha.save("app-20", many.replace("routes:\n", first), by="anna")
        self.alpha.down.add("app-20")
        self.poll(page)
        self.assertEqual(page.locator(".panel-branch").count(), 1)
        self.assertIn("0/9", page.inner_text(".panel-branches"))
        #
        # Its servers are others in what is saved: nothing is known of these.
        #
        self.alpha.save("app-20", document("app-20", servers=8), by="anna")
        self.poll(page)
        self.assertEqual(page.locator(".panel-branch .panel-lamps.is-old").count(), 1)

    def test_a_version_of_the_reader_s_own_is_no_news(self) -> None:
        page = self.opened()
        self.alpha.publish("operator", app_03=document("app-03", extra=RESTRICTED))
        self.poll(page)
        self.assertEqual(self.news(page), {})


class APathThatIsTested(ProxyBrowserCase):
    def test_the_answer_stands_until_the_new_settings_are_shown(self) -> None:
        elsewhere = document("app-20").replace(
            "routes:\n",
            "routes:\n- path: /api\n  redirect:\n    location: https://api.example.com/\n    status: 302\n",
        )
        page = self.opened()
        first = self.tries(page, "/api/users")
        self.assertIn("app-20", first)
        self.assertTrue(page.url.endswith("path=%2Fapi%2Fusers"), page.url)
        self.assertEqual(page.locator("[data-hit]").count(), 1)

        published("app-20", elsewhere)(self.alpha)
        self.poll(page)
        self.assertEqual(self.answer(page), first)
        self.assertEqual(page.locator(".panel-branch").count(), 1)
        self.assertIn("Press Show", self.tries(page, "/api/other"))
        self.assertEqual(page.locator(".panel-branch").count(), 1)

        page.click("[data-panel-show=alpha]")
        self.assertEqual(page.locator(".panel-branch").count(), 2)
        self.assertIn("api.example.com", self.answer(page))
        self.assertEqual(page.input_value("#panel-path"), "/api/other")

    def test_what_is_half_written_is_in_no_address(self) -> None:
        page = self.opened()
        self.poll(page)
        self.chosen(page, lambda: page.get_by_role("button", name="Now").click())
        self.chosen(page, lambda: page.get_by_role("button", name="Next").click())
        self.assertEqual(page.input_value("#panel-path"), "/half")
        self.assertNotIn("half", page.url)
        self.assertEqual([one for one in self.asked if "half" in one], [])

    def test_the_answer_follows_what_runs_in_now(self) -> None:
        page = self.opened("now")
        self.assertIn("app-20", self.tries(page, "/api"))
        self.write(page)
        nodes((5, False), (4, True))(self.alpha)
        self.poll(page)
        self.assertIn("v4 · node-b · VIP owner", self.head(page))
        self.assertIn("office", page.evaluate(OPEN)[1])
        self.assertEqual(page.evaluate(WRITING)[:4], ["path", "/half", 2, 4])
        self.assertIn("VIP moved", self.news(page)["alpha"])


class ToTheEditorAndBack(ProxyBrowserCase):
    """Pass 53's test 6, and what happens on the way."""

    def rack(self) -> Any:
        page = self.open("/panel?time=next&q=app&with=nowaf", height=700)
        page.evaluate("window.scrollTo(0, 700)")
        return page

    def test_the_round_leads_back_to_the_same_rack_with_the_change_in_it(self) -> None:
        page = self.rack()
        address = page.url
        #
        # The filter finds what has no WAF, so the change is to another part.
        #
        before = page.evaluate(PLACES)
        self.followed(page, self.part(page, "name").click, ".panel-open")
        self.followed(page, self.part(page, "limits").click, "#object-form")
        page.fill("[name=rate_limit]", "100")
        page.fill("[name=rate_window]", "10s")
        self.followed(page, lambda: page.click("button[value=save]:visible"), ".panel-open")
        self.assertIn("/panel/alpha/app-20?", page.url)
        self.assertIn("100 per 10s", self.part(page, "limits").inner_text())
        self.assertEqual(page.locator(".panel-box.is-changed").count(), 1)
        self.assertEqual(self.news(page), {})

        self.to_the_rack(page)
        self.assertEqual(page.url, address)
        self.assertEqual(page.evaluate(PLACES), before)
        self.assertEqual(self.part(page, "limits").get_attribute("class").count("is-changed"), 1)
        self.assertEqual(self.news(page), {})

    def test_a_waf_turned_on_leaves_the_filter_and_the_rows_around_it_stand(self) -> None:
        page = self.rack()
        address = page.url
        before = page.evaluate(PLACES)
        self.followed(page, self.part(page, "name").click, ".panel-open")
        self.followed(page, self.part(page, "waf").click, "#object-form")
        page.select_option("[name=waf_mode]", "block")
        self.followed(page, lambda: page.click("button[value=save]:visible"), ".panel-open")
        self.assertIn("is-set", self.part(page, "waf").get_attribute("class"))
        self.to_the_rack(page)
        after = page.evaluate(PLACES)
        self.assertEqual(page.url, address)
        self.assertNotIn("alpha/app-20", after)
        self.assertEqual(after["alpha/app-19"], before["alpha/app-19"])

    def test_a_module_on_the_rack_leads_to_its_group_and_back_to_the_rack(self) -> None:
        page = self.rack()
        address = page.url
        before = page.evaluate(PLACES)
        self.followed(page, self.part(page, "access").click, "#object-form")
        self.followed(page, lambda: page.locator(".back-button").first.click())
        self.assertEqual((page.url, page.evaluate(PLACES)), (address, before))

    def test_every_way_out_of_the_editor_leads_back_to_the_panel(self) -> None:
        page = self.open("/panel/alpha/app-20?time=next&q=app")
        there = page.url

        def press(action: str, to: str) -> None:
            self.followed(page, lambda: page.click(f"button[value={action}]:visible"), to)

        def edit(row: str = "app-20") -> None:
            self.followed(page, self.part(page, "limits", row).click, "#object-form")

        edit()
        page.fill("[name=rate_limit]", "100")
        press("draft", "#object-form")
        self.followed(page, lambda: page.locator(".back-button").first.click(), ".panel-open")
        self.assertEqual(page.url, there)
        self.assertEqual(page.locator(".panel-box.is-draft").count(), 1)
        edit()
        press("discard", ".panel-open")
        self.assertEqual((page.url, self.alpha.layers), (there, []))
        self.assertEqual(page.locator(".panel-box.is-draft").count(), 0)

        page.get_by_role("link", name="Remove").click()
        self.followed(page, lambda: page.click(".danger-button"), ".panel-open.is-gone")
        self.assertEqual(page.url, there)
        self.alpha.layers = []
        page.reload()
        page.wait_for_selector(".panel-open:not(.is-gone)")

        edit()
        self.part(page, "frontend").click()
        page.fill("[name=name]", "app-twenty")
        press("save", "[data-panel-row=app-twenty]")
        self.assertEqual(page.url, there.replace("app-20", "app-twenty"))
        page.goto(there.replace("app-20", "app-21"))
        self.followed(page, page.get_by_role("link", name="Duplicate").click, "#object-form")
        page.fill("[name=name]", "app-copy")
        page.fill("[name=hostnames]", "copy.example.com")
        page.click('[data-target="backend"]')
        page.fill("[name=servers]", "192.0.2.30:8080")
        press("save", "[data-panel-row=app-copy]")
        self.assertEqual(page.url, there.replace("app-20", "app-copy"))

    def test_a_backend_in_the_rack_opens_at_its_servers(self) -> None:
        page = self.open("/panel?q=app-20")
        there = page.url
        self.followed(page, self.part(page, "backend").click, "#object-form")
        self.assertEqual(page.evaluate("document.activeElement.name"), "servers")
        self.assertEqual(page.locator(".panel-open [aria-current]").count(), 1)
        self.followed(page, lambda: page.locator(".back-button").first.click())
        self.assertEqual(urlsplit(page.url).path, urlsplit(there).path)

    def test_from_now_a_save_leads_to_next_and_going_back_to_now(self) -> None:
        page = self.opened("now")
        there = page.url
        self.followed(page, self.part(page, "waf").click, "#object-form")
        self.followed(page, lambda: page.locator(".back-button").first.click(), ".panel-open")
        self.assertEqual(page.url, there)
        self.followed(page, self.part(page, "limits").click, "#object-form")
        page.fill("[name=rate_limit]", "100")
        self.followed(page, lambda: page.click("button[value=save]:visible"), ".panel-open")
        self.assertIn("time=next", page.url)
        self.assertEqual(page.locator(".panel-box.is-changed").count(), 1)
        self.chosen(page, page.get_by_role("button", name="Now").click)
        self.assertEqual(page.locator(".panel-box.is-changed").count(), 0)
        page.get_by_role("link", name="Remove").click()
        self.followed(page, lambda: page.click(".danger-button"), ".panel-open.is-gone")
        self.assertIn("time=next", page.url)

    def test_what_happened_meanwhile_is_said_on_the_way_back(self) -> None:
        page = self.rack()
        self.followed(page, self.part(page, "name").click, ".panel-open")
        self.followed(page, self.part(page, "waf").click, "#object-form")
        published("app-22", document("app-22", extra=RESTRICTED))(self.alpha)
        nodes((5, False), (4, True))(self.alpha)
        self.followed(page, lambda: page.locator(".back-button").first.click(), ".panel-open")
        said = self.news(page)["alpha"]
        self.assertIn("v6, published by anna", said)
        self.assertIn("which does not change this proxy", said)
        self.assertIn("the VIP moved from node-a to node-b, which runs v4", said)
        self.to_the_rack(page)
        said = self.news(page)["alpha"]
        for part in ("v6, published by anna", "the VIP moved", "changed: app-22"):
            self.assertIn(part, said)
        page.click("[data-panel-show=alpha]")
        self.assertEqual(self.news(page), {})
        page.reload()
        page.wait_for_selector("[data-panel-row]")
        self.assertEqual(self.news(page), {})


class TheEditorOpenedFromThePanel(ProxyBrowserCase):
    def editing(self) -> Any:
        page = self.open("/panel/alpha/app-20?time=next&q=app", height=700)
        self.followed(page, self.part(page, "waf").click, "#object-form")
        self.part(page, "frontend").click()
        page.locator("[name=description]").press_sequentially("half a wo")
        page.evaluate("document.querySelector('[name=description]').setSelectionRange(2, 4)")
        page.evaluate("window.scrollTo(0, 200)")
        return page

    def test_it_stands_whatever_happens(self) -> None:
        for name, (happens, *_said) in EVENTS.items():
            with self.subTest(name):
                self.again()
                page = self.editing()
                before = (page.evaluate(FORM), page.evaluate(WRITING), page.url)
                happens(self.alpha)
                page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
                page.wait_for_timeout(150)
                self.assertEqual((page.evaluate(FORM), page.evaluate(WRITING), page.url), before)
                page.close()

    def test_a_save_over_somebody_else_s_publish_is_met_with_what_the_editor_says_today(
        self,
    ) -> None:
        page = self.editing()
        published("app-20", CHANGED)(self.alpha)
        self.followed(page, lambda: page.click("button[value=save]:visible"), "#object-form")
        self.assertIn("was changed by a publish after this page was opened", page.content())
        self.assertEqual(page.input_value("[name=description]"), "half a wo")
        self.assertEqual(self.alpha.layers, [])
        self.followed(page, lambda: page.click("button[value=save]:visible"), ".panel-open")
        self.assertEqual([row.object_id for row in self.alpha.layers], ["app-20"])

    def test_a_save_over_somebody_else_s_saved_change_leads_back_to_the_editor(self) -> None:
        page = self.editing()
        self.alpha.save("app-20", CHANGED, by="anna")
        self.followed(page, lambda: page.click("button[value=save]:visible"), "main")
        self.assertEqual([row.updated_by for row in self.alpha.layers], ["anna"])
        self.assertEqual(self.alpha.layers[0].yaml, CHANGED)
