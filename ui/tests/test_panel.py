"""The panel says what the classic pages say, and never less than what is known (B641)."""

from __future__ import annotations

import re
import unittest
from dataclasses import replace
from datetime import UTC, datetime
from html import unescape
from typing import Any
from unittest import mock
from urllib.parse import parse_qsl, urlsplit

from haprion import cluster_status, deploy_plan
from haprion.deploy_plan import Action, VipState

from haprion_ui import attention, db, panel, panel_rows, setting_changes, view_choice
from haprion_ui.cluster_state import VIP_WORDS
from haprion_ui.db import BackendRate
from haprion_ui.form_groups import BLOCKS
from haprion_ui.path_question import path_question
from tests.panel_world import RESTRICTED, Cluster, World, document
from tests.test_cluster_state import SILENT
from tests.test_login import LoginTestCase, configuration
from tests.test_setting_changes import FULL

LIMITED = "rate_limit:\n  max_requests: 200\n  window: 10s\n"
BLOCKING = "waf:\n  mode: block\n"


def words(html: str) -> str:
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", html)).split())


class EverySettingHasAPlace(unittest.TestCase):
    def test_every_field_of_the_form_is_somewhere_in_a_row(self) -> None:
        """A field added to the form changes a proxy without the panel showing it, until it is here."""

        fields = {key for block in BLOCKS.values() for key in block}
        self.assertEqual(fields - set(panel_rows.PLACES), set())
        self.assertEqual(set(panel_rows.PLACES) - fields, set())

    def test_a_change_names_the_field_its_place_is_found_by(self) -> None:
        plain = document("full")
        rows = setting_changes.changed(plain, FULL.replace("full.example.com", "x.example.com"))
        self.assertTrue(rows)
        self.assertEqual([row.setting for row in rows if row.key not in panel_rows.PLACES], [])

    def test_each_part_of_a_row_is_marked_for_its_own_change(self) -> None:
        for extra, place in (
            (RESTRICTED, "access"),
            (LIMITED, "limits"),
            (BLOCKING, "waf"),
            ("description: A shop\n", panel_rows.NAME),
            ("maintenance: {message: Back at noon}\n", panel_rows.SERVICE),
            ("headers: {request: {add: {X-Trace: '1'}}}\n", panel_rows.CABLE),
        ):
            with self.subTest(place):
                rows = setting_changes.changed(document("shop"), document("shop", extra=extra))
                self.assertEqual({panel_rows.PLACES[row.key] for row in rows}, {place})
        rows = setting_changes.changed(document("shop"), document("shop", servers=2))
        self.assertEqual({panel_rows.PLACES[row.key] for row in rows}, {panel_rows.BACKEND})

    def test_every_kind_of_needs_attention_has_one_window(self) -> None:
        self.assertEqual(set(panel.WINDOW_OF), set(attention.PAGES))
        kinds = [kind for window in panel.WINDOWS for kind in window.kinds]
        self.assertEqual(len(kinds), len(set(kinds)))


class ACableIsAsWideAsItsTraffic(unittest.TestCase):
    def test_the_five_widths(self) -> None:
        for octets, events, level in (
            (0, 0, 0),
            (999, 0.09, 0),
            (1_000, 0, 1),
            (0, 2, 2),
            (0, 50, 3),
            (40_000_000, 1, 4),
        ):
            with self.subTest(octets=octets, events=events):
                self.assertEqual(panel.level_of(BackendRate(octets, events)), level)


class PanelTestCase(LoginTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.world = World(
            Cluster(
                "alpha",
                6,
                {
                    5: {
                        "shop": document("shop"),
                        "docs": document("docs", extra=RESTRICTED + BLOCKING),
                        "old": document("old"),
                    },
                    6: {
                        "shop": document("shop", servers=2, extra=LIMITED),
                        "docs": document("docs", extra=RESTRICTED + BLOCKING),
                        "old": document("old"),
                    },
                },
                {"node-a": (6, True), "node-b": (6, False)},
            )
        )
        for patch in self.world.patches():
            patch.start()
            self.addCleanup(patch.stop)
        self.alpha = self.world.clusters["alpha"]

    def open(self, *, role: str = "admin", writes: bool = True) -> Any:
        self.account = replace(self.account, role=role)
        client = self.client(
            replace(configuration(), management_writes=writes, clusters=self.world.names)
        )
        self.sign_in(client)
        return client

    def chosen(self, **how: Any) -> Any:
        client = self.open(**how)
        client.cookies.set(view_choice.COOKIE, "panel", domain="manager.example.com")
        return client

    def page(self, query: str = "", **how: Any) -> str:
        answer = self.open(**how).get(f"/panel{query}")
        self.assertEqual(answer.status_code, 200)
        return str(answer.text)

    def rows(self, html: str) -> dict[str, str]:
        parts = html.partition('class="panel-legend"')[0].split(
            '<div class="panel-row" data-panel-row="'
        )[1:]
        return {
            part.partition('"')[0]: part.partition('<div class="panel-row"')[0] for part in parts
        }

    def region(self, html: str, name: str) -> str:
        """The words of one part of the first rack: its head, or what a deploy would meet."""

        found = html.partition(f'data-panel-live="{name}"')[2].partition(">")[2]
        return words(found.partition("</header>" if name == "head" else "</p>")[0])

    def lamps(self, row: str) -> list[str]:
        return re.findall(r'class="panel-lamp is-(\w+)"', row)


class WhatRunsNow(PanelTestCase):
    """*Now* is the version of the node that has the VIP, and says so when it is not known."""

    def test_the_version_of_the_node_with_the_vip_not_the_newest(self) -> None:
        self.alpha.nodes = {"node-a": (5, True), "node-b": (6, False)}
        html = self.page()
        self.assertIn("v5 · node-a · VIP owner", self.region(html, "head"))
        self.assertIn("node-b runs v6", self.region(html, "head"))
        shop = self.rows(html)["shop"]
        self.assertNotIn("200 / 10s", shop)
        self.assertEqual(self.lamps(shop), ["up"])
        self.assertIn('title="node-b runs another version of this proxy">differs<', shop)
        self.assertNotIn("differs", self.rows(html)["docs"])

    def test_a_version_that_was_not_read_is_never_replaced_by_the_newest(self) -> None:
        self.alpha.nodes = {"node-a": (5, True), "node-b": (5, False)}
        self.alpha.unread = {5: "the repository did not answer"}
        html = self.page()
        self.assertEqual(self.rows(html), {})
        self.assertIn("v5 could not be read: the repository did not answer.", words(html))
        self.assertIn("v5 · node-a", self.region(html, "head"))
        #
        # And *Next* does not mark what it cannot know.
        #
        following = self.page("?time=next")
        self.assertIn("What differs is not known", self.region(following, "head"))
        self.assertNotIn("is-changed", "".join(self.rows(following).values()))
        self.assertEqual(self.lamps(self.rows(following)["shop"]), ["unknown", "unknown"])

    def test_a_newest_version_that_was_not_read_takes_nothing_away(self) -> None:
        self.alpha.nodes = {"node-a": (5, True), "node-b": (5, False)}
        self.alpha.objects_error = "the helper timed out"
        self.assertEqual(sorted(self.rows(self.page())), ["docs", "old", "shop"])
        html = self.page("?time=next")
        self.assertEqual(self.rows(html), {})
        self.assertNotIn("Removed in Next", html)
        said = words(html)
        self.assertIn("The newest version could not be read: the helper timed out", said)
        self.assertIn("Newest version not read", self.region(html, "head"))
        self.assertIn("data-unread", html)
        self.assertNotIn("data-unread", self.page())
        self.assertNotIn("Deploy v", self.region(html, "head"))
        open_ = self.open().get("/panel/alpha/shop?time=next").text
        self.assertIn("The newest version could not be read", words(open_))
        self.assertNotIn("There is no proxy of this name", open_)

    def test_the_version_served_last_is_not_the_one_that_came_after_the_vip_was_lost(self) -> None:
        self.alpha.said_earlier("node-a", 5, held=True)
        self.alpha.nodes = {"node-a": (6, False), "node-b": (6, False)}
        head = self.region(self.page(), "head")
        self.assertIn("v5 · node-a · last known VIP owner", head)
        self.assertIn("node-a runs v6", head)

    def test_a_server_only_the_next_version_has_is_not_up(self) -> None:
        self.alpha.nodes = {"node-a": (5, True), "node-b": (5, False)}
        self.assertEqual(self.lamps(self.rows(self.page())["shop"]), ["up"])
        following = self.rows(self.page("?time=next"))["shop"]
        self.assertEqual(self.lamps(following), ["up", "new"])
        self.assertIn("Not running yet", following)

    def test_now_prefers_the_kept_network_when_the_newest_one_is_uncertain(self) -> None:
        self.alpha.tls[6] = "modern"
        newest = self.alpha.objects()
        self.alpha.tls[6] = "intermediate"
        warned = replace(newest, warnings=[{"code": "network_unreadable"}])
        working = replace(newest, result=newest.result.copy())
        working.result.pop("basis", None)
        for listing in (working, warned):
            with (
                self.subTest(warnings=listing.warnings),
                mock.patch.object(self.alpha, "objects", return_value=listing),
            ):
                self.assertIn("1.2+", words(self.rows(self.page())["docs"]))
                # Kept nowhere yet, or never read: what is published nowhere is not shown as live.
                with mock.patch.object(self.alpha, "version_objects", return_value=None):
                    html = self.page()
                self.assertEqual(self.rows(html), {})
                self.assertIn("v6 has not been read yet", words(html))
                with mock.patch.object(self.alpha, "unread", {6: "no such commit"}):
                    html = self.page()
                self.assertEqual(self.rows(html), {})
                self.assertIn("v6 could not be read: no such commit", words(html))

    def test_the_tls_versions_are_the_running_version_s_own(self) -> None:
        """The VIP's policy counts for a proxy that names none, as it was in that version."""

        self.alpha.nodes = {"node-a": (5, True), "node-b": (5, False)}
        self.alpha.tls[6] = "modern"
        self.assertIn('<span class="panel-near">1.2+</span>', self.rows(self.page())["docs"])
        following = self.rows(self.page("?time=next"))["docs"]
        self.assertIn('<span class="panel-near">1.3</span>', following)

    def test_servers_nobody_has_said_anything_about_are_not_counted_as_down(self) -> None:
        self.alpha.versions[6]["shop"] = document("shop", servers=7)
        self.assertIn("7/7", words(self.rows(self.page())["shop"]))
        self.alpha.said_earlier("node-a", 6, held=True)
        self.alpha.nodes = {"node-a": (6, SILENT), "node-b": (6, SILENT)}
        self.assertIn("?/7", words(self.rows(self.page())["shop"]))

    def test_many_servers_are_counted_those_that_run_and_those_that_come(self) -> None:
        self.alpha.nodes = {"node-a": (5, True), "node-b": (5, False)}
        self.alpha.versions[6]["shop"] = document("shop", servers=9)
        self.alpha.versions[6]["fresh"] = document("fresh", servers=8)
        rows = self.rows(self.page("?time=next"))
        self.assertEqual(self.lamps(rows["shop"]), ["up", "new"])
        self.assertRegex(words(rows["shop"]), r"shop 1/1 8\b")
        self.assertEqual(self.lamps(rows["fresh"]), ["new"])

    def test_nobody_has_said_what_runs(self) -> None:
        self.alpha.nodes = {"node-a": (6, SILENT), "node-b": (6, SILENT)}
        html = self.page()
        self.assertEqual(self.rows(html), {})
        self.assertIn("Not known", self.region(html, "head"))
        self.assertIn("No node has said which version it runs", words(html))

    def test_the_last_known_holder_is_shown_faded_with_its_time(self) -> None:
        self.alpha.said_earlier("node-a", 5, held=True)
        self.alpha.nodes = {"node-a": (5, SILENT), "node-b": (6, False)}
        html = self.page()
        self.assertRegex(
            self.region(html, "head"),
            r"v5 · node-a · last known VIP owner, \d\d-\d\d-\d\d \d\d:\d\d:\d\d",
        )
        self.assertIn('class="panel-rack is-faded"', html)
        self.assertEqual(self.lamps(self.rows(html)["shop"]), ["unknown"])

    def test_advanced_config_is_said_on_the_row(self) -> None:
        text = document("shop", extra="advanced: |\n  http-request deny if { path /x }\n")
        self.alpha.versions[6]["shop"] = text
        self.assertIn(">advanced<", self.rows(self.page())["shop"])

    def test_a_proxy_that_cannot_be_read_says_so(self) -> None:
        self.alpha.versions[6]["shop"] = "schema: 1\nname: shop\nnonsense: yes\n"
        row = self.rows(self.page())["shop"]
        self.assertIn("Cannot be read", words(row))
        self.assertNotIn("panel-module", row)


class TheFivePicturesOfTheVip(PanelTestCase):
    def test_each_says_its_own_and_a_deploy_as_the_deploy_does(self) -> None:
        """Pass 53's test 3: with and without a known holder, and with nobody answering."""

        yes, no = (6, True), (6, False)
        unsure, silent = (6, None), (6, SILENT)
        said: dict[VipState, set[str]] = {}
        for nodes in (
            (yes, no),
            (yes, silent),
            (no, silent),
            (silent, silent),
            (yes, unsure),
            (no, unsure),
            (yes, yes),
            (no, no),
            (unsure, silent),
        ):
            for known in (False, True):
                with self.subTest(nodes=nodes, known=known):
                    self.alpha.lasts = []
                    if known:
                        self.alpha.said_earlier("node-a", 6, held=True)
                    self.alpha.nodes = dict(zip(("node-a", "node-b"), nodes, strict=True))
                    status = self.alpha.status()
                    observed = cluster_status.parse_status({"result": status.result}).observation()
                    step = deploy_plan.next_step(observed)
                    html = self.page()
                    head, deploy = self.region(html, "head"), self.region(html, "deploy")
                    if step.action is Action.BLOCKED:
                        self.assertIn(f"Deploy blocked: {step.reason.partition(';')[0]}", deploy)
                    else:
                        self.assertNotIn("blocked", deploy)
                    state = observed.vip_state
                    chips = re.findall(
                        r'class="panel-chip is-critical"[^>]*>([^<]+)<',
                        html.partition('data-panel-live="head"')[2].partition("</header>")[0],
                    )
                    said.setdefault(state, set()).update(one.partition(":")[0] for one in chips)
                    if state is VipState.INCOMPLETE:
                        self.assertIn(VIP_WORDS[state], head)
                        if "blocked" not in deploy:
                            self.assertIn("A deploy reaches only", deploy)
                    if state is not VipState.SINGLE_OWNER:
                        self.assertTrue(chips)
        self.assertEqual(set(said), set(VipState))
        self.assertEqual(said[VipState.SINGLE_OWNER], set())
        #
        # Not the same words for any two of them.
        #
        every = [one for found in said.values() for one in found]
        self.assertEqual(len(every), len(set(every)), said)


class WhatComesNext(PanelTestCase):
    def test_saved_drafts_new_and_removed(self) -> None:
        self.alpha.nodes = {"node-a": (6, True), "node-b": (6, False)}
        self.alpha.save("docs", document("docs", extra=RESTRICTED), by="anna")
        self.alpha.save("shop", document("shop", extra=BLOCKING), stage=db.DRAFT)
        self.alpha.save("fresh", document("fresh"))
        self.alpha.save("old", None)
        html = self.page("?time=next")
        rows = self.rows(html)
        self.assertRegex(rows["docs"], r'data-by="anna \d\d-')
        self.assertRegex(rows["docs"], r'panel-module is-none is-changed"[^>]*title="WAF: ')
        self.assertRegex(rows["shop"], r'panel-module is-set is-draft"[^>]*title="WAF: ')
        self.assertIn("draft", words(rows["shop"]))
        self.assertRegex(rows["fresh"], r'panel-tape is-changed"')
        self.assertIn("Removed in Next", words(rows["old"]))
        self.assertIn("v6 + 3 saved", self.region(html, "head"))
        self.assertIn("Review 3", self.region(html, "head"))
        #
        # *Now* has none of it.
        #
        now = self.rows(self.page())
        self.assertEqual(sorted(now), ["docs", "old", "shop"])
        self.assertNotIn("is-changed", "".join(now.values()))
        self.assertNotIn("is-draft", "".join(now.values()))

    def test_published_and_not_deployed_is_offered_as_a_deploy(self) -> None:
        self.alpha.nodes = {"node-a": (5, True), "node-b": (5, False)}
        self.assertIn("Deploy v6", self.region(self.page("?time=next"), "head"))
        self.assertNotIn("Deploy v6", self.region(self.page("?time=next", role="reader"), "head"))
        self.assertNotIn("Deploy v6", self.region(self.page(), "head"))
        self.alpha.nodes = {"node-a": (6, True), "node-b": (6, False)}
        self.assertIn("Same as v6", self.region(self.page("?time=next"), "head"))
        self.assertNotIn("Deploy v6", self.region(self.page("?time=next"), "head"))

    def test_a_version_the_history_does_not_have_is_not_said_to_be_published(self) -> None:
        self.alpha.nodes = {"node-a": (5, True), "node-b": (5, False)}
        self.assertIn("published, not deployed", self.region(self.page("?time=next"), "head"))
        self.alpha.history_behind = True
        head = self.region(self.page("?time=next"), "head")
        self.assertIn("Newest version", head)
        self.assertNotIn("published", head)

    def test_a_failure_is_said_for_as_long_as_the_other_pages_say_it(self) -> None:
        self.alpha.job("failed", code="validation_failed")
        for _ in range(25):
            self.alpha.job("done", "state_backup")
        self.assertEqual(len(self.alpha.jobs), 26)
        with mock.patch("haprion_ui.db.recent_jobs", side_effect=self.newest_jobs):
            self.assertIn("ailed", self.region(self.page(), "head"))

    def newest_jobs(self, _c: object, *, cluster: str | None = None, limit: int = 20) -> Any:
        return self.alpha.jobs[:limit]

    def test_a_job_is_said_and_asked_after_oftener(self) -> None:
        self.alpha.job("running")
        html = self.page()
        self.assertIn('data-seconds="4"', html)
        self.assertIn("panel-chip is-", html)
        self.alpha.job("failed", code="validation_failed")
        html = self.page()
        self.assertNotIn('data-seconds="4"', html)
        self.assertRegex(self.region(html, "head"), "[Ff]ailed")


class TheSameAnswersAsTheClassicPages(PanelTestCase):
    def test_what_waits_what_needs_doing_and_what_is_accepted(self) -> None:
        """Pass 53's test 4."""

        self.alpha.nodes = {"node-a": (5, True), "node-b": (6, SILENT)}
        self.alpha.said_earlier("node-b", 6)
        self.alpha.save("docs", document("docs", extra=RESTRICTED))
        ack = db.ReviewAck(
            weaknesses=frozenset({"waf-off", "patching-off", "no-rate-limit"}),
            accepted_by="anna",
            accepted_at=datetime(2026, 12, 1, tzinfo=UTC),
        )
        with mock.patch(
            "haprion_ui.db.review_state",
            return_value=({("alpha", "old"): ack}, db.ReviewView()),
        ):
            client = self.open()
            first, versions = client.get("/").text, client.get("/history").text
            now, following = client.get("/panel").text, client.get("/panel?time=next").text
        self.assertIn(VIP_WORDS[VipState.INCOMPLETE], words(first))
        self.assertIn(VIP_WORDS[VipState.INCOMPLETE], words(now))
        self.assertIn("Publish 1 change", words(versions))
        self.assertIn("Review 1", words(following))
        said = [
            words(item)
            for item in re.findall(r'<span class="attention-text">(.*?)</span>', first, re.S)
        ]
        self.assertTrue(said)
        shown = [
            words(item)
            for item in re.findall(r'<span class="attention-text">(.*?)</span>', now, re.S)
        ]
        self.assertEqual(sorted(shown), sorted(said))
        old = self.rows(now)["old"]
        self.assertEqual(old.count("is-accepted"), 2)
        self.assertIn("Accepted by anna", old)
        self.assertNotIn("is-accepted", self.rows(now)["shop"])


class WhatTheFilterFinds(PanelTestCase):
    def found(self, query: str) -> list[str]:
        return list(self.rows(self.page(query)))

    def test_words_and_choices(self) -> None:
        self.assertEqual(self.found(""), ["docs", "old", "shop"])
        self.assertEqual(self.found("?q=shop"), ["shop"])
        self.assertEqual(self.found("?q=192.0.2.11"), ["shop"])
        self.assertIn("192.0.2.11", words(self.rows(self.page("?q=192.0.2.11"))["shop"]))
        self.assertEqual(self.found("?q=example+old"), ["old"])
        self.assertEqual(self.found("?with=open"), ["old", "shop"])
        self.assertEqual(self.found("?with=nowaf"), ["old", "shop"])
        self.assertEqual(self.found("?with=nowaf&q=shop"), ["shop"])
        self.assertEqual(self.found("?with=waiting"), [])
        self.assertEqual(self.found("?with=nonsense"), ["docs", "old", "shop"])
        self.alpha.down.add("old")
        self.assertEqual(self.found("?with=trouble"), ["old"])
        self.alpha.nodes = {"node-a": (5, True), "node-b": (5, False)}
        self.assertEqual(self.found("?with=waiting"), ["shop"])
        self.assertIn("1 of 3 proxies", words(self.page("?with=waiting")))
        self.assertIn("No proxy here matches.", words(self.page("?q=nothing")))

    def test_a_network_that_changed_changes_every_proxy_it_moves(self) -> None:
        """The document is the same, and what a visitor meets is not."""

        self.alpha.versions[6] = dict(self.alpha.versions[5])
        self.alpha.nodes = {"node-a": (5, True), "node-b": (6, False)}
        self.assertEqual(self.found("?with=waiting&time=next"), [])
        self.alpha.tls[6] = "modern"
        self.assertEqual(self.found("?with=waiting&time=next"), ["docs", "old", "shop"])
        row = self.rows(self.page("?time=next"))["shop"]
        self.assertIn("TLS 1.2 and 1.3 → TLS 1.3 only", unescape(row))
        self.assertIn("is-changed", row.partition('data-panel-part="tls"')[2].partition(">")[0])
        self.assertIn("differs", words(self.rows(self.page())["shop"]))
        del self.alpha.tls[6]
        self.alpha.vip[6] = "192.0.2.21"
        self.assertEqual(self.found("?with=waiting"), ["docs", "old", "shop"])
        self.assertIn("192.0.2.20 → 192.0.2.21", unescape(self.page("?time=next")))
        opened = self.open().get("/panel/alpha/shop").text
        self.assertIn("node-b differs: ", words(opened))

    def test_a_tls_choice_of_the_proxy_s_own_is_not_the_vip_s(self) -> None:
        own = document("own").replace(
            "certificate: wildcard\n", "certificate: wildcard\n  tls_policy: modern\n"
        )
        self.alpha.versions = {5: {"own": own}, 6: {"own": own}}
        self.alpha.nodes = {"node-a": (5, True), "node-b": (5, False)}
        self.alpha.tls[6] = "tls12only"
        self.assertEqual(self.found("?with=waiting&time=next"), [])

    def test_a_long_cluster_is_paged_and_each_page_has_an_address(self) -> None:
        many = {f"app-{n:03d}": document(f"app-{n:03d}") for n in range(230)}
        self.alpha.versions[6] = many
        first = self.page("?with=open")
        self.assertEqual(len(self.rows(first)), 100)
        self.assertIn("1–100 of 230", words(first))
        link = re.search(r'href="(/panel\?[^"]+)">Next page', first)
        self.assertIsNotNone(link)
        second = self.page(unescape(link.group(1) if link else "").removeprefix("/panel"))
        self.assertEqual(next(iter(self.rows(second))), "app-100")
        self.assertIn('value="open" checked', second)
        self.assertEqual(len(self.rows(self.page("?page-alpha=99"))), 30)


class WhoMayDoWhat(PanelTestCase):
    def test_a_reader_reads_the_same_and_is_led_to_no_form(self) -> None:
        self.alpha.nodes = {"node-a": (5, True), "node-b": (5, False)}
        admin, reader = self.page("?time=next"), self.page("?time=next", role="reader")
        self.assertIn("/proxies/alpha/shop/edit?open=waf", admin)
        self.assertIn("/proxies/alpha/new", admin)
        self.assertNotIn("/edit", reader)
        self.assertNotIn("/new", reader)
        self.assertEqual(list(self.rows(reader)), list(self.rows(admin)))
        self.assertIn('href="/panel/alpha/shop?time=next"', reader)
        self.assertNotIn("/edit", self.page("?time=next", writes=False))
        #
        # From *Now* as from *Next*, to a reader neither.
        #
        now = self.page()
        self.assertIn("/proxies/alpha/shop/edit?open=waf&back=%2Fpanel%3Fat", unescape(now))
        self.assertIn("/proxies/alpha/new", now)
        for html in (self.page(role="reader"), self.page(writes=False)):
            self.assertNotIn("/edit", html)
            self.assertNotIn("/new", html)

    def test_what_is_removed_in_next_has_no_form_in_now(self) -> None:
        self.alpha.save("shop", None)
        for query in ("", "?time=next"):
            html = self.page(query)
            self.assertNotIn("/proxies/alpha/shop/edit", html)
            self.assertIn("/proxies/alpha/docs/edit", html)

    def test_nobody_reads_it_without_signing_in(self) -> None:
        answer = self.client().get("/panel", follow_redirects=False)
        self.assertEqual((answer.status_code, answer.headers["location"]), (303, "/login"))


DOCUMENTS = {
    "database": (
        "schema: 1\nname: database\nlisten: {protocol: tcp, port: 5432}\nallow_from: [office]\n"
        "backend: database\nbackends:\n  database: {balance: leastconn, health: {type: tcp}, "
        "servers: [{host: 192.0.2.60, port: 5432}]}\n"
    ),
    "away": (
        "schema: 1\nname: away\nhostnames: [away.example.com]\n"
        "listen: {protocol: https, certificate: wildcard}\n"
        "routes:\n- {path: /, redirect: {location: 'https://new.example.com/', status: 301}}\n"
    ),
}


class OneProxyOpen(PanelTestCase):
    """The same proxy as on the rack, seen close up (pass 53, part 5)."""

    def proxy(self, name: str = "shop", query: str = "", **how: Any) -> str:
        answer = self.open(**how).get(f"/panel/alpha/{name}{query}")
        self.assertEqual(answer.status_code, 200)
        return str(answer.text)

    def boxes(self, html: str) -> dict[str, str]:
        """What each box says, by its title."""

        found = {}
        for part in html.partition('class="panel-fan"')[0].split("<b>")[1:]:
            title, _, said = part.replace("<wbr>", "").partition("</b>")
            said = said.partition('class="panel-box')[0].rpartition("</")[0]
            found[words(title)] = words(said)
        return found

    def branches(self, html: str) -> list[str]:
        parts = re.split(
            r'<div class="panel-branch(?: is-dim)?"', html.partition('class="panel-legend"')[0]
        )[1:]
        return [words(part.partition("</div>")[0].partition(">")[2]) for part in parts]

    def said(self, html: str) -> str:
        parts = re.findall(r'data-panel-live="(?:said|notes)"[^>]*>(.*?)</div>', html, re.S)
        return words(" ".join(parts))

    def test_every_module_says_what_it_does(self) -> None:
        boxes = self.boxes(self.proxy("docs"))
        self.assertEqual(
            list(boxes),
            [
                "Frontend",
                "Access",
                "WAF",
                "Maintenance page",
                "Dynamic blocking",
                "Limits",
                "Headers",
            ],
        )
        self.assertIn("docs.example.com TLS 1.2+ VIP main", boxes["Frontend"])
        self.assertIn("office", boxes["Access"])
        self.assertIn("blocks", boxes["WAF"])
        self.assertEqual(boxes["Limits"], "No limits")

    def test_what_is_open_and_what_is_on_the_rack_are_the_same(self) -> None:
        """One proxy cannot be marked as waiting on one page and not on the other."""

        self.alpha.nodes = {"node-a": (5, True), "node-b": (5, False)}
        self.alpha.save(
            "shop", document("shop", servers=2, extra=LIMITED + BLOCKING), stage="draft"
        )
        for query in ("", "?time=next"):
            rack, page = self.rows(self.page(query))["shop"], self.proxy(query=query)
            with self.subTest(query):
                for title in ("Access", "WAF", "Limits"):
                    looks = [
                        re.findall(
                            rf'class="panel-{part} (is-[^"]*)"[^>]*title="({title}: [^"]*)', html
                        )
                        for part, html in (("module", rack), ("box", page))
                    ]
                    self.assertEqual(looks[0], looks[1])
                    self.assertEqual(len(looks[0]), 1)
                here = page.partition('class="panel-legend"')[0]
                self.assertEqual(self.lamps(rack.partition("panel-legend")[0]), self.lamps(here))

    def test_a_tls_version_is_said_of_a_saved_change_and_a_draft_too(self) -> None:
        self.alpha.save("shop", document("shop", extra=BLOCKING))
        self.alpha.save("docs", document("docs"), stage=db.DRAFT)
        for name in ("shop", "docs"):
            self.assertIn("TLS 1.2+", self.boxes(self.proxy(name, "?time=next"))["Frontend"], name)

    def test_what_a_protocol_does_not_have_is_left_out(self) -> None:
        self.alpha.versions[6]["database"] = DOCUMENTS["database"]
        html = self.proxy("database")
        self.assertEqual(
            list(self.boxes(html)), ["Frontend", "Access", "Dynamic blocking", "Limits"]
        )
        self.assertIn("port 5432 TCP VIP main", self.boxes(html)["Frontend"])
        self.assertEqual(self.branches(html), ["everything database"])
        self.assertIn("data-panel-try hidden>", html)

    def test_a_proxy_that_only_sends_on_has_no_servers(self) -> None:
        self.alpha.versions[6]["away"] = DOCUMENTS["away"]
        html = self.proxy("away")
        self.assertEqual(self.branches(html), ["/ → new.example.com/"])
        self.assertEqual(self.lamps(html.partition('class="panel-legend"')[0]), [])

    def test_each_route_and_each_backend_is_marked_for_its_own_change(self) -> None:
        self.alpha.nodes = {"node-a": (5, True), "node-b": (5, False)}
        text = document("shop", servers=2, extra=LIMITED).replace(
            "routes:\n", "routes:\n- {path: /new, backend: shop}\n"
        )
        self.alpha.save("shop", text, stage=db.DRAFT)
        html = self.proxy(query="?time=next")
        looks = re.findall(r'data-panel-part="((?:route|to)-\d)" class="panel-tape([^"]*)"', html)
        self.assertEqual(
            looks,
            [
                ("route-0", " is-draft"),
                ("to-0", " is-changed"),
                ("route-1", ""),
                ("to-1", " is-changed"),
            ],
        )
        said = self.said(html)
        self.assertIn("Not running yet:", said)
        self.assertIn("Draft, does not go out until it is saved:", said)
        self.assertIn("/new", said)
        self.assertNotIn("is-changed", self.proxy().partition('class="panel-legend"')[0])

    def test_what_it_is_for_and_where_it_asks_its_servers_from(self) -> None:
        """Of the version that is drawn, as the classic page has it."""

        described = document("shop").replace(
            "name: shop\n", "name: shop\ndescription: Ask the web team\n"
        )
        self.alpha.save("shop", described)
        now, coming = self.said(self.proxy()), self.said(self.proxy(query="?time=next"))
        for said in (now, coming):
            self.assertIn("Source of VIP main: 192.0.2.25", said)
        self.assertNotIn("Ask the web team", now)
        self.assertTrue(coming.startswith("Description: Ask the web team Source of VIP main"))

    def test_removed_and_not_there_yet_and_not_there_at_all(self) -> None:
        self.alpha.save("old", None)
        self.alpha.save("fresh", document("fresh"))
        self.assertIn("Removed in Next", self.said(self.proxy("old", "?time=next")))
        self.assertEqual(self.said(self.proxy("old")), "Source of VIP main: 192.0.2.25")
        self.assertIn("a new proxy", self.said(self.proxy("fresh", "?time=next")))
        self.assertIn("not", words(self.proxy("fresh")).partition("fresh")[2])
        self.assertNotIn("panel-box", self.proxy("fresh"))
        self.assertIn("There is no proxy of this name.", words(self.proxy("nothing")))
        client = self.open()
        for path in ("/panel/beta/shop", "/panel/alpha/Not%20A%20Name", "/panel/alpha"):
            self.assertEqual(client.get(path).status_code, 404, path)

    def test_a_version_that_was_not_read_is_not_replaced_by_another(self) -> None:
        self.alpha.nodes = {"node-a": (5, True), "node-b": (6, False)}
        self.alpha.unread[5] = "exit 3"
        html = self.proxy()
        self.assertNotIn("panel-box", html)
        self.assertIn("v5 could not be read: exit 3", words(html))

    def test_a_node_that_runs_another_version_is_told_apart(self) -> None:
        self.alpha.nodes = {"node-a": (6, True), "node-b": (5, False)}
        self.assertIn("node-b differs: ", self.said(self.proxy()))
        self.assertNotIn("differs", self.said(self.proxy("docs")))
        self.alpha.versions[5].pop("shop")
        self.assertIn("node-b differs: it does not have this proxy", self.said(self.proxy()))

    def test_a_publish_under_a_draft_is_said_in_the_editor_s_words(self) -> None:
        self.alpha.save("shop", document("shop", extra=BLOCKING), stage=db.DRAFT)
        self.alpha.publish("anna", shop=document("shop", extra=RESTRICTED))
        said = self.said(self.proxy(query="?time=next"))
        sentence = "shop was changed by a publish after this draft was saved (v6 → v7)"
        self.assertIn(sentence, said)
        self.assertIn(sentence, words(self.open().get("/proxies/alpha/shop/edit").text))

    def test_the_path_is_the_engine_s_answer_on_what_is_drawn(self) -> None:
        self.alpha.save(
            "shop",
            document("shop").replace(
                "routes:\n",
                "routes:\n- {path: /api, redirect: {location: 'https://api.example.com/', status: 302}}\n",
            ),
        )
        now, coming = self.proxy(query="?path=/api/a"), self.proxy(query="?time=next&path=/api/a")
        self.assertNotIn("api.example.com", now)
        self.assertEqual(coming.count("data-hit"), 1)
        self.assertIn("data-hit", coming.partition("api.example.com")[0].rpartition("<div")[2])
        for html, text in (
            (now, self.alpha.versions[6]["shop"]),
            (coming, self.alpha.layers[0].yaml),
        ):
            answer = path_question("shop", text, "/api/a")
            self.assertIn(answer.answer if answer else "?", words(html))
        self.assertEqual(now.count("is-dim"), 0)

    def test_what_each_role_is_led_to(self) -> None:
        def tools(html: str) -> list[str]:
            row = html.partition('class="panel-filter"')[2].partition("</div>")[0]
            return re.findall(r'class="secondary-button" href="[^"]*"[^>]*>([^<]+)', row)

        for query in ("", "?time=next"):
            html = self.proxy(query=query)
            self.assertEqual(tools(html)[-2:], ["Duplicate", "Remove"])
            for part in ("frontend", "access", "waf", "maintenance", "headers", "route-0", "to-0"):
                self.assertRegex(html, f'<a data-panel-part="{part}"[^>]*/proxies/alpha/shop/edit')
        for html in (
            self.proxy(role="reader"),
            self.proxy(writes=False),
            self.proxy(query="?time=next", role="reader"),
            self.proxy(query="?time=next", writes=False),
        ):
            self.assertNotIn("Remove", tools(html))
            self.assertNotIn("/edit", html)
            self.assertNotIn("/remove", html)

    def test_now_leads_only_to_what_the_form_has(self) -> None:
        """The form holds the newest settings: a route or a pool that only runs is not in it."""

        def pools(*names: str) -> str:
            routes = "".join(f"- {{path: /{name}, backend: {name}}}\n" for name in names)
            backends = "".join(
                f"  {name}: {{balance: roundrobin, health: {{type: tcp}}, "
                f"servers: [{{host: 192.0.2.{40 + ord(name[0])}, port: 80}}]}}\n"
                for name in ("shop", *names)
            )
            return (
                "schema: 1\nname: shop\nhostnames: [shop.example.com]\n"
                "listen: {protocol: https, certificate: wildcard}\n"
                f"routes:\n{routes}- {{path: /, backend: shop}}\nbackends:\n{backends}"
            )

        self.alpha.versions[6]["shop"] = pools("a", "b")
        self.alpha.save("shop", pools("b"))
        found = dict(
            re.findall(r'data-panel-part="((?:route|to)-\d)"[^>]* href="([^"]+)"', self.proxy())
        )
        asked = {
            part: {
                key: value
                for key, value in parse_qsl(urlsplit(unescape(href)).query)
                if key != "back"
            }
            for part, href in found.items()
        }
        self.assertEqual(
            asked,
            {
                "route-0": {},
                "to-0": {},
                "route-1": {"open": "route:prefix:/b"},
                "to-1": {"focus": "pool-1-servers"},
                "route-2": {"open": "route:/"},
                "to-2": {"focus": "servers"},
            },
        )

    def test_a_backend_in_a_row_leads_to_its_servers(self) -> None:
        """By the rule of the cable, and to the proxy where nothing can be changed."""

        def leads(html: str) -> tuple[str, dict[str, str]]:
            row = html.partition('data-panel-row="shop"')[2]
            found = re.search(r'data-panel-part="backend"[^>]* href="([^"]+)"', row)
            address = urlsplit(unescape(found.group(1) if found else ""))
            asked = dict(parse_qsl(address.query))
            return address.path, {
                key: asked[key] for key in ("focus", "open", "part") if key in asked
            }

        def rack(**how: Any) -> tuple[str, dict[str, str]]:
            return leads(str(self.open(**how).get("/panel").text))

        def pool(name: str, last: int) -> str:
            return (
                f"  {name}: {{balance: roundrobin, health: {{type: tcp}}, "
                f"servers: [{{host: 192.0.2.{last}, port: 80}}]}}\n"
            )

        editor = "/proxies/alpha/shop/edit"
        whole = (
            "schema: 1\nname: shop\nhostnames: [shop.example.com]\n"
            "listen: {protocol: https, certificate: wildcard}\nroutes:\n"
        )
        several = f"backends:\n{pool('b', 41)}{pool('shop', 40)}"
        away = "- {path: /, redirect: {location: 'https://new.example.com/', status: 301}}\n"
        self.assertEqual(rack(), (editor, {"focus": "servers"}))
        for how in ({"role": "reader"}, {"writes": False}):
            self.assertEqual(rack(**how), ("/panel/alpha/shop/settings", {"part": "backend:shop"}))
        for document_, asked in (
            (
                f"{whole}- {{path: /b, backend: b}}\n- {{path: /, backend: shop}}\n{several}",
                "focus",
            ),
            (f"{whole}{away}", "open"),
        ):
            with self.subTest(asked=asked):
                self.alpha.versions[6]["shop"] = document_
                where = {"focus": "servers"} if asked == "focus" else {"open": "route:/"}
                self.assertEqual(rack(), (editor, where))
        # Its servers are fields only while the newest settings do not have it written by hand.
        by_hand = (
            f"{whole}- {{path: /, backend: shop}}\nbackends:\n  shop: {{servers: []}}\n"
            "advanced: |\n  server s1 192.0.2.40:80 check\n"
        )
        for running, newest, leads_to in (
            (
                document("shop"),
                by_hand,
                ("/panel/alpha/shop/settings", {"part": "backend:shop"}),
            ),
            (by_hand, document("shop"), (editor, {"focus": "servers"})),
        ):
            self.alpha.versions[6]["shop"] = running
            self.alpha.save("shop", newest)
            self.assertEqual(rack(), leads_to)
        # What runs has a backend that the newest settings have not.
        self.alpha.versions[6]["shop"] = (
            f"{whole}- {{path: /, backend: b}}\nbackends:\n{pool('b', 41)}"
        )
        self.alpha.save("shop", document("shop"))
        self.assertEqual(rack(), (editor, {}))

    def test_the_way_back_has_the_rack_s_filter_and_place(self) -> None:
        html = self.proxy(query="?time=next&q=sho&with=open&page-alpha=2")
        link = re.search(r'class="back-button[^"]*" href="([^"]+)"', html)
        self.assertEqual(
            unescape(link.group(1)) if link else "",
            "/panel?time=next&q=sho&with=open&page-alpha=2&at=alpha%2Fshop",
        )

    def test_a_way_back_leads_nowhere_but_to_the_panel(self) -> None:
        for address in (
            "",
            "https://example.net/panel",
            "//example.net/panel",
            "/panelled",
            "/panel/",
            "/panel/alpha",
            "/panel/alpha/shop/more",
            "/panel/../proxies",
            "/panel/alpha/..",
            "/panel/alpha/a b",
            "/proxies",
            "javascript:alert(1)",
            "http://[",
            "/panel?q=" + "a" * 20_000,
        ):
            self.assertIsNone(panel.back_to(address), address)
        found = panel.back_to("/panel/alpha/shop?time=next&q=a%26b&with=nonsense&other=1")
        self.assertEqual(found and found.address, "/panel/alpha/shop?time=next&q=a%26b")
        client = self.open()
        page = client.get("/proxies/alpha/shop/edit", params={"back": "https://example.net/panel"})
        self.assertNotIn("example.net/panel", page.text)

    def test_the_editor_s_refusals_lead_back_to_it_and_on_to_the_panel(self) -> None:
        """A save that lost to somebody else's comes back with the way to the panel still in it."""

        client = self.open()
        address = "/proxies/alpha/shop/edit?back=%2Fpanel%2Falpha%2Fshop%3Ftime%3Dnext"
        with mock.patch(
            "haprion_ui.pages.proxies.editor_submit", side_effect=db.DraftConflict("x")
        ):
            answer = client.post(
                address,
                data={"action": "save"},
                headers={"accept": "text/html", "referer": f"https://manager.example.com{address}"},
            )
        self.assertEqual(answer.status_code, 409)
        self.assertIn(f'href="{address}"', unescape(answer.text))
