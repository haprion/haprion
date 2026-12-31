"""The panel says what the classic pages say, and never less than what is known (B641)."""

from __future__ import annotations

import re
import unittest
from dataclasses import replace
from datetime import UTC, datetime
from html import unescape
from typing import Any
from unittest import mock

from haprion import cluster_status, deploy_plan
from haprion.deploy_plan import Action, VipState

from haprion_ui import attention, db, panel, panel_rows, setting_changes
from haprion_ui.cluster_state import VIP_WORDS
from haprion_ui.db import BackendRate
from haprion_ui.form_groups import BLOCKS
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
        return words(found.partition("</header>" if name == "head" else "</div>")[0])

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
        self.assertIn("node-b differs", words(shop))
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

    def test_a_server_only_the_next_version_has_is_not_up(self) -> None:
        self.alpha.nodes = {"node-a": (5, True), "node-b": (5, False)}
        self.assertEqual(self.lamps(self.rows(self.page())["shop"]), ["up"])
        following = self.rows(self.page("?time=next"))["shop"]
        self.assertEqual(self.lamps(following), ["up", "new"])
        self.assertIn("Not running yet", following)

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
        self.assertIn('href="/proxies/alpha/shop"', reader)
        self.assertNotIn("/edit", self.page("?time=next", writes=False))
        #
        # *Now* leads to what runs, not to a form.
        #
        self.assertNotIn("/edit", self.page())

    def test_nobody_reads_it_without_signing_in(self) -> None:
        answer = self.client().get("/panel", follow_redirects=False)
        self.assertEqual((answer.status_code, answer.headers["location"]), (303, "/login"))
