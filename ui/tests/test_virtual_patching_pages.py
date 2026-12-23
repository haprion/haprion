"""*Settings → Virtual patching* (B628): the switch, the card, the rules, *Accept* and *Add to proxies*."""

from __future__ import annotations

import re
import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest import mock
from uuid import uuid4

from haprion import vpatch_store

from haprion_ui import attention, auth, db, features, vpatch_form
from haprion_ui.db import FeatureSwitch, VpatchRule, VpatchSource, VpatchState
from tests.test_editor_page import OBJECTS, SHOP
from tests.test_login import LoginTestCase, configuration

NOW = datetime(2026, 12, 22, 8, 0, 12, tzinfo=UTC)
LATER = NOW + timedelta(minutes=1)


URL = vpatch_store.CROWDSEC
MIRROR = "https://hub.example.com/files/"


def patch_source(source: str = "cves", **fields: Any) -> VpatchSource:
    return replace(
        VpatchSource(
            source=source,
            url=URL,
            every_hours=4,
            attempted_at=NOW,
            fetched_at=NOW,
            failed_at=None,
            failure="",
            error="",
            version="17.8",
            taken_at=NOW,
            patches=224,
            alone=224,
            held_at=None,
            held_version="",
            held_patches=0,
        ),
        **fields,
    )


def patching_state(*sources: VpatchSource, **fields: Any) -> VpatchState:
    """The manager's own; one source as it was fetched unless others are given."""

    return replace(
        VpatchState(
            enabled=True,
            failed_at=None,
            error="",
            version="17.8",
            taken_at=NOW,
            patches=224,
            rules=228,
            seen_at=NOW,
            sources=sources or (patch_source(),),
        ),
        **fields,
    )


def both(**wordpress: Any) -> tuple[VpatchSource, VpatchSource]:
    return (
        patch_source(alone=221),
        patch_source("wordpress", **{"version": "1.1", "patches": 16, "alone": 13, **wordpress}),
    )


class NeedsAttention(unittest.TestCase):
    """The source and the refresh, judged as a blocklist's are (B619, B628)."""

    def items(self, now: datetime, **fields: Any) -> list[attention.Item]:
        state = patching_state(patch_source(**fields), seen_at=now)
        return attention.from_virtual_patching(state, now=now)

    def test_a_failing_source_is_said_when_the_patches_are_two_intervals_old_and_a_day(
        self,
    ) -> None:
        for every, quiet in ((1, 24), (4, 24), (24, 48)):
            for hours, said in ((1, 0), (quiet, 0), (quiet + 1, 1)):
                with self.subTest(every=every, hours=hours):
                    now = NOW + timedelta(hours=hours)
                    found = self.items(
                        now,
                        every_hours=every,
                        attempted_at=now,
                        failed_at=now,
                        failure="source",
                        error="the source answered 503.",
                    )
                    self.assertEqual(len(found), said)
        (item,) = found
        self.assertEqual(
            (item.kind, item.severity, item.subject, item.link),
            ("virtual_patching", "warning", "CrowdSec CVEs", "/settings#virtual-patching"),
        )
        self.assertIn("could not be updated: the source answered 503; those fetched ", item.message)

    def test_patches_never_fetched_are_said_at_the_first_failure(self) -> None:
        (item,) = self.items(
            NOW, fetched_at=None, attempted_at=NOW, failed_at=NOW, error="no answer"
        )
        self.assertEqual(item.message, "the patches have never been fetched: no answer")

    def test_a_held_version_is_said_at_once(self) -> None:
        """B632: until somebody accepts it, no new patch is taken."""

        (item,) = self.items(NOW, held_at=NOW, held_version="18.0", held_patches=90)
        self.assertEqual(
            item.message,
            "a new version is held until somebody accepts it: 90 patches, against 224 in force",
        )
        self.assertEqual((item.link, item.variant), ("/settings#virtual-patching", "held 18.0"))

    def test_a_refresh_that_stands_still_is_said_after_its_interval_and_an_hour(self) -> None:
        self.assertEqual(self.items(NOW + timedelta(hours=5)), [])
        (item,) = self.items(NOW + timedelta(hours=5, minutes=1))
        self.assertIn("its refresh timer may have stopped", item.message)

    def test_each_source_is_said_by_its_own_name(self) -> None:
        state = patching_state(*both(held_at=NOW, held_version="2.0", held_patches=3))
        (item,) = attention.from_virtual_patching(state, now=NOW)
        self.assertEqual(item.subject, "CrowdSec WordPress CVEs")
        self.assertIn("3 patches, against 16 in force", item.message)

    def test_sources_that_cannot_be_put_together_are_said_at_once(self) -> None:
        state = patching_state(*both(), failed_at=LATER, error="duplicated rule id 7.")
        (item,) = attention.from_virtual_patching(state, now=LATER)
        self.assertEqual((item.subject, item.since), ("Virtual patching", LATER))
        self.assertIn("could not be put together: duplicated rule id 7; those of ", item.message)

    def test_nothing_is_said_while_it_is_off_or_the_reading_is_old(self) -> None:
        late = NOW + timedelta(days=3)
        off = patching_state(enabled=False, seen_at=late)
        self.assertEqual(attention.from_virtual_patching(off, now=late), [])
        self.assertEqual(attention.from_virtual_patching(patching_state(), now=late), [])
        self.assertEqual(attention.from_virtual_patching(None, now=late), [])

    def test_a_node_without_the_current_patches_is_named(self) -> None:
        file = {"id": "rules", "fingerprint_sha256": "a" * 64}
        listed = {**file, "written_at": (NOW - timedelta(hours=2)).isoformat()}

        def found(carried: Any) -> list[attention.Item]:
            node = {"name": "node-a", "status_ok": True, "status": {"vpatch_rules": carried}}
            return attention.from_sent_files(
                [
                    SimpleNamespace(
                        cluster="alpha", observed_at=NOW, result={"vpatch_rules": [listed]}
                    )
                ],
                [SimpleNamespace(cluster="alpha", observed_at=NOW, result={"nodes": [node]})],
            )

        (item,) = found([{**file, "fingerprint_sha256": "b" * 64}])
        self.assertEqual((item.kind, item.subject), ("virtual_patching", "node-a"))
        self.assertIn("node-a does not have the current virtual patches; ", item.message)
        self.assertEqual(found([file]), [])
        self.assertEqual(found(None), [], "a node package that reports none is the deploy's to say")


def job(payload: dict[str, Any], state: str = "done", finished: datetime | None = NOW) -> db.Job:
    return db.Job(
        id=7,
        request_id=uuid4(),
        operation="vpatch_apply",
        cluster=None,
        payload=payload,
        state=state,
        created_at=NOW,
        started_at=NOW,
        finished_at=finished,
        exit_code=None,
        outcome=None,
        result=None,
        stderr_excerpt=None,
        idempotency_key=None,
        attempts=1,
    )


def switch(enabled: bool = True, hours: int = 4, **sources: Any) -> FeatureSwitch:
    """The switch's row as 1.4.1 wrote it, or with `sources` by their names."""

    remembered: dict[str, Any] = {"every_hours": hours}
    if sources:
        remembered["sources"] = [
            {"source": name, "url": URL, "every_hours": hours, **given}
            for name, given in sources.items()
        ]
    return FeatureSwitch(features.VIRTUAL_PATCHING, enabled, remembered, NOW, None)


def settings(enabled: bool = True, hours: int = 4, **sources: Any) -> dict[str, Any]:
    """The payload that applies such a row."""

    row = switch(enabled, hours, **(sources or {"cves": {}}))
    return {"enabled": enabled, **row.remembered}


def card(**given: Any) -> Any:
    asked: dict[str, Any] = {"state": patching_state(), "applied": [], "used": {}}
    asked.update(given)
    return vpatch_form.card(
        asked.get("switch", switch()),
        asked["state"],
        asked["applied"],
        asked["used"],
        writes=asked.get("writes", True),
    )


def only(**given: Any) -> Any:
    """The card's one row."""

    (row,) = card(**given).rows
    return row


class TheCardsRows(unittest.TestCase):
    def test_in_step_it_says_how_many_and_when(self) -> None:
        shown = card(used={"alpha": ("shop", "web"), "beta": ("wiki",)})
        self.assertEqual(
            (shown.rules, shown.used_by, shown.problem), ("224 rules", "3 proxies", "")
        )
        self.assertTrue(shown.can_add)

        (row,) = shown.rows
        self.assertEqual((row.name, row.host), ("CrowdSec CVEs", "cdn-hub.crowdsec.net"))
        self.assertEqual((row.every, row.rules), ("4 h", "224"))
        self.assertEqual((row.status, row.button, row.fetched_tone), ("", "", ""))

    def test_two_sources_are_two_rows_and_a_rule_in_both_counts_once(self) -> None:
        shown = card(
            switch=switch(cves={}, wordpress={"url": MIRROR}),
            state=patching_state(*both(url=MIRROR), patches=237),
        )
        self.assertEqual((shown.rules, shown.can_add), ("237 rules", False))
        self.assertEqual(
            [(row.name, row.host, row.rules, row.status) for row in shown.rows],
            [
                ("CrowdSec CVEs", "cdn-hub.crowdsec.net", "224", ""),
                ("CrowdSec WordPress CVEs", "hub.example.com", "16", ""),
            ],
        )

    def test_rules_that_could_not_be_put_together_are_said_beside_the_count(self) -> None:
        shown = card(state=patching_state(failed_at=NOW, error="duplicated rule id 7"))
        self.assertIn("duplicated rule id 7", shown.problem)

    def test_off_and_agreed_there_is_no_card(self) -> None:
        self.assertIsNone(card(switch=switch(False), state=patching_state(enabled=False)))
        moved = patching_state(*both(), enabled=False)
        self.assertIsNone(card(switch=switch(False), state=moved), "nothing is fetched")

    def test_a_manager_that_says_otherwise_is_not_applied(self) -> None:
        for given in (
            {"switch": switch(hours=8)},
            {"switch": switch(False)},
            {"switch": switch(cves={"url": MIRROR})},
            {"state": patching_state(enabled=False)},
        ):
            with self.subTest(given=given):
                row = only(**given)
                self.assertEqual((row.status, row.button), ("Not applied", "apply_again"))

    def test_only_the_source_that_differs_says_so(self) -> None:
        rows = card(switch=switch(cves={}, wordpress={})).rows
        self.assertEqual([row.status for row in rows], ["", "Not applied"])

        rows = card(state=patching_state(*both())).rows
        self.assertEqual([row.status for row in rows], ["", "Only on the manager"])
        self.assertEqual((rows[1].href, rows[1].button), ("", "apply_again"))

    def test_an_apply_under_way_is_on_the_source_it_changes(self) -> None:
        wanted = switch(cves={}, wordpress={})
        running = [job(settings(cves={}, wordpress={}), state="running", finished=None)]
        rows = card(switch=wanted, applied=running).rows
        self.assertEqual([row.status for row in rows], ["", "Applying"])
        self.assertTrue(rows[1].job_href)

        rows = card(switch=wanted, applied=running, state=None).rows
        self.assertEqual([row.status for row in rows], ["Applying", "Applying"])

    def test_an_apply_the_poller_has_not_read_past_is_taken_at_its_word(self) -> None:
        applied = [job(settings(hours=8), finished=LATER)]
        self.assertEqual(only(switch=switch(hours=8), applied=applied).status, "")

        # Read after it, and still another interval: the file was changed by something else.
        row = only(switch=switch(hours=8), applied=applied, state=patching_state(seen_at=LATER))
        self.assertEqual(row.status, "Not applied")

        # An accept after it changes nothing of that.
        applied.insert(0, job({"accept": NOW.isoformat(), "source": "cves"}, finished=LATER))
        self.assertEqual(only(switch=switch(hours=8), applied=applied).status, "")

    def test_a_failed_apply_offers_it_again(self) -> None:
        row = only(applied=[job(settings(), state="failed")])
        self.assertEqual((row.status, row.button), ("Apply failed", "apply_again"))

    def test_a_held_version_is_accepted_by_its_time_until_it_has_been(self) -> None:
        held = patching_state(patch_source(held_at=NOW, held_version="17.9", held_patches=38))
        row = only(state=held)
        self.assertEqual(
            (row.status, row.button, row.held_at),
            ("New rules held · 38", "accept", NOW.isoformat()),
        )

        asked = {"accept": NOW.isoformat(), "source": "cves"}
        accepted = [job(asked, finished=LATER)]
        row = only(state=held, applied=accepted)
        self.assertEqual((row.status, row.button, row.held_at), ("Accepted", "", ""))

        # Read again after that and still held: it can be asked for again.
        row = only(state=replace(held, seen_at=LATER), applied=accepted)
        self.assertEqual(row.button, "accept")

        row = only(state=held, applied=[job(asked, state="failed")])
        self.assertEqual((row.status, row.button), ("Accept failed", "accept"))

    def test_an_accept_is_its_own_source_s(self) -> None:
        held: dict[str, Any] = {"held_at": NOW, "held_version": "9", "held_patches": 3}
        state = patching_state(patch_source(**held), patch_source("wordpress", patches=16, **held))
        accepted = [job({"accept": NOW.isoformat(), "source": "wordpress"}, finished=LATER)]
        rows = card(switch=switch(cves={}, wordpress={}), state=state, applied=accepted).rows
        self.assertEqual([row.status for row in rows], ["New rules held · 3", "Accepted"])

    def test_a_source_that_does_not_answer_says_since_when(self) -> None:
        failed = patch_source(
            attempted_at=LATER, failed_at=LATER, failure="source", error="timed out"
        )
        row = only(state=patching_state(failed))
        self.assertTrue(row.fetched.endswith(" · not reached since"))
        self.assertEqual(row.fetched_tone, "warning")
        self.assertIn("timed out", row.fetched_title)

        row = only(state=patching_state(replace(failed, failure="rules")))
        self.assertTrue(row.fetched.endswith(" · new rules not taken"))

        never = patching_state(replace(failed, fetched_at=None, taken_at=None), taken_at=None)
        row = only(state=never)
        self.assertEqual((row.fetched, row.rules), ("Failed · never fetched", ""))
        self.assertEqual(card(state=never).rules, "Not fetched yet")

    def test_a_reader_gets_no_button(self) -> None:
        shown = card(switch=switch(hours=8), writes=False)
        self.assertEqual((shown.rows[0].button, shown.rows[0].href), ("", ""))
        self.assertFalse(shown.can_add)


class TheSourcesKept(unittest.TestCase):
    """The switch's row, which 1.4.1 writes too."""

    def kept(self, **remembered: Any) -> list[tuple[str, int]]:
        row = FeatureSwitch(features.VIRTUAL_PATCHING, True, remembered, NOW, None)
        return [(source.source, source.every_hours) for source in vpatch_form.sources(row)]

    def test_a_row_without_sources_is_the_one_there_was(self) -> None:
        self.assertEqual(self.kept(every_hours=8), [("cves", 8)])
        self.assertEqual(self.kept(), [("cves", 4)])
        self.assertEqual([s.source for s in vpatch_form.sources(None)], ["cves"])

    def test_an_interval_1_4_1_saved_is_the_first_source_s(self) -> None:
        listed = switch(cves={}, wordpress={"every_hours": 12}).remembered["sources"]
        self.assertEqual(
            self.kept(every_hours=24, sources=listed), [("cves", 24), ("wordpress", 12)]
        )

    def test_a_later_release_s_source_is_passed_over(self) -> None:
        listed = switch(cves={}, joomla={}).remembered["sources"]
        self.assertEqual(self.kept(sources=listed), [("cves", 4)])
        self.assertEqual(self.kept(sources=listed[1:]), [("cves", 4)])


class WhatRemovingDoes(unittest.TestCase):
    def test_only_the_rules_no_other_source_has_are_counted(self) -> None:
        used = {"alpha": ("a", "b", "c")}
        for alone, proxies, said in (
            (13, used, "Its 13 rules that no other source has stop protecting 3 proxies."),
            (1, used, "Its 1 rule that no other source has stops protecting 3 proxies."),
            (13, {}, "Its 13 rules that no other source has go with it."),
            (0, used, "Every rule in force stays."),
        ):
            with self.subTest(said=said):
                state = patching_state(*both(alone=alone))
                self.assertEqual(vpatch_form.removal("wordpress", state, proxies), said)
        state = patching_state(*both(taken_at=None, patches=0, alone=0))
        self.assertEqual(vpatch_form.removal("wordpress", state, used), "It has no rules in force.")


class TheRules(unittest.TestCase):
    RULES = (
        VpatchRule("vpatch-env-access", "Environment File - Access to .env files", "d", []),
        VpatchRule("vpatch-CVE-2024-4577", "PHP CGI - Command injection", "d", ["CVE-2024-4577"]),
        VpatchRule(
            "vpatch-CVE-2026-26980",
            "Ghost - SQL injection in the Content API",
            "d",
            ["CVE-2026-26980"],
            NOW,
        ),
    )

    def test_the_newest_cve_is_first_and_those_without_one_last(self) -> None:
        self.assertEqual(
            [row.product for row in vpatch_form.rule_rows(self.RULES, "")],
            ["Ghost", "PHP CGI", "Environment File"],
        )

    def test_it_is_found_by_cve_and_by_product_whatever_the_case(self) -> None:
        for asked in ("cve-2026-26980", "ghost", "ghost sql"):
            with self.subTest(asked=asked):
                (row,) = vpatch_form.rule_rows(self.RULES, asked)
                self.assertEqual(row.stops, "SQL injection in the Content API")
                self.assertEqual(row.changed, "26-12-22")
        self.assertEqual(vpatch_form.rule_rows(self.RULES, "wordpress"), [])


class StartingIt(unittest.TestCase):
    def test_it_blocks_where_crs_blocks_and_looks_everywhere_else(self) -> None:
        for block, wanted in (
            ("", "log"),
            ("waf: {mode: log}\n", "log"),
            ("waf: {mode: 'off', exceptions: [{rule: 920350}]}\n", "log"),
            ("waf: {mode: block}\n", "block"),
        ):
            with self.subTest(block=block):
                changed = vpatch_form.with_patching("shop", SHOP + block)
                self.assertEqual(vpatch_form.patching("shop", changed), wanted)

    def test_a_proxy_without_crs_does_not_get_it(self) -> None:
        """The model reads a `waf` block without a mode as CRS logging."""

        from haprion.proxy_model import load_proxy

        proxy = load_proxy("shop", vpatch_form.with_patching("shop", SHOP).encode())
        self.assertEqual(getattr(proxy.waf, "mode", ""), "off")

    def test_one_that_has_it_is_left_as_it_is(self) -> None:
        for mode in ("log", "block"):
            document = SHOP + f"waf: {{mode: 'off', virtual_patching: {mode}}}\n"
            self.assertEqual(vpatch_form.with_patching("shop", document), document)


class ThePages(LoginTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.switches = {features.VIRTUAL_PATCHING: switch()}
        self.vpatch_state = patching_state()
        self.queued: list[dict[str, Any]] = []
        self.kept: list[dict[str, Any]] = []
        self.flips: list[dict[str, Any]] = []

        def queue(_c: object, **asked: Any) -> Any:
            self.queued.append(asked)
            return SimpleNamespace(
                id=len(self.queued),
                cluster=None,
                operation=asked["operation"],
                request_id=uuid4(),
            )

        def flip(_c: object, **fields: Any) -> bool:
            self.flips.append(fields)
            return True

        def keep(_c: object, **fields: Any) -> bool:
            self.kept.append(fields)
            return True

        for patch in (
            mock.patch("haprion_ui.db.queue_job", side_effect=queue),
            mock.patch("haprion_ui.db.set_feature_switch", side_effect=flip),
            mock.patch("haprion_ui.db.set_feature_remembered", side_effect=keep),
            mock.patch("haprion_ui.db.job_for_key", return_value=None),
            mock.patch("haprion_ui.db.job_state", return_value="done"),
            mock.patch("haprion_ui.pages.virtual_patching.sleep"),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def admin(self) -> Any:
        client = self.client(replace(configuration(), management_writes=True, clusters=("alpha",)))
        self.assertEqual(self.sign_in(client).status_code, 303)
        return client

    def post(self, client: Any, path: str, **fields: str) -> Any:
        token = auth.csrf_token(client.cookies[auth.SESSION_COOKIE])
        return client.post(path, data={auth.CSRF_FIELD: token, **fields}, follow_redirects=False)

    def objects(self, block: str = "") -> Any:
        result = dict(
            OBJECTS.result, objects=[dict(OBJECTS.result["objects"][0], document=SHOP + block)]
        )
        return mock.patch(
            "haprion_ui.db.cluster_objects", return_value=[replace(OBJECTS, result=result)]
        )

    def test_the_card_and_the_features_row(self) -> None:
        with self.objects("waf: {mode: 'off', virtual_patching: log}\n"):
            page = self.admin().get("/settings").text

        self.assertIn('<span class="feature-detail">224 rules</span>', page)
        self.assertIn('id="virtual-patching"', page)
        self.assertIn("<p>224 rules · used by 1 proxy</p>", page)
        self.assertNotIn("CrowdSec Hub", page)
        self.assertIn('href="/settings/virtual-patching/new">Add source</a>', page)
        self.assertIn('href="/settings/virtual-patching/add-to-proxies"', page)

    def test_on_and_off_queue_the_settings_with_the_interval_kept(self) -> None:
        self.switches = {features.VIRTUAL_PATCHING: switch(False, hours=8)}
        client = self.admin()
        answer = self.post(client, "/settings/features/virtual_patching", enabled="on")
        self.assertEqual(answer.status_code, 303)
        self.assertEqual(self.queued[0]["payload"], settings(True, 8))
        self.assertEqual(self.flips[0]["remembered"], {"every_hours": 8})

        self.switches = {features.VIRTUAL_PATCHING: switch(True, hours=8)}
        self.post(client, "/settings/features/virtual_patching", enabled="off")
        self.assertEqual(self.queued[1]["payload"], settings(False, 8))
        self.assertEqual(self.flips[1]["remembered"], {"every_hours": 8})

    def test_off_is_refused_while_a_proxy_or_a_saved_change_uses_it(self) -> None:
        client = self.admin()
        with self.objects("waf: {mode: 'off', virtual_patching: block}\n"):
            answer = self.post(client, "/settings/features/virtual_patching", enabled="off")
        self.assertEqual(answer.status_code, 409)
        self.assertIn(
            "Virtual patching is on for alpha/shop. Turn it off there first.", answer.text
        )

        self.live_drafts = [
            SimpleNamespace(
                cluster="alpha",
                object_id="shop",
                yaml=SHOP + "waf: {mode: 'off', virtual_patching: log}\n",
            )
        ]
        with self.objects():
            answer = self.post(client, "/settings/features/virtual_patching", enabled="off")
        self.assertEqual(answer.status_code, 409)
        self.assertEqual((self.flips, self.queued), ([], []))

    def test_a_busy_queue_refuses_the_flip(self) -> None:
        self.switches = {features.VIRTUAL_PATCHING: switch(False)}
        client = self.admin()
        busy = db.CertificateBusy()
        with (
            mock.patch("haprion_ui.db.queue_job", side_effect=busy),
            mock.patch("haprion_ui.refusals.conflict_sentence", return_value="A job is running."),
        ):
            answer = self.post(client, "/settings/features/virtual_patching", enabled="on")
        self.assertEqual(answer.status_code, 409)
        self.assertIn("A job is running.", answer.text)

    def drawn(self, client: Any, path: str) -> dict[str, str]:
        """What the page sends back unseen."""

        page = client.get(path).text
        found = re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)"', page)
        return {name: value for name, value in found if name != auth.CSRF_FIELD}

    def test_edit_saves_the_address_and_how_often(self) -> None:
        client = self.admin()
        path = "/settings/virtual-patching/cves/edit"
        page = client.get(path).text
        self.assertIn('<option value="4" selected>4 h</option>', page)
        self.assertIn(f'name="url" value="{URL}"', page)
        self.assertIn(f'disabled title="{vpatch_form.ONLY_ONE}"', page)

        answer = self.post(
            client, path, **self.drawn(client, path), url=MIRROR.rstrip("/"), every_hours="12"
        )
        self.assertEqual(answer.status_code, 303)
        wanted = settings(hours=12, cves={"url": MIRROR})
        self.assertEqual(self.queued[0]["payload"], wanted)
        self.assertEqual({"enabled": True, **self.kept[0]["remembered"]}, wanted)

        self.post(client, path, **self.drawn(client, path), url="", every_hours="4")
        self.assertEqual(self.queued[1]["payload"], settings())

        for wrong in (
            {"url": URL, "every_hours": "5"},
            {"url": URL, "every_hours": "x"},
            {"url": "http://hub.example.com/", "every_hours": "4"},
        ):
            answer = self.post(client, path, **self.drawn(client, path), **wrong)
            self.assertEqual(answer.status_code, 400)
            self.assertIn(f'value="{wrong["url"]}"', answer.text)
        self.assertEqual(len(self.queued), 2)

    def test_a_page_somebody_else_saved_past_is_shown_again(self) -> None:
        client = self.admin()
        path = "/settings/virtual-patching/cves/edit"
        old = self.drawn(client, path)
        self.switches = {features.VIRTUAL_PATCHING: switch(cves={"url": MIRROR})}

        answer = self.post(client, path, **old, url=URL, every_hours="8")
        self.assertEqual(answer.status_code, 409)
        self.assertIn(vpatch_form.CHANGED, answer.text)
        self.assertIn(f'name="expected" value="4 {MIRROR}"', answer.text)

        self.switches = {features.VIRTUAL_PATCHING: switch(wordpress={})}
        answer = self.post(client, path, **old, url=URL, every_hours="8")
        self.assertEqual(answer.status_code, 409)
        self.assertIn(vpatch_form.GONE, answer.text)
        self.assertEqual(self.queued, [])

    def test_add_source_offers_what_is_not_added_and_keeps_the_others(self) -> None:
        client = self.admin()
        path = "/settings/virtual-patching/new"
        page = client.get(path).text
        self.assertIn('<option value="wordpress" selected>CrowdSec WordPress CVEs</option>', page)
        self.assertNotIn('<option value="cves"', page)

        drawn = self.drawn(client, path)
        answer = self.post(client, path, **drawn, source="joomla", url="", every_hours="4")
        self.assertEqual(answer.status_code, 400)
        answer = self.post(client, path, **drawn, source="wordpress", url=MIRROR, every_hours="4")
        self.assertEqual(answer.status_code, 303)
        self.assertEqual(self.queued[0]["payload"], settings(cves={}, wordpress={"url": MIRROR}))

        self.switches = {features.VIRTUAL_PATCHING: switch(cves={}, wordpress={})}
        self.assertNotIn("Add source", client.get("/settings").text)
        self.assertEqual(client.get(path).status_code, 409)
        answer = self.post(client, path, **drawn, source="wordpress", url="", every_hours="4")
        self.assertEqual(answer.status_code, 409)
        self.assertEqual(len(self.queued), 1)

    def test_a_source_is_removed_and_the_last_one_is_not(self) -> None:
        self.switches = {features.VIRTUAL_PATCHING: switch(cves={}, wordpress={})}
        self.vpatch_state = patching_state(*both(), patches=237)
        client = self.admin()
        path = "/settings/virtual-patching/wordpress/remove"
        with self.objects("waf: {mode: 'off', virtual_patching: log}\n"):
            page = client.get(path).text
        self.assertIn("Its 13 rules that no other source has stop protecting 1 proxy.", page)

        # Not the source the page showed (review 26-12-23, R07): asked again.
        old = self.drawn(client, path)
        self.switches = {features.VIRTUAL_PATCHING: switch(cves={}, wordpress={"url": MIRROR})}
        answer = self.post(client, path, **old)
        self.assertEqual(answer.status_code, 409)
        self.assertIn(vpatch_form.CHANGED, answer.text)
        self.assertEqual(self.queued, [])

        drawn = self.drawn(client, path)
        self.assertEqual(self.post(client, path, **drawn).status_code, 303)
        self.assertEqual(self.queued[0]["payload"], settings())

        self.switches = {features.VIRTUAL_PATCHING: switch(wordpress={})}
        self.assertEqual(client.get(path).status_code, 409)
        answer = self.post(client, path, **old)
        self.assertEqual(answer.status_code, 409)
        self.assertIn("The only source stays.", answer.text)
        self.assertEqual(client.get("/settings/virtual-patching/cves/remove").status_code, 404)
        self.assertEqual(len(self.queued), 1)

    def test_accept_names_the_version_by_its_source_and_time(self) -> None:
        self.switches = {features.VIRTUAL_PATCHING: switch(cves={}, wordpress={})}
        self.vpatch_state = patching_state(
            *both(held_at=NOW, held_version="0.9", held_patches=3), patches=237
        )
        client = self.admin()
        page = client.get("/settings").text
        self.assertIn("New rules held · 3<", page)
        path = "/settings/virtual-patching/wordpress/accept"
        self.assertIn(f'action="{path}"', page)

        answer = self.post(client, path, held_at=NOW.isoformat())
        self.assertEqual(answer.status_code, 303)
        self.assertEqual(
            self.queued[0]["payload"], {"accept": NOW.isoformat(), "source": "wordpress"}
        )
        self.assertEqual(self.post(client, path, held_at="yesterday").status_code, 409)
        path = "/settings/virtual-patching/joomla/accept"
        self.assertEqual(self.post(client, path, held_at=NOW.isoformat()).status_code, 409)

    def test_apply_again_reaches_the_manager_also_while_the_feature_is_off(self) -> None:
        self.switches = {features.VIRTUAL_PATCHING: switch(False)}
        client = self.admin()
        self.assertIn("Not applied", client.get("/settings").text)
        self.assertEqual(client.get("/settings/virtual-patching/new").status_code, 404)

        answer = self.post(client, "/settings/apply-virtual-patching")
        self.assertEqual(answer.status_code, 303)
        self.assertEqual(self.queued[0]["payload"], settings(False))

    def test_the_rules_page_searches(self) -> None:
        self.vpatch_rules = list(TheRules.RULES)
        client = self.admin()
        self.assertIn("3 rules", client.get("/settings/virtual-patching/rules").text)
        found = client.get("/settings/virtual-patching/rules?find=ghost").text
        self.assertIn("1 of 3 rules", found)
        self.assertNotIn("PHP CGI", found)

    def test_add_to_proxies_waits_for_rules_and_for_a_chosen_cluster(self) -> None:
        client = self.admin()
        path = "/settings/virtual-patching/add-to-proxies"
        with self.objects():
            self.assertIn("1 proxy, none has it", client.get(path).text)
            self.assertEqual(self.post(client, path).status_code, 400)
            self.vpatch_state = patching_state(taken_at=None, patches=0)
            self.assertIn("No virtual patches have been fetched yet", client.get(path).text)
            self.assertEqual(self.post(client, path, clusters="alpha").status_code, 409)

    def test_add_to_proxies_saves_each_proxy_and_says_how(self) -> None:
        client = self.admin()
        written: list[tuple[str, str]] = []

        def apply(
            _r: object, _s: object, _state: object, *, name: str, change: Any, **_: Any
        ) -> Any:
            document = change(SHOP + "waf: {mode: block}\n")
            written.append((name, vpatch_form.patching(name, document)))
            return SimpleNamespace(problem=None, changed=True)

        with (
            self.objects("waf: {mode: block}\n"),
            mock.patch("haprion_ui.finished_change.apply", side_effect=apply),
        ):
            page = self.post(client, "/settings/virtual-patching/add-to-proxies", clusters="alpha")
        self.assertEqual(page.status_code, 200)
        self.assertEqual(written, [("shop", "block")])
        self.assertIn("Added to 1 proxy, blocking on 1. Saved for the next publish.", page.text)

    def test_a_node_without_the_engine_keeps_its_cluster_out(self) -> None:
        status = SimpleNamespace(
            cluster="alpha",
            observed_at=NOW,
            outcome="done",
            result={"nodes": [{"name": "node-b", "status": {}}]},
            warnings=[],
            error=None,
            poll_error=None,
        )
        client = self.admin()
        path = "/settings/virtual-patching/add-to-proxies"
        with self.objects(), mock.patch("haprion_ui.db.cluster_statuses", return_value=[status]):
            self.assertIn("engine is not installed on node-b", client.get(path).text)
            self.assertEqual(self.post(client, path, clusters="alpha").status_code, 409)
            self.assertIn("Not installed on node-b", client.get("/settings").text)


if __name__ == "__main__":
    unittest.main()
