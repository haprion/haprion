"""*Settings → Virtual patching* (B628): the switch, the card, the rules, *Accept* and *Add to proxies*."""

from __future__ import annotations

import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest import mock
from uuid import uuid4

from haprion_ui import attention, auth, db, features, vpatch_form
from haprion_ui.db import FeatureSwitch, VpatchRule, VpatchState
from tests.test_editor_page import OBJECTS, SHOP
from tests.test_login import LoginTestCase, configuration

NOW = datetime(2026, 12, 22, 8, 0, 12, tzinfo=UTC)
LATER = NOW + timedelta(minutes=1)


def patching_state(**fields: Any) -> VpatchState:
    return replace(
        VpatchState(
            enabled=True,
            every_hours=4,
            attempted_at=NOW,
            fetched_at=NOW,
            failed_at=None,
            failure="",
            error="",
            version="17.8",
            taken_at=NOW,
            patches=224,
            rules=544,
            held_at=None,
            held_version="",
            held_patches=0,
            seen_at=NOW,
        ),
        **fields,
    )


class NeedsAttention(unittest.TestCase):
    """The source and the refresh, judged as a blocklist's are (B619, B628)."""

    def items(self, now: datetime, **fields: Any) -> list[attention.Item]:
        return attention.from_virtual_patching(patching_state(seen_at=now, **fields), now=now)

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
            (item.kind, item.severity, item.link),
            ("virtual_patching", "warning", "/settings#virtual-patching"),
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

    def test_nothing_is_said_while_it_is_off_or_the_reading_is_old(self) -> None:
        late = NOW + timedelta(days=3)
        self.assertEqual(self.items(late, enabled=False), [])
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


def job(payload: dict[str, Any], state: str = "done", finished: datetime | None = NOW) -> Any:
    return SimpleNamespace(
        id=7,
        operation="vpatch_apply",
        payload=payload,
        state=state,
        finished_at=finished,
        held_since=None,
        lease_expired=False,
    )


def switch(enabled: bool = True, hours: int = 4) -> FeatureSwitch:
    return FeatureSwitch(features.VIRTUAL_PATCHING, enabled, {"every_hours": hours}, NOW, None)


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


class TheCardsRow(unittest.TestCase):
    def test_in_step_it_says_how_many_and_when(self) -> None:
        row = card(used={"alpha": ("shop", "web"), "beta": ("wiki",)})

        self.assertEqual((row.every, row.rules, row.used_by), ("4 h", "224", "3 proxies"))
        self.assertEqual((row.status, row.button, row.fetched_tone), ("", "", ""))

    def test_off_and_agreed_there_is_no_card(self) -> None:
        self.assertIsNone(card(switch=switch(False), state=patching_state(enabled=False)))

    def test_a_manager_that_says_otherwise_is_not_applied(self) -> None:
        for given in (
            {"switch": switch(hours=8)},
            {"switch": switch(False)},
            {"state": patching_state(enabled=False)},
        ):
            with self.subTest(given=given):
                row = card(**given)
                self.assertEqual((row.status, row.button), ("Not applied", "apply_again"))

    def test_an_apply_the_poller_has_not_read_past_is_taken_at_its_word(self) -> None:
        applied = [job({"enabled": True, "every_hours": 8}, finished=LATER)]
        self.assertEqual(card(switch=switch(hours=8), applied=applied).status, "")

        # Read after it, and still another interval: the file was changed by something else.
        row = card(switch=switch(hours=8), applied=applied, state=patching_state(seen_at=LATER))
        self.assertEqual(row.status, "Not applied")

    def test_a_failed_apply_offers_it_again(self) -> None:
        row = card(applied=[job({"enabled": True, "every_hours": 4}, state="failed")])
        self.assertEqual((row.status, row.button), ("Apply failed", "apply_again"))

    def test_a_held_version_is_accepted_by_its_time_until_it_has_been(self) -> None:
        held = patching_state(held_at=NOW, held_version="17.9", held_patches=38)
        row = card(state=held)
        self.assertEqual(
            (row.status, row.button, row.held_at),
            ("New rules held · 38", "accept", NOW.isoformat()),
        )

        accepted = [job({"accept": NOW.isoformat()}, finished=LATER)]
        row = card(state=held, applied=accepted)
        self.assertEqual((row.status, row.button, row.held_at), ("Accepted", "", ""))

        # Read again after that and still held: it can be asked for again.
        row = card(state=replace(held, seen_at=LATER), applied=accepted)
        self.assertEqual(row.button, "accept")

    def test_a_source_that_does_not_answer_says_since_when(self) -> None:
        failed = patching_state(
            attempted_at=LATER, failed_at=LATER, failure="source", error="timed out"
        )
        row = card(state=failed)
        self.assertTrue(row.fetched.endswith(" · not reached since"))
        self.assertEqual(row.fetched_tone, "warning")
        self.assertIn("timed out", row.fetched_title)

        row = card(state=replace(failed, failure="rules"))
        self.assertTrue(row.fetched.endswith(" · new rules not taken"))

        row = card(state=replace(failed, fetched_at=None, taken_at=None))
        self.assertEqual((row.fetched, row.rules), ("Failed · never fetched", ""))

    def test_a_reader_gets_no_button(self) -> None:
        self.assertEqual(card(switch=switch(hours=8), writes=False).button, "")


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

        self.assertIn('<span class="feature-detail">224 rules · CrowdSec Hub</span>', page)
        self.assertIn('id="virtual-patching"', page)
        self.assertIn('data-label="Used by">1 proxy</td>', page)
        self.assertIn('href="/settings/virtual-patching/add-to-proxies"', page)

    def test_on_and_off_queue_the_settings_with_the_interval_kept(self) -> None:
        self.switches = {features.VIRTUAL_PATCHING: switch(False, hours=8)}
        client = self.admin()
        answer = self.post(client, "/settings/features/virtual_patching", enabled="on")
        self.assertEqual(answer.status_code, 303)
        self.assertEqual(self.queued[0]["payload"], {"enabled": True, "every_hours": 8})
        self.assertEqual(self.flips[0]["remembered"], {"every_hours": 8})

        self.switches = {features.VIRTUAL_PATCHING: switch(True, hours=8)}
        self.post(client, "/settings/features/virtual_patching", enabled="off")
        self.assertEqual(self.queued[1]["payload"], {"enabled": False, "every_hours": 8})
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

    def test_the_interval_is_saved_and_a_wrong_one_is_not(self) -> None:
        client = self.admin()
        page = client.get("/settings/virtual-patching").text
        self.assertIn('<option value="4" selected>4 h</option>', page)

        answer = self.post(
            client, "/settings/virtual-patching", idempotency_key=str(uuid4()), every_hours="12"
        )
        self.assertEqual(answer.status_code, 303)
        self.assertEqual(self.kept[0]["remembered"], {"every_hours": 12})
        self.assertEqual(self.queued[0]["payload"], {"enabled": True, "every_hours": 12})

        for wrong in ("5", "often"):
            answer = self.post(
                client,
                "/settings/virtual-patching",
                idempotency_key=str(uuid4()),
                every_hours=wrong,
            )
            self.assertEqual(answer.status_code, 400)
        self.assertEqual(len(self.queued), 1)

    def test_accept_names_the_version_by_its_time(self) -> None:
        self.vpatch_state = patching_state(held_at=NOW, held_version="17.9", held_patches=38)
        client = self.admin()
        self.assertIn("New rules held · 38", client.get("/settings").text)

        answer = self.post(client, "/settings/virtual-patching/accept", held_at=NOW.isoformat())
        self.assertEqual(answer.status_code, 303)
        self.assertEqual(self.queued[0]["payload"], {"accept": NOW.isoformat()})
        answer = self.post(client, "/settings/virtual-patching/accept", held_at="yesterday")
        self.assertEqual(answer.status_code, 409)

    def test_apply_again_reaches_the_manager_also_while_the_feature_is_off(self) -> None:
        self.switches = {features.VIRTUAL_PATCHING: switch(False)}
        client = self.admin()
        self.assertIn("Not applied", client.get("/settings").text)
        self.assertEqual(client.get("/settings/virtual-patching").status_code, 404)

        answer = self.post(client, "/settings/apply-virtual-patching")
        self.assertEqual(answer.status_code, 303)
        self.assertEqual(self.queued[0]["payload"], {"enabled": False, "every_hours": 4})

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
