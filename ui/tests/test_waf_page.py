"""The WAF page as a place to work (Fas 21 steg 5, B234, B235)."""

from __future__ import annotations

import html
import re
import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest import mock
from urllib.parse import parse_qs, urlsplit

import yaml
from haprion import crs
from haprion.crs import Rule
from haprion.proxy_model import read_document

from haprion_ui import features, metrics, waf
from haprion_ui.db import (
    FeatureSwitch,
    ProxyDraft,
    VpatchRule,
    WafCounted,
    WafFinding,
    WafFindings,
)
from tests.test_editor_page import OBJECTS, SHOP, EditorTestCase, writing_configuration

SEEN = datetime(2026, 10, 2, 14, 30, tzinfo=UTC)
LOGGING = SHOP + "waf:\n  mode: log\n"
PATCH = "vpatch-CVE-2026-0001"
PATCHING = LOGGING + "  virtual_patching: block\n"
CATALOG = {
    942100: Rule(942100, "SQL Injection Attack Detected via libinjection", "critical", 942, 1),
    920350: Rule(920350, "Host header is a numeric IP address", "warning", 920, 1),
}


def finding(
    rule: int = 942100, field: str = "ARGS:q", paths: tuple[str, ...] = ("/search",), **values: Any
) -> WafFinding:
    fields: dict[str, Any] = {
        "cluster": "alpha",
        "object": "shop",
        "rule_id": rule,
        "field": field,
        "requests": 11,
        "clients": 2,
        "last_seen": SEEN,
        "matched": "1' OR 1=1--",
        "paths": list(paths),
        "path_count": len(paths),
    }
    fields.update(values)
    return WafFinding(**fields)


REMOVABLE = LOGGING + (
    "  exceptions:\n"
    "  - {rule: 920350, paths: [/first]}\n"
    "  - {rule: 920350, paths: [/middle], by: admin, reason: example}\n"
    "  - {rule: 920350, paths: [/last]}\n"
)


class ADocumentIsReadOnce(unittest.TestCase):
    """However many findings ask for an object's exceptions, its text is read once."""

    def test_the_findings_do_not_multiply_the_reading(self) -> None:
        waf.object_exceptions.cache_clear()
        rows = [finding(field=f"ARGS:q{number}") for number in range(50)]
        stored = {("alpha", "shop"): REMOVABLE}
        with mock.patch("haprion_ui.waf.read_document", side_effect=read_document) as read:
            waf.exception_moments(rows, stored)
            waf.ineffective_exceptions(rows, stored, {})
            self.assertEqual(read.call_count, 1)
            changed = REMOVABLE.replace("920350", "942100")
            self.assertEqual(
                [found.rule for found in waf.object_exceptions(changed) or ()], [942100] * 3
            )
        self.assertEqual(
            [found.rule for found in waf.object_exceptions(REMOVABLE) or ()], [920350] * 3
        )


class RemovedExceptions(unittest.TestCase):
    def test_removed_exception_stays_at_its_published_place_until_publish(self) -> None:
        key = ("alpha", "shop")
        draft = waf.without_exception("shop", REMOVABLE, rule=920350, field="", paths=["/middle"])
        rows = waf.build_exceptions({key: REMOVABLE}, {key: draft}, CATALOG)
        self.assertEqual(
            [row.exception.paths for row in rows], [("/first",), ("/middle",), ("/last",)]
        )
        self.assertEqual([row.removed for row in rows], [False, True, False])
        self.assertFalse(rows[1].editable)
        self.assertEqual(rows[1].edit_href, "")
        published = waf.build_exceptions({key: draft}, {}, CATALOG)
        self.assertEqual([row.exception.paths for row in published], [("/first",), ("/last",)])

    def test_removal_keeps_positions_even_with_an_unpublished_exception(self) -> None:
        key = ("alpha", "shop")
        draft = REMOVABLE.replace(
            "  exceptions:\n", "  exceptions:\n  - {rule: 920350, paths: [/new]}\n"
        )
        removed = waf.without_exception("shop", draft, rule=920350, field="", paths=["/middle"])
        before = waf.build_exceptions({key: REMOVABLE}, {key: draft}, CATALOG)
        after = waf.build_exceptions({key: REMOVABLE}, {key: removed}, CATALOG)
        self.assertEqual(
            [row.exception.paths for row in before], [row.exception.paths for row in after]
        )


class APatchChangedSinceItWasLetThrough(unittest.TestCase):
    """26-12-25: the change may be the fault the exception is there for, put right."""

    MADE = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    LATER = MADE + timedelta(days=3)

    def changed(self, exceptions: str, at: datetime | None, document: str = PATCHING) -> Any:
        rule = VpatchRule(PATCH, "Example", "", [], at)
        return waf.changed_patches(
            {("alpha", "shop"): f"{document}  patch_exceptions: [{exceptions}]\n"}, {PATCH: rule}
        )

    def test_only_a_change_after_the_exception_counts(self) -> None:
        dated = f"{{patch: {PATCH}, at: '2026-12-01T10:00:00Z'}}"
        self.assertEqual(self.changed(dated, self.LATER), {("alpha", "shop", PATCH): self.LATER})
        self.assertEqual(self.changed(dated, self.MADE), {})
        self.assertEqual(self.changed(dated, None), {}, "one of the first version")
        self.assertEqual(self.changed(f"{{patch: {PATCH}}}", self.LATER), {}, "no date")
        self.assertEqual(
            self.changed(dated.replace(PATCH, "vpatch-gone"), self.LATER), {}, "no longer a rule"
        )
        self.assertEqual(self.changed(dated, self.LATER, LOGGING), {}, "patching is off")

    def test_two_exceptions_on_one_patch_are_one_row(self) -> None:
        both = ", ".join(
            f"{{patch: {PATCH}, paths: [/{path}], at: '2026-12-0{day}T10:00:00Z'}}"
            for path, day in (("a", 1), ("b", 9))
        )
        self.assertEqual(self.changed(both, self.LATER), {("alpha", "shop", PATCH): self.LATER})


class WhatIsShownAsAFinding(unittest.TestCase):
    def build(
        self, *rows: WafFinding, stored: str = LOGGING, draft: str | None = None
    ) -> list[waf.ObjectFindings]:
        drafted = {("alpha", "shop"): draft} if draft is not None else {}
        return waf.build_findings(
            rows, {("alpha", "shop"): (14, 3)}, {("alpha", "shop"): stored}, drafted, CATALOG
        )

    def test_per_object_and_rule_in_words(self) -> None:
        [card] = self.build(
            finding(), finding(920350, "", ("/health", "/status"), matched="192.0.2.10")
        )
        self.assertEqual((card.name, card.mode, card.judged, card.clients), ("shop", "log", 14, 3))
        first, second = card.findings
        self.assertEqual(
            (first.kind, first.message, first.severity),
            ("SQL injection", CATALOG[942100].message, "critical"),
        )
        self.assertEqual((first.shown_field, first.matched), ("q", "1' OR 1=1--"))
        self.assertIn("rule=942100", first.allow_href)
        self.assertIn("field=ARGS%3Aq", first.allow_href)
        self.assertEqual(
            (second.kind, second.shown_field, second.paths),
            ("Protocol", "", ("/health", "/status")),
        )

    def test_what_a_published_exception_covers_needs_no_decision(self) -> None:
        stored = LOGGING + "  exceptions: [{rule: 942100, field: 'ARGS:q', paths: [/search]}]\n"
        self.assertEqual(self.build(finding(), stored=stored), [])
        # Narrower than the finding: still a finding.
        stored = LOGGING + "  exceptions: [{rule: 942100, field: 'ARGS:q', paths: [/other]}]\n"
        self.assertEqual(len(self.build(finding(), stored=stored)[0].findings), 1)
        # The whole object: covers every field and path.
        self.assertEqual(
            self.build(finding(), stored=LOGGING + "  exceptions: [{rule: 942100}]\n"), []
        )

    def test_one_the_draft_lets_through_says_so_until_published(self) -> None:
        draft = (
            LOGGING.replace("mode: log", "mode: block")
            + "  exceptions: [{rule: 942100, field: 'ARGS:q'}]\n"
        )
        [card] = self.build(finding(), draft=draft)
        self.assertTrue(card.findings[0].in_draft)
        self.assertEqual(card.mode, "block")

    def test_an_object_with_the_engine_off_has_no_findings_to_decide(self) -> None:
        off = LOGGING.replace("mode: log", "mode: 'off'")
        self.assertEqual(self.build(finding(), stored=off), [])
        # Without WAF settings, or without the object, the engine inspects nothing either.
        self.assertEqual(self.build(finding(), stored=SHOP), [])
        self.assertEqual(self.build(finding(), stored=""), [])
        # The draft is what the card shows: turned off there, gone; turned back on, back.
        self.assertEqual(self.build(finding(), draft=off), [])
        [card] = self.build(finding(), stored=off, draft=LOGGING)
        self.assertEqual(card.mode, "log")

    def test_what_the_engine_could_not_read_is_named_and_offers_no_allow(self) -> None:
        """Security review S04: an exception takes the rule set's rules, not the engine's."""

        [card] = waf.build_findings(
            [finding(190002, "", ("/api",), matched="")],
            {},
            {("alpha", "shop"): LOGGING},
            {},
            crs.engine_catalog() | CATALOG,
        )
        [shown] = card.findings
        self.assertEqual(shown.kind, "Unreadable")
        self.assertEqual(shown.message, crs.engine_catalog()[190002].message)
        self.assertEqual(shown.allow_href, "")

    def test_it_is_shown_while_either_engine_is_on(self) -> None:
        """Review 2026-12-22, V06: virtual patching refused the request, with the rule set off."""

        off = LOGGING.replace("mode: log", "mode: 'off'")
        unreadable = finding(190002, "", ("/api",), matched="")
        [card] = self.build(unreadable, finding(), stored=off + "  virtual_patching: block\n")
        self.assertEqual([shown.rule for shown in card.findings], [190002])
        self.assertEqual(self.build(unreadable, stored=off), [])

    def test_a_rule_the_catalog_does_not_know_is_still_shown(self) -> None:
        [card] = self.build(finding(999999, "", ("/x",)))
        self.assertEqual(
            (card.findings[0].kind, card.findings[0].message), ("Rule set 999", "Rule 999999")
        )


class TheFieldInWords(unittest.TestCase):
    """26-12-08: *Allow…* names the kind of part a rule matched, not only its name."""

    def test_each_kind_by_its_name(self) -> None:
        for field, words in (
            ("ARGS:c", ("parameter", "c")),
            ("ARGS_GET:c", ("parameter", "c")),
            ("ARGS_POST:json.user.name", ("parameter", "user.name")),
            ("ARGS_NAMES:c", ("parameter name", "c")),
            ("REQUEST_COOKIES:session", ("cookie", "session")),
            ("REQUEST_HEADERS:User-Agent", ("header", "User-Agent")),
            ("FILES:avatar", ("upload field", "avatar")),
            ("XML:/*", ("field", "/*")),
            ("REQUEST_FILENAME", ("", "path")),
            ("REQUEST_BODY", ("", "body")),
        ):
            with self.subTest(field=field):
                self.assertEqual(waf.field_words(field), words)


class ThePathsOffered(unittest.TestCase):
    """26-12-08: Immich's thumbnails, /api/assets/<uuid>/thumbnail: an exact list covered the pictures seen."""

    UUIDS = (
        "012b96b7-21cb-4edd-90d5-458e91be5ffb",
        "130b192a-3791-4ea1-9b16-fb500ec0a38b",
    )

    def test_an_id_segment_is_offered_as_a_star(self) -> None:
        for seen, offered in (
            (tuple(f"/api/assets/{u}/thumbnail" for u in self.UUIDS), ("/api/assets/*/thumbnail",)),
            ((f"/api/assets/{self.UUIDS[0]}/thumbnail",), ("/api/assets/*/thumbnail",)),
            (("/v1/orders/12", "/v1/orders/13"), ("/v1/orders/*",)),
            (("/files/3f9a1c2e", "/files/7b2d4e6f"), ("/files/*",)),
            (("/blobs/9f86d081884c7d659a2feaa0c55ad015",), ("/blobs/*",)),
        ):
            with self.subTest(seen=seen):
                self.assertEqual(waf.path_patterns(seen), offered)

    def test_a_path_without_ids_is_offered_as_seen(self) -> None:
        for seen in (
            ("/search",),
            ("/v1/orders/12",),
            ("/blog/2024/a", "/blog/2025/b"),
            ("/catalog/shoes", "/catalog/hats"),
            ("/",),
        ):
            with self.subTest(seen=seen):
                self.assertEqual(waf.path_patterns(seen), tuple(sorted(seen)))

    def test_a_pattern_offered_again_stays_as_it_is(self) -> None:
        self.assertEqual(
            waf.path_patterns(("/api/assets/*/thumbnail",)), ("/api/assets/*/thumbnail",)
        )

    def test_an_exception_with_a_star_covers_every_path_it_stands_for(self) -> None:
        made = waf.ObjectException(942100, "ARGS:c", ("/api/assets/*/thumbnail",), "admin", "")
        seen = [f"/api/assets/{u}/thumbnail" for u in self.UUIDS]
        self.assertTrue(made.covers(942100, "ARGS:c", seen))
        self.assertFalse(made.covers(942100, "ARGS:c", [*seen, "/api/assets/x/original"]))
        self.assertFalse(made.covers(942100, "ARGS:q", seen))


class AnExceptionThatDoesNotWork(unittest.TestCase):
    """Matches it covers after it reached the nodes are shown, not hidden (26-10-11).

    An exception on `/` let nothing through, and the page hid every match it
    covered - so the one exception that did not work was the one nobody saw.
    """

    MADE = datetime(2026, 10, 2, 14, 0, tzinfo=UTC)
    DEPLOYED = datetime(2026, 10, 2, 14, 5, tzinfo=UTC)
    STORED = LOGGING + (
        "  exceptions: [{rule: 942100, field: 'ARGS:q', paths: [/search], "
        "at: '2026-10-02T14:00:00Z', reason: sync}]\n"
    )

    def build(
        self, *rows: WafFinding, stored: str = STORED, reached: Any = None
    ) -> tuple[list[waf.ObjectFindings], list[waf.ExceptionRow]]:
        documents = {("alpha", "shop"): stored}
        if reached is None:
            reached = {("alpha", self.MADE): self.DEPLOYED}
        findings = waf.build_findings(rows, {}, documents, {}, CATALOG, reached)
        exceptions = waf.build_exceptions(
            documents, {}, CATALOG, waf.ineffective_exceptions(rows, documents, reached)
        )
        return findings, exceptions

    def test_patch_coverage(self) -> None:
        row = finding(0, "", patch=PATCH)
        document = (
            PATCHING
            + f"  patch_exceptions: [{{patch: {PATCH}, paths: [/search], at: '2026-10-02T14:00:00Z'}}]\n"
        )
        key = ("alpha", "shop")
        self.assertEqual(waf.exception_moments([row], {key: document}), {"alpha": {self.MADE}})
        self.assertEqual(self.build(row, stored=document, reached={})[0], [])
        [card] = waf.build_findings([row], {}, {key: PATCHING}, {key: document}, CATALOG)
        self.assertTrue(card.findings[0].in_draft)
        [card], [exception] = self.build(row, stored=document)
        self.assertTrue(card.findings[0].ineffective)
        self.assertTrue(exception.ineffective)
        self.assertFalse(exception.counted)
        self.assertEqual(waf.counter_scopes({key: document}, CATALOG), [])
        merged = waf.planned_exception("shop", document, {"patch": PATCH, "paths": ["/orders"]})[0]
        self.assertEqual(waf.exceptions_in(merged, PATCH)[0]["paths"], ["/orders", "/search"])
        wide = waf.planned_exception("shop", merged, {"patch": PATCH})[0]
        self.assertEqual(waf.exceptions_in(wide, PATCH), [{"patch": PATCH}])
        self.assertEqual(
            len(
                waf.build_findings(
                    [finding(0, "", patch="vpatch-other")], {}, {key: wide}, {}, CATALOG
                )
            ),
            1,
        )

    def test_a_match_after_the_deploy_is_shown_on_both_tabs(self) -> None:
        [card], [exception] = self.build(finding())
        self.assertTrue(card.findings[0].ineffective)
        self.assertTrue(exception.ineffective)
        self.assertEqual(exception.exception.reason, "sync")

    def test_what_the_page_asks_the_jobs_about(self) -> None:
        self.assertEqual(
            waf.exception_moments([finding()], {("alpha", "shop"): self.STORED}),
            {"alpha": {self.MADE}},
        )

    def test_before_it_reached_the_nodes_a_match_is_no_sign(self) -> None:
        for rows, reached in (
            ((finding(last_seen=self.DEPLOYED),), None),  # during the deploy's margin
            ((finding(last_seen=datetime(2026, 10, 2, 14, 5, 59, tzinfo=UTC)),), None),
            ((finding(),), {}),  # published, no deploy since
        ):
            with self.subTest(rows=rows, reached=reached):
                findings, [exception] = self.build(*rows, reached=reached)
                self.assertEqual(findings, [])
                self.assertFalse(exception.ineffective)

    def test_an_exception_without_its_time_cannot_be_judged(self) -> None:
        stored = LOGGING + "  exceptions: [{rule: 942100, field: 'ARGS:q', paths: [/search]}]\n"
        findings, [exception] = self.build(finding(), stored=stored)
        self.assertEqual(findings, [])
        self.assertFalse(exception.ineffective)

    def test_a_finding_on_more_paths_than_are_named_is_not_covered(self) -> None:
        # The reading names the first few paths; an exception on those is not one on the rest.
        [card], [exception] = self.build(finding(path_count=4))
        self.assertFalse(card.findings[0].ineffective)
        self.assertFalse(exception.ineffective)
        # One on every path still covers it.
        stored = self.STORED.replace(", paths: [/search]", "")
        findings, _ = self.build(finding(path_count=4), stored=stored)
        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0].findings[0].ineffective)


class WhatAnExceptionLetThrough(unittest.TestCase):
    """B273: each exception's counter, as the generator numbers it, summed on its field."""

    STORED = LOGGING + (
        "  exceptions:\n"
        "    - {rule: 942100, field: 'ARGS:q', paths: [/search]}\n"
        "    - {rule: 942100}\n"
        "    - {rule: 941100, field: 'ARGS:z'}\n"
    )

    def rows(
        self, counted: dict[Any, WafCounted] | None = None, draft: str | None = None
    ) -> list[waf.ExceptionRow]:
        drafted = {("alpha", "shop"): draft} if draft is not None else {}
        return waf.build_exceptions(
            {("alpha", "shop"): self.STORED}, drafted, CATALOG, (), counted or {}
        )

    def test_each_counted_exception_is_asked_about_within_what_it_covers(self) -> None:
        scopes = waf.counter_scopes({("alpha", "shop"): self.STORED}, CATALOG)
        self.assertEqual(
            [(scope.counter, scope.field, scope.paths) for scope in scopes],
            # 941100 is not in the installed catalog here: no counter to ask.
            [(342100, "ARGS:q", ("/search",)), (442100, "", ())],
        )

    def test_each_row_shows_what_its_own_scope_counted(self) -> None:
        narrow_scope, whole_scope = waf.counter_scopes({("alpha", "shop"): self.STORED}, CATALOG)
        narrow, whole, unknown = self.rows(
            {
                narrow_scope: WafCounted(requests=6, clients=2, last_seen=SEEN),
                whole_scope: WafCounted(requests=7, clients=5, last_seen=None),
            }
        )
        self.assertEqual(
            (narrow.counted, narrow.requests, narrow.clients, narrow.last_seen),
            (True, 6, 2, SEEN),
        )
        self.assertEqual((whole.requests, whole.clients), (7, 5))
        # A rule the installed rule set does not define has no counter.
        self.assertEqual((unknown.counted, unknown.requests), (False, 0))

    def test_nothing_counted_is_zero_and_a_draft_counts_nothing(self) -> None:
        narrow = self.rows()[0]
        self.assertEqual((narrow.counted, narrow.requests, narrow.last_seen), (True, 0, None))
        draft = self.STORED + "    - {rule: 942100, field: 'ARGS:new'}\n"
        added = self.rows(draft=draft)[-1]
        self.assertTrue(added.in_draft)
        self.assertFalse(added.counted)


class ChangingTheObject(unittest.TestCase):
    def test_an_exception_is_added_once_and_removed_by_its_scope(self) -> None:
        exception = waf.exception_for(
            "field_paths",
            rule=942100,
            field="ARGS:q",
            paths=["/b", "/a"],
            by="admin",
            at="2026-10-03T09:10:00Z",
        )
        self.assertEqual(
            exception,
            {
                "rule": 942100,
                "field": "ARGS:q",
                "paths": ["/a", "/b"],
                "by": "admin",
                "at": "2026-10-03T09:10:00Z",
            },
        )
        added = waf.planned_exception("shop", LOGGING, exception)[0]
        self.assertEqual(yaml.safe_load(added)["waf"]["exceptions"], [exception])
        self.assertEqual(
            waf.planned_exception("shop", added, dict(exception, by="other"))[0], added
        )
        removed = waf.without_exception(
            "shop", added, rule=942100, field="ARGS:q", paths=["/b", "/a"]
        )
        self.assertNotIn("exceptions", yaml.safe_load(removed)["waf"])
        with self.assertRaises(ValueError):
            waf.without_exception("shop", removed, rule=942100, field="ARGS:q", paths=["/a"])

    def test_the_last_exception_of_an_object_with_the_engine_off_takes_the_block_with_it(
        self,
    ) -> None:
        document = SHOP + "waf:\n  mode: 'off'\n  exceptions: [{rule: 920350}]\n"
        self.assertNotIn(
            "waf",
            yaml.safe_load(
                waf.without_exception("shop", document, rule=920350, field="", paths=[])
            ),
        )

    def test_an_object_without_the_engine_takes_no_exception(self) -> None:
        with self.assertRaises(ValueError):
            waf.planned_exception("shop", SHOP, {"rule": 942100})[0]

    def test_a_rule_that_does_not_detect_cannot_be_allowed_from_the_dialog(self) -> None:
        # B450, X02: a hand-written rule= in the URL took any six-digit ID.
        for rule in (901130, 901140, 949110, 959100, 980170):
            with self.subTest(rule), self.assertRaises(ValueError) as caught:
                waf.exception_for("object", rule=rule, field="", paths=[], by="admin", at="")
            self.assertIn("turn the engine off", str(caught.exception))
        # B609: a rule that inspects the response never runs.
        with self.assertRaises(ValueError) as caught:
            waf.exception_for("object", rule=951120, field="", paths=[], by="admin", at="")
        self.assertIn("inspects the response", str(caught.exception))

    def test_a_choice_needs_what_it_names(self) -> None:
        for scope, field, paths in (("field", "", []), ("paths", "", []), ("nowhere", "", ["/a"])):
            with self.subTest(scope=scope), self.assertRaises(ValueError):
                waf.exception_for(scope, rule=942100, field=field, paths=paths, by="admin", at="")
        self.assertEqual(
            waf.exception_for(
                "object", rule=920350, field="ARGS:q", paths=["/a"], by="admin", at=""
            )["rule"],
            920350,
        )


def headings(page: str) -> list[str]:
    """The names of the headings that sort, in the order they stand."""

    return re.findall(r'<a class="sort-link" [^>]*>([^<]+?) ?<', page)


def objects(document: str) -> Any:
    result = dict(OBJECTS.result, objects=[dict(OBJECTS.result["objects"][0], document=document)])
    return [replace(OBJECTS, result=result)]


OBSERVING = SHOP + "waf:\n  mode: block\n  observe: 2\n"
OBSERVED_RULE = Rule(
    942430,
    "Restricted SQL Character Anomaly Detection (args): # of special characters exceeded (12)",
    "warning",
    942,
    2,
)


class WhatAnObservedLevelFound(EditorTestCase):
    """B557: a level above the strictness logs; the page tells its findings apart and shows either."""

    def setUp(self) -> None:
        super().setUp()
        rows = [
            finding(),
            finding(942430, matched="a'b'c", observed=True, requests=1204, clients=7),
        ]
        for target, value in (
            ("haprion_ui.db.waf_findings", rows),
            ("haprion_ui.db.waf_verdicts", {("alpha", "shop"): (14, 3)}),
            ("haprion_ui.db.waf_observed", {("alpha", "shop"): (1482, 9)}),
            ("haprion_ui.db.waf_request_count", 1297),
            ("haprion_ui.db.waf_counted", {}),
            ("haprion_ui.db.waf_finding_matched", "1' OR 1=1--"),
            ("haprion_ui.db.cluster_objects", objects(OBSERVING)),
            ("haprion.crs.installed_catalog", {**CATALOG, 942430: OBSERVED_RULE}),
        ):
            patch = mock.patch(target, return_value=value)
            patch.start()
            self.addCleanup(patch.stop)

    def test_the_card_says_what_the_object_observes_and_marks_the_observed_row(self) -> None:
        text = self.editor().get("/waf").text
        self.assertRegex(text, r'Blocked <a href="[^"]+">14 requests</a> from <strong>3 clients')
        self.assertNotIn("now excepted", text)
        self.assertIn(
            "Observed <strong>1482 requests</strong> from <strong>9 clients</strong>", text
        )
        self.assertIn(">Observing 2</span>", text)
        self.assertEqual(text.count(">Observed · 2</span>"), 1)
        self.assertIn("Findings <b>2</b>", text)

    def test_the_blocked_figure_leads_to_its_requests_and_says_what_is_excepted(self) -> None:
        """26-12-22: the figure counts what an exception has let through since, which no row shows."""

        excepted = OBSERVING + "  exceptions: [{rule: 942100}]\n"
        config = writing_configuration()
        client = self.client(
            replace(config, traffic_logs=replace(config.traffic_logs, retention_days=14))
        )
        self.sign_in(client)
        with mock.patch("haprion_ui.db.cluster_objects", return_value=objects(excepted)):
            text = client.get("/waf").text
            # The log holds no more than the figure's days: no From, which Requests would refuse.
            self.assertNotIn("&amp;from=", self.editor().get("/waf").text)
        self.assertNotIn("rule=942100&amp;", text)
        link = re.search(r'Blocked <a href="([^"]+)">14 requests</a>', text)
        query = parse_qs(urlsplit(html.unescape(link[1] if link else "")).query)
        self.assertRegex(query.pop("from")[0], r"^\d\d-\d\d-\d\d \d\d:\d\d$")
        self.assertEqual(
            query,
            {
                "view": ["requests"],
                "cluster": ["alpha"],
                "object": ["shop"],
                "judged": ["1"],
            },
        )
        self.assertIn("<h3>shop</h3><p>alpha · 1 finding now excepted</p>", text)

        # What an observed level found is not in the figure, so neither is its exception.
        excepted = OBSERVING + "  exceptions: [{rule: 942430}]\n"
        with mock.patch("haprion_ui.db.cluster_objects", return_value=objects(excepted)):
            self.assertNotIn("now excepted", self.editor().get("/waf").text)

    def test_the_card_names_the_application_in_grey_after_the_mode(self) -> None:
        """B569, mock v3: a grey badge with the application as a person reads it."""

        with mock.patch(
            "haprion_ui.db.cluster_objects",
            return_value=objects(OBSERVING + "  application: phpmyadmin\n"),
        ):
            text = self.editor().get("/waf").text
        badge = (
            '<span class="status-badge status-badge-unknown" '
            'title="The rule set\'s exceptions for phpMyAdmin">phpMyAdmin</span>'
        )
        self.assertIn(badge, text.replace("&#39;", "'"))
        self.assertLess(text.index(">Observing 2</span>"), text.index(">phpMyAdmin</span>"))
        self.assertNotIn(
            'status-badge-unknown" title="The rule set', self.editor().get("/waf").text
        )

    def test_the_figures_say_what_they_count_and_none_says_logged(self) -> None:
        """B558: the card's count has its meaning in a title; R06: no tooltip says `logged`."""

        text = self.editor().get("/waf").text
        self.assertIn(
            'class="finding-verdict" title="Requests served where only the observed level found '
            "something. A request that was blocked counts as blocked",
            text,
        )
        self.assertIn("above the blocking strictness: found, not counted", text)
        self.assertNotIn("logged, not blocked", text)

    def test_an_observed_row_whose_level_is_unknown_says_so_and_names_no_level(self) -> None:
        """Review 2026-12-06 R07: a rule the catalog lacks, on an object that no longer observes."""

        rows = [finding(949999, observed=True)]
        with (
            mock.patch("haprion_ui.db.waf_findings", return_value=rows),
            mock.patch("haprion_ui.db.cluster_objects", return_value=objects(LOGGING)),
        ):
            text = self.editor().get("/waf").text
        self.assertEqual(text.count('finding-observed" title='), 1)
        self.assertIn(': not blocked">Observed</span>', text)
        self.assertNotIn("Observed · ", text)

    def test_show_keeps_the_findings_it_names_and_the_tab_counts_them(self) -> None:
        for show, shown in (
            ("blocking", {942100}),
            ("observed", {942430}),
            ("all", {942100, 942430}),
            ("anything else", {942100, 942430}),
        ):
            with self.subTest(show=show):
                text = self.editor().get("/waf", params={"show": show}).text
                self.assertIn(f"Findings <b>{len(shown)}</b>", text)
                for rule in (942100, 942430):
                    found = f"rule={rule}&amp;" in text
                    self.assertEqual(found, rule in shown, rule)
                for choice in ("blocking", "observed"):
                    current = f'show={choice}" class="is-current"' in text
                    self.assertEqual(current, choice == show, choice)


class OneProxy(EditorTestCase):
    """26-12-31: from a proxy's page the tabs counted the cluster, and a click on one left the proxy."""

    def setUp(self) -> None:
        super().setUp()
        excepted = LOGGING + "  exceptions:\n  - {rule: 920350, paths: [/a]}\n"
        two = [
            dict(OBJECTS.result["objects"][0], name=name, document=text)
            for name, text in (
                ("other", excepted.replace("name: shop", "name: other")),
                ("shop", LOGGING),
            )
        ]
        self.count = mock.Mock(return_value=3)
        for target, value in (
            ("waf_findings", [finding(object="other"), finding(object="other", field="ARGS:x")]),
            ("waf_verdicts", {("alpha", "other"): (14, 3)}),
            ("waf_observed", {}),
            ("waf_counted", {}),
            ("waf_finding_matched", "x"),
            ("cluster_objects", [replace(OBJECTS, result=dict(OBJECTS.result, objects=two))]),
        ):
            self.enterContext(mock.patch(f"haprion_ui.db.{target}", return_value=value))
        self.enterContext(mock.patch("haprion_ui.db.waf_request_count", self.count))
        self.enterContext(mock.patch("haprion.crs.installed_catalog", return_value=CATALOG))

    def test_every_tab_lists_and_counts_the_proxy_s_own_and_keeps_it(self) -> None:
        client = self.editor()
        for view in ("findings", "exceptions", "requests"):
            for name, found, excepted in (("shop", 0, 0), ("other", 2, 1), ("", 2, 1)):
                with self.subTest(view=view, name=name):
                    asked = {"view": view, "cluster": "alpha", "object": name}
                    text = client.get("/waf", params=asked).text
                    self.assertIn(f"Findings <b>{found}</b>", text)
                    self.assertIn(f"Exceptions <b>{excepted}</b>", text)
                    owned = self.count.call_args.kwargs["owned"]
                    self.assertEqual(owned is None, not name)
                    tabs = text.partition('aria-label="WAF views"')[2].partition("</nav>")[0]
                    shows = text.partition('aria-label="Show"')[2].partition("</nav>")[0]
                    links = [
                        html.unescape(link) for link in re.findall('href="([^"]+)"', tabs + shows)
                    ]
                    self.assertGreaterEqual(len(links), 3)
                    for link in links:
                        self.assertEqual(
                            parse_qs(urlsplit(link).query).get("object", [""]), [name], link
                        )
                    if view != "requests":  # the log is off here: `test_panel_logs` reads that page
                        self.assertEqual(f"Only <strong>{name}</strong>" in text, bool(name))
                        self.assertEqual("<h3>other</h3>" in text, name != "shop")
        #
        # A name is a proxy only in its cluster: without one it narrows nothing.
        #
        text = client.get("/waf?object=shop").text
        self.assertIn("<h3>other</h3>", text)
        self.assertNotIn("Only <strong>", text)

    def test_a_cluster_that_is_gone_narrows_nothing(self) -> None:
        client = self.editor()
        whole = client.get("/waf?view=requests").text
        self.assertIn("Findings <b>2</b>", whole)
        text = client.get("/waf?view=requests&cluster=gone&object=shop").text
        self.assertIn("Findings <b>2</b>", text)
        self.assertIsNone(self.count.call_args.kwargs["owned"])
        self.assertNotIn("object=shop", text)
        with mock.patch("haprion_ui.pages.traffic.listed_clusters", return_value=[]):
            self.assertEqual(
                client.get("/waf?view=requests&cluster=alpha&object=shop").status_code, 200
            )

    def test_an_exception_that_is_gone_answers_with_the_proxy_s_own_page(self) -> None:
        client = self.editor()
        asked = "/waf/exceptions/edit?cluster=alpha&object=shop&rule=920350&path=/a&only=1"
        self.enterContext(mock.patch("haprion_ui.db.waf_counted_parts", return_value=[]))
        with mock.patch("haprion_ui.db.cluster_objects") as stored:
            stored.return_value = objects(
                LOGGING + "  exceptions:\n  - {rule: 920350, paths: [/a]}\n"
            )
            form = client.get(asked).text
        action = re.search(r'method="post" action="(/waf/[^"]+)"', form)
        answer = client.post(
            html.unescape(action[1] if action else ""),
            data={
                "csrf_token": self.token(client),
                "cluster": "alpha",
                "object": "shop",
                "rule": "920350",
                "field": "",
                "path": "/a",
            },
        )
        self.assertEqual(answer.status_code, 409)
        self.assertIn("Only <strong>shop</strong>", answer.text)

    def test_a_form_leads_back_to_the_proxy_it_was_opened_from(self) -> None:
        client = self.editor()
        whole, one = "/waf?view=%s&cluster=alpha", "/waf?view=%s&cluster=alpha&object=other"
        for page, kept in ((whole, []), (one, ["other"])):
            for view, form in (
                ("findings", "/waf/allow?"),
                ("exceptions", "/waf/exceptions/remove?"),
            ):
                with self.subTest(kept=kept, view=view):
                    text = client.get(page % view).text
                    if view == "findings":
                        opened = html.unescape(text.split(f'href="{form}', 1)[1].split('"', 1)[0])
                        text = client.get(form + opened).text
                        cancel = html.unescape(
                            text.split("data-allow-cancel")[0].rpartition('href="')[2]
                        ).split('"')[0]
                        self.assertEqual(parse_qs(urlsplit(cancel).query).get("object", []), kept)
                    action = re.search(r'method="post" action="(/waf/[^"]+)"', text)
                    answer = client.post(
                        html.unescape(action[1] if action else ""),
                        data={
                            "csrf_token": self.token(client),
                            "cluster": "alpha",
                            "object": "other",
                            "rule": "942100" if view == "findings" else "920350",
                            "field": "ARGS:q" if view == "findings" else "",
                            "path": "/search" if view == "findings" else "/a",
                            "scope": "field",
                        },
                        follow_redirects=False,
                    )
                    self.assertEqual(answer.status_code, 303, answer.text[-600:])
                    back = parse_qs(urlsplit(answer.headers["location"]).query)
                    self.assertEqual(back.get("object", []), kept)


class ThePage(EditorTestCase):
    def setUp(self) -> None:
        super().setUp()
        for target, value in (
            ("haprion_ui.db.waf_findings", [finding()]),
            ("haprion_ui.db.waf_verdicts", {("alpha", "shop"): (14, 3)}),
            ("haprion_ui.db.waf_observed", {}),
            ("haprion_ui.db.waf_request_count", 1297),
            ("haprion_ui.db.waf_counted", {}),
            ("haprion_ui.db.waf_finding_matched", "1' OR 1=1--"),
            ("haprion_ui.db.cluster_objects", objects(LOGGING)),
            ("haprion.crs.installed_catalog", CATALOG),
        ):
            patch = mock.patch(target, return_value=value)
            patch.start()
            self.addCleanup(patch.stop)

    def test_patch_cards(self) -> None:
        client = self.editor()
        patch = finding(0, "", patch=PATCH)
        entry = VpatchRule(
            PATCH,
            "Example - SQL injection in the Content API",
            "",
            ["CVE-2026-0001", "CVE-2026-0002"],
        )
        for mode, virtual in (
            ("log", "block"),
            ("block", "log"),
            ("off", "log"),
            ("log", "off"),
            ("block", "block"),
            ("log", "log"),
            ("off", "off"),
        ):
            document = (
                SHOP
                + f"waf:\n  mode: {mode}\n  virtual_patching: {virtual}\n  observe: 2\n  application: nextcloud\n"
            )
            with (
                self.subTest(mode=mode, virtual=virtual),
                mock.patch("haprion_ui.db.cluster_objects", return_value=objects(document)),
                mock.patch("haprion_ui.db.waf_findings", return_value=[finding(), patch]),
                mock.patch("haprion_ui.db.vpatch_rules", return_value=[entry]),
            ):
                page = client.get("/waf").text
                for title, setting in (("Virtual patching", virtual), ("CRS", mode)):
                    self.assertEqual(
                        f'status-badge-critical">{title} blocks<' in page, setting == "block"
                    )
                    self.assertEqual(
                        f'status-badge-warning">{title} logs<' in page, setting == "log"
                    )
                self.assertEqual(
                    '">14 requests</a>' in page and "Would have" not in page,
                    "block" in (mode, virtual),
                )
                self.assertEqual("Observing 2" in page, mode != "off")
                self.assertEqual("Nextcloud" in page, mode != "off")
                self.assertEqual("rule=942100" in page, mode != "off")
                self.assertEqual("Known exploit" in page, virtual != "off")
                if virtual != "off":
                    self.assertIn("Example: SQL injection in the Content API", page)
                    self.assertIn(f"patch={PATCH}&amp;path=", page)
                    # The first names it, the others are counted: two badges left the words no room.
                    self.assertIn(
                        'title="CVE-2026-0001, CVE-2026-0002">CVE-2026-0001 +1</span>', page
                    )
                    self.assertNotIn("Known exploit", client.get("/waf?show=observed").text)

    def test_patch_allow(self) -> None:
        client = self.editor()
        data = {
            "cluster": "alpha",
            "object": "shop",
            "patch": PATCH,
            "path": ["/orders/12", "/orders/13"],
        }
        with (
            mock.patch("haprion_ui.db.vpatch_rules", return_value=[]),
            mock.patch("haprion_ui.db.cluster_objects", return_value=objects(PATCHING)),
        ):
            page = client.get("/waf/allow", params=data).text
            self.assertEqual(page.count('name="scope"'), 2)
            self.assertIn('value="paths" checked> On this path', page)
            self.assertIn('value="/orders/*"', page)
            self.assertIn("Everywhere on shop", page)
            self.assertNotIn('name="rule"', page)
            for bad in ({"rule": "942100"}, {"patch": "bad"}):
                self.assertEqual(client.get("/waf/allow", params={**data, **bad}).status_code, 400)
            self.assertEqual(
                client.post(
                    "/waf/allow", data={**data, "csrf_token": "forged", "scope": "object"}
                ).status_code,
                403,
            )
            for scope in ("paths", "object"):
                response = client.post(
                    "/waf/allow",
                    data={
                        **data,
                        "csrf_token": self.token(client),
                        "scope": scope,
                        "chosen_path": "/orders/*",
                        "reason": "example",
                    },
                    follow_redirects=False,
                )
                self.assertEqual(response.status_code, 303)
                [item] = yaml.safe_load(self.saved[-1]["yaml"])["waf"]["patch_exceptions"]
                self.assertTrue(item.pop("at"))
                expected = {"patch": PATCH, "by": "operator", "reason": "example"}
                self.assertEqual(
                    item, {**expected, "paths": ["/orders/*"]} if scope == "paths" else expected
                )

    def test_a_changed_patch_is_listed_and_marked(self) -> None:
        """26-12-25: the row on the dashboard leads to the exception it is about."""

        made = f"{{patch: {PATCH}, at: '2026-12-01T10:00:00Z'}}"
        changed = datetime(2026, 12, 4, 10, 0, tzinfo=UTC)
        for at, listed in ((changed, True), (None, False)):
            with (
                self.subTest(changed=at),
                mock.patch(
                    "haprion_ui.db.cluster_objects",
                    return_value=objects(PATCHING + f"  patch_exceptions: [{made}]\n"),
                ),
                mock.patch(
                    "haprion_ui.db.vpatch_rules",
                    return_value=[VpatchRule(PATCH, "Example", "", [], at)],
                ),
            ):
                client = self.editor()
                self.assertEqual(
                    ">Changed</span>" in client.get("/waf?view=exceptions").text, listed
                )
                board = html.unescape(client.get("/").text)
                self.assertEqual(f"{PATCH} has changed since it was let through" in board, listed)
                self.assertEqual('href="/waf?view=exceptions&cluster=alpha"' in board, listed)

    def test_patch_remove_and_undo(self) -> None:
        document = (
            PATCHING
            + f"  patch_exceptions: [{{patch: {PATCH}, paths: [/search]}}, {{patch: {PATCH}}}]\n"
        )
        with (
            mock.patch("haprion_ui.db.cluster_objects", return_value=objects(document)),
            mock.patch("haprion_ui.db.vpatch_rules", return_value=[]),
        ):
            client = self.editor()
            page = client.get("/waf?view=exceptions").text
            self.assertIn(">Covered<", page)
            self.assertIn("Nothing is counted for this exception", page)
            self.assertIn(f'name="patch" value="{PATCH}"', page)
            data = {
                "cluster": "alpha",
                "object": "shop",
                "patch": PATCH,
                "path": "/search",
                "csrf_token": self.token(client),
            }
            self.assertEqual(
                client.post(
                    "/waf/exceptions/remove", data=data, follow_redirects=False
                ).status_code,
                303,
            )
            draft = self.saved.pop()["yaml"]
            self.assertEqual(yaml.safe_load(draft)["waf"]["patch_exceptions"], [{"patch": PATCH}])
            self.draft = replace(self.removed_draft(), yaml=draft)
            self.assertEqual(
                client.post("/waf/exceptions/undo", data=data, follow_redirects=False).status_code,
                303,
            )
            self.assertEqual(self.discarded, [("alpha", "shop", 2)])

    def test_the_row_above_is_the_same_in_every_view(self) -> None:
        """26-12-08: Cluster and Show came and went with the view, and the row moved with them."""

        for view in ("findings", "exceptions", "requests"):
            with self.subTest(view=view):
                text = self.editor().get(f"/waf?view={view}").text
                start = text.index('class="page-ranges-sticky waf-strip"')
                strip = text[start : text.index("</nav></div>", start)]
                self.assertIn('aria-label="WAF views"', strip)
                self.assertIn('<select name="cluster"', strip)
                self.assertIn('aria-label="Show"', strip)
                # One Cluster on the page: the row's.
                self.assertEqual(text.count('<select name="cluster"'), 1)
                if view == "exceptions":
                    self.assertIn('class="waf-show is-disabled"', strip)
                    self.assertNotIn("show=blocking", strip)
                else:
                    self.assertNotIn("is-disabled", strip)
                    self.assertIn("show=blocking", strip)
                if view == "requests":
                    # Carried by the filter form below, so the other filters go with it.
                    self.assertIn('form="waf-request-filters" data-log-submit-on-change', strip)
                    if "data-log-filters" in text:
                        self.assertIn('id="waf-request-filters"', text)

    def test_findings_per_object_with_allow(self) -> None:
        page = self.editor().get("/waf")
        self.assertEqual(page.status_code, 200)
        text = page.text
        self.assertIn("<h3>shop</h3>", text)
        self.assertIn(">14 requests</a> from <strong>3 clients</strong>", text)
        self.assertIn('status-badge-warning">CRS logs', text)
        self.assertIn("q: 1&#39; OR 1=1--", text)
        self.assertIn("/waf/allow?cluster=alpha&amp;object=shop&amp;rule=942100", text)
        self.assertIn("Findings <b>1</b>", text)
        self.assertIn("Exceptions <b>0</b>", text)
        self.assertIn("Requests <b>1297</b>", text)

    def test_findings_say_so_when_a_node_s_journal_was_not_collected(self) -> None:
        """Review 2026-11-05, T03: an empty or short *Findings* list reads as
        "no attacks", and the next step is to turn a rule to block."""

        from haprion_ui import traffic_logs

        node = traffic_logs.Freshness(
            "alpha", "node-a", SEEN, SEEN, "ok", waf_outcome="ssh", waf_last_success=None
        )
        reading = traffic_logs.Reading((), (node,), 0, False)
        configured = writing_configuration()
        configured = replace(
            configured, traffic_logs=replace(configured.traffic_logs, enabled=True)
        )
        client = self.client(configured)
        self.sign_in(client)
        with mock.patch("haprion_ui.traffic_logs.read_freshness", return_value=reading):
            findings = client.get("/waf").text
            exceptions = client.get("/waf?view=exceptions").text
        self.assertIn("WAF findings from node-a are not collected (ssh)", findings)
        self.assertIn("incomplete", findings)
        self.assertNotIn("not collected", exceptions)
        behind = traffic_logs.Reading((), (replace(node, waf_outcome="behind"),), 0, False)
        with mock.patch("haprion_ui.traffic_logs.read_freshness", return_value=behind):
            findings = client.get("/waf").text
        self.assertIn("WAF findings from node-a are still being collected.", findings)
        self.assertNotIn("not collected", findings)
        clean = traffic_logs.Reading(
            (),
            (traffic_logs.Freshness("alpha", "node-a", SEEN, SEEN, "ok", waf_outcome="ok"),),
            0,
            False,
        )
        with mock.patch("haprion_ui.traffic_logs.read_freshness", return_value=clean):
            self.assertNotIn("not collected", client.get("/waf").text)

    def test_a_rule_that_logs_no_data_shows_a_dash_rather_than_an_empty_box(self) -> None:
        # CRS's empty-header rules (920310, 920330) write no log data (26-10-11).
        empty = finding(920350, "", ("/",), matched="")
        with mock.patch("haprion_ui.db.waf_findings", return_value=[empty]):
            text = self.editor().get("/waf").text
        self.assertNotIn('<code class="matched"></code>', text)
        self.assertIn('<td><span class="table-empty">—</span></td>', text)

    def test_an_exception_that_does_not_work_is_said_on_both_tabs(self) -> None:
        stored = AnExceptionThatDoesNotWork.STORED
        moment, deployed = AnExceptionThatDoesNotWork.MADE, AnExceptionThatDoesNotWork.DEPLOYED
        with (
            mock.patch("haprion_ui.db.cluster_objects", return_value=objects(stored)),
            mock.patch("haprion_ui.db.deploys_carrying", return_value={moment: deployed}) as asked,
        ):
            client = self.editor()
            findings = client.get("/waf").text
            exceptions = client.get("/waf?view=exceptions").text
        self.assertEqual(asked.call_args.kwargs, {"cluster": "alpha", "moments": [moment]})
        self.assertIn('status-badge-warning">Not working<', findings)
        self.assertNotIn("/waf/allow?cluster=alpha&amp;object=shop&amp;rule=942100", findings)
        self.assertIn('status-badge-warning" title="0 let through">Not working<', exceptions)

    def test_allow_offers_the_narrowest_choice_first(self) -> None:
        text = (
            self.editor()
            .get(
                "/waf/allow?cluster=alpha&object=shop&rule=942100&field=ARGS:q&path=/search&path=/a%20b"
            )
            .text
        )
        self.assertIn("Let this through on shop", text)
        self.assertIn('value="field_paths" checked', text)
        self.assertIn('value="/search" checked', text)
        self.assertIn(
            "data-allow-cancel", text, "the dialog's Cancel closes it rather than leaving"
        )
        self.assertNotIn("/a b", text, "a path the engine could not be told exactly is not offered")
        # 26-12-08: "the field q" said nothing about where q was.
        self.assertIn("Only in the parameter <code>q</code>, on this path", text)
        self.assertIn("Only in the parameter <code>q</code>, on every path", text)
        self.assertNotIn("the field", text)

    def test_what_matched_is_read_for_the_dialog_and_is_in_no_link(self) -> None:
        """Review 26-12-12, S1: the value can be a request's own text, a password among them."""

        page = self.editor().get("/waf").text
        links = re.findall(r'href="(/waf/allow[^"]*)"', page)
        self.assertTrue(links)
        self.assertTrue(all("matched" not in link and "OR%201" not in link for link in links))
        with mock.patch("haprion_ui.db.waf_finding_matched", return_value="(masked)") as asked:
            dialog = self.editor().get(html.unescape(links[0])).text
        self.assertIn('<code class="matched">q: (masked)</code>', dialog)
        self.assertNotIn('name="matched"', dialog)
        self.assertEqual(
            {k: v for k, v in asked.call_args.kwargs.items() if k != "since"},
            {
                "cluster": "alpha",
                "object_": "shop",
                "rule_id": 942100,
                "field": "ARGS:q",
                "patch": "",
            },
        )

    def test_allow_offers_the_thumbnails_of_every_picture(self) -> None:
        """26-12-08: twenty IDs were twenty checkboxes, and the next picture was not covered."""

        seen = "&".join(
            f"path=/api/assets/{uuid}/thumbnail"
            for uuid in (
                "012b96b7-21cb-4edd-90d5-458e91be5ffb",
                "130b192a-3791-4ea1-9b16-fb500ec0a38b",
            )
        )
        text = (
            self.editor()
            .get(f"/waf/allow?cluster=alpha&object=shop&rule=942100&field=ARGS:c&{seen}")
            .text
        )
        self.assertIn('value="/api/assets/*/thumbnail" checked', text)
        # Not on the page itself: the button to the other view leads to the same address.
        self.assertNotIn("012b96b7", text.partition("<main")[2])
        self.assertIn("Only in the parameter <code>c</code>, on this path", text)

    def test_allow_takes_a_cluster_id_of_any_length_the_engine_takes(self) -> None:
        """Code review 26-10-30 again, R13: the ID was cut at 32 characters, so a
        longer one was answered 404."""

        long = "alpha-" + "x" * 34
        with mock.patch("haprion_ui.waf_work.listed_clusters", return_value=("alpha", long)):
            page = self.editor().get(
                f"/waf/allow?cluster={long}&object=shop&rule=942100&field=ARGS:q&path=/search"
            )
        self.assertEqual(page.status_code, 200)
        self.assertIn("Let this through on shop", page.text)

    def test_allow_saves_the_exception_into_the_draft(self) -> None:
        client = self.editor()
        answer = client.post(
            "/waf/allow",
            data={
                "csrf_token": self.token(client),
                "cluster": "alpha",
                "object": "shop",
                "rule": "942100",
                "field": "ARGS:q",
                "path": ["/search"],
                "chosen_path": ["/search"],
                "scope": "field_paths",
            },
            follow_redirects=False,
        )
        self.assertEqual(answer.status_code, 303)
        self.assertEqual(answer.headers["location"], "/waf?saved=shop&in=alpha")
        [saved] = self.saved
        exception = yaml.safe_load(saved["yaml"])["waf"]["exceptions"][0]
        self.assertEqual(
            {k: v for k, v in exception.items() if k != "at"},
            {"rule": 942100, "field": "ARGS:q", "paths": ["/search"], "by": "operator"},
        )
        self.assertRegex(exception["at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertIsNone(saved["expected_revision"])
        self.assertEqual(self.order, ["lock alpha", "write"])

    def test_an_exception_on_an_object_a_write_would_refuse_is_not_saved(self) -> None:
        """Review 26-10-25, 5-01: it was saved, and the publish refused every saved change."""

        stored = LOGGING + "allow_from: [192.0.2.1/24]\n"
        client = self.editor()
        with mock.patch("haprion_ui.db.cluster_objects", return_value=objects(stored)):
            answer = client.post(
                "/waf/allow",
                data={
                    "csrf_token": self.token(client),
                    "cluster": "alpha",
                    "object": "shop",
                    "rule": "942100",
                    "scope": "object",
                },
                follow_redirects=False,
            )

        self.assertNotEqual(answer.status_code, 303)
        self.assertIn("host bits", answer.text)
        self.assertEqual(self.saved, [])

    def test_allow_keeps_the_reason_on_one_line(self) -> None:
        client = self.editor()
        answer = client.post(
            "/waf/allow",
            data={
                "csrf_token": self.token(client),
                "cluster": "alpha",
                "object": "shop",
                "rule": "942100",
                "scope": "object",
                "reason": "  SQL examples\r\n in the docs  ",
            },
            follow_redirects=False,
        )
        self.assertEqual(answer.status_code, 303)
        exception = yaml.safe_load(self.saved[0]["yaml"])["waf"]["exceptions"][0]
        self.assertEqual(exception["reason"], "SQL examples in the docs")
        self.assertEqual(list(exception), ["rule", "reason", "by", "at"])

    def test_when_an_exception_was_made_is_said_in_the_reader_s_clock(self) -> None:
        """It was cut out of the document, which keeps UTC: an hour or two early (26-12-22)."""

        made = "by: admin, at: '2026-12-22T23:43:29Z'"
        document = SHOP + (
            f"waf: {{mode: log, virtual_patching: log, exceptions: [{{rule: 920350, {made}}}], "
            f"patch_exceptions: [{{patch: {PATCH}, {made}}}]}}\n"
        )
        client = self.editor()
        with (
            mock.patch("haprion_ui.db.cluster_objects", return_value=objects(document)),
            mock.patch("haprion_ui.db.vpatch_rules", return_value=[]),
            mock.patch.object(metrics, "shown", side_effect=lambda at: at + timedelta(hours=1)),
        ):
            for address in ("/waf?view=exceptions", "/proxies/alpha/shop/edit?open=waf"):
                with self.subTest(address=address):
                    page = client.get(address).text
                    self.assertEqual(page.count("26-12-23 00:43:29"), 2)
                    self.assertNotIn("26-12-22 23:43:29", page)

    def test_the_reason_has_a_column_of_its_own(self) -> None:
        document = LOGGING + "  exceptions: [{rule: 920350, reason: The probe sends no Accept}]\n"
        with mock.patch("haprion_ui.db.cluster_objects", return_value=objects(document)):
            listing = self.editor().get("/waf?view=exceptions").text
        self.assertEqual(
            headings(listing),
            ["Finding", "Where", "Reason", "Let through", "Clients", "Last seen", "Added"],
        )
        self.assertIn('title="The probe sends no Accept">The probe sends no Accept</td>', listing)

    def test_exceptions_sit_on_a_card_of_the_object_that_carries_them(self) -> None:
        # One table over every object read as if the exceptions were global (26-10-11).
        document = LOGGING + "  exceptions: [{rule: 920350, paths: [/health]}]\n"
        with mock.patch("haprion_ui.db.cluster_objects", return_value=objects(document)):
            listing = self.editor().get("/waf?view=exceptions").text
        opened = listing.split('<section class="cluster-card finding-card', 1)[1]
        card = opened.split("</section>", 1)[0]
        self.assertIn("<h3>shop</h3><p>alpha</p>", card)
        self.assertIn('href="/proxies/alpha/shop/edit">Edit proxy</a>', card)
        self.assertEqual(headings(card)[:2], ["Finding", "Where"])
        self.assertNotIn("Object", headings(listing))
        # An exception is a decision taken: its dot is grey, the severity only the hover text.
        self.assertRegex(card, r'class="status-dot status-unknown" title="\w+"')
        self.assertNotRegex(card, r"status-dot status-(critical|warning)")

    def test_no_exception_anywhere_says_so_once(self) -> None:
        listing = self.editor().get("/waf?view=exceptions").text
        self.assertEqual(listing.count("No proxy has an exception."), 1)
        self.assertNotIn("finding-card", listing)

    def test_a_choice_without_its_paths_is_answered_on_the_dialog(self) -> None:
        client = self.editor()
        answer = client.post(
            "/waf/allow",
            data={
                "csrf_token": self.token(client),
                "cluster": "alpha",
                "object": "shop",
                "rule": "920350",
                "path": ["/health"],
                "scope": "paths",
            },
        )
        self.assertEqual(answer.status_code, 409)
        self.assertIn("choose at least one path", answer.text)
        self.assertEqual(self.saved, [])

    def test_remove_takes_the_exception_out_of_the_draft(self) -> None:
        with mock.patch(
            "haprion_ui.db.cluster_objects",
            return_value=objects(LOGGING + "  exceptions: [{rule: 920350, paths: [/health]}]\n"),
        ):
            client = self.editor()
            listing = client.get("/waf?view=exceptions").text
            self.assertIn("Host header is a numeric IP address", listing)
            self.assertIn(">/health<", listing)
            answer = client.post(
                "/waf/exceptions/remove",
                data={
                    "csrf_token": self.token(client),
                    "cluster": "alpha",
                    "object": "shop",
                    "rule": "920350",
                    "field": "",
                    "path": ["/health"],
                },
                follow_redirects=False,
            )
        self.assertEqual(answer.status_code, 303)
        self.assertNotIn("exceptions", yaml.safe_load(self.saved[0]["yaml"])["waf"])

    def removed_draft(self, *paths: str) -> ProxyDraft:
        document = REMOVABLE
        for path in paths:
            document = waf.without_exception("shop", document, rule=920350, field="", paths=[path])
        return ProxyDraft(
            cluster="alpha",
            object_id="shop",
            yaml=document,
            base_version=1,
            base_hash=OBJECTS.result["commit"],
            revision=2,
            updated_by="admin",
            updated_at=SEEN,
            deleted=False,
            stage="saved",
            replaces=None,
        )

    def test_removed_row_has_only_undo_and_undo_restores_its_position(self) -> None:
        self.draft = self.removed_draft("/first", "/middle")
        with mock.patch("haprion_ui.db.cluster_objects", return_value=objects(REMOVABLE)):
            client = self.editor()
            listing = client.get("/waf?view=exceptions").text
            self.assertIn(">/first<", listing)
            self.assertIn(">/middle<", listing)
            self.assertLess(listing.index(">/first<"), listing.index(">/middle<"))
            self.assertLess(listing.index(">/middle<"), listing.index(">/last<"))
            removed = listing[listing.rindex("<tr", 0, listing.index(">/middle<")) :].split(
                "</tr>", 1
            )[0]
            self.assertIn('class="exception-removed"', removed)
            self.assertIn(">Removed<", removed)
            self.assertIn('action="/waf/exceptions/undo"', removed)
            self.assertIn(">Undo<", removed)
            self.assertNotIn(">Edit<", removed)
            self.assertNotIn(">Remove<", removed)
            data = {
                "cluster": "alpha",
                "object": "shop",
                "rule": "920350",
                "field": "",
                "path": "/middle",
            }
            refused = client.post("/waf/exceptions/undo", data=data)
            self.assertEqual(refused.status_code, 403)
            self.assertEqual(self.saved, [])
            answer = client.post(
                "/waf/exceptions/undo",
                data={**data, "csrf_token": self.token(client)},
                follow_redirects=False,
            )
        self.assertEqual(answer.status_code, 303)
        self.assertEqual(
            waf.object_exceptions(self.saved[0]["yaml"]),
            waf.object_exceptions(
                waf.without_exception("shop", REMOVABLE, rule=920350, field="", paths=["/first"])
            ),
        )

    def test_undo_of_the_last_removal_clears_the_saved_change(self) -> None:
        self.draft = self.removed_draft("/middle")
        with mock.patch("haprion_ui.db.cluster_objects", return_value=objects(REMOVABLE)):
            client = self.editor()
            answer = client.post(
                "/waf/exceptions/undo?cluster=alpha",
                data={
                    "csrf_token": self.token(client),
                    "cluster": "alpha",
                    "object": "shop",
                    "rule": "920350",
                    "field": "",
                    "path": "/middle",
                },
                follow_redirects=False,
            )
        self.assertEqual(answer.status_code, 303)
        self.assertEqual(answer.headers["location"], "/waf?view=exceptions&cluster=alpha")
        self.assertEqual(self.discarded, [("alpha", "shop", 2)])
        self.assertEqual(self.saved, [])

    def test_an_exception_already_gone_is_answered_on_the_exceptions_page(self) -> None:
        client = self.editor()
        answer = client.post(
            "/waf/exceptions/remove",
            data={
                "csrf_token": self.token(client),
                "cluster": "alpha",
                "object": "shop",
                "rule": "920350",
                "field": "",
                "path": ["/health"],
            },
        )
        self.assertEqual(answer.status_code, 409)
        self.assertIn("text/html", answer.headers["content-type"])
        self.assertIn("that exception is no longer on the proxy", answer.text)
        self.assertIn('role="alert"', answer.text)
        self.assertIn("<h1>WAF logs</h1>", answer.text)
        self.assertEqual(self.saved, [])

    def test_the_saved_notice_leads_to_where_the_change_is_published(self) -> None:
        # Review 26-10-24, 12-04: the editor has no publish; Versions does.
        text = self.editor().get("/waf?saved=shop&in=alpha").text
        self.assertIn('href="/proxies/alpha/shop/edit?open=waf">shop</a>', text)
        self.assertIn('Publish it on <a href="/history">Versions</a>', text)
        self.assertNotIn("Publish it there", text)

    def test_a_reader_is_given_an_admins_drafts_too(self) -> None:
        # A reader reads everything an admin reads: the draft's exceptions included.
        canary = "canary-pentest-for-customer-x"
        document = LOGGING.replace("name: shop", "name: newsite") + (
            "  exceptions: [{rule: 942100, field: 'ARGS:q', paths: [/secret-admin], "
            f"at: '2026-10-02T14:00:00Z', reason: {canary}, by: admin}}]\n"
        )
        draft = ProxyDraft(
            cluster="alpha",
            object_id="newsite",
            yaml=document,
            base_version=None,
            base_hash="",
            revision=1,
            updated_by="admin",
            updated_at=SEEN,
            deleted=False,
            stage="draft",
            replaces=None,
        )
        with mock.patch("haprion_ui.waf_work.settled_drafts", return_value=[draft]):
            admin = self.editor().get("/waf?view=exceptions").text
            self.account = replace(self.account, role="reader")
            client = self.editor()
            reader = client.get("/waf?view=exceptions").text
        self.assertIn(canary, admin)
        self.assertIn(canary, reader)
        # Read, not changed: the removal form is the admin's.
        self.assertIn("/waf/exceptions/remove", admin)
        self.assertNotIn("/waf/exceptions/remove", reader)

    def test_show_offers_the_virtual_patches_while_the_feature_is_on(self) -> None:
        document = SHOP + "waf: {mode: block, observe: 2, virtual_patching: block}\n"
        rows = [finding(), finding(942430, observed=True), finding(0, "", patch=PATCH)]
        off = FeatureSwitch(features.VIRTUAL_PATCHING, False, {}, datetime.now(UTC), None)
        link = "show=patches"
        with (
            mock.patch("haprion_ui.db.cluster_objects", return_value=objects(document)),
            mock.patch("haprion_ui.db.waf_findings", return_value=rows),
            mock.patch("haprion_ui.db.vpatch_rules", return_value=[]),
        ):
            page = self.editor().get("/waf?show=patches").text
            self.assertIn(f'{link}" class="is-current" aria-current="true"', page)
            self.assertIn("Findings <b>1</b>", page)
            names = ("All", "Virtual patches", "CRS blocking", "Observed")
            places = [page.index(f"<span>{name}</span>") for name in names]
            self.assertEqual(places, sorted(places))
            self.assertIn(f"patch={PATCH}&amp;", page)
            self.assertNotIn("rule=942100&amp;", page)
            self.assertNotIn("rule=942430&amp;", page)
            # The rule set's own: the patches' are under theirs (seen 26-12-22, the two were the same).
            page = self.editor().get("/waf?show=blocking").text
            self.assertIn("Findings <b>1</b>", page)
            self.assertIn("rule=942100&amp;", page)
            self.assertNotIn(f"patch={PATCH}&amp;", page)
            for view in ("findings", "requests"):
                self.assertIn(link, self.editor().get(f"/waf?view={view}").text)
            self.assertNotIn(link, self.editor().get("/waf?view=exceptions").text)

            self.switches = {features.VIRTUAL_PATCHING: off}
            page = self.editor().get("/waf?show=patches").text
        self.assertNotIn(link, page)
        self.assertNotIn("Virtual patches<", page)
        # An old link to it shows everything.
        self.assertIn("Findings <b>3</b>", page)

    def test_a_cut_list_of_findings_says_so(self) -> None:
        cut = WafFindings([finding()])
        cut.truncated_blocking = True
        with mock.patch("haprion_ui.db.waf_findings", return_value=cut):
            self.assertIn("Only the newest findings are shown", self.editor().get("/waf").text)
        self.assertNotIn("Only the newest findings are shown", self.editor().get("/waf").text)

    def test_a_cut_is_said_only_where_the_shown_class_was_cut(self) -> None:
        """Review 2026-12-06 R02: the observed noise was cut, and Blocking still said so."""

        cut = WafFindings([finding(), finding(942430, observed=True)])
        cut.truncated_observed = True
        notice = "Only the newest findings are shown"
        with mock.patch("haprion_ui.db.waf_findings", return_value=cut):
            said = {
                show: notice in self.editor().get("/waf", params={"show": show}).text
                for show in ("all", "blocking", "observed", "patches")
            }
        self.assertEqual(said, {"all": True, "blocking": False, "observed": True, "patches": False})

    def test_the_exceptions_tab_says_when_its_findings_were_cut(self) -> None:
        """Review 2026-12-06 O1-04: Not working is read from the same rows, whatever Show says."""

        notice = "Not working is read from the newest findings only"
        whole = WafFindings([finding()])
        cut = WafFindings([finding()])
        cut.truncated_blocking = True
        document = LOGGING + "  exceptions: [{rule: 920350, paths: [/health]}]\n"
        said = {}
        for name, rows in (("whole", whole), ("cut", cut)):
            with (
                mock.patch("haprion_ui.db.waf_findings", return_value=rows),
                mock.patch("haprion_ui.db.cluster_objects", return_value=objects(document)),
            ):
                said[name] = notice in self.editor().get("/waf?view=exceptions").text
        self.assertEqual(said, {"whole": False, "cut": True})

    def test_the_cut_notice_is_not_shown_under_no_exception(self) -> None:
        """Review 2026-12-06 O2-06: Not working has nothing to say where there is no exception."""

        cut = WafFindings([finding()])
        cut.truncated_blocking = True
        with mock.patch("haprion_ui.db.waf_findings", return_value=cut):
            listing = self.editor().get("/waf?view=exceptions").text
        self.assertIn("No proxy has an exception.", listing)
        self.assertNotIn("Not working is read from the newest findings only", listing)

    def test_a_reader_sees_findings_and_changes_nothing(self) -> None:
        self.account = replace(self.account, role="reader")
        client = self.editor()
        text = client.get("/waf").text
        self.assertIn("<h3>shop</h3>", text)
        self.assertNotIn("Allow…", text)
        self.assertNotIn("Edit object", text)
        answer = client.post(
            "/waf/allow",
            data={
                "csrf_token": self.token(client),
                "cluster": "alpha",
                "object": "shop",
                "rule": "942100",
                "scope": "object",
            },
        )
        self.assertEqual(answer.status_code, 403)
        self.assertEqual(self.saved, [])


if __name__ == "__main__":
    unittest.main()
