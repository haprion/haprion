"""The WAF's findings and exceptions over the API: what the WAF page's two views build (B416)."""

from __future__ import annotations

import unittest
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest import mock

from haprion import crs

from haprion_ui import waf
from haprion_ui.db import ProxyDraft, WafCounted, WafFindings
from tests.test_api import ApiTestCase
from tests.test_editor_page import OBJECTS
from tests.test_waf_page import CATALOG, LOGGING, SEEN, AnExceptionThatDoesNotWork, finding


def objects_with(document: str) -> Any:
    result = dict(OBJECTS.result, objects=[dict(OBJECTS.result["objects"][0], document=document)])
    return [replace(OBJECTS, result=result)]


class WafCase(ApiTestCase):
    document = LOGGING
    findings = [finding(), finding(920350, "", ("/health", "/status"), matched="192.0.2.10")]
    reached: dict[datetime, datetime] = {}

    def setUp(self) -> None:
        super().setUp()
        counted = self.counted()
        for target, value in (
            ("haprion_ui.db.cluster_objects", objects_with(self.document)),
            ("haprion_ui.db.waf_findings", self.findings),
            ("haprion_ui.db.waf_verdicts", {("alpha", "shop"): (14, 3)}),
            ("haprion_ui.db.waf_observed", {}),
            ("haprion_ui.db.waf_request_count", 1297),
            ("haprion_ui.db.waf_counted", counted),
            ("haprion_ui.db.deploys_carrying", self.reached),
            ("haprion_ui.waf_work.settled_drafts", []),
            ("haprion.crs.installed_catalog", CATALOG),
        ):
            patch = mock.patch(target, return_value=value)
            patch.start()
            self.addCleanup(patch.stop)

    def counted(self) -> dict[Any, WafCounted]:
        return {}

    def get(self, path: str, cluster: str = "alpha", **token: Any) -> Any:
        secret = self.issue(**token)
        return self.api().get(
            f"/api/v1/clusters/{cluster}/waf/{path}", headers={"Authorization": f"Bearer {secret}"}
        )


class TheFindingsOfAnObjectWithAnApplication(WafCase):
    """B569: the application whose rule set exceptions the object runs, by its code."""

    document = LOGGING.replace("waf:\n", "waf:\n  application: nextcloud\n")

    def test_the_object_names_its_application(self) -> None:
        self.assertIn("application: nextcloud", self.document)
        objects = self.get("findings").json()["result"]["objects"]
        self.assertEqual(objects[0]["application"], "nextcloud")


class TheFindings(WafCase):
    def test_findings_per_object_and_rule(self) -> None:
        response = self.get("findings")
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual((body["operation"], body["cluster"]), ("waf_findings", "alpha"))
        self.assertEqual(
            body["result"],
            {
                "days": 7,
                "truncated": False,
                "truncated_blocking": False,
                "truncated_observed": False,
                "objects": [
                    {
                        "object": "shop",
                        "mode": "log",
                        "virtual_patching": "off",
                        "requests_judged": 14,
                        "clients": 3,
                        "observe": None,
                        "requests_observed": 0,
                        "clients_observed": 0,
                        "application": None,
                        "findings": [
                            {
                                "rule": 942100,
                                "patch": None,
                                "cves": [],
                                "kind": "SQL injection",
                                "explanation": waf.kind(942)[1],
                                "message": CATALOG[942100].message,
                                "severity": "critical",
                                "field": "ARGS:q",
                                "field_label": "q",
                                "matched": "1' OR 1=1--",
                                "paths": ["/search"],
                                "more_paths": 0,
                                "requests": 11,
                                "clients": 2,
                                "last_seen": SEEN.isoformat(),
                                "in_draft": False,
                                "not_working": False,
                                "observed": False,
                                "level": CATALOG[942100].paranoia,
                            },
                            {
                                "rule": 920350,
                                "patch": None,
                                "cves": [],
                                "kind": "Protocol",
                                "explanation": waf.kind(920)[1],
                                "message": CATALOG[920350].message,
                                "severity": "warning",
                                "field": "",
                                "field_label": "",
                                "matched": "192.0.2.10",
                                "paths": ["/health", "/status"],
                                "more_paths": 0,
                                "requests": 11,
                                "clients": 2,
                                "last_seen": SEEN.isoformat(),
                                "in_draft": False,
                                "not_working": False,
                                "observed": False,
                                "level": CATALOG[920350].paranoia,
                            },
                        ],
                    }
                ],
            },
        )

    def test_no_findings_is_an_empty_list(self) -> None:
        with mock.patch("haprion_ui.db.waf_findings", return_value=[]):
            self.assertEqual(
                self.get("findings").json()["result"],
                {
                    "days": 7,
                    "truncated": False,
                    "truncated_blocking": False,
                    "truncated_observed": False,
                    "objects": [],
                },
            )

    def test_exceptions_are_empty_where_the_objects_carry_none(self) -> None:
        self.assertEqual(
            self.get("exceptions").json()["result"],
            {"days": 7, "truncated": False, "exceptions": []},
        )


class TheExceptions(WafCase):
    document = AnExceptionThatDoesNotWork.STORED
    findings = [finding()]
    reached = {AnExceptionThatDoesNotWork.MADE: AnExceptionThatDoesNotWork.DEPLOYED}

    def counted(self) -> dict[Any, WafCounted]:
        [scope] = waf.counter_scopes({("alpha", "shop"): self.document}, CATALOG)
        return {scope: WafCounted(5, 2, SEEN)}

    def test_a_finding_an_exception_covers_is_said_not_to_work(self) -> None:
        [card] = self.get("findings").json()["result"]["objects"]
        [shown] = card["findings"]
        # Covered by a published exception, and matched after it reached the nodes.
        self.assertEqual(
            (shown["rule"], shown["not_working"], shown["in_draft"]), (942100, True, False)
        )

    def test_exceptions_with_what_each_let_through(self) -> None:
        response = self.get("exceptions")
        body = response.json()
        self.assertEqual((body["operation"], body["cluster"]), ("waf_exceptions", "alpha"))
        self.assertEqual(
            body["result"],
            {
                "days": 7,
                "truncated": False,
                "exceptions": [
                    {
                        "object": "shop",
                        "rule": 942100,
                        "patch": None,
                        "cves": [],
                        "kind": "SQL injection",
                        "explanation": waf.kind(942)[1],
                        "message": CATALOG[942100].message,
                        "severity": "critical",
                        "field": "ARGS:q",
                        "paths": ["/search"],
                        "reason": "sync",
                        "added_by": None,
                        "added_at": "2026-10-02T14:00:00+00:00",
                        "in_draft": False,
                        "not_working": True,
                        "covered_by": None,
                        "not_read": None,
                        "let_through": {
                            "counted": True,
                            "requests": 5,
                            "clients": 2,
                            "last_seen": SEEN.isoformat(),
                            "counted_from": None,
                        },
                    }
                ],
            },
        )

    def test_the_api_still_lists_only_exceptions_in_the_saved_document(self) -> None:
        draft = ProxyDraft(
            cluster="alpha",
            object_id="shop",
            yaml=LOGGING,
            base_version=1,
            base_hash=OBJECTS.result["commit"],
            revision=1,
            updated_by="admin",
            updated_at=SEEN,
            deleted=False,
            stage="saved",
            replaces=None,
        )
        with mock.patch("haprion_ui.waf_work.settled_drafts", return_value=[draft]):
            self.assertEqual(self.get("exceptions").json()["result"]["exceptions"], [])

    def test_an_exception_another_covers_says_by_which(self) -> None:
        """B597: the wider exception's words, null for the one that covers."""

        document = LOGGING + (
            "  exceptions: [{rule: 942100, field: 'ARGS:q', paths: [/search]}, {rule: 942100}]\n"
        )
        with mock.patch("haprion_ui.db.cluster_objects", return_value=objects_with(document)):
            listed = self.get("exceptions").json()["result"]["exceptions"]
        self.assertEqual(
            [(e["field"], e["covered_by"]) for e in listed],
            [("ARGS:q", "Everywhere on shop"), (None, None)],
        )

    @unittest.skipIf(crs.installed_reads() is None, "the rule set is not installed here")
    def test_an_exception_on_a_collection_its_rule_does_not_read_says_so(self) -> None:
        """B605: 942100 reads ARGS; an exception on ARGS_GET:q lets nothing through."""

        document = LOGGING + (
            "  exceptions: [{rule: 942100, field: 'ARGS_GET:q'}, {rule: 942100, field: 'ARGS:q'}]\n"
        )
        with mock.patch("haprion_ui.db.cluster_objects", return_value=objects_with(document)):
            listed = self.get("exceptions").json()["result"]["exceptions"]
        self.assertEqual(
            [(e["field"], e["not_read"]) for e in listed],
            [
                (
                    "ARGS_GET:q",
                    "Rule 942100 reads ARGS, ARGS_NAMES, REQUEST_COOKIES, REQUEST_COOKIES_NAMES, "
                    "REQUEST_HEADERS, not ARGS_GET, so an exception for ARGS_GET:q would change "
                    "nothing",
                ),
                ("ARGS:q", None),
            ],
        )

    def test_each_route_stays_in_its_cluster(self) -> None:
        for path in ("findings", "exceptions"):
            for cluster, token in (("alpha", {"clusters": ["beta"]}), ("gamma", {})):
                with self.subTest(path=path, cluster=cluster):
                    response = self.get(path, cluster=cluster, **token)
                    self.assertEqual(response.status_code, 404)
                    self.assertEqual(response.json()["error"]["code"], "not_found")

    def test_a_token_limited_to_objects_sees_only_those(self) -> None:
        for path, key in (("findings", "objects"), ("exceptions", "exceptions")):
            with self.subTest(path=path):
                self.assertNotEqual(self.get(path).json()["result"][key], [])
                self.assertEqual(self.get(path, objects=["intranet"]).json()["result"][key], [])


class TheMomentAnExceptionWasAdded(WafCase):
    """`added_at` is a time or null, whatever the document holds."""

    findings: list[Any] = []
    base = LOGGING + "  exceptions: [{{rule: 942100{extra}}}]\n"

    def added(self, extra: str) -> dict[str, Any]:
        document = self.base.format(extra=extra)
        with mock.patch("haprion_ui.db.cluster_objects", return_value=objects_with(document)):
            exceptions: list[dict[str, Any]] = self.get("exceptions").json()["result"]["exceptions"]
        [shown] = exceptions
        return shown

    def test_a_form_written_time_with_z_is_iso_with_an_offset(self) -> None:
        self.assertEqual(
            self.added(", at: '2026-10-02T14:00:00Z'")["added_at"], "2026-10-02T14:00:00+00:00"
        )

    def test_an_unquoted_time_that_yaml_reads_as_a_date_is_iso_too(self) -> None:
        self.assertEqual(
            self.added(", at: 2026-10-02T14:00:00Z")["added_at"], "2026-10-02T14:00:00+00:00"
        )

    def test_a_missing_or_unreadable_time_is_null_and_so_is_an_empty_text(self) -> None:
        for extra in ("", ", at: ''", ", at: yesterday"):
            with self.subTest(extra=extra):
                shown = self.added(extra)
                self.assertIsNone(shown["added_at"])
                self.assertEqual(
                    (shown["added_by"], shown["reason"], shown["field"]), (None, None, None)
                )


#
# A string only the draft holds. An admin's unfinished work is for `write`
# (B417); a `read` token that is handed it has been given more than the
# objects list gives it.
#
CANARY = "canary-pentest-for-customer-x"
DRAFT = LOGGING.replace("name: shop", "name: newsite") + (
    "  exceptions: [{rule: 942100, field: 'ARGS:q', paths: [/secret-admin], "
    f"at: '2026-10-02T14:00:00Z', reason: {CANARY}, by: admin}}]\n"
)


class TheDraftsOfAnAdmin(WafCase):
    def setUp(self) -> None:
        super().setUp()
        draft = ProxyDraft(
            cluster="alpha",
            object_id="newsite",
            yaml=DRAFT,
            base_version=None,
            base_hash="",
            revision=1,
            updated_by="admin",
            updated_at=datetime(2026, 10, 2, 14, 0, tzinfo=UTC),
            deleted=False,
            stage="draft",
            replaces=None,
        )
        patch = mock.patch("haprion_ui.waf_work.settled_drafts", return_value=[draft])
        patch.start()
        self.addCleanup(patch.stop)

    def test_a_read_token_is_given_it_as_a_write_token_is(self) -> None:
        for level in ("read", "write"):
            with self.subTest(level=level):
                response = self.get("exceptions", level=level)
                self.assertEqual(response.status_code, 200)
                self.assertIn(CANARY, response.text)
                [row] = [
                    r for r in response.json()["result"]["exceptions"] if r["object"] == "newsite"
                ]
                self.assertTrue(row["in_draft"])

    def test_the_findings_are_the_same_for_both_levels(self) -> None:
        read, write = (self.get("findings", level=level) for level in ("read", "write"))

        self.assertEqual((read.status_code, write.status_code), (200, 200))
        self.assertEqual(read.json()["result"], write.json()["result"])

    def test_a_block_token_reads_none_of_it(self) -> None:
        for path in ("exceptions", "findings"):
            with self.subTest(path=path):
                self.assertEqual(self.get(path, level="block").status_code, 403)


class TheFindingsThatWereCut(WafCase):
    def test_a_cut_is_said(self) -> None:
        cut = WafFindings(self.findings)
        cut.truncated_observed = True
        with mock.patch("haprion_ui.db.waf_findings", return_value=cut):
            result = self.get("findings").json()["result"]
        # Review 2026-12-06 O1-03: only the observed ones were cut, which a reader
        # who cares about what blocks must be able to tell from a hole.
        self.assertEqual(
            (result["truncated"], result["truncated_blocking"], result["truncated_observed"]),
            (True, False, True),
        )

    def test_the_schema_does_not_say_the_observed_level_logs(self) -> None:
        # Review 2026-12-06 O1-06.
        schema = (
            Path(__file__).parents[1] / "src/haprion_ui/api/schemas/waf_findings.schema.json"
        ).read_text(encoding="utf-8")
        self.assertIn("run beside the blocking ones and do not block", schema)
        self.assertNotIn("rules log and do not block", schema)

    def test_a_cut_of_the_blocking_ones_is_said_apart(self) -> None:
        cut = WafFindings(self.findings)
        cut.truncated_blocking = True
        with mock.patch("haprion_ui.db.waf_findings", return_value=cut):
            result = self.get("findings").json()["result"]
        self.assertEqual(
            (result["truncated"], result["truncated_blocking"], result["truncated_observed"]),
            (True, True, False),
        )

    def test_a_cut_is_said_where_the_exceptions_read_not_working(self) -> None:
        # Review 2026-12-06 O2-04: not_working is read from the same cut rows as the page's.
        for flag in ("truncated_blocking", "truncated_observed"):
            with self.subTest(flag=flag):
                cut = WafFindings(self.findings)
                setattr(cut, flag, True)
                with mock.patch("haprion_ui.db.waf_findings", return_value=cut):
                    result = self.get("exceptions").json()["result"]
                self.assertTrue(result["truncated"])

    def test_the_request_count_is_not_asked_for(self) -> None:
        with mock.patch("haprion_ui.db.waf_request_count") as counted:
            self.get("findings")
            self.get("exceptions")
        counted.assert_not_called()


class AnExceptionThatLetsNothingThrough(WafCase):
    """B605: the API's `let_through` follows the table: nothing counted for an exception that changes nothing."""

    document = LOGGING + (
        "  exceptions: [{rule: 942100, field: 'ARGS_GET:q'}, {rule: 942100, field: 'ARGS:q'}]\n"
    )
    findings = [finding()]

    def counted(self) -> dict[Any, WafCounted]:
        return {
            scope: WafCounted(5, 2, SEEN)
            for scope in waf.counter_scopes({("alpha", "shop"): self.document}, CATALOG)
        }

    def test_what_it_let_through_is_not_counted_and_the_other_is(self) -> None:
        with mock.patch("haprion.crs.installed_reads", return_value={942100: {"ARGS": None}}):
            listed = self.get("exceptions").json()["result"]["exceptions"]
        self.assertEqual(
            [(e["field"], bool(e["not_read"]), e["let_through"]) for e in listed],
            [
                (
                    "ARGS_GET:q",
                    True,
                    {
                        "counted": False,
                        "requests": 0,
                        "clients": 0,
                        "last_seen": None,
                        "counted_from": None,
                    },
                ),
                (
                    "ARGS:q",
                    False,
                    {
                        "counted": True,
                        "requests": 5,
                        "clients": 2,
                        "last_seen": SEEN.isoformat(),
                        "counted_from": None,
                    },
                ),
            ],
        )
