"""B605 on every path that saves a WAF exception: a new one on a collection its rule does not read is refused.

The editor, the API, *Allow* and *Edit* all hold a new exception to what the
rule reads; one an object already carries is read as before, on every path.
"""

from __future__ import annotations

import ast
import json
import re
import unittest
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest import mock

from tests.test_api_changes import ChangesTestCase, saved_row
from tests.test_editor_page import OBJECTS, SHOP

READS = {942100: {"ARGS": None}, 921151: {"ARGS_GET": None}}
UNREAD = {"rule": 942100, "field": "ARGS_GET:z"}
READ = {"rule": 942100, "field": "ARGS:q"}
SENTENCE = (
    "rule 942100 reads ARGS, not ARGS_GET, so an exception for ARGS_GET:z would change nothing"
)


def with_waf(*exceptions: dict[str, Any]) -> str:
    listing = "".join(
        f"  - rule: {e['rule']}\n    field: {e['field']}\n    by: operator\n"
        "    at: '2026-12-18T10:00:00Z'\n"
        for e in exceptions
    )
    return SHOP + "waf:\n  mode: block\n  exceptions:\n" + listing


class EveryPathThatSavesAnException(ChangesTestCase):
    STORED = with_waf(READ)

    def setUp(self) -> None:
        super().setUp()
        self.holds(self.STORED)
        patch = mock.patch("haprion.crs.installed_reads", return_value=READS)
        patch.start()
        self.addCleanup(patch.stop)
        others: tuple[tuple[str, Any], ...] = (
            ("haprion_ui.db.waf_findings", []),
            ("haprion_ui.db.waf_verdicts", {}),
            ("haprion_ui.db.waf_observed", {}),
            ("haprion_ui.db.waf_request_count", 0),
            ("haprion_ui.db.waf_counted", {}),
            ("haprion_ui.db.waf_finding_matched", ""),
            ("haprion_ui.db.waf_counted_parts", []),
        )
        for target, value in others:
            patch = mock.patch(target, return_value=value)
            patch.start()
            self.addCleanup(patch.stop)

    def holds(self, document: str) -> None:
        """The cluster's stored object is `document`."""

        stored = replace(
            OBJECTS,
            result=dict(
                OBJECTS.result, objects=[dict(OBJECTS.result["objects"][0], document=document)]
            ),
        )
        patch = mock.patch("haprion_ui.db.cluster_objects", return_value=[stored])
        patch.start()
        self.addCleanup(patch.stop)

    # One entry for each way the interface or the API saves an exception: it posts `exceptions`
    # as the object's whole list (or, for the dialogs, adds the last of them) and answers whether
    # it was refused, with the page's own text.

    def by_the_editor(self, exceptions: list[dict[str, Any]]) -> tuple[bool, str]:
        client = self.editor()
        answer = self.submit(
            client,
            "/proxies/alpha/shop/edit",
            action="save",
            waf_mode="block",
            waf_exceptions=json.dumps([{**e} for e in exceptions]),
        )
        return answer.status_code != 303, answer.text

    def by_the_api(self, exceptions: list[dict[str, Any]]) -> tuple[bool, str]:
        answer = self.send("PUT", "/clusters/alpha/objects/shop", body=with_waf(*exceptions))
        return answer.status_code != 200, answer.text

    def by_allow(self, exceptions: list[dict[str, Any]]) -> tuple[bool, str]:
        client = self.editor()
        new = exceptions[-1]
        answer = client.post(
            "/waf/allow",
            data={
                "csrf_token": self.token(client),
                "cluster": "alpha",
                "object": "shop",
                "rule": str(new["rule"]),
                "field": new["field"],
                "scope": "field",
            },
            follow_redirects=False,
        )
        return answer.status_code != 303, answer.text

    WAYS = ("by_the_editor", "by_the_api", "by_allow")

    def test_a_new_exception_on_a_collection_its_rule_does_not_read_is_refused_on_every_path(
        self,
    ) -> None:
        for way in self.WAYS:
            with self.subTest(way=way):
                self.changes.clear()
                self.saved.clear()
                refused, text = getattr(self, way)([READ, UNREAD])
                self.assertTrue(refused, text)
                self.assertIn(SENTENCE, text.replace("&gt;", ">"))
                self.assertEqual(self.saved, [], way)

    def test_a_new_exception_on_a_collection_its_rule_reads_is_saved_on_every_path(self) -> None:
        new = {"rule": 942100, "field": "ARGS:other"}
        for way in self.WAYS:
            with self.subTest(way=way):
                self.saved.clear()
                refused, text = getattr(self, way)([READ, new])
                self.assertFalse(refused, text)
                self.assertEqual(len(self.saved), 1, way)

    def test_an_exception_the_object_already_has_is_read_as_before_on_every_path(self) -> None:
        # The object carries an unread exception already (made before the check, or before a rule
        # set upgrade): saving it again, or adding a good one beside it, is not refused.
        self.holds(with_waf(READ, UNREAD))
        added = {"rule": 942100, "field": "ARGS:other"}
        for way in self.WAYS:
            with self.subTest(way=way):
                self.saved.clear()
                refused, text = getattr(self, way)([READ, UNREAD, added])
                self.assertFalse(refused, text)
                self.assertEqual(len(self.saved), 1, way)

    def test_the_editor_does_not_say_of_a_stored_exception_that_it_is_new(self) -> None:
        # Opened, and answered to Check: the page's own check reads the stored object too.
        self.holds(with_waf(READ, UNREAD))
        client = self.editor()
        pages = [
            client.get("/proxies/alpha/shop/edit"),
            self.submit(
                client,
                "/proxies/alpha/shop/edit",
                action="check",
                waf_mode="block",
                waf_exceptions=json.dumps([READ, UNREAD]),
            ),
        ]
        for page in pages:
            self.assertEqual(page.status_code, 200)
            # Said as a warning (B605), not as a refusal of something new.
            self.assertNotIn(".waf.exceptions[", page.text)
            self.assertNotIn("This proxy was refused", page.text)
            self.assertIn("data-unread-exception", page.text)

    def test_a_rename_in_the_editor_keeps_what_the_object_already_had(self) -> None:
        # B606: the editor renames the same object, so its stored unread exception is not new.
        self.holds(with_waf(READ, UNREAD))
        client = self.editor()
        answer = self.submit(
            client,
            "/proxies/alpha/shop/edit",
            action="save",
            name="bazaar",
            waf_mode="block",
            waf_exceptions=json.dumps([READ, UNREAD]),
        )
        self.assertEqual(answer.status_code, 303, answer.text)
        self.assertEqual(self.saved[-1]["object_id"], "bazaar")
        self.assertEqual(self.saved[-1]["replaces"], "shop")
        # A new unread exception beside it is still refused.
        self.saved.clear()
        answer = self.submit(
            client,
            "/proxies/alpha/shop/edit",
            action="save",
            name="bazaar",
            waf_mode="block",
            waf_exceptions=json.dumps([READ, UNREAD, {"rule": 942100, "field": "ARGS_GET:y"}]),
        )
        self.assertNotEqual(answer.status_code, 303)
        self.assertEqual(self.saved, [])

    def test_a_saved_rename_is_read_against_what_the_object_had_on_every_path(self) -> None:
        """O3-P3-2 (B606): `bazaar` replaces `shop`, which carries an unread exception. Open it,
        press Check, or put it through the API: the exception is the one it already had."""

        self.holds(with_waf(READ, UNREAD))
        document = with_waf(READ, UNREAD).replace("name: shop", "name: bazaar")
        self.rows = [saved_row(object_id="bazaar", yaml=document, replaces="shop")]
        client = self.editor()
        page = self.submit(
            client,
            "/proxies/alpha/bazaar/edit",
            action="check",
            name="bazaar",
            saved_revision="3",
            waf_mode="block",
            waf_exceptions=json.dumps([READ, UNREAD]),
        )
        self.assertEqual(page.status_code, 200)
        self.assertNotIn(".waf.exceptions[", page.text)
        self.assertNotIn("This proxy was refused", page.text)
        api = self.send("PUT", "/clusters/alpha/objects/bazaar", body=document)
        self.assertEqual(api.status_code, 200, api.text)
        # A new one beside it is still new, under the new name too.
        worse = with_waf(READ, UNREAD, {"rule": 942100, "field": "ARGS_GET:y"}).replace(
            "name: shop", "name: bazaar"
        )
        refused = self.send("PUT", "/clusters/alpha/objects/bazaar", body=worse)
        self.assertEqual(refused.status_code, 400, refused.text)

    def test_every_check_of_a_document_says_under_which_name_it_was_stored(self) -> None:
        """A way to check a document that does not pass `stored_name` reads a renamed object under
        its new name, as nothing; so each call is counted here and must pass it."""

        source = Path(__file__).resolve().parents[1] / "src" / "haprion_ui"
        found: dict[str, list[bool]] = {}
        for path in sorted(source.rglob("*.py")):
            for call in ast.walk(ast.parse(path.read_text())):
                if (
                    isinstance(call, ast.Call)
                    and isinstance(call.func, ast.Attribute)
                    and call.func.attr in ("check", "check_document")
                    and isinstance(call.func.value, ast.Name)
                    and call.func.value.id in ("editor_module", "editor")
                ):
                    found.setdefault(str(path.relative_to(source)), []).append(
                        any(keyword.arg == "stored_name" for keyword in call.keywords)
                    )
        self.assertEqual(
            found,
            {"editor_flow.py": [True, True], "api/changes.py": [True]},
        )

    def test_edit_cannot_make_one_either(self) -> None:
        client = self.editor()
        answer = client.post(
            "/waf/exceptions/edit",
            data={
                "csrf_token": self.token(client),
                "cluster": "alpha",
                "object": "shop",
                "rule": "942100",
                "field": "ARGS:q",
                "scope": "c0",
                "kind_c0": "field",
                "field_c0": "ARGS_GET:z",
            },
            follow_redirects=False,
        )
        self.assertEqual(answer.status_code, 409, answer.text)
        self.assertIn("choose where it is let through", answer.text)
        self.assertEqual(self.saved, [])

    def test_no_other_code_saves_an_object_s_document(self) -> None:
        """A new way to save a document has to be listed here, and so be held to the check.

        The editor and the API hold it in `editor.check_document`; the dialogs
        save through `finished_change.apply`, which holds it itself.
        """

        source = Path(__file__).resolve().parents[1] / "src" / "haprion_ui"
        writers = {
            "db.save_change": {"editor_flow.py", "finished_change.py"},
            "save_object_change": {"editor_flow.py", "api/changes.py"},
            "finished_change.apply": {"pages/blocklists.py", "pages/path_lists.py"},
            "finished_change.save": {"waf_work.py"},
        }
        for name, listed in writers.items():
            found = {
                str(path.relative_to(source))
                for path in source.rglob("*.py")
                if re.search(rf"(?<!def ){re.escape(name)}\(", path.read_text())
            }
            with self.subTest(writer=name):
                self.assertEqual(found, listed)


if __name__ == "__main__":
    unittest.main()
