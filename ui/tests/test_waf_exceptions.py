"""WAF exceptions that never cover one another, and *Edit* (B597).

What adding an exception does to the ones an object has, what *Allow…* says of
each choice, narrowing one in place, and the Exceptions table's marks.
"""

from __future__ import annotations

import re
import unittest
from collections.abc import Mapping
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest import mock

import yaml
from haprion import crs, waf_scope
from haprion.config import Vip
from haprion.generate import waf_counter_ids
from haprion.proxy_model import (
    MAX_WAF_EXCEPTION_PATHS,
    WAF_KEYED_FIELDS,
    WafException,
    waf_field_key,
    waf_path_covers,
)

from haprion_ui import editor as editor_module
from haprion_ui import preview, waf
from haprion_ui.db import CounterScope, WafCounted, WafCountedPart, WafCountedParts
from tests.test_editor_page import SHOP, EditorTestCase
from tests.test_waf_page import CATALOG, finding, objects

OLD: dict[str, Any] = {"by": "old", "at": "2026-10-01T08:00:00Z"}
NEW: dict[str, Any] = {"by": "new", "at": "2026-12-18T10:00:00Z"}


def document(
    *exceptions: dict[str, Any], mode: str = "log", paranoia: int = 1, observe: int | None = None
) -> str:
    block: dict[str, Any] = {"mode": mode, "exceptions": list(exceptions)}
    if paranoia != 1:
        block["paranoia"] = paranoia
    if observe is not None:
        block["observe"] = observe
    return SHOP + yaml.safe_dump({"waf": block})


def listed(text: str) -> list[dict[str, Any]]:
    return list(yaml.safe_load(text)["waf"].get("exceptions", []))


def exception(rule: int = 942100, field: str = "", paths: tuple[str, ...] = (), **more: Any) -> Any:
    made: dict[str, Any] = {"rule": rule}
    if field:
        made["field"] = field
    if paths:
        made["paths"] = list(paths)
    return {**made, **more}


class AddingOneExceptionMoreNeverLeavesOneCoveringAnother(unittest.TestCase):
    def test_what_another_covers_changes_nothing_and_says_by_which(self) -> None:
        for existing, new in (
            (exception(), exception(field="ARGS:q", paths=("/a",))),
            (exception(field="ARGS:q"), exception(field="ARGS:q", paths=("/a",))),
            (exception(paths=("/a", "/b")), exception(paths=("/b",))),
            (exception(paths=("/api/*/x",)), exception(paths=("/api/1/x",))),
        ):
            with self.subTest(existing=existing, new=new):
                text = document(existing)
                result, plan = waf.planned_exception("shop", text, {**new, **NEW})
                self.assertEqual(result, text)
                self.assertEqual(plan.kind, "covered")
                self.assertEqual(len(plan.others), 1)
                self.assertEqual(waf.planned_exception("shop", text, {**new, **NEW})[0], text)

    def test_the_same_rule_and_field_on_paths_goes_into_the_list_in_its_place(self) -> None:
        text = document(
            exception(920350),
            exception(field="ARGS:q", paths=("/b",), reason="old reason", **OLD),
            exception(942431, paths=("/z",)),
        )
        result = listed(
            waf.planned_exception("shop", text, exception(field="ARGS:q", paths=("/a",), **NEW))[0]
        )
        self.assertEqual([e["rule"] for e in result], [920350, 942100, 942431])
        merged = result[1]
        self.assertEqual(merged["paths"], ["/a", "/b"])
        # Made now: *Not working* is measured from `at`, and a hit before it is no sign.
        self.assertEqual((merged["by"], merged["at"]), ("new", NEW["at"]))
        self.assertEqual(merged["reason"], "old reason")
        said = waf.planned_exception(
            "shop", text, exception(field="ARGS:q", paths=("/a",), reason="new reason", **NEW)
        )[0]
        self.assertEqual(listed(said)[1]["reason"], "new reason")

    def test_without_a_field_the_paths_merge_too(self) -> None:
        text = document(exception(paths=("/b",), **OLD))
        [merged] = listed(waf.planned_exception("shop", text, exception(paths=("/a",), **NEW))[0])
        self.assertEqual((merged["paths"], merged["by"]), (["/a", "/b"], "new"))

    def test_a_field_and_none_are_not_merged(self) -> None:
        text = document(exception(field="ARGS:q", paths=("/b",)))
        result, plan = waf.planned_exception("shop", text, exception(paths=("/a",), **NEW))
        self.assertEqual((plan.kind, len(listed(result))), ("added", 2))

    def test_a_full_list_is_not_merged_into_and_the_new_one_stands_alone(self) -> None:
        full = tuple(f"/p{n:02}" for n in range(MAX_WAF_EXCEPTION_PATHS))
        text = document(exception(paths=full))
        result, plan = waf.planned_exception("shop", text, exception(paths=("/z",), **NEW))
        self.assertEqual(plan.kind, "separate")
        self.assertEqual([e["paths"] for e in listed(result)], [list(full), ["/z"]])
        # One path fewer in the list and it merges to exactly the most.
        text = document(exception(paths=full[:-1]))
        [merged] = listed(waf.planned_exception("shop", text, exception(paths=("/z",), **NEW))[0])
        self.assertEqual(len(merged["paths"]), MAX_WAF_EXCEPTION_PATHS)

    def test_a_full_list_is_passed_by_for_one_with_room(self) -> None:
        full = tuple(f"/p{n:02}" for n in range(MAX_WAF_EXCEPTION_PATHS))
        for before in (
            (exception(field="ARGS:q", paths=full), exception(field="ARGS:q", paths=("/r",))),
            (exception(field="ARGS:q", paths=("/r",)), exception(field="ARGS:q", paths=full)),
        ):
            text = document(*before)
            made, plan = waf.planned_exception(
                "shop", text, exception(field="ARGS:q", paths=("/z",), **NEW)
            )
            with self.subTest(before=[e["paths"][:2] for e in before]):
                self.assertEqual(plan.kind, "merged")
                self.assertEqual(
                    sorted(len(e["paths"]) for e in listed(made)), [2, MAX_WAF_EXCEPTION_PATHS]
                )
        # With no room in any, it stands alone, and says which it passed by.
        text = document(
            exception(field="ARGS:q", paths=full), exception(field="ARGS:q", paths=full[::-1][:20])
        )
        made, plan = waf.planned_exception(
            "shop", text, exception(field="ARGS:q", paths=("/z",), **NEW)
        )
        self.assertEqual((plan.kind, len(listed(made))), ("separate", 3))

    def test_a_path_one_of_the_list_covers_is_left_out_and_what_goes_is_named(self) -> None:
        text = document(exception(field="ARGS:q", paths=("/api/assets/123/thumbnail",), **OLD))
        made, plan = waf.planned_exception(
            "shop", text, exception(field="ARGS:q", paths=("/api/assets/*/thumbnail",), **NEW)
        )
        self.assertEqual([e["paths"] for e in listed(made)], [["/api/assets/*/thumbnail"]])
        self.assertEqual(plan.kind, "merged")
        # B is covered by what the list becomes, and goes: the row says so.
        text = document(
            exception(field="ARGS:q", paths=("/a",)), exception(field="ARGS:q", paths=("/x/1",))
        )
        made, plan = waf.planned_exception(
            "shop", text, exception(field="ARGS:q", paths=("/x/*",), **NEW)
        )
        self.assertEqual([e["paths"] for e in listed(made)], [["/a", "/x/*"]])
        self.assertEqual(plan.removed, ("/x/1",))
        self.assertEqual(
            waf.plan_note(plan), "Added to the exception on /a; replaces the exception on /x/1."
        )

    def test_a_change_leaves_no_exception_or_path_covering_another_and_says_what_went(self) -> None:
        """Every pair and triple of the kinds a dialog makes; the note names all that disappeared."""

        plain = [
            exception(),
            exception(field="ARGS:q"),
            exception(paths=("/a",)),
            exception(paths=("/a", "/b")),
            exception(field="ARGS:q", paths=("/a",)),
            exception(field="ARGS:q", paths=("/api/1/x",)),
            exception(field="ARGS:q", paths=("/api/*/x",)),
            exception(field="ARGS:q", paths=("/c",)),
            exception(920350, paths=("/a",)),
        ]
        coming = [*plain, exception(field="ARGS:q", paths=("/api/*/x", "/api/1/x", "/c"))]

        def scopes(items: list[dict[str, Any]]) -> set[Any]:
            return {waf.item_scope(item) for item in items}

        for first in plain:
            for second in plain:
                for third in coming:
                    text = document(first)
                    for new in (second, third):
                        before = listed(text)
                        text, plan = waf.planned_exception("shop", text, {**new, **NEW})
                        after = listed(text)
                        found = [
                            WafException(e["rule"], e.get("field", ""), tuple(e.get("paths", [])))
                            for e in after
                        ]
                        label = (first, second, third, new)
                        self.assertEqual(waf_scope.covering_exceptions(found), {}, label)
                        for e in after:
                            paths = e.get("paths", [])
                            self.assertFalse(
                                any(a != b and waf_path_covers(a, b) for a in paths for b in paths),
                                label,
                            )
                        if plan.kind == "covered":
                            continue
                        # What is in the list before and not after was merged into, replaced or removed.
                        went = len(scopes(before) - scopes(after))
                        said = len(plan.others) if plan.kind == "replaced" else 0
                        if plan.kind == "merged":
                            said = 1 + len(plan.removed)
                        self.assertEqual(went, said, (label, plan))
                        note = waf.plan_note(plan)
                        if plan.removed:
                            self.assertTrue(
                                note.endswith(f"the exception on {plan.removed[0]}.")
                                if len(plan.removed) == 1
                                else f"{len(plan.removed)} exceptions" in note,
                                (label, note),
                            )

    def test_what_the_new_one_covers_goes_and_it_takes_the_first_ones_place(self) -> None:
        text = document(
            exception(920350),
            exception(field="ARGS:q", paths=("/a",), **OLD),
            exception(942431, paths=("/z",)),
            exception(field="ARGS:q", paths=("/c",), **OLD),
        )
        made, plan = waf.planned_exception("shop", text, exception(field="ARGS:q", **NEW))
        result = listed(made)
        self.assertEqual(plan.kind, "replaced")
        self.assertEqual(len(plan.others), 2)
        self.assertEqual(
            [(e["rule"], e.get("field"), e.get("paths")) for e in result],
            [(920350, None, None), (942100, "ARGS:q", None), (942431, None, ["/z"])],
        )
        self.assertEqual((result[1]["by"], result[1]["at"]), ("new", NEW["at"]))

    def test_the_whole_rule_replaces_every_narrower_one_of_it_only(self) -> None:
        text = document(
            exception(field="ARGS:q"),
            exception(920350, field="ARGS:q"),
            exception(paths=("/a",)),
        )
        result = listed(waf.planned_exception("shop", text, exception(**NEW))[0])
        self.assertEqual(
            [(e["rule"], e.get("field")) for e in result], [(942100, None), (920350, "ARGS:q")]
        )

    def test_no_exception_ends_up_covered_by_another(self) -> None:
        """The invariant, over every pair of the kinds a dialog makes."""

        kinds = [
            exception(),
            exception(field="ARGS:q"),
            exception(field="ARGS:id"),
            exception(paths=("/a",)),
            exception(paths=("/a", "/b")),
            exception(field="ARGS:q", paths=("/a",)),
            exception(field="ARGS:q", paths=("/c",)),
            exception(paths=("/api/*/x",)),
            exception(paths=("/api/1/x",)),
        ]
        for first in kinds:
            for second in kinds:
                for third in kinds:
                    text = document(first)
                    for new in (second, third):
                        text = waf.planned_exception("shop", text, {**new, **NEW})[0]
                    found = [
                        WafException(e["rule"], e.get("field", ""), tuple(e.get("paths", [])))
                        for e in listed(text)
                    ]
                    self.assertEqual(
                        waf_scope.covering_exceptions(found), {}, (first, second, third)
                    )

    def test_a_replaced_exception_leaves_the_counters_of_the_rest_in_their_places(self) -> None:
        text = document(
            exception(field="ARGS:q", paths=("/a",)),
            exception(920350),
            exception(field="ARGS:q", paths=("/c",)),
        )
        result = listed(waf.planned_exception("shop", text, exception(field="ARGS:q", **NEW))[0])
        ids = waf_counter_ids([WafException(e["rule"], e.get("field", "")) for e in result])
        # 942100 now has one exception, in the first slot; 920350 keeps its own.
        self.assertEqual(ids, (300000 + 42100, 300000 + 20350))

    def test_an_object_without_the_engine_takes_none(self) -> None:
        with self.assertRaises(ValueError):
            waf.planned_exception("shop", SHOP, exception(**NEW))[0]


class AnExceptionKeepsItsCounter(unittest.TestCase):
    """26-12-25: the counter was the place in the list, so removing one exception left the
    others on its rule showing 0, and they looked unused."""

    THREE = (
        exception(field="ARGS:a", **OLD),
        exception(field="ARGS:b", **OLD),
        exception(field="ARGS:c", **OLD),
    )

    def counters(self, text: str) -> dict[str, int]:
        scopes = waf.counter_scopes({("alpha", "shop"): text}, {942100: object(), 941100: object()})
        return {scope.field: scope.counter for scope in scopes}

    def without(self, text: str, field: str) -> str:
        return waf.without_exception("shop", text, rule=942100, field=field, paths=())

    def test_removing_one_leaves_the_others_theirs(self) -> None:
        before = self.counters(document(*self.THREE))
        self.assertEqual(before, {"ARGS:a": 342100, "ARGS:b": 442100, "ARGS:c": 542100})

        text = self.without(document(*self.THREE), "ARGS:a")
        self.assertEqual(self.counters(text), {"ARGS:b": 442100, "ARGS:c": 542100})

        text = self.without(text, "ARGS:b")
        self.assertEqual(self.counters(text), {"ARGS:c": 542100})

    def test_the_next_one_made_takes_the_number_left_free(self) -> None:
        text = self.without(document(*self.THREE), "ARGS:b")
        text = waf.planned_exception("shop", text, exception(field="ARGS:d", **NEW))[0]

        self.assertEqual(
            self.counters(text), {"ARGS:a": 342100, "ARGS:c": 542100, "ARGS:d": 442100}
        )
        self.assertEqual([item["counter"] for item in listed(text)], [1, 3, 2])

    def test_one_put_back_beside_the_one_that_took_its_number_moves_nobody(self) -> None:
        published = document(*self.THREE)
        text = self.without(published, "ARGS:b")
        text = waf.planned_exception("shop", text, exception(field="ARGS:d", **NEW))[0]
        text = waf.restore_exception("shop", text, published, rule=942100, field="ARGS:b", paths=())

        found = self.counters(text)
        self.assertEqual((found["ARGS:a"], found["ARGS:c"]), (342100, 542100))
        self.assertEqual(len(set(found.values())), 4)

    def test_removing_and_putting_back_leaves_nothing_to_publish(self) -> None:
        published = document(*self.THREE)
        for field in ("ARGS:a", "ARGS:b", "ARGS:c"):
            with self.subTest(field=field):
                text = self.without(published, field)
                self.assertEqual(
                    waf.restore_exception(
                        "shop", text, published, rule=942100, field=field, paths=()
                    ),
                    published,
                )

    def test_the_form_keeps_them_too(self) -> None:
        fields = preview.waf_fields(yaml.safe_load(document(*self.THREE)))
        left = waf.without_form_exception(fields["waf_exceptions"], 0)
        block = preview.waf_block("block", "deny", "1", left)

        self.assertIsNotNone(block)
        self.assertEqual([item["counter"] for item in (block or {})["exceptions"]], [2, 3])

    def test_one_alone_on_its_rule_says_no_number(self) -> None:
        text = waf.planned_exception(
            "shop", document(exception(field="ARGS:a", **OLD)), exception(rule=941100, **NEW)
        )[0]

        self.assertFalse([item for item in listed(text) if "counter" in item])


class WhatEachChoiceOfAllowSays(unittest.TestCase):
    def choices(self, *existing: dict[str, Any], paths: tuple[str, ...] = ("/a",)) -> Any:
        return waf.allow_choices("shop", list(existing), rule=942100, field="ARGS:q", paths=paths)

    def test_a_choice_that_adds_to_one_says_so(self) -> None:
        found = self.choices(exception(field="ARGS:q", paths=("/b",)))
        # The mock (26-12-18): the choice's label names the field; one on the same field is told
        # by its paths, one on another field (here: none) in full.
        self.assertEqual(found["field_paths"].note, "Added to the exception on /b.")
        self.assertEqual(found["field"].note, "Replaces the exception on /b.")
        self.assertEqual(found["object"].note, "Replaces the exception on parameter q on /b.")
        self.assertEqual(found["paths"].note, "")

    def test_several_replaced_are_counted(self) -> None:
        found = self.choices(
            exception(field="ARGS:q", paths=("/b",)), exception(field="ARGS:q", paths=("/c",))
        )
        self.assertEqual(found["field"].note, "Replaces 2 exceptions.")

    def test_a_path_already_let_through_is_greyed_and_a_choice_with_none_left_is_off(self) -> None:
        found = self.choices(exception(field="ARGS:q", paths=("/a",)), paths=("/a", "/b"))
        self.assertEqual(found["field_paths"].paths, (("/a", True), ("/b", False)))
        self.assertTrue(found["field_paths"].enabled)
        found = self.choices(exception(field="ARGS:q", paths=("/a", "/b")), paths=("/a", "/b"))
        self.assertFalse(found["field_paths"].enabled)
        self.assertEqual(found["field_paths"].paths, (("/a", True), ("/b", True)))

    def test_what_another_covers_whole_is_off_and_names_it(self) -> None:
        found = self.choices(exception(field="ARGS:q"))
        self.assertFalse(found["field"].enabled)
        self.assertEqual(found["field"].note, "Already let through by the exception on every path.")
        self.assertFalse(found["field_paths"].enabled)
        # The whole request is wider than a field: still a choice.
        self.assertTrue(found["paths"].enabled)
        self.assertTrue(found["object"].enabled)

    def test_a_full_list_says_it_stands_alone(self) -> None:
        full = tuple(f"/p{n:02}" for n in range(MAX_WAF_EXCEPTION_PATHS))
        found = self.choices(exception(field="ARGS:q", paths=full))
        self.assertIn("exception of its own", found["field_paths"].note)

    def test_the_notes_are_what_saving_does(self) -> None:
        """Both read `plan_exception`: a note never promises what a save does not do."""

        existing = [exception(field="ARGS:q", paths=("/b",))]
        for scope, new in (
            ("field_paths", exception(field="ARGS:q", paths=("/a",))),
            ("field", exception(field="ARGS:q")),
            ("object", exception()),
        ):
            with self.subTest(scope=scope):
                plan = waf.plan_exception("shop", existing, new)
                self.assertEqual(self.choices(*existing)[scope].note, waf.plan_note(plan))


class NarrowingOneInPlace(unittest.TestCase):
    def edit(self, text: str, narrowed: dict[str, Any], **current: Any) -> Any:
        scope = {"rule": 942100, "field": "", "paths": (), **current}
        return waf.edited_exception("shop", text, narrowed=narrowed, **scope)

    def test_it_keeps_its_place_and_is_made_now(self) -> None:
        text = document(exception(920350), exception(**OLD, reason="why"), exception(942431))
        made, plan = self.edit(text, exception(field="ARGS:q", paths=("/a",), reason="why", **NEW))
        self.assertEqual(plan.kind, "edited")
        self.assertEqual(
            [(e["rule"], e.get("field")) for e in listed(made)],
            [(920350, None), (942100, "ARGS:q"), (942431, None)],
        )
        self.assertEqual((listed(made)[1]["by"], listed(made)[1]["at"]), ("new", NEW["at"]))

    def test_never_wider_than_it_is(self) -> None:
        text = document(exception(field="ARGS:q", paths=("/a",)))
        for wider in (
            exception(),
            exception(field="ARGS:q"),
            exception(field="ARGS:q", paths=("/a", "/b")),
            exception(field="ARGS:id", paths=("/a",)),
        ):
            with self.subTest(wider=wider), self.assertRaises(ValueError):
                self.edit(text, {**wider, **NEW}, field="ARGS:q", paths=("/a",))

    def test_the_same_scope_changes_only_the_reason_and_keeps_who_and_when(self) -> None:
        text = document(exception(paths=("/a",), reason="before", **OLD))
        same, plan = self.edit(
            text, exception(paths=("/a",), reason="before", **NEW), paths=("/a",)
        )
        self.assertEqual((same, plan.kind), (text, "unchanged"))
        made, plan = self.edit(text, exception(paths=("/a",), reason="after", **NEW), paths=("/a",))
        self.assertEqual(plan.kind, "reason")
        [kept] = listed(made)
        self.assertEqual((kept["reason"], kept["by"], kept["at"]), ("after", "old", OLD["at"]))

    def test_one_that_is_gone_is_said_so(self) -> None:
        with self.assertRaisesRegex(ValueError, "that exception is no longer on the proxy"):
            self.edit(document(exception(920350)), exception(**NEW))

    def test_one_another_covers_is_removed_and_the_other_is_named(self) -> None:
        text = document(exception(field="ARGS:q"), exception(paths=("/a", "/b")))
        made, plan = self.edit(
            text, exception(field="ARGS:q", paths=("/a",), **NEW), paths=("/a", "/b")
        )
        self.assertEqual(plan.kind, "covered")
        self.assertEqual(plan.others, ("parameter q, every path",))
        self.assertEqual(listed(made), [exception(field="ARGS:q")])


def part(field: str, path: str, requests: int) -> WafCountedPart:
    return WafCountedPart(field, path, requests)


def current(field: str = "", paths: tuple[str, ...] = ()) -> waf.ObjectException:
    return waf.ObjectException(942100, field, paths, "admin", "2026-10-01T08:00:00Z")


class AFieldIsOneWhateverTheCaseOfItsKey(unittest.TestCase):
    """B602: the engine takes `ARGS:MyParam` and `ARGS:myparam` as one, so everything that compares fields does.

    The log gives a chain's key in lower case; an exception may spell it as
    the request did. Every collection an exception can name, every reader.
    """

    SPELLINGS = [(c, f"{c}:MyParam", f"{c}:myparam") for c in WAF_KEYED_FIELDS]

    def test_the_key_is_compared_without_case_and_the_collection_and_keyless_fields_as_written(
        self,
    ) -> None:
        self.assertEqual(waf_field_key("ARGS:MyParam"), waf_field_key("ARGS:myparam"))
        self.assertNotEqual(waf_field_key("ARGS:q"), waf_field_key("ARGS_GET:q"))
        self.assertNotEqual(waf_field_key("ARGS:q"), waf_field_key("ARGS:r"))
        self.assertNotEqual(waf_field_key("REQUEST_URI"), waf_field_key("REQUEST_URI_RAW"))

    def test_covering_reads_them_as_one(self) -> None:
        for collection, exact, lower in self.SPELLINGS:
            for held, seen in ((exact, lower), (lower, exact)):
                with self.subTest(collection=collection, held=held, seen=seen):
                    one = WafException(942100, held, ("/a",))
                    self.assertTrue(waf_scope.covers(one, 942100, seen, ["/a"]))
                    self.assertTrue(
                        waf_scope.covers_exception(one, WafException(942100, seen, ("/a",)))
                    )
                    self.assertEqual(
                        waf_scope.covering_exceptions(
                            [one, WafException(942100, seen, ("/a", "/b"))]
                        ),
                        {0: 1},
                    )
                    self.assertTrue(
                        waf.let_through([exception(field=held, paths=("/a",))], 942100, seen, "/a")
                    )
                    self.assertFalse(
                        waf.let_through(
                            [exception(field=held, paths=("/a",))],
                            942100,
                            f"{collection}:other",
                            "/a",
                        )
                    )

    def test_adding_merges_into_the_one_with_the_other_spelling(self) -> None:
        for collection, exact, lower in self.SPELLINGS:
            with self.subTest(collection=collection):
                text = document(exception(field=exact, paths=("/b",), **OLD))
                [merged] = listed(
                    waf.planned_exception(
                        "shop", text, exception(field=lower, paths=("/a",), **NEW)
                    )[0]
                )
                self.assertEqual((merged["field"], merged["paths"]), (exact, ["/a", "/b"]))
                covering = document(exception(field=exact))
                result, plan = waf.planned_exception(
                    "shop", covering, exception(field=lower, paths=("/a",), **NEW)
                )
                self.assertEqual((plan.kind, result), ("covered", covering))

    def test_editing_and_removing_find_the_exception_whichever_spelling_names_it(self) -> None:
        for collection, exact, lower in self.SPELLINGS:
            with self.subTest(collection=collection):
                text = document(exception(field=exact, paths=("/a", "/b")))
                made, plan = waf.edited_exception(
                    "shop",
                    text,
                    narrowed=exception(field=lower, paths=("/a",), **NEW),
                    rule=942100,
                    field=lower,
                    paths=("/a", "/b"),
                )
                self.assertEqual(plan.kind, "edited")
                self.assertEqual(listed(made)[0]["paths"], ["/a"])
                gone = waf.without_exception(
                    "shop", text, rule=942100, field=lower, paths=("/b", "/a")
                )
                self.assertEqual(listed(gone), [])

    def test_the_counter_is_found_whichever_spelling_names_it(self) -> None:
        for collection, exact, lower in self.SPELLINGS:
            with self.subTest(collection=collection):
                text = document(exception(field=exact, paths=("/a",)))
                scope = waf.counter_scope_for(
                    ("alpha", "shop"),
                    text,
                    {942100: object()},
                    rule=942100,
                    field=lower,
                    paths=("/a",),
                )
                self.assertIsNotNone(scope)

    def test_edit_offers_one_choice_for_the_two_spellings_with_both_counted(self) -> None:
        for collection, exact, lower in self.SPELLINGS:
            with self.subTest(collection=collection):
                found = waf.edit_choices(
                    current(),
                    [part(exact, "/a", 3), part(lower, "/a", 4), part(f"{collection}:z", "/a", 1)],
                )
                self.assertEqual(
                    [(c.scope, c.field, c.paths, c.note) for c in found[:2]],
                    [
                        ("field_paths", lower, ("/a",), "7 of 8 let through."),
                        ("field_paths", f"{collection}:z", ("/a",), "1 of 8 let through."),
                    ],
                )


class WhatEditOffers(unittest.TestCase):
    PARTS = [
        part("ARGS:json.token", "/flow", 38),
        part("ARGS:query", "/flow", 3),
        part("ARGS:query", "/other", 1),
    ]

    def test_each_part_of_the_request_seen_with_how_much_of_it_it_keeps(self) -> None:
        found = waf.edit_choices(current(), self.PARTS)
        self.assertEqual(
            [(c.scope, c.field, c.paths, c.note, c.checked) for c in found],
            [
                ("field_paths", "ARGS:json.token", ("/flow",), "38 of 42 let through.", False),
                ("field_paths", "ARGS:query", ("/flow", "/other"), "4 of 42 let through.", False),
                ("paths", "", ("/flow", "/other"), "42 of 42 let through.", False),
                ("object", "", (), "", True),
            ],
        )

    def test_the_total_is_all_the_counter_saw_and_a_cut_list_says_at_least(self) -> None:
        """O1-P3-5: the parts beyond the cap are in M, so N is then a lower bound and says so."""

        whole = WafCountedParts(self.PARTS)
        cut = WafCountedParts(self.PARTS)
        cut.unlisted = 58
        self.assertEqual(waf.edit_choices(current(), whole)[0].note, "38 of 42 let through.")
        found = waf.edit_choices(current(), cut)
        self.assertEqual(found[0].note, "At least 38 of 100 let through.")
        self.assertEqual(found[2].note, "At least 42 of 100 let through.")

    def test_a_field_on_paths_keeps_its_own_paths_to_take_some_out(self) -> None:
        [only] = waf.edit_choices(current("ARGS:q", ("/b", "/a")), self.PARTS)
        self.assertEqual(
            (only.scope, only.paths, only.checked), ("field_paths", ("/a", "/b"), True)
        )

    def test_nothing_seen_offers_only_its_own_paths(self) -> None:
        [only] = waf.edit_choices(current("", ("/a", "/b")), [])
        self.assertEqual(
            (only.scope, only.paths, only.note), ("paths", ("/a", "/b"), waf.NOTHING_SEEN)
        )
        self.assertEqual(waf.NOTHING_SEEN, "Nothing let through in the last 7 days.")

    def test_a_field_without_paths_can_be_narrowed_to_the_paths_seen(self) -> None:
        found = waf.edit_choices(current("ARGS:q"), [part("ARGS:q", "/a", 5)])
        self.assertEqual(
            [(c.scope, c.paths, c.checked) for c in found],
            [("field_paths", ("/a",), False), ("field", (), True)],
        )

    def test_a_path_seen_with_ids_is_offered_as_a_pattern(self) -> None:
        uuids = [
            part("ARGS:q", f"/api/assets/{n:08x}-0000-4000-8000-000000000000/thumbnail", 1)
            for n in range(3)
        ]
        [first, *_] = waf.edit_choices(current(), uuids)
        self.assertEqual(first.paths, ("/api/assets/*/thumbnail",))

    def test_a_field_the_engine_would_refuse_is_not_offered(self) -> None:
        found = waf.edit_choices(current(), [part("TX:score", "/a", 9), part("", "/a", 1)])
        self.assertEqual([c.scope for c in found], ["paths", "object"])


class TheNumberUnderAChoiceIsWhatItLetsThrough(unittest.TestCase):
    """P2-1: of what the counter saw, what the choice keeps by its own fields and paths."""

    @staticmethod
    def covers(pattern: str, path: str) -> bool:
        wanted, given = pattern.split("/"), path.split("/")
        return len(wanted) == len(given) and all(
            w == g or (w == "*" and g) for w, g in zip(wanted, given, strict=True)
        )

    def check(self, current: waf.ObjectException, parts: list[WafCountedPart]) -> list[Any]:
        found = waf.edit_choices(current, parts)
        total = sum(p.requests for p in parts)
        for choice in found:
            if choice.checked:
                continue
            kept = sum(
                p.requests
                for p in parts
                if (not choice.field or p.field.lower() == choice.field.lower())
                and any(self.covers(pattern, p.path) for pattern in choice.paths)
            )
            self.assertEqual(choice.note, f"{kept} of {total} let through.", choice)
            self.assertLessEqual(len(choice.paths), MAX_WAF_EXCEPTION_PATHS)
        return found

    def test_the_busiest_paths_are_kept_and_a_percent_path_is_not_kept(self) -> None:
        parts = [
            *(part("ARGS:q", f"/page{n:02}", 1) for n in range(20)),
            *(part("ARGS:q", f"/page{n:02}", 10) for n in range(20, 25)),
            part("ARGS:q", "/a%20b", 30),
        ]
        found = self.check(current(), parts)
        [only] = [c for c in found if c.scope == "field_paths"]
        self.assertEqual(only.note, "65 of 100 let through.")
        self.assertEqual(
            set(only.paths),
            {f"/page{n:02}" for n in range(20, 25)} | {f"/page{n:02}" for n in range(15)},
        )
        for current_one in (current("ARGS:q"), current("ARGS:q", ("/page00",))):
            with self.subTest(current=current_one):
                self.check(current_one, parts)

    def test_every_choice_has_its_number_over_scenarios(self) -> None:
        ids = [part("ARGS:q", f"/api/assets/{n}/thumbnail", 2 + n) for n in range(4)]
        scenarios = [
            [*ids, part("ARGS:id", "/api/assets/9/thumbnail", 5), part("ARGS:id", "/x", 1)],
            [part("ARGS:Q", "/a", 3), part("ARGS:q", "/b", 4), part("HEADERS", "/c", 1)],
            [*(part(f"ARGS:p{n}", "/same", n + 1) for n in range(12))],
            [part("ARGS:q", "/a b", 7), part("ARGS:q", "/ok", 1)],
        ]
        for parts in scenarios:
            for one in (current(), current("ARGS:q"), current("", ("/api/assets/*/thumbnail",))):
                with self.subTest(parts=parts[:2], current=one):
                    self.check(
                        one, [p for p in parts if not one.paths or p.path.startswith("/api")]
                    )

    def test_the_whole_request_on_the_paths_has_its_number_too(self) -> None:
        found = waf.edit_choices(current(), [part("ARGS:q", "/a", 3), part("ARGS:z", "/b", 2)])
        [paths] = [c for c in found if c.scope == "paths"]
        self.assertEqual(paths.note, "5 of 5 let through.")

    def test_a_choice_that_covers_another_exception_says_it_replaces_it(self) -> None:
        others = [exception(field="ARGS:q", paths=("/a",)), exception(920350)]
        found = waf.edit_choices(
            current(),
            [part("ARGS:q", "/a", 3), part("ARGS:q", "/b", 2)],
            others=others,
            name="shop",
        )
        by_scope = {(c.scope, c.field): c.note for c in found}
        self.assertEqual(
            by_scope[("field_paths", "ARGS:q")], "5 of 5 let through. Replaces the exception on /a."
        )

    def test_without_a_counter_it_says_nothing_is_counted(self) -> None:
        [only] = waf.edit_choices(current("", ("/a",)), [], counted=False)
        self.assertEqual(only.note, waf.NOTHING_COUNTED)
        [only] = waf.edit_choices(current("", ("/a",)), [])
        self.assertEqual(only.note, waf.NOTHING_SEEN)


class TheEditorRefusesAnExceptionItsRuleDoesNotRead(unittest.TestCase):
    """B605: a new exception on a collection its rule does not read changes nothing; one already stored is read as before."""

    CLUSTER = editor_module.EditorCluster(
        cluster="alpha",
        default_vip="main",
        vips={"main": Vip(name="main", address="192.0.2.20", source="192.0.2.25")},
        sources={},
        networks={},
        certificate_ids=(),
        certificate_sans={},
        complete=False,
    )

    def check(self, text: str, stored: str | None = None) -> str:
        return editor_module.check_document("shop", text, self.CLUSTER, stored=stored).problem or ""

    @unittest.skipIf(crs.installed_reads() is None, "the rule set is not installed here")
    def test_new_ones_are_refused_with_the_same_sentence_as_apply_and_stored_ones_are_not(
        self,
    ) -> None:
        unread = document(exception(942100, "ARGS_GET:q"), mode="block")
        sentence = (
            "shop.waf.exceptions[0].field rule 942100 reads ARGS, ARGS_NAMES, REQUEST_COOKIES, "
            "REQUEST_COOKIES_NAMES, REQUEST_HEADERS, not ARGS_GET, so an exception for "
            "ARGS_GET:q would change nothing"
        )
        self.assertEqual(self.check(unread), sentence)
        self.assertEqual(self.check(unread, stored=document(mode="block")), sentence)
        # Read as before: the object already had it.
        self.assertEqual(self.check(unread, stored=unread), "")
        # Every collection the rule reads, on any rule that reads it.
        for rule, field in (
            (942100, "ARGS:q"),
            (921151, "ARGS_GET:q"),
            (913100, "REQUEST_HEADERS:user-agent"),
        ):
            with self.subTest(rule=rule, field=field):
                self.assertEqual(self.check(document(exception(rule, field), mode="block")), "")
        # B608: a header the rule does not read, and one it only counts.
        for rule, field in ((913100, "REQUEST_HEADERS:X-Token"), (920320, "REQUEST_HEADERS:Host")):
            with self.subTest(rule=rule, field=field):
                self.assertIn(
                    "would change nothing",
                    self.check(document(exception(rule, field), mode="block")),
                )


class TheTableOfExceptions(unittest.TestCase):
    def rows(
        self, text: str, rules: dict[int, Any] | None = None, counted: dict[Any, Any] | None = None
    ) -> Any:
        return waf.build_exceptions({("alpha", "shop"): text}, {}, rules or CATALOG, (), counted)

    def test_an_exception_another_covers_says_by_which(self) -> None:
        text = document(exception(field="ARGS:q", paths=("/a",)), exception(), exception(920350))
        covered, wide, other = self.rows(text)
        self.assertEqual(covered.covered_by, "Everywhere on shop")
        self.assertEqual((wide.covered_by, other.covered_by), ("", ""))

    def test_an_exception_on_a_collection_its_rule_does_not_read_is_marked(self) -> None:
        """B605: marked as *Covered* is, with the reason as its hover; read from the rule set, never the model."""

        reads = {942100: {"ARGS": None, "ARGS_NAMES": None}, 921151: {"ARGS_GET": None}}
        text = document(
            exception(942100, "ARGS_GET:q"),
            exception(942100, "ARGS:q"),
            exception(921151, "ARGS_GET:q"),
            exception(942100),
            exception(920230, "ARGS:q"),
        )
        found = waf.build_exceptions({("alpha", "shop"): text}, {}, CATALOG, (), None, reads)
        self.assertEqual(
            [row.unread for row in found],
            [
                "Rule 942100 reads ARGS, ARGS_NAMES, not ARGS_GET, so an exception for ARGS_GET:q "
                "would change nothing",
                "",
                "",
                "",
                "",
            ],
        )
        # Without a rule set nothing is said.
        self.assertEqual(
            {row.unread for row in self.rows(document(exception(942100, "ARGS_GET:q")))}, {""}
        )

    def test_a_rule_the_proxy_observes_is_observed_and_one_it_does_not_run_is_not_run(self) -> None:
        """P3-9 over level, blocking and observe: where the rule runs, what it does."""

        for level in (1, 2, 3, 4):
            for blocking in (1, 2, 3):
                for observe in (None, *(n for n in (2, 3, 4) if n > blocking)):
                    rules = {**CATALOG, 942431: replace(CATALOG[942100], id=942431, paranoia=level)}
                    text = document(
                        exception(942431), mode="block", paranoia=blocking, observe=observe
                    )
                    [row] = self.rows(text, rules)
                    highest = max(blocking, observe or 0)
                    if level <= blocking:
                        expected = (0, 0)
                    elif observe and level <= observe:
                        expected = (level, 0)
                    else:
                        expected = (0, level)
                    with self.subTest(level=level, blocking=blocking, observe=observe):
                        self.assertEqual((row.observed, row.not_run), expected)
                        self.assertEqual(row.runs_to if row.not_run else highest, highest)

    def test_one_that_lets_nothing_through_shows_nothing_let_through(self) -> None:
        """B605: the counter counts what the rule would have matched, which a blocked request is."""

        reads: dict[int, Mapping[str, frozenset[str] | None]] = {
            942100: {"ARGS": None},
            920350: {"REQUEST_HEADERS": frozenset({"Host"})},
        }
        for field, paths, unread in (
            ("ARGS:q", (), False),
            ("ARGS:q", ("/a",), False),
            ("ARGS_GET:q", (), True),
            ("ARGS_GET:q", ("/a",), True),
        ):
            text = document(exception(942100, field, paths))
            [scope] = waf.counter_scopes({("alpha", "shop"): text}, CATALOG)
            seen = {scope: WafCounted(4, 2, datetime(2026, 12, 18, tzinfo=UTC), recent=3)}
            [row] = waf.build_exceptions({("alpha", "shop"): text}, {}, CATALOG, (), seen, reads)
            with self.subTest(field=field, paths=paths):
                self.assertEqual(bool(row.unread), unread)
                self.assertEqual(row.counted, not unread)
                self.assertEqual((row.requests, row.clients), (0, 0) if unread else (4, 2))
                self.assertEqual(row.last_seen is None, unread)
                self.assertEqual(row.editable, not unread)

    def test_edit_is_there_where_it_has_something_to_narrow_to(self) -> None:
        text = document(exception(paths=("/a",)), exception(920350), exception(field="ARGS:q"))
        counter = CounterScope("alpha", "shop", 320350, "", ())
        scope = {counter: WafCounted(4, 1, datetime(2026, 12, 18, tzinfo=UTC), recent=1)}
        with_paths, counted_row, nothing_seen = self.rows(text, counted=scope)
        self.assertTrue(with_paths.editable)
        # No paths, but its counter saw requests: there is something to narrow it to.
        self.assertTrue(counted_row.editable)
        # No paths and nothing seen in the week: nothing to narrow it to.
        self.assertFalse(nothing_seen.editable)
        # Nor where what it let through is longer ago than the paths are held (0147); it still says when.
        long_ago = {counter: WafCounted(4, 1, datetime(2024, 12, 18, tzinfo=UTC))}
        _, once_used, _ = self.rows(text, counted=long_ago)
        self.assertFalse(once_used.editable)
        self.assertEqual((once_used.requests, once_used.last_seen.year), (4, 2024))
        self.assertIn("path=%2Fa", with_paths.edit_href)
        self.assertIn("rule=942100", with_paths.edit_href)


class TheOrderOfTheTable(unittest.TestCase):
    """The headings sort within each object's card, by what each column shows; ties are A-Z by finding."""

    BUSY = exception(field="ARGS:busy", reason="b", by="x", at="2026-10-03T08:00:00Z")
    QUIET = exception(field="ARGS:quiet", reason="A", by="x", at="2026-10-01T08:00:00Z")
    UNUSED = exception(field="ARGS:unused", by="x", at="2026-10-02T08:00:00Z")
    FAILING = exception(920350, by="x", at="2026-10-04T08:00:00Z")
    UNCOUNTED = exception(999999, by="x")

    def order(self, sort: str, objects: tuple[str, ...] = ("shop",)) -> list[tuple[str, str]]:
        text = document(self.UNCOUNTED, self.UNUSED, self.QUIET, self.FAILING, self.BUSY)
        stored = {("alpha", name): text for name in objects}
        seen: dict[CounterScope, WafCounted] = {}
        for scope in waf.counter_scopes(stored, CATALOG):
            if scope.field == "ARGS:busy":
                seen[scope] = WafCounted(9, 1, datetime(2024, 12, 1, tzinfo=UTC))
            elif scope.field == "ARGS:quiet":
                seen[scope] = WafCounted(2, 2, datetime(2026, 12, 1, tzinfo=UTC))
        failing = [
            (*key, made)
            for key in stored
            for made in waf.object_exceptions(text) or ()
            if made.rule == 920350
        ]
        rows = waf.build_exceptions(stored, {}, CATALOG, failing, seen)
        names = {942100: "", 920350: "failing", 999999: "uncounted"}
        return [
            (row.name, names[row.exception.rule] or row.exception.field.removeprefix("ARGS:"))
            for row in waf.sorted_exceptions(rows, sort)
        ]

    def test_each_column_by_what_it_shows(self) -> None:
        for sort, expected in (
            ("reason", ["quiet", "busy", "failing", "uncounted", "unused"]),
            ("through", ["failing", "busy", "quiet", "unused", "uncounted"]),
            ("-through", ["unused", "quiet", "busy", "failing", "uncounted"]),
            ("clients", ["quiet", "busy", "failing", "unused", "uncounted"]),
            ("seen", ["quiet", "busy", "failing", "uncounted", "unused"]),
            ("-seen", ["busy", "quiet", "failing", "uncounted", "unused"]),
            ("added", ["failing", "busy", "unused", "quiet", "uncounted"]),
            ("-added", ["quiet", "unused", "busy", "failing", "uncounted"]),
        ):
            with self.subTest(sort=sort):
                self.assertEqual([name for _, name in self.order(sort)], expected)

    def test_the_cards_keep_their_order(self) -> None:
        for sort in ("through", "-through", "-finding"):
            with self.subTest(sort=sort):
                self.assertEqual(
                    [card for card, _ in self.order(sort, ("blog", "shop"))],
                    ["blog"] * 5 + ["shop"] * 5,
                )

    def test_a_patch_sorts_by_the_cve_it_shows(self) -> None:
        shown = [
            waf.ExceptionRow("alpha", "shop", waf.ObjectException(rule=0), *words)
            for words in (("Zeta", "", "last", "", False), ("Known hole", "", "x", "", False))
        ]
        shown.append(replace(shown[1], cves=("CVE-2026-1",)))
        ordered = waf.sorted_exceptions(shown, "finding")
        self.assertEqual([row.cves for row in ordered], [("CVE-2026-1",), (), ()])
        self.assertEqual([row.kind for row in ordered], ["Known hole", "Known hole", "Zeta"])

    def test_cves_sort_by_their_numbers(self) -> None:
        row = waf.ExceptionRow(
            "alpha", "shop", waf.ObjectException(rule=0), "Known hole", "", "x", "", False
        )
        rows = [
            replace(row, cves=(f"CVE-{name}",)) for name in ("2026-10000", "2025-7", "2026-9999")
        ]
        self.assertEqual(
            [shown.cves[0] for shown in waf.sorted_exceptions(rows, "finding")],
            ["CVE-2025-7", "CVE-2026-9999", "CVE-2026-10000"],
        )


class TheDialogsAndTheTable(EditorTestCase):
    STORED = document(
        exception(field="ARGS:q", paths=("/b",), reason="why", **OLD),
        exception(920350, paths=("/health",), **OLD),
    )

    def setUp(self) -> None:
        super().setUp()
        self.parts: list[WafCountedPart] = []
        for target, value in (
            ("haprion_ui.db.waf_findings", [finding()]),
            ("haprion_ui.db.waf_verdicts", {("alpha", "shop"): (14, 3)}),
            ("haprion_ui.db.waf_observed", {}),
            ("haprion_ui.db.waf_request_count", 1297),
            ("haprion_ui.db.waf_counted", {}),
            ("haprion_ui.db.waf_finding_matched", "1' OR 1=1--"),
            ("haprion_ui.db.cluster_objects", objects(self.STORED)),
            ("haprion.crs.installed_catalog", CATALOG),
        ):
            patch = mock.patch(target, return_value=value)
            patch.start()
            self.addCleanup(patch.stop)
        patch = mock.patch(
            "haprion_ui.db.waf_counted_parts", side_effect=lambda *_a, **_k: self.parts
        )
        patch.start()
        self.addCleanup(patch.stop)

    def allow(self, client: Any, **more: Any) -> Any:
        data = {
            "csrf_token": self.token(client),
            "cluster": "alpha",
            "object": "shop",
            "rule": "942100",
            "field": "ARGS:q",
            "path": ["/a", "/b"],
            "chosen_path": ["/a"],
            "scope": "field_paths",
            **more,
        }
        return client.post("/waf/allow", data=data, follow_redirects=False)

    def saved_exceptions(self) -> list[dict[str, Any]]:
        return listed(self.saved[-1]["yaml"])

    # Allow...

    def test_the_dialog_says_what_each_choice_does_and_greys_what_is_let_through(self) -> None:
        text = (
            self.editor()
            .get("/waf/allow?cluster=alpha&object=shop&rule=942100&field=ARGS:q&path=/a&path=/b")
            .text
        )
        self.assertIn('<span class="scope-note">Added to the exception on /b.</span>', text)
        self.assertIn(
            '<span class="scope-note">Replaces the exception on parameter q on /b.</span>', text
        )
        self.assertIn(
            '<label class="covered"><input type="checkbox" checked disabled><code>/b</code>'
            "<em>already let through</em></label>",
            text,
        )
        self.assertIn('name="chosen_path" value="/a" checked', text)
        self.assertNotIn('name="chosen_path" value="/b"', text)

    def test_a_choice_with_every_path_let_through_is_off_and_not_the_one_chosen(self) -> None:
        text = (
            self.editor()
            .get("/waf/allow?cluster=alpha&object=shop&rule=942100&field=ARGS:q&path=/b")
            .text
        )
        radio = re.search(r'<input type="radio" name="scope" value="field_paths"[^>]*>', text)
        self.assertIsNotNone(radio)
        self.assertIn("disabled", radio.group(0))  # type: ignore[union-attr]
        self.assertNotIn(" checked disabled> Only", text)
        chosen = re.search(r'<input type="radio" name="scope" value="(\w+)" checked', text)
        self.assertEqual(chosen.group(1) if chosen else None, "field")

    def test_allow_adds_the_path_to_the_exception_it_belongs_in(self) -> None:
        answer = self.allow(self.editor())
        self.assertEqual(answer.status_code, 303)
        result = self.saved_exceptions()
        self.assertEqual([e["rule"] for e in result], [942100, 920350])
        self.assertEqual(result[0]["paths"], ["/a", "/b"])
        self.assertEqual(result[0]["reason"], "why")
        self.assertEqual(result[0]["by"], "operator")
        self.assertNotEqual(result[0]["at"], OLD["at"])

    def test_allow_replaces_what_it_covers(self) -> None:
        client = self.editor()
        self.allow(client, scope="field", chosen_path=[])
        self.assertEqual(
            [(e["rule"], e.get("field"), e.get("paths")) for e in self.saved_exceptions()],
            [(942100, "ARGS:q", None), (920350, None, ["/health"])],
        )

    def test_allow_of_what_is_let_through_already_saves_nothing_and_says_by_which(self) -> None:
        answer = self.allow(self.editor(), path=["/b"], chosen_path=["/b"])
        self.assertEqual(answer.status_code, 409)
        self.assertIn("Already let through by the exception on parameter q on /b.", answer.text)
        self.assertEqual(self.saved, [])

    def test_allow_leaves_out_a_path_that_is_let_through_already(self) -> None:
        self.allow(self.editor(), chosen_path=["/a", "/b"])
        self.assertEqual(self.saved_exceptions()[0]["paths"], ["/a", "/b"])

    # Edit

    def edit_link(self, **more: Any) -> str:
        query = {
            "cluster": "alpha",
            "object": "shop",
            "rule": "942100",
            "field": "ARGS:q",
            **more,
        }
        return "/waf/exceptions/edit?" + "&".join(f"{k}={v}" for k, v in query.items()) + "&path=/b"

    def test_edit_offers_what_the_counter_let_through_with_the_current_one_chosen(self) -> None:
        self.parts = [part("ARGS:q", "/b", 7)]
        text = self.editor().get(self.edit_link()).text
        self.assertIn("<h2>Change where this is let through on shop</h2>", text)
        self.assertIn('value="why"', text)
        self.assertIn('<input type="radio" name="scope" value="c0" checked>', text)
        self.assertIn('<button type="submit" class="secondary-button">Save</button>', text)

    def test_edit_with_several_fields_says_how_much_each_keeps(self) -> None:
        self.parts = [part("ARGS:q", "/b", 38), part("ARGS:r", "/b", 3)]
        stored = document(exception(), mode="log")
        with mock.patch("haprion_ui.db.cluster_objects", return_value=objects(stored)):
            text = (
                self.editor()
                .get("/waf/exceptions/edit?cluster=alpha&object=shop&rule=942100&field=")
                .text
            )
        self.assertIn('<span class="scope-note">38 of 41 let through.</span>', text)
        self.assertIn('<span class="scope-note">3 of 41 let through.</span>', text)
        chosen = re.search(r'value="(c\d)" checked', text)
        self.assertEqual(chosen.group(1) if chosen else None, "c3")

    def test_edit_without_anything_counted_says_so(self) -> None:
        text = self.editor().get(self.edit_link()).text
        self.assertIn(
            '<span class="scope-note">Nothing let through in the last 7 days.</span>', text
        )
        self.assertIn('name="chosen_c0" value="/b" checked', text)

    def post_edit(self, client: Any, **more: Any) -> Any:
        data = {
            "csrf_token": self.token(client),
            "cluster": "alpha",
            "object": "shop",
            "rule": "942100",
            "field": "ARGS:q",
            "path": ["/b"],
            "scope": "c0",
            "kind_c0": "field_paths",
            "field_c0": "ARGS:q",
            "chosen_c0": ["/b"],
            "reason": "why",
            **more,
        }
        return client.post("/waf/exceptions/edit", data=data, follow_redirects=False)

    def test_edit_narrows_in_place_and_keeps_the_exceptions_place(self) -> None:
        stored = document(
            exception(field="ARGS:q", paths=("/a", "/b"), reason="why", **OLD),
            exception(920350, **OLD),
        )
        with mock.patch("haprion_ui.db.cluster_objects", return_value=objects(stored)):
            answer = self.post_edit(self.editor(), path=["/a", "/b"], chosen_c0=["/b"])
        self.assertEqual(answer.status_code, 303)
        self.assertEqual(answer.headers["location"], "/waf?view=exceptions&saved=shop&in=alpha")
        result = self.saved_exceptions()
        self.assertEqual(
            [(e["rule"], e.get("paths")) for e in result], [(942100, ["/b"]), (920350, None)]
        )
        self.assertEqual(result[0]["by"], "operator")
        self.assertNotEqual(result[0]["at"], OLD["at"])

    def test_edit_to_the_same_scope_saves_nothing(self) -> None:
        answer = self.post_edit(self.editor())
        self.assertEqual(answer.status_code, 303)
        self.assertEqual(answer.headers["location"], "/waf?view=exceptions")
        self.assertEqual(self.saved, [])

    def test_edit_that_changes_only_the_reason_is_saved_and_keeps_who_and_when(self) -> None:
        self.post_edit(self.editor(), reason="better")
        [kept, _other] = self.saved_exceptions()
        self.assertEqual((kept["reason"], kept["by"], kept["at"]), ("better", "old", OLD["at"]))

    def test_edit_of_one_that_is_gone_answers_on_the_exceptions_page(self) -> None:
        answer = self.post_edit(self.editor(), path=["/nowhere"])
        self.assertEqual(answer.status_code, 409)
        self.assertIn("that exception is no longer on the proxy", answer.text)
        self.assertIn("<h1>WAF logs</h1>", answer.text)
        self.assertEqual(self.saved, [])
        gone = self.editor().get(self.edit_link().replace("rule=942100", "rule=920273"))
        self.assertEqual(gone.status_code, 409)

    def test_edit_cannot_be_made_wider_by_a_hand_made_post(self) -> None:
        for more in (
            {"kind_c0": "object"},
            {"kind_c0": "field", "chosen_c0": []},
            {"field_c0": "ARGS:other"},
            {"chosen_c0": ["/b", "/c"]},
        ):
            with self.subTest(more=more):
                answer = self.post_edit(self.editor(), **more)
                self.assertEqual(answer.status_code, 409, answer.text)
        self.assertEqual(self.saved, [])

    def test_edit_to_what_another_covers_removes_it_and_says_by_which(self) -> None:
        stored = document(
            exception(field="ARGS:q", **OLD), exception(field="ARGS:q", paths=("/a", "/b"), **OLD)
        )
        with mock.patch("haprion_ui.db.cluster_objects", return_value=objects(stored)):
            answer = self.post_edit(self.editor(), path=["/a", "/b"], chosen_c0=["/a"])
        self.assertEqual(answer.status_code, 303)
        self.assertIn("covered_rule=942100&covered_field=ARGS%3Aq", answer.headers["location"])
        self.assertNotIn("covered=", answer.headers["location"])
        self.assertEqual(self.saved_exceptions(), [exception(field="ARGS:q", **OLD)])
        with (
            mock.patch("haprion_ui.db.cluster_objects", return_value=objects(stored)),
            mock.patch("haprion_ui.db.deploys_carrying", return_value={}),
        ):
            page = self.editor().get(answer.headers["location"]).text
        self.assertIn(
            "The exception was removed instead: the one on parameter q, every path already lets the same through.",
            page,
        )

    def test_nothing_on_the_page_is_text_out_of_the_address(self) -> None:
        """P3-11: a name or an exception the proxy does not have says nothing; one it has is said by the server."""

        page = "/waf?view=exceptions&saved=shop&in=alpha"
        said = "The exception was removed instead"
        forged = (
            f"{page}&covered=anything+at+all",
            f"{page}&covered_rule=942100&covered_field=ARGS%3Anone",
            f"{page}&covered_rule=942100&covered_field=ARGS%3Aq&covered_path=%2Fnot-there",
            "/waf?view=exceptions&saved=%3Cb%3Eforged%3C%2Fb%3E&in=alpha",
            "/waf?view=exceptions&saved=nosuch&in=alpha&covered_rule=942100",
        )
        for link in forged:
            with self.subTest(link=link):
                # The page itself: the button to the other view leads to the same address.
                text = self.editor().get(link).text.partition("<main")[2]
                self.assertNotIn(said, text)
                self.assertNotIn("anything at all", text)
                self.assertNotIn("forged", text)
                if "saved=shop" not in link:
                    self.assertNotIn("Saved for", text)
        with (
            mock.patch(
                "haprion_ui.db.cluster_objects",
                return_value=objects(document(exception(field="ARGS:q", **OLD))),
            ),
            mock.patch("haprion_ui.db.deploys_carrying", return_value={}),
        ):
            text = self.editor().get(f"{page}&covered_rule=942100&covered_field=ARGS%3Aq").text
        self.assertIn(f"{said}: the one on parameter q, every path already lets", text)

    def test_the_audit_log_names_the_paths_that_were_made_not_the_ones_ticked(self) -> None:
        stored = document(exception(field="ARGS:q", paths=("/a",), **OLD))
        with (
            mock.patch("haprion_ui.db.cluster_objects", return_value=objects(stored)),
            mock.patch("haprion_ui.db.record_audit_event") as audit,
        ):
            # /a is let through already: ticked, but not made.
            answer = self.allow(self.editor(), path=["/a", "/b"], chosen_path=["/a", "/b"])
        self.assertEqual(answer.status_code, 303)
        [call] = [c for c in audit.call_args_list if c.kwargs["action"] == "save_change"]
        self.assertEqual(call.kwargs["detail"]["waf_exception"]["paths"], ["/b"])

    def test_edit_that_collides_with_a_save_made_since_is_a_conflict_as_before(self) -> None:
        self.conflict = True
        answer = self.post_edit(self.editor(), chosen_c0=["/b"], reason="other")
        self.assertEqual(answer.status_code, 409)
        self.assertIn("Reload the page and try again.", answer.text)

    # The table

    def test_a_reader_reads_the_table_without_edit_or_remove(self) -> None:
        self.account = replace(self.account, role="reader")
        text = self.table()
        self.assertIn("parameter q on /b", text)
        self.assertNotIn("/waf/exceptions/edit", text)
        self.assertNotIn("/waf/exceptions/remove", text)
        answer = self.editor().get(self.edit_link(), follow_redirects=False)
        self.assertNotEqual(answer.status_code, 200)

    def table(self, stored: str | None = None, **more: Any) -> str:
        with mock.patch(
            "haprion_ui.db.cluster_objects", return_value=objects(stored or self.STORED)
        ):
            return str(self.editor().get("/waf?view=exceptions").text)

    def test_each_row_has_edit_beside_remove(self) -> None:
        text = self.table()
        self.assertEqual(text.count('data-waf-allow href="/waf/exceptions/edit?'), 2)
        self.assertIn('class="exception-actions"', text)
        self.assertIn("rule=942100&amp;field=ARGS%3Aq&amp;path=%2Fb", text)

    def test_one_with_nothing_to_narrow_to_has_edit_greyed_and_says_why(self) -> None:
        text = self.table(document(exception(920350)))
        self.assertIn(
            '<button type="button" class="secondary-button" disabled title="Nothing let through '
            'in the last 7 days to narrow it to">Edit</button>',
            text,
        )
        self.assertNotIn("/waf/exceptions/edit?", text)

    def test_one_without_a_counter_says_nothing_is_counted_and_not_that_nothing_passed(
        self,
    ) -> None:
        self.assertNotIn(942777, CATALOG)
        text = self.table(document(exception(942777)))
        self.assertIn(
            'disabled title="Nothing is counted for this exception, so there is nothing to '
            'narrow it to">Edit</button>',
            text,
        )
        self.assertNotIn("Nothing let through", text)

    def test_one_that_lets_nothing_through_has_no_count_and_edit_greyed_with_the_reason(
        self,
    ) -> None:
        """B605 over the table, *Edit* and the Edit page, an unread and a read exception both counted."""

        reads = {942100: {"ARGS": None}}
        stored = document(
            exception(942100, "ARGS_GET:g", ("/a",), **OLD),
            exception(942100, "ARGS:q", ("/a",), **OLD),
        )
        seen = {
            scope: WafCounted(7, 3, datetime(2026, 12, 18, tzinfo=UTC))
            for scope in waf.counter_scopes({("alpha", "shop"): stored}, CATALOG)
        }
        self.assertEqual(len(seen), 2)
        with (
            mock.patch("haprion.crs.installed_reads", return_value=reads),
            mock.patch("haprion_ui.db.waf_counted", return_value=seen),
        ):
            text = self.table(stored)
            self.assertEqual(text.count('<span class="finding-count">7</span>'), 1)
            self.assertEqual(text.count('<span class="finding-count">3</span>'), 1)
            self.assertEqual(text.count('data-waf-allow href="/waf/exceptions/edit?'), 1)
            self.assertIn('disabled title="Rule 942100 reads ARGS, not ARGS_GET', text)
            self.assertNotIn("Nothing let through in the last", text)
            # A handwritten link to the unread one offers nothing to narrow it to.
            link = self.edit_link(field="ARGS_GET:g")
            with mock.patch("haprion_ui.db.cluster_objects", return_value=objects(stored)):
                client = self.editor()
                self.parts = [part("ARGS_GET:g", "/a", 9)]
                asked = mock.Mock(side_effect=lambda *_a, **_k: self.parts)
                with mock.patch("haprion_ui.db.waf_counted_parts", asked):
                    client.get(link.replace("&path=/b", "&path=/a"))
                    asked.assert_not_called()
                    client.get(self.edit_link().replace("&path=/b", "&path=/a"))
                    asked.assert_called_once()

    def test_the_table_says_never_apart_from_not_since_the_counts_began(self) -> None:
        """0147: an exception older than the counts may have been used before them."""

        stored = document(exception(field="ARGS:other", **OLD), exception(920350, **OLD))
        first, second = waf.counter_scopes({("alpha", "shop"): stored}, CATALOG)
        begins = datetime(2026, 12, 22, 11, tzinfo=UTC)
        seen = {
            first: WafCounted(0, 0, None, counted_from=begins),
            second: WafCounted(12345, 10000, datetime(2024, 12, 18, 12, tzinfo=UTC)),
        }
        with mock.patch("haprion_ui.db.waf_counted", return_value=seen):
            text = self.table(stored)
        self.assertIn("What each exception has let through since it was made.", text)
        self.assertIn('<span class="table-empty">Not since 26-12-22</span>', text)
        self.assertIn('title="Counted since 26-12-22 ', text)
        self.assertIn('<span class="finding-count">12345</span>', text)
        self.assertIn('<span class="finding-count">10000+</span>', text)
        self.assertIn('<span class="users-date">24-12-18 ', text)
        # And one as old as its counts, that nothing used.
        with mock.patch("haprion_ui.db.waf_counted", return_value={first: WafCounted(0, 0, None)}):
            self.assertNotIn("Not since", self.table(stored))

    def test_the_headings_sort_and_the_choice_is_remembered(self) -> None:
        with mock.patch("haprion_ui.db.cluster_objects", return_value=objects(self.STORED)):
            client = self.editor()
            first = client.get("/waf?view=exceptions&cluster=alpha").text
            self.assertIn(
                '<th aria-sort="ascending"><a class="sort-link" '
                'href="/waf?view=exceptions&amp;cluster=alpha&amp;sort=-finding">Finding',
                first,
            )
            for column in ("where", "reason", "through", "clients", "seen", "added"):
                self.assertIn(
                    f'href="/waf?view=exceptions&amp;cluster=alpha&amp;sort={column}"', first
                )
            self.assertIn("data-keep-place", first)
            # 942100 has a reason and 920350 none, so the kinds' order is turned round.
            self.assertLess(first.index(">Protocol<"), first.index(">SQL injection<"))
            client.get("/waf?view=exceptions&sort=reason")
            for address in ("/waf?view=exceptions", "/waf?view=exceptions&sort=nosuch"):
                again = client.get(address).text
                self.assertLess(again.index(">SQL injection<"), again.index(">Protocol<"))
            # The Requests tab, on the same path, keeps a choice of its own.
            self.assertNotIn("haprion_ui_waf_sort", client.cookies)
            self.assertEqual(client.cookies["haprion_ui_waf_exceptions_sort"], "reason")

    def test_a_sort_asked_of_the_findings_is_not_remembered(self) -> None:
        client = self.editor()
        client.get("/waf?view=findings&sort=reason")
        self.assertNotIn("haprion_ui_waf_exceptions_sort", client.cookies)

    def test_covered_is_marked_beside_the_kind_with_its_cover_in_the_hover(self) -> None:
        text = self.table(document(exception(field="ARGS:q", paths=("/a",)), exception()))
        self.assertEqual(text.count(">Covered</span>"), 1)
        self.assertIn(
            'class="status-badge status-badge-warning finding-observed" title="Covered by the '
            'exception on Everywhere on shop: this one lets nothing more through">Covered</span>',
            text,
        )
        self.assertLess(text.index(">SQL injection</span>"), text.index(">Covered</span>"))

    def test_a_rule_above_what_the_object_blocks_and_observes_at_is_marked_not_run(self) -> None:
        rules = {**CATALOG, 942431: replace(CATALOG[942100], id=942431, paranoia=3)}
        with mock.patch("haprion.crs.installed_catalog", return_value=rules):
            text = self.table(
                document(
                    exception(942431, paths=("/a",)),
                    exception(paths=("/a",)),
                    mode="block",
                    paranoia=2,
                )
            )
        self.assertEqual(text.count(">Not run · 3</span>"), 1)
        self.assertNotIn("Observed ·", text)

    def test_the_marks_and_hovers_of_what_the_proxy_runs(self) -> None:
        rules = {**CATALOG, 942431: replace(CATALOG[942100], id=942431, paranoia=3)}
        with mock.patch("haprion.crs.installed_catalog", return_value=rules):
            observed = self.table(document(exception(942431), mode="block", paranoia=2, observe=3))
            not_run = self.table(document(exception(942431), mode="block", paranoia=2))
        self.assertEqual(observed.count(">Observed · 3</span>"), 1)
        self.assertIn("The proxy observes this rule at strictness 3 without blocking", observed)
        self.assertNotIn("found, not counted", observed)
        self.assertEqual(not_run.count(">Not run · 3</span>"), 1)
        self.assertIn(
            'title="The proxy runs rules up to strictness 2; this exception lets nothing '
            'through until that is raised."',
            not_run,
        )

    def test_the_columns_are_as_wide_as_the_mock(self) -> None:
        css = (Path(__file__).parents[1] / "src/haprion_ui/static/app.css").read_text()
        for column, width in ((2, 170), (3, 120), (8, 150)):
            self.assertIn(
                f".exception-table th:nth-child({column}), .exception-table td:nth-child({column}) "
                f"{{ width: {width}px;",
                css,
            )
