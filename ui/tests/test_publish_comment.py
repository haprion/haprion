"""The comment a publish starts from names proxies and settings, and never a value."""

from __future__ import annotations

import copy
import unittest
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import yaml

from haprion_ui import publish_comment
from haprion_ui.editor import FIELD_LABELS
from haprion_ui.pending import PendingRow
from haprion_ui.publish_comment import MOST, suggested
from haprion_ui.setting_changes import NOT_SHOWN, PAIRS, changed
from tests.test_setting_changes import FULL, documents, places, without, written


def row(name: str = "shop", change: str = "changed", **more: Any) -> PendingRow:
    return PendingRow(
        kind=more.pop("kind", "object"),
        name=name,
        what="",
        updated_by="alice",
        updated_at=datetime(2026, 12, 27, tzinfo=UTC),
        link="",
        stale=False,
        change=change,
        **more,
    )


def edited(change: Callable[[dict[str, Any]], object], text: str = FULL) -> str:
    data = copy.deepcopy(yaml.safe_load(text))
    change(data)
    return written(data)


class TheSuggestedComment(unittest.TestCase):
    def said(self, change: Callable[[dict[str, Any]], object]) -> str:
        return suggested([row()], {"shop": FULL}, {"shop": edited(change)})

    def test_a_waf_exception_is_said_in_two_words(self) -> None:
        def allow(data: dict[str, Any]) -> None:
            data["waf"]["exceptions"].append(
                {
                    "rule": 941100,
                    "paths": ["/notes"],
                    "by": "admin",
                    "reason": "Ours",
                    "at": "2026-12-01T10:00:00Z",
                    "counter": 3,
                }
            )

        self.assertEqual(self.said(allow), "shop: WAF exceptions")

    def test_an_entry_of_a_card_is_said_as_the_card(self) -> None:
        def rule(data: dict[str, Any]) -> None:
            data["deny_rules"][0]["path"] = "/secret-path"

        def route(data: dict[str, Any]) -> None:
            data["routes"][1]["redirect"]["status"] = 301

        def server(data: dict[str, Any]) -> None:
            data["backends"]["web"]["servers"][0]["host"] = "other.example.net"

        def hostnames(data: dict[str, Any]) -> None:
            data["hostnames"] = ["new.example.com"]

        for change, name in (
            (rule, "Rules"),
            (route, "Routes"),
            (server, "Servers"),
            (hostnames, "Hostnames"),
        ):
            with self.subTest(name=name):
                self.assertEqual(self.said(change), f"shop: {name}")

    def test_a_list_of_two_boxes_is_said_by_its_own_name(self) -> None:
        def reachable(data: dict[str, Any]) -> None:
            data["allow_from"] = ["office", "192.0.2.7"]

        def spared(data: dict[str, Any]) -> None:
            data["waf"]["log_only_from"] = ["office", "192.0.2.7"]

        for change, name in ((reachable, "Reachable from"), (spared, "WAF logs only from")):
            with self.subTest(name=name):
                self.assertEqual(self.said(change), f"shop: {name}")

    def test_every_setting_a_change_names_has_a_word_in_the_comment(self) -> None:
        for key in (*FIELD_LABELS, *PAIRS):
            name = PAIRS[key][1] if key in PAIRS else FIELD_LABELS[key]
            with self.subTest(name):
                self.assertTrue(publish_comment._setting(name))

    def test_more_than_three_settings_are_counted(self) -> None:
        def several(data: dict[str, Any]) -> None:
            data["hostnames"] = ["new.example.com"]
            data["description"] = "Other"
            data["max_request_body"] = "20m"
            data["deny_rules"][0]["path"] = "/other"

        self.assertEqual(self.said(several), "shop: Hostnames, Description and 2 more")

    def test_each_kind_of_row(self) -> None:
        for found, expected in (
            (row(change="new"), "New proxy shop"),
            (row(change="removed"), "Remove shop"),
            (row("store", "renamed", replaces="shop"), "Rename shop to store"),
            (row("Network description", kind="network"), "Network description"),
            (row("Logs & metrics", kind="settings"), "Logs & metrics"),
        ):
            with self.subTest(expected=expected):
                after = {"shop": None, "store": FULL}
                self.assertEqual(suggested([found], {"shop": FULL}, after), expected)

    def test_a_rename_says_what_changed_with_it(self) -> None:
        after = edited(lambda data: data.update(name="store", hostnames=["store.example.com"]))
        found = row("store", "renamed", replaces="shop")
        self.assertEqual(
            suggested([found], {"shop": FULL}, {"shop": None, "store": after}),
            "Rename shop to store: Hostnames",
        )

    def test_a_document_nobody_can_read_leaves_the_name(self) -> None:
        for before, after in (("{", FULL), (FULL, "name: ["), ("", "")):
            with self.subTest(before=before[:5], after=after[:5]):
                self.assertEqual(suggested([row()], {"shop": before}, {"shop": after}), "shop")
        self.assertEqual(suggested([row()], {}, {"shop": FULL}), "shop")

    def test_what_has_no_room_is_counted(self) -> None:
        rows = [row(f"proxy-number-{number}", "new") for number in range(9)]
        said = suggested(rows, {}, {})
        self.assertLessEqual(len(said), MOST)
        self.assertTrue(said.startswith("New proxy proxy-number-0; "), said)
        self.assertTrue(said.endswith("and 6 more changes"), said)
        self.assertEqual(suggested([row("x" * 200, "new")], {}, {}), "1 change")
        self.assertEqual(suggested([], {}, {}), "")

    def test_no_change_says_a_value(self) -> None:
        """Every entry of every document taken out in turn: labels are said, and nothing else."""

        labels = {*FIELD_LABELS.values(), *(name for _, name, _ in PAIRS.values())}
        labels.add("WAF exceptions")
        for name, data in documents().items():
            whole = written(data)
            for path in places(data):
                after = written(without(data, path))
                said = suggested([row()], {"shop": whole}, {"shop": after})
                rest = said.removeprefix("shop").removeprefix(": ")
                if any(entry.setting != NOT_SHOWN for entry in changed(whole, after)):
                    with self.subTest(document=name, path=path):
                        self.assertTrue(rest, "a change nobody is told of")
                rest = rest.rpartition(" and ")[0] if rest.endswith(" more") else rest
                for setting in filter(None, rest.split(", ")):
                    with self.subTest(document=name, path=path, rows=changed(whole, after)[:2]):
                        self.assertIn(setting, labels)
