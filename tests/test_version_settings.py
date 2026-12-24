"""The documents and the parts a version changed, read from a real repository."""

from __future__ import annotations

import json
import unittest
from typing import Any
from unittest import mock

from haprion import version_diff, version_settings
from tests.test_version_compare import RULES, WHAT_A_REVERT_TAKES, Repository


class WhatAVersionSet(Repository):
    def of(self, commit: str) -> dict[str, Any]:
        return version_settings.version_settings(
            self.repo, version_diff.version_diff(self.repo, commit)
        )

    def test_the_proxies_come_whole_as_they_were_and_as_they_became(self) -> None:
        self.version(
            {
                "managed/proxies/app.yaml": "name: app\nport: 80\n",
                "managed/proxies/same.yaml": "name: same\n",
                "managed/proxies/old.yaml": "name: old\n" * 5,
                "other/app.yaml": "x: 1\n",
            }
        )
        second = self.version(
            {
                "managed/proxies/app.yaml": "name: app\nport: 81\n",
                "managed/proxies/old.yaml": None,
                "managed/proxies/new.yaml": "name: old\n" * 5,
                "other/app.yaml": "x: 2\n",
            }
        )

        self.assertEqual(
            self.of(second),
            {
                "objects": [
                    {
                        "name": "app",
                        "before": "name: app\nport: 80\n",
                        "after": "name: app\nport: 81\n",
                        "left_out": False,
                    },
                    {"name": "new", "before": None, "after": "name: old\n" * 5, "left_out": False},
                    {"name": "old", "before": "name: old\n" * 5, "after": None, "left_out": False},
                ],
                "parts": [],
            },
        )

    def test_a_proxy_past_the_bound_is_named_and_the_ones_after_it_still_come(self) -> None:
        first = self.version(
            {
                "managed/proxies/a.yaml": "å" * 600,
                "managed/proxies/b.yaml": "name: b\n",
                "managed/proxies/c.yaml": "\n" * 400,
            }
        )
        with mock.patch.object(version_settings, "MAX_OBJECT_BYTES", 700):
            found = self.of(first)["objects"]
        self.assertEqual(
            [(change["name"], change["after"], change["left_out"]) for change in found],
            [("a", None, True), ("b", "name: b\n", False), ("c", None, True)],
            "counted as JSON writes it: c is 400 bytes in the file and 800 in the row",
        )

    def test_a_document_no_database_could_keep_is_named_without_it(self) -> None:
        self.version({"managed/proxies/a.yaml": "name: a\n", "managed/proxies/b.yaml": "x\0y"})
        (self.repo / "managed/proxies/a.yaml").write_bytes(b"\xff\xfe")
        found = self.of(self.version({"managed/proxies/b.yaml": "name: b\n"}))["objects"]
        self.assertEqual(
            found,
            [
                {"name": "a", "before": None, "after": None, "left_out": True},
                {"name": "b", "before": None, "after": None, "left_out": True},
            ],
        )

    def test_every_other_part_is_named_past_the_files_a_diff_shows(self) -> None:
        paths: dict[str, str | None] = {
            path: "x\n" for kind, _name, path in WHAT_A_REVERT_TAKES if kind != "proxy"
        }
        many: dict[str, str | None] = {
            f"core/{number:03}.cfg": "x\n" for number in range(version_diff.MAX_FILES)
        }
        self.version({**paths, **many, RULES: "4.1.0\n"})
        changed: dict[str, str | None] = dict.fromkeys((*paths, *many), "y\n")
        second = self.version({**changed, RULES: "4.2.0\n"})

        parts = self.of(second)["parts"]
        for kind, name, _path in WHAT_A_REVERT_TAKES:
            if kind != "proxy":
                with self.subTest(kind=kind, name=name):
                    self.assertIn(
                        {"kind": kind, "name": name, "change": "changed", "detail": ""}, parts
                    )
        self.assertIn(
            {"kind": "rule_set", "name": "", "change": "changed", "detail": "4.1.0 → 4.2.0"}, parts
        )

    def test_the_largest_answer_fits_the_row_that_keeps_it(self) -> None:
        """The database takes 1 MiB; both bounds reached at once, with short lines, is less."""

        first = self.version(
            {
                "core/a.cfg": "x\n" * 80_000,
                **{f"managed/proxies/{n}.yaml": '"\n' * 10_000 for n in "abcdefgh"},
            }
        )
        diff = version_diff.version_diff(self.repo, first)
        kept = json.dumps({**diff.as_dict(), **self.of(first)}, ensure_ascii=False)
        self.assertLess(len(kept.encode()), 1024 * 1024)


if __name__ == "__main__":
    unittest.main()
