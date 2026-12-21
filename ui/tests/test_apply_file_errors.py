"""Every tool that applies a YAML file says what is wrong with it the same way.

`not valid YAML at line N` for a YAML error with a position, `not UTF-8 text at
line N` for bytes that are not UTF-8: not one answer for both, and not one per
tool.
"""

from __future__ import annotations

import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import Any

from haprion_ui import (
    account_apply,
    blocklist_apply,
    path_list_apply,
    profile_apply,
    settings_apply,
    tool_answer,
)

READERS: tuple[tuple[str, Callable[[Path], Any], type[tool_answer.ToolError], str], ...] = (
    ("accounts", account_apply.read_file, account_apply.ApplyError, "accounts"),
    ("blocklists", blocklist_apply.read_file, blocklist_apply.ApplyError, "blocklists"),
    ("path lists", path_list_apply.read_file, path_list_apply.ApplyError, "path_lists"),
    ("profiles", profile_apply.read_file, profile_apply.ApplyError, "dns_profiles"),
    ("settings", settings_apply.read_file, settings_apply.ApplyError, "features"),
)


class TheFileIsReadTheSameWayByEveryTool(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def written(self, content: bytes) -> Path:
        path = self.directory / "file.yaml"
        path.write_bytes(content)
        return path

    def test_a_yaml_error_names_its_line(self) -> None:
        for tool, read, error, key in READERS:
            with (
                self.subTest(tool=tool),
                self.assertRaisesRegex(error, r"not valid YAML at line \d+"),
            ):
                read(self.written(f"{key}:\n  - name: a\n  - [unclosed\n".encode()))

    def test_a_yaml_error_quotes_nothing_the_file_holds(self) -> None:
        """A password written without quotes is a tag, and a `*` is an alias: PyYAML quotes both."""

        for tool, read, error, key in READERS:
            for written, hidden in (
                ("!Xq7mPw4zLk", "Xq7mPw4zLk"),
                ("*hidden_anchor", "hidden_anchor"),
            ):
                with self.subTest(tool=tool, written=written), self.assertRaises(error) as raised:
                    read(self.written(f"{key}: []\npassword: {written}\n".encode()))
                self.assertNotIn(hidden, str(raised.exception))
                self.assertIn("not valid YAML at line 2", str(raised.exception))

    def test_a_key_given_twice_says_so(self) -> None:
        for tool, read, error, key in READERS:
            with (
                self.subTest(tool=tool),
                self.assertRaisesRegex(error, r"not valid YAML at line 3: .*second time"),
            ):
                read(self.written(f"{key}: []\nother: 1\n{key}: []\n".encode()))

    def test_bytes_that_are_not_utf8_name_their_line(self) -> None:
        for tool, read, error, key in READERS:
            with (
                self.subTest(tool=tool),
                self.assertRaisesRegex(error, r"not UTF-8 text at line 2"),
            ):
                read(self.written(f"{key}:\n  - name: \xff\n".encode("latin-1")))

    def test_a_missing_file_is_not_found(self) -> None:
        for tool, read, error, _ in READERS:
            with self.subTest(tool=tool), self.assertRaises(error) as raised:
                read(self.directory / "absent.yaml")
            self.assertEqual(raised.exception.code, "not_found")
