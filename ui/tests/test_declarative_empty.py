"""A declarative file says "none" with an empty key or `[]`, and nothing else does.

Review 26-12-01, L1: `value or []` read `false`, `0`, `{}` and `""` as an empty
list before the type check saw them. With `--prune` a mistyped `path_lists:`
planned the removal of every stored list no proxy named, and a mistyped
`except:` emptied a blocklist's exceptions. Every list or mapping a file holds
is refused in any other type, before a plan is made, so before any job.
"""

from __future__ import annotations

import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Any
from unittest import mock

from haprion_ui import blocklist_apply, path_list_apply, profile_apply

NOT_A_LIST = ("false", "0", "{}", '""', "text")
NOT_A_MAPPING = ("false", "0", "[]", '""', "text")
NOT_TEXT = ("false", "0", "{}", "[]")

BLOCKLIST = "  - name: community\n    url: https://lists.example.com/l.txt\n    every_hours: 24\n"


class Case:
    """One field of one reader: the file with `{value}` where the field goes."""

    def __init__(
        self,
        module: ModuleType,
        name: str,
        body: str,
        wrong: tuple[str, ...] = NOT_A_LIST,
        empty: tuple[str, ...] = ("", "[]"),
    ) -> None:
        self.module, self.name, self.body = module, name, body
        self.wrong, self.empty = wrong, empty

    def text(self, value: str) -> str:
        return self.body.format(value=value)


CASES = (
    Case(path_list_apply, "path_lists", "path_lists: {value}\n"),
    Case(
        path_list_apply,
        "path list description",
        "path_lists:\n  - name: scanners\n    paths: [/.env]\n    description: {value}\n",
        NOT_TEXT,
        ("", '""'),
    ),
    Case(blocklist_apply, "blocklists", "blocklists: {value}\n"),
    Case(
        blocklist_apply, "blocklist except", "blocklists:\n" + BLOCKLIST + "    except: {value}\n"
    ),
    Case(profile_apply, "dns_profiles", "dns_profiles: {value}\n"),
    Case(
        profile_apply,
        "dns profile fields",
        "dns_profiles:\n  - {{id: a, provider: x, fields: {value}}}\n",
        NOT_A_MAPPING,
        ("", "{}"),
    ),
)


class OnlyNothingIsEmpty(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def file(self, body: str) -> Path:
        path = self.directory / "file.yaml"
        path.write_text(body)
        path.chmod(0o600)
        return path

    def test_a_wrong_type_is_refused_by_every_reader(self) -> None:
        for case in CASES:
            for value in case.wrong:
                with (
                    self.subTest(field=case.name, value=value),
                    self.assertRaises(case.module.ApplyError),
                ):
                    case.module.read_file(self.file(case.text(value)))

    def test_an_empty_key_and_an_empty_list_are_still_empty(self) -> None:
        for case in CASES:
            for value in case.empty:
                with self.subTest(field=case.name, value=value or "(empty key)"):
                    case.module.read_file(self.file(case.text(value)))

    def test_prune_with_a_wrong_type_plans_nothing(self) -> None:
        """The refusal comes before the database is opened, so no plan and no job."""

        for module, body in (
            (path_list_apply, "path_lists: false\n"),
            (blocklist_apply, "blocklists: {}\n"),
            (profile_apply, "dns_profiles: 0\n"),
        ):
            arguments = ["apply", str(self.file(body)), "--prune"]
            with (
                self.subTest(module=module.__name__),
                mock.patch.object(module, "connect", side_effect=_never) as connect,
                mock.patch("sys.stdout"),
                mock.patch("sys.stderr"),
            ):
                code = command(module)(module.build_parser().parse_args(arguments))
            self.assertNotEqual(code, 0)
            connect.assert_not_called()


def command(module: ModuleType) -> Callable[..., int]:
    found: Callable[..., int] = module.command_apply
    return found


def _never(*args: Any, **kwargs: Any) -> None:
    raise AssertionError("the database was opened for a file that should have been refused")


if __name__ == "__main__":
    unittest.main()
