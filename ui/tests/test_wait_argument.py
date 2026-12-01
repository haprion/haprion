"""`--wait` takes finite seconds, zero or more, in every tool that waits for a job (review 26-12-01, K3).

`type=float` took `nan` - no deadline is ever past it, so a stopped worker
held the command for ever - and `-2`, which timed out as soon as the job was
queued. Each tool's parser is asked here, and the sources are read for a
`--wait` given another type, so a new tool is held to it too.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import re
import unittest
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType

from haprion import exit_codes

from haprion_ui import blocklist_apply, job_wait, path_list_apply, profile_apply, settings_tool

SOURCES = Path(__file__).resolve().parents[1] / "src" / "haprion_ui"
TOOLS: tuple[ModuleType, ...] = (blocklist_apply, path_list_apply, profile_apply, settings_tool)
WAIT = re.compile(r'"--wait",\s*type=([\w.]+)')


def waits(parser: argparse.ArgumentParser) -> Iterator[tuple[argparse.ArgumentParser, str]]:
    """Each parser, the subcommands' included, that takes `--wait`, with a command line to it."""

    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, sub in action.choices.items():
                for found, prefix in waits(sub):
                    yield found, f"{name} {prefix}".strip()
        elif "--wait" in action.option_strings:
            yield parser, ""


class TheWaitIsFiniteSeconds(unittest.TestCase):
    def test_the_type_refuses_what_never_ends_or_ends_at_once(self) -> None:
        for text in ("nan", "NaN", "inf", "-inf", "-1", "-0.5", "abc", ""):
            with self.subTest(text=text), self.assertRaises(argparse.ArgumentTypeError):
                job_wait.seconds(text)
        for text, value in (("0", 0.0), ("2.5", 2.5), ("300", 300.0)):
            with self.subTest(text=text):
                self.assertEqual(job_wait.seconds(text), value)

    def test_every_tool_s_wait_is_held_to_it(self) -> None:
        found = 0
        for module in TOOLS:
            for parser, command in waits(module.build_parser()):
                found += 1
                action = next(a for a in parser._actions if "--wait" in a.option_strings)
                with self.subTest(tool=module.__name__, command=command):
                    self.assertIs(action.type, job_wait.seconds)
                    with (
                        contextlib.redirect_stderr(io.StringIO()),
                        self.assertRaises(SystemExit) as refused,
                    ):
                        parser.parse_known_args(["--wait", "nan"])
                    self.assertEqual(refused.exception.code, exit_codes.USAGE)
        self.assertEqual(found, 7)

    def test_no_source_gives_wait_another_type(self) -> None:
        for path in sorted(SOURCES.rglob("*.py")):
            for given in WAIT.findall(path.read_text()):
                with self.subTest(source=path.name):
                    self.assertEqual(given, "job_wait.seconds")


if __name__ == "__main__":
    unittest.main()
