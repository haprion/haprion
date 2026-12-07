"""A test that holds a rule to the released tags does not skip in CI (B565, J1-01).

`git archive v1.3.7` and `git tag --list` read tags a shallow clone has not got.
A test that skips for that reason passes in CI without looking, so CI fetches the
tags and the tests fail, not skip, where CI is set. Three things hold it:

- every CI job that runs the tests checks out with the tags,
- no test skips for a missing tag, clone or checkout except through `needs_tags`,
- `needs_tags` fails under `CI` and skips without it.
"""

from __future__ import annotations

import ast
import os
import re
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

import yaml

from tests import needs_tags

BASE = Path(__file__).resolve().parents[1]
WORKFLOWS = BASE / ".github" / "workflows"
RUNS_THE_TESTS = re.compile(r"run-checks|unittest|run_test_modules")
ABSENCE = re.compile(r"\btags?\b|\bclone\b|\bcheckout\b|\bshallow\b|\bgit\b", re.IGNORECASE)


def jobs_that_run_the_tests(workflows: Path = WORKFLOWS) -> dict[str, dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    for path in sorted(workflows.glob("*.yml")):
        document = yaml.safe_load(path.read_text())
        for name, job in (document.get("jobs") or {}).items():
            steps = job.get("steps") or []
            if any(RUNS_THE_TESTS.search(str(step.get("run", ""))) for step in steps):
                found[f"{path.name}:{name}"] = job
    return found


def checkouts_without_tags(job: dict[str, Any]) -> list[str]:
    """The names of the job's checkouts that fetch one commit and no tags."""

    bad = []
    for step in job.get("steps") or []:
        if not str(step.get("uses", "")).startswith("actions/checkout@"):
            continue
        given = step.get("with") or {}
        if given.get("fetch-depth") != 0 and given.get("fetch-tags") is not True:
            bad.append(str(step.get("name", "checkout")))
    return bad


def skips_for_absence(source: str) -> list[tuple[int, str]]:
    """`skipTest`/`SkipTest` calls whose text says a tag, clone, checkout or git is missing."""

    found = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call) or not node.args:
            continue
        function = node.func
        name = function.attr if isinstance(function, ast.Attribute) else getattr(function, "id", "")
        if name not in {"skipTest", "SkipTest"}:
            continue
        text = "".join(
            part.value
            for part in ast.walk(node.args[0])
            if isinstance(part, ast.Constant) and isinstance(part.value, str)
        )
        if ABSENCE.search(text):
            found.append((node.lineno, text))
    return found


class TheCheckoutsThatRunTheTestsFetchTheTags(unittest.TestCase):
    def test_the_job_that_runs_the_gate_is_found(self) -> None:
        self.assertIn("ci.yml:checks", jobs_that_run_the_tests())

    def test_every_such_checkout_fetches_the_tags(self) -> None:
        for name, job in jobs_that_run_the_tests().items():
            with self.subTest(job=name):
                self.assertEqual(
                    checkouts_without_tags(job),
                    [],
                    "tests read the release tags: `fetch-depth: 0` (or `fetch-tags: true`)",
                )

    def test_a_checkout_without_depth_or_tags_is_named(self) -> None:
        checkout = "actions/checkout@0123abc"
        job: dict[str, Any] = {"steps": [{"name": "Check out", "uses": checkout}]}
        self.assertEqual(checkouts_without_tags(job), ["Check out"])
        job = {"steps": [{"uses": checkout, "with": {"fetch-depth": 1}}]}
        self.assertEqual(checkouts_without_tags(job), ["checkout"])
        for given in ({"fetch-depth": 0}, {"fetch-tags": True}):
            job = {"steps": [{"uses": checkout, "with": given}]}
            self.assertEqual(checkouts_without_tags(job), [])


class NoTestSkipsForAMissingTag(unittest.TestCase):
    def test_none_does_outside_needs_tags(self) -> None:
        for directory in (BASE / "tests", BASE / "ui" / "tests"):
            for path in sorted(directory.glob("*.py")):
                if path.name == "needs_tags.py":
                    continue
                with self.subTest(path=str(path.relative_to(BASE))):
                    self.assertEqual(
                        skips_for_absence(path.read_text()),
                        [],
                        "use needs_tags.absent: it fails where CI runs the test",
                    )

    def test_the_scan_finds_the_forms_that_skip(self) -> None:
        source = (
            "class T:\n"
            "    def a(self):\n        self.skipTest('the tag v1.3.7 is not in this clone')\n"
            "    def b(self):\n        self.skipTest(f'no tag v{x} in this clone')\n"
            "    def c(self):\n        raise unittest.SkipTest('no git here')\n"
            "    def d(self):\n        self.skipTest('root reads every file')\n"
        )
        self.assertEqual([line for line, _ in skips_for_absence(source)], [3, 5, 7])


class TheHelperFailsInCiAndSkipsElsewhere(unittest.TestCase):
    def test_absent(self) -> None:
        with mock.patch.dict(os.environ, {"CI": "true"}):
            with self.assertRaises(self.failureException):
                needs_tags.absent(self, "no tag")
            with self.assertRaises(self.failureException):
                needs_tags.required_in_ci(self, "no tag")
        with mock.patch.dict(os.environ):
            os.environ.pop("CI", None)
            with self.assertRaises(unittest.SkipTest):
                needs_tags.absent(self, "no tag")
            needs_tags.required_in_ci(self, "no tag")
