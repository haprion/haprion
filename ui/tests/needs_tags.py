"""A test that reads the release tags does not skip where CI runs it.

A clone without the tags cannot be held to what the releases shipped, and the
local gate has them. CI's checkouts fetch them (`fetch-depth: 0`), so there a
missing tag is a broken checkout, and a skipped test would pass without
looking: `CI` is set by GitHub Actions, and then the test fails.
"""

from __future__ import annotations

import os
import unittest
from typing import NoReturn


def required_in_ci(case: unittest.TestCase, reason: str) -> None:
    """Fail where CI runs the test; return elsewhere, where the caller skips or goes on."""

    if os.environ.get("CI"):
        case.fail(
            f"{reason}, in a CI checkout: ci.yml fetches the tags (`fetch-depth: 0`), "
            "so this test would pass without looking"
        )


def absent(case: unittest.TestCase, reason: str) -> NoReturn:
    """The tags or git this test reads are not here: a failure in CI, a skip elsewhere."""

    required_in_ci(case, reason)
    case.skipTest(reason)
