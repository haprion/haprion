"""The manual describes the product as it is (review 2026-10-22, 7-6).

It said which schema brought a feature, "(schema `0041`)", and which
installations predate a file: history for the reader to subtract. The
release notes and the migrations keep that.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

MANUAL = Path(__file__).resolve().parents[1] / "docs/user-manual.md"
HISTORY = re.compile(r"\(schema\s+`\d{4}`\)|\bpredates?\b")


class TheManualIsCurrent(unittest.TestCase):
    def test_no_feature_is_dated_by_its_schema_or_by_what_predates_it(self) -> None:
        text = MANUAL.read_text(encoding="utf-8")
        found = [
            f"{number}: {line.strip()[:80]}"
            for number, line in enumerate(text.splitlines(), 1)
            if HISTORY.search(line)
        ]
        self.assertEqual(found, [])

    def test_the_manual_says_what_a_rollback_and_the_observed_figures_need_said(self) -> None:
        """Review 2026-12-06 R09 and B558: a new object field blocks a rollback; two meanings of observed."""

        text = " ".join(MANUAL.read_text(encoding="utf-8").split())
        self.assertIn("a field in an object's document: one that a newer release added", text)
        self.assertIn("(such as `waf.observe`) is refused by the older release", text)
        # O1-06: the observed level finds and does not block; it does not log.
        self.assertNotIn("whose rules log and do not block", text)
        self.assertNotIn("What they find is logged", text)
        # O1-05, B559: the rollback asks the target to read the published objects and the saved
        # changes, and the CLI installer every stored object; both name the object and the field.
        self.assertIn("set *Observe* to *no* in the form and publish the object", text)
        self.assertIn("stops before switching, naming the object and the field", text)
        self.assertIn("every object the clusters store", text)
        # O2-07: a draft is discarded, a saved change published or discarded; skipped is not read.
        self.assertIn(
            "publish or discard a saved change, or discard a draft, that still carries it", text
        )
        self.assertIn("are named as skipped and the rollback goes on, saying *partly*", text)
        self.assertIn("the whole step is skipped and says so", text)
        self.assertIn("A policy the target refuses stops it", text)
        # O2-04: the exceptions answer says when not_working was read from cut findings.
        self.assertIn("The exceptions answer carries `truncated` too", text)
        self.assertNotIn("Saving is not enough", text)
        self.assertNotIn("again in the form with the field empty", text)
        self.assertIn(
            "a request that was blocked counts as blocked, and findings count per rule", text
        )


if __name__ == "__main__":
    unittest.main()
