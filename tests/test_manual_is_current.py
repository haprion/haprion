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
        """Review 2026-12-06 R09, B558 and B562: a new stored field blocks a way back; two meanings of observed."""

        text = " ".join(MANUAL.read_text(encoding="utf-8").split())
        self.assertIn(
            "(such as `waf.observe` in an object, or a setting in the cluster settings)", text
        )
        # O1-06: the observed level finds and does not block; it does not log.
        self.assertNotIn("whose rules log and do not block", text)
        self.assertNotIn("What they find is logged", text)
        # B562: the three ways of making a release active ask the same stored documents, and each says
        # what it asks, what stops it and what does not.
        rollback = text[text.index("### Rolling a release back") :]
        rollback = rollback[: rollback.index("## What it does not do")]
        for sentence in (
            "a field in a stored document: one that a newer release added",
            "every object, the network description and the cluster settings of each cluster, "
            "every saved change and every draft",
            "set *Observe* to *no* in the form and publish the object",
            "stops before switching, naming each document and the field",
            "publish or discard a saved change, or discard a draft, that still carries it",
            "just before the switch, so what was saved during the wait is asked too",
            "named as *refused by both* and does not stop the rollback",
            "named as skipped and the rollback goes on, saying *partly*",
            "the whole step is skipped and says so",
            "A policy the target refuses stops it, naming the runtime policy and the key",
            "The cluster file and the certificate registry are not asked",
            "the rollback stops and says that instead of naming a document",
        ):
            with self.subTest(rollback=sentence):
                self.assertIn(sentence, rollback)
        cli = text[text.index("### CLI rollback") : text.index("### Rolling a release back")]
        for sentence in (
            "what each cluster's committed tree stores: every object, the network description "
            "and the cluster settings",
            "Drafts and saved changes are in the database, which the installer does not read",
            "the interface's update and rollback ask them",
            "does not stop the install",
            "Without a readable runtime policy the whole step is skipped and says so",
            "sudo dpkg --configure -a",
            "install its package again",
        ):
            with self.subTest(cli=sentence):
                self.assertIn(sentence, cli)
        update = text[text.index("**The order for an update, step by step:**") :]
        update = update[: update.index("`update-platform-release` does that whole order")]
        for sentence in (
            "Ask the candidate whether it reads what is stored",
            "every saved change and every draft",
            "stops the update here, with the database as it was",
            "does not stop it",
            "What is saved while the migration runs is not asked",
        ):
            with self.subTest(update=sentence):
                self.assertIn(sentence, update)
        # R09: the observed level finds and does not block; it does not log.
        self.assertNotIn("whose rules log and do not block", text)
        self.assertNotIn("What they find is logged", text)
        # O2-04: the exceptions answer says when not_working was read from cut findings.
        self.assertIn("The exceptions answer carries `truncated` too", text)
        self.assertNotIn("Saving is not enough", text)
        self.assertNotIn("again in the form with the field empty", text)
        self.assertIn(
            "a request that was blocked counts as blocked, and findings count per rule", text
        )


if __name__ == "__main__":
    unittest.main()
