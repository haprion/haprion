"""The manual describes the product as it is (review 2026-10-22, 7-6).

It said which schema brought a feature, "(schema `0041`)", and which
installations predate a file: history for the reader to subtract. The
release notes and the migrations keep that.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
MANUAL = BASE / "docs/user-manual.md"
HISTORY = re.compile(r"\(schema\s+`\d{4}`\)|\bpredates?\b")
# B599: a known node's block updates its keys. Any form of the verb, any case; not
# "replace one of the manager's keys", which is haprion-node-prepare --key.
REPLACED_KEYS = re.compile(
    r"\breplac(?:e|es|ed|ing) (?:the|its|that node's|the node's) keys\b"
    r"|\bkeys (?:are|were|get) replaced\b",
    re.IGNORECASE,
)


class TheManualIsCurrent(unittest.TestCase):
    def test_no_feature_is_dated_by_its_schema_or_by_what_predates_it(self) -> None:
        text = MANUAL.read_text(encoding="utf-8")
        found = [
            f"{number}: {line.strip()[:80]}"
            for number, line in enumerate(text.splitlines(), 1)
            if HISTORY.search(line)
        ]
        self.assertEqual(found, [])

    def test_the_waf_exceptions_are_told_as_they_are_and_their_corners_are_said(self) -> None:
        """Pass 27: no "now" or "Before" for a rule's log text, and the corners in *What it does not do*."""

        text = " ".join(MANUAL.read_text(encoding="utf-8").split())
        waf = text[text.index("## The WAF engine") : text.index("## Certificates")]
        self.assertNotRegex(waf, r"\bnow name\b|\bBefore, only\b")
        self.assertIn("The eight busiest parts of the request are offered", waf)
        limits = text[text.index("## What it does not do") :]
        for said in (
            "names a part of the request only when its steps do",
            "can come back in lower case",
            "A name with `=` in it gets no part",
            "multipart_headers_content_types",
            "*Not run · N*",
            "is not checked against what its rule reads where the rule set cannot be read",
            "A name a rule selects with a regular expression counts as read",
        ):
            with self.subTest(said=said):
                self.assertIn(said, limits)

    def test_the_manual_says_a_moved_counter_number_and_the_parts_a_rule_reads(self) -> None:
        """O1-P3-2 and O1-P3-6: the corners the code has, in the present tense."""

        text = " ".join(MANUAL.read_text(encoding="utf-8").split())
        waf = text[text.index("## The WAF engine") : text.index("## Certificates")]
        for said in (
            "every one after it takes the number before it, and what the removed one let through "
            "in the hours both cover shows on the next one's row too, within the next one's own "
            "part of the request and paths",
            "It reads at most the 500 busiest combinations of a part of the request and a path.",
            "the dialog says *At least N of M* instead: M is all the requests the counter saw, "
            "and N is what the choice keeps of the combinations read, so a lower bound",
            "The part must be one the rule reads",
            "Renaming a proxy in the interface keeps the exceptions it already had; "
            "`haprion-objects apply` treats a file with a new name as a new object",
            "**Not read.**",
            "The API gives `not_read` on each exception",
            "`REQUEST_HEADERS:X-Token` does not",
            "rule 920320 counts `User-Agent`",
            "The proxy editor, the API (create and replace), *Allow*, *Edit* and "
            "`haprion-objects apply` refuse a new exception",
            "`haprion-objects apply` prints a `WARNING:` line and lists it as `unread_exceptions`",
        ):
            with self.subTest(said=said):
                self.assertIn(said, waf)
        self.assertNotIn("is read as before", waf)

    def test_the_manual_names_the_words_a_known_nodes_block_is_met_with(self) -> None:
        """B599: the heading and the button read differently; one word, *update*; the command lists the files."""

        text = " ".join(MANUAL.read_text(encoding="utf-8").split())
        self.assertIn(
            "heading says *Update the keys of node-c*, its button *Update keys of node-c*", text
        )
        self.assertIn(
            "the command lists the files whose content changed, or says that no file changed", text
        )
        self.assertIn("the job is *Update node keys* before the node has answered and after", text)
        for gone in (
            "keys are replaced",
            "keys are in place",
            "*Replace node keys*",
            "*Confirm node keys*",
        ):
            self.assertNotIn(gone, text)

    def test_no_document_says_a_known_nodes_block_replaces_its_keys(self) -> None:
        """B599, review 2026-12-18 K8-k1: every document a reader gets says *update*, as the page does."""

        documents = [
            *sorted((BASE / "docs").glob("*.md")),
            *sorted((BASE / "install").rglob("README.md")),
            BASE / "README.md",
        ]
        self.assertIn(BASE / "install/node/README.md", documents)
        found = []
        for path in documents:
            text = " ".join(path.read_text(encoding="utf-8").split())
            found += [f"{path.relative_to(BASE)}: {m[0]}" for m in REPLACED_KEYS.finditer(text)]
        self.assertEqual(found, [])
        # K9-k1: the forms a writer reaches for, and the one sentence that must pass.
        for said in ("Replace the keys", "replacing the keys", "Its keys are replaced"):
            self.assertRegex(said, REPLACED_KEYS)
        self.assertNotRegex("install or replace one of the manager's keys", REPLACED_KEYS)

    def test_the_manual_says_what_a_rollback_and_the_observed_figures_need_said(self) -> None:
        """Review 2026-12-06 R09, B558 and B562: a new stored field blocks a way back; two meanings of observed."""

        text = " ".join(MANUAL.read_text(encoding="utf-8").split())
        self.assertIn(
            "(such as `waf.observe` in an object, or a setting in the cluster settings)", text
        )
        # O1-06: the observed level finds and does not block; it does not log.
        self.assertNotIn("whose rules log and do not block", text)
        self.assertNotIn("What they find is logged", text)
        # B562, B563: the three ways of making a release active ask the same stored documents, and each says
        # what it asks, what stops it and what only warns.
        rollback = text[text.index("### Rolling a release back") :]
        rollback = rollback[: rollback.index("## What it does not do")]
        for sentence in (
            "a field in a stored document: one that a newer release added",
            "as the account the web runs as: every object, the network description and the cluster "
            "settings of each cluster, every saved change and every draft",
            "set *CRS observe level* to *no* in the form and publish the object",
            "**What stops it:** a document the target cannot open",
            "naming each document and why",
            "publish or discard a saved change, or discard a draft, that still carries it",
            "just before the switch, so what was saved during the wait is asked too",
            "**What only warns:** the rollback goes on, saying *partly*",
            "named as *refused by both* and does not stop the rollback",
            "named as *will be refused at publish until corrected*",
            "named as skipped and the rollback goes on, saying *partly*",
            "the whole step is skipped and says so",
            "A policy the target refuses stops it, naming the runtime policy and the key",
            "The cluster file, the certificate registry and the reservations file are not asked",
            "or the database does not answer, the rollback stops and says that instead of naming a "
            "document",
            "so is a kind of document the target has no module for, which it does not read",
        ):
            with self.subTest(rollback=sentence):
                self.assertIn(sentence, rollback)
        cli = text[text.index("### CLI rollback") : text.index("### Rolling a release back")]
        # H05: the release that reads the file is the target, which is not installed; the advice goes
        # to what can be done, not round in a circle.
        self.assertNotIn("once more in a release that reads it", cli)
        for sentence in (
            "the runtime policy, the cluster file in force and the certificate registry",
            "what its committed tree stores: every object, the network description, the cluster "
            "settings, the reservations file and the copy of the path lists a version carries",
            "the command line's own files: path lists, blocklists and their state, DNS and NDES "
            "profiles, the BMC state and the BMC accounts, the account of each BMC in the "
            "certificate registry",
            "the saved changes in the interface's database, where the manager has one",
            "A file of the command line's own that the release cannot read has to go first: remove "
            "the list or the profile, or the BMC (its account goes with it), or stay on the release "
            "that runs",
            "a BMC account that no key of the installation opens",
            "a file in the BMC accounts' directory that no BMC in the certificate registry names "
            "(*skipped*, naming the file; nothing reads it and it can be removed)",
            "Correct it and publish it, then install again",
            "A state file, the blocklists' or the BMCs', is not removed that way",
            "move it aside, and the next blocklist refresh or BMC sweep writes it again",
            "sudo mv /var/lib/haprion/blocklists/state.json /var/lib/haprion/blocklists/state.json.old",
            "sudo mv /var/lib/haprion/bmc/state.json /var/lib/haprion/bmc/state.json.old",
            "a database that does not answer (*not asked: saved changes*)",
            "**What stops the install.** A document the release cannot open",
            "**What only warns.** The install goes on and the last line says *partly*",
            "(*refused by both*)",
            "(*will be refused at publish until corrected*)",
            "The drafts are the interface's, and its update and rollback ask them",
            "Without a readable runtime policy the whole step is skipped and says so",
            "sudo dpkg --configure -a",
            "install its package again",
        ):
            with self.subTest(cli=sentence):
                self.assertIn(sentence, cli)
        # I06: on the installer's way the counter is the target, which has the module of every sort
        # it counts; only the rollback asks a release other than the one that counts. I03: nothing
        # of the installer's stops is a draft or a saved change, so nothing is discarded.
        self.assertNotIn("has no module for", cli)
        self.assertNotIn("discard", cli[: cli.index("**What only warns.**")])
        update = text[text.index("**The order for an update, step by step:**") :]
        update = update[: update.index("`update-platform-release` does that whole order")]
        for sentence in (
            "Ask the candidate whether it reads what is stored",
            "the cluster settings of each cluster, every saved change and every draft",
            "a database that does not answer is one of them",
            "It comes before the dump, so a refused update takes none",
            "**What stops it:** a document the candidate cannot open stops the update here, "
            "with the database as it was",
            "**What only warns:**",
            "*will be refused at publish until corrected*",
            "the update goes on, saying *partly*",
            "What is saved while the dump is taken and the migration runs is not asked",
        ):
            with self.subTest(update=sentence):
                self.assertIn(sentence, update)
        self.assertNotIn("has no module for", update)
        # The ask comes before the dump in the manual's order, as in the script.
        self.assertLess(
            update.index("Ask the candidate"), update.index("`haprion-backup dump-before-migration")
        )

    def test_the_manual_says_what_is_lost_with_each_field_of_a_state_file(self) -> None:
        """I04: the advice is to move a state file aside; every field of both says what goes with it."""

        import dataclasses

        from haprion import blocklist_store, bmc_targets

        text = " ".join(MANUAL.read_text(encoding="utf-8").split())
        cli = text[text.index("### CLI rollback") : text.index("### Rolling a release back")]
        said = {
            blocklist_store.ListState: {
                "fetched_at": "when it was last fetched",
                "attempted_at": "last tried",
                "failed_at": "what the last attempt said",
                "error": "what the last attempt said",
                "entries": "how many addresses the kept list holds",
                "skipped": "how many lines were skipped",
                "source": "which source it came from",
                "kept_source": "which source it came from",
                "held_at": "a version held for growing too far: when it was held",
                "held_entries": "what it holds",
                "held_reach": "how far it grew",
            },
            bmc_targets.TargetState: {
                "address": "its address and port (read again from the certificate registry)",
                "port": "its address and port (read again from the certificate registry)",
                "checked_at": "when it was asked",
                "answered_at": "when it answered",
                "served_sha256": "the certificate it served",
                "attempt": "the last install attempt",
                "installing": "whether one is running",
            },
        }
        for record, phrases in said.items():
            with self.subTest(record.__name__):
                # A field added to a record is one more the manual has to say goes with the file.
                self.assertEqual({field.name for field in dataclasses.fields(record)}, set(phrases))
                for field, phrase in phrases.items():
                    with self.subTest(field):
                        self.assertIn(phrase, cli)
        self.assertIn("Each BMC shows *unknown* until the next sweep has asked it", cli)

    def test_what_the_check_does_not_ask_is_in_what_it_does_not_do(self) -> None:
        """G12: whatever the check names as not asked, and an operator can meet, stands in the manual."""

        from haprion import stored_documents

        text = " ".join(MANUAL.read_text(encoding="utf-8").split())
        section = text[text.index("## What it does not do") :]
        section = section[section.index("**A release change asks the stored documents") :]
        section = section[: section.index("## Environment reference")]
        said = {manual for _, manual in stored_documents.NOT_ASKED.values() if manual}
        said |= set(stored_documents.NOT_ASKED_MORE)
        self.assertGreaterEqual(len(said), 5)
        for phrase in sorted(said):
            with self.subTest(phrase):
                self.assertIn(phrase, section)
        # H06: a package over a newer one, either of the two, runs its own check.
        self.assertIn(
            "A package installed over a newer one, the interface's (`haprion-ui`) or the command "
            "line's (`haprion-cli`), runs its own check",
            section,
        )
        self.assertIn("one from before the check asks nothing", section)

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
