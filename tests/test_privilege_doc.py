"""docs/PRIVILEGE.md says what the installation grants, exactly (review 26-12-01, S2).

The document counted fifteen sudo helpers for the worker where the sudoers
file it describes has sixteen, and its list of the tables each role may
delete from had fallen behind the grants by six. An incident review reads it
as the facts, and someone trimming rights by it would remove one the worker
needs. Its two lists are read here and held to the files the installation
uses, both ways: nothing granted is left out, and nothing listed is not
granted.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCUMENT = ROOT / "docs" / "PRIVILEGE.md"
EXAMPLES = ROOT / "install" / "platform" / "examples"
VERIFY = ROOT / "install" / "platform" / "03-verify"
NAME = re.compile(r"`([a-z0-9_-]+)`")


def row(text: str, starts: str) -> str:
    found = [line for line in text.splitlines() if line.startswith(f"| {starts}")]
    if len(found) != 1:
        raise AssertionError(f"PRIVILEGE.md has {len(found)} rows starting {starts!r}")
    return found[0]


class TheDocumentIsTheGrants(unittest.TestCase):
    def setUp(self) -> None:
        self.text = DOCUMENT.read_text()

    def test_the_sudo_helpers_are_the_sudoers_files(self) -> None:
        for account in ("worker", "poller"):
            with self.subTest(account=account):
                granted = set(
                    re.findall(
                        r"/opt/haprion/current/bin/([a-z0-9-]+)",
                        (EXAMPLES / f"haprion-{account}.sudoers.example").read_text(),
                    )
                )
                listed = set(NAME.findall(row(self.text, f"the {account}, through sudo")))
                self.assertTrue(granted)
                self.assertEqual(listed, granted)

    def test_the_deletions_are_what_the_installation_checks(self) -> None:
        listed = re.search(
            r"^expected_table_grants=\$\(cat <<'EOF'\n(.*?)\nEOF$",
            VERIFY.read_text(),
            re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(
            listed, "03-verify no longer states its grants in the shape this reads"
        )
        granted: dict[str, set[str]] = {}
        for line in (listed.group(1) if listed else "").splitlines():
            role, table, privilege = line.split("\t")
            if privilege == "DELETE":
                granted.setdefault(role.removeprefix("app_"), set()).add(table)
        start = self.text.index("| Role | May delete from |")
        table = self.text[start : self.text.index("\n\n", start)]
        for role in ("web", "worker", "poller", "collector"):
            with self.subTest(role=role):
                cells = row(table, f"{role} | ").split("|")
                self.assertEqual(set(NAME.findall(cells[2])), granted.get(role, set()))
        self.assertEqual(set(granted), {"web", "worker", "poller"})

    def test_no_count_stands_in_the_text_for_a_list(self) -> None:
        for document in (DOCUMENT, ROOT / "docs" / "user-manual.md"):
            with self.subTest(document=document.name):
                self.assertNotRegex(
                    document.read_text(),
                    r"\b(?:four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|"
                    r"fifteen|sixteen|seventeen)\b (?:read-only )?(?:sudo helpers|sockets|of its helpers)",
                )


if __name__ == "__main__":
    unittest.main()
