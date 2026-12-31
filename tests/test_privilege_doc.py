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
REFRESH = ROOT / "install" / "platform" / "refresh-platform-files"
NAME = re.compile(r"`([a-z0-9_-]+)`")
SOCKET = re.compile(r"`(haprion-[a-z0-9-]+-helper\.socket)`")

#
# What the *Writes* column says of each table its role may delete from, so a
# table granted and not said, or said and not granted, is a failure. The
# grants come from the installation's own check (`03-verify`), the phrases
# from the document.
#
SAYS = {
    "web": {
        "api_token": "API tokens",
        "app_user": "accounts",
        "attention_ack": "*Needs attention*",
        "cluster_change": "cluster changes",
        "getting_started": "getting-started list",
        "protection_review_ack": "WAF review",
        "proxy_draft": "drafts",
        "status_access": "status endpoint's address list",
    },
    "worker": {
        "blocklist": "blocklist",
        "dns_provider_profile": "provider profile",
        "ndes_provider_profile": "provider profile",
        "path_list": "path list",
    },
    "poller": {
        "blocklist_state": "caches it fills",
        "list_file": "caches it fills",
        "node_event_state": "the nodes' events",
        "node_last_status": "what each node last said it runs",
        "version_objects": "those versions' proxies",
        "package_waiting": "packages waiting",
        "search_entry": "search index",
        "vpatch_rule": "caches it fills",
        "vpatch_source_state": "caches it fills",
    },
}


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

    def deletions(self) -> dict[str, set[str]]:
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
        return granted

    def test_the_writes_column_says_every_table_the_role_may_delete_from(self) -> None:
        # Review 26-12-03, S3: the web's row said nothing of API tokens or the WAF review.
        granted = self.deletions()
        start = self.text.index("| Role | Writes | Reads |")
        table = self.text[start : self.text.index("\n\n", start)]
        for role, tables in SAYS.items():
            with self.subTest(role=role):
                self.assertEqual(set(tables), granted.get(role, set()))
                cell = row(table, f"{role} | ").split("|")[2]
                for name, phrase in tables.items():
                    self.assertIn(phrase, cell, f"{role}: {name} is not said")

    def test_the_sockets_are_the_ones_the_installation_makes_and_their_owners(self) -> None:
        # Review 26-12-03, S3: the rows named the sockets by what they do, so a socket
        # added or moved to the other account left the text as it was.
        text = REFRESH.read_text()
        names: set[str] = set()
        for array in ("SOCKETS", "OPTIONAL_SOCKETS"):
            found = re.search(rf"^{array}=\((.*?)\)", text, re.MULTILINE | re.DOTALL)
            self.assertIsNotNone(found, f"refresh-platform-files no longer has {array}=(...)")
            names |= set((found.group(1) if found else "").split())
        owned: dict[str, set[str]] = {"web": set(), "worker": set()}
        for name in names:
            unit = f"haprion-{name}-helper.socket"
            group = re.search(
                r"^SocketGroup=(\w+)$", (EXAMPLES / f"{unit}.example").read_text(), re.MULTILINE
            )
            self.assertIsNotNone(group, unit)
            owned[(group.group(1) if group else "").removesuffix("_USER").lower()].add(unit)
        self.assertEqual(len(owned["web"]) + len(owned["worker"]), len(names))
        for role in ("web", "worker"):
            with self.subTest(role=role):
                listed = set(SOCKET.findall(row(self.text, f"the {role}, through a socket")))
                self.assertEqual(listed, owned[role])

    def test_the_deletions_are_what_the_installation_checks(self) -> None:
        granted = self.deletions()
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
