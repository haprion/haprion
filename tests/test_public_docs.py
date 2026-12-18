"""The published documentation describes the product as it is, not how it got there.

The decision log and the implementation journal are the maintainer's and are not
in this repository, so a decision number in a public document points a reader at
something they cannot open, and a dated "until"/"since" is project history a user
has no use for. Both are refused in every tracked Markdown file.
"""

from __future__ import annotations

import ast
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DECISION = re.compile(r"\bB\d{2,3}\b")
DATED_HISTORY = re.compile(r"\b(?:until|since|before|after) 20\d\d-\d\d-\d\d\b", re.IGNORECASE)


def markdown_files() -> list[Path]:
    listed = subprocess.run(  # fixed argv
        ["git", "ls-files", "-z", "*.md"],  # noqa: S607 - git on PATH, as the gate's other checks
        cwd=ROOT,
        capture_output=True,
        check=True,
    ).stdout.decode()
    return [ROOT / name for name in listed.split("\0") if name]


def findings(text: str) -> list[str]:
    found = []
    for number, line in enumerate(text.splitlines(), start=1):
        for pattern in (DECISION, DATED_HISTORY):
            match = pattern.search(line)
            if match:
                found.append(f"{number}: {match.group(0)}")
    return found


LINK = re.compile(r"\]\(([^)\s]+)\)")
HEADING = re.compile(r"^#{1,6} (.+?)\s*$")
FENCE = re.compile(r"^(```|~~~)")


def slug(heading: str) -> str:
    """GitHub's anchor for a heading: lower case, punctuation dropped, spaces as hyphens."""
    text = re.sub(r"[`*_]", "", heading).lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def anchors(text: str) -> set[str]:
    found: set[str] = set()
    fenced = False
    for line in text.splitlines():
        if FENCE.match(line):
            fenced = not fenced
            continue
        match = None if fenced else HEADING.match(line)
        if match:
            found.add(slug(match.group(1)))
    return found


def broken_links(path: Path) -> list[str]:
    broken = []
    for target in LINK.findall(path.read_text(encoding="utf-8")):
        if re.match(r"^[a-z]+:", target):
            continue
        file_part, _, anchor = target.partition("#")
        linked = (path.parent / file_part).resolve() if file_part else path
        heading_missing = (
            linked.exists()
            and bool(anchor)
            and linked.suffix == ".md"
            and anchor not in anchors(linked.read_text("utf-8"))
        )
        if not linked.exists() or heading_missing:
            broken.append(target)
    return broken


class PublicDocumentationLinksResolve(unittest.TestCase):
    def test_every_relative_link_names_a_file_and_heading_that_exist(self) -> None:
        for path in markdown_files():
            with self.subTest(path=str(path.relative_to(ROOT))):
                self.assertEqual(broken_links(path), [])

    def test_slugs_follow_github(self) -> None:
        self.assertEqual(slug("Part 1 — the management host"), "part-1--the-management-host")
        self.assertEqual(slug("The `haprion-cli` package"), "the-haprion-cli-package")
        self.assertEqual(slug("A pool's servers"), "a-pools-servers")


class PublicDocumentationHasNoProjectHistory(unittest.TestCase):
    def test_tracked_markdown_names_no_decision_or_dated_history(self) -> None:
        files = markdown_files()
        self.assertTrue(files, "no tracked Markdown found")
        for path in files:
            with self.subTest(path=str(path.relative_to(ROOT))):
                self.assertEqual(findings(path.read_text(encoding="utf-8")), [])

    def test_the_patterns_catch_what_they_are_for(self) -> None:
        self.assertEqual(findings("fixed (B266): the accounts"), ["1: B266"])
        self.assertEqual(findings("called receivers until 2026-10-06"), ["1: until 2026-10-06"])
        self.assertEqual(findings("an archive 2026-01-01_04-00-00 and SHA-256"), [])


def tracked_text() -> dict[str, str]:
    listed = subprocess.run(  # fixed argv
        ["git", "ls-files", "-z"],  # noqa: S607 - git on PATH, as the gate's other checks
        cwd=ROOT,
        capture_output=True,
        check=True,
    ).stdout.decode()
    found: dict[str, str] = {}
    for name in listed.split("\0"):
        try:
            found[name] = (ROOT / name).read_text(encoding="utf-8")
        except (UnicodeDecodeError, IsADirectoryError, FileNotFoundError):
            continue
    return found


class TheCodeNamesTheManualAsItIs(unittest.TestCase):
    """Review 26-10-24, 16-10: comments sent a reader to sections of an installation
    guide that is gone, by its section numbers. The manual is named by a heading it has."""

    RETIRED = re.compile(r"\bINSTALLATION \d")
    NAMED = re.compile(r"user-manual\.md, '([^']+)'")

    def test_no_document_says_every_run_makes_a_new_join_key(self) -> None:
        """Review 26-10-25, 3-03: only --again does; a leaked block was thought dead."""

        claim = re.compile(r"(?:each|every) run makes a new one-time\s+key")
        for path in sorted(ROOT.rglob("*.md")):
            if ".git" in path.parts:
                continue
            with self.subTest(path=path.relative_to(ROOT)):
                self.assertIsNone(claim.search(path.read_text(encoding="utf-8")))

    def test_nothing_names_the_old_guide_by_its_numbers(self) -> None:
        found = [
            f"{name}:{number}"
            for name, text in tracked_text().items()
            for number, line in enumerate(text.splitlines(), start=1)
            if self.RETIRED.search(line)
        ]
        self.assertEqual(found, [])

    def test_every_manual_heading_the_code_names_is_there(self) -> None:
        headings: set[str] = set()
        fenced = False
        for line in (ROOT / "docs/user-manual.md").read_text(encoding="utf-8").splitlines():
            if FENCE.match(line):
                fenced = not fenced
                continue
            match = None if fenced else HEADING.match(line)
            if match:
                headings.add(match.group(1))
        named = {
            (name, heading)
            for name, text in tracked_text().items()
            for line in text.splitlines()
            for heading in self.NAMED.findall(line)
        }
        self.assertGreater(len(named), 10)
        self.assertEqual(sorted((n, h) for n, h in named if h not in headings), [])


if __name__ == "__main__":
    unittest.main()


class TheContractListsEveryOperation(unittest.TestCase):
    """Every operation a schema answers for has its row in `docs/CONTRACT.md`.

    Thirteen were missing on 2026-10-12, seven of them for months: the table
    is written by hand and nothing compared it with the schemas.
    """

    def test_every_schema_operation_has_a_row(self) -> None:
        import json

        listed = set(
            re.findall(
                r"^\| [^|]+ \| `([a-z0-9_]+)` \|",
                (ROOT / "docs" / "CONTRACT.md").read_text(encoding="utf-8"),
                re.M,
            )
        )
        answered: set[str] = set()
        for path in (ROOT / "schemas" / "v1").glob("*.schema.json"):
            for part in json.loads(path.read_text(encoding="utf-8")).get("allOf", []):
                operation = part.get("properties", {}).get("operation", {}).get("const")
                if isinstance(operation, str):
                    answered.add(operation)

        self.assertGreater(len(answered), 40)
        self.assertEqual(sorted(answered - listed), [])


#
# A decision (B141), a plan item (C9b, D4) or a section (§4), alone or in a
# parenthesis with others.
#
REFERENCE = re.compile(
    r"\((?:[^()]*\b)?(?:B\d{1,4}|C\d{1,3}[a-z]?|D\d{1,2}|§\s?\d+)\b[^)]*\)|\bB\d{2,4}\b|§\s?\d+"
)


def _statement_strings(tree: ast.AST) -> set[int]:
    """The strings that stand as statements - docstrings, which a maintainer reads."""

    return {
        id(node.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
    }


def _module_docstring_is_help(tree: ast.Module) -> bool:
    return any(
        isinstance(node, ast.keyword)
        and node.arg == "description"
        and isinstance(node.value, ast.Name)
        and node.value.id == "__doc__"
        for node in ast.walk(tree)
    )


def references_a_reader_sees() -> list[str]:
    found = []
    for path in sorted((ROOT / "src" / "haprion").rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        skipped = _statement_strings(tree)
        if _module_docstring_is_help(tree) and isinstance(tree.body[0], ast.Expr):
            skipped.discard(id(tree.body[0].value))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and id(node) not in skipped
                and REFERENCE.search(node.value)
            ):
                found.append(f"{path.relative_to(ROOT)}:{node.lineno} {node.value[:60]!r}")
    return found


class TheEngineSaysNoProjectHistory(unittest.TestCase):
    """Review 26-10-24, 16-06: the same rule for what the engine says.

    Decision and plan references belong in comments and docstrings, where the
    next maintainer can look them up. In an error message or a command's help
    they reach someone who cannot - at the terminal and, by a helper's answer,
    on the interface's jobs page.
    """

    def test_no_message_or_help_text_names_a_decision(self) -> None:
        self.assertEqual(references_a_reader_sees(), [])


class TheDocumentsNameWhatTheCodeAndTheScreenSay(unittest.TestCase):
    """Review 26-12-13: a number and a card's name the documents quote are the code's and the page's."""

    def test_the_contract_gives_the_floor_a_held_version_must_also_pass(self) -> None:
        from haprion.blocklists import REACH_FLOOR

        floor = f"{REACH_FLOOR:,}".replace(",", " ")
        row = next(
            line
            for line in (ROOT / "docs" / "CONTRACT.md").read_text().splitlines()
            if line.startswith("| `haprion-readings-helper` (reading) | `blocklist_states`")
        )
        self.assertIn(f"and more than {floor} more", row)

    def test_the_manual_names_the_log_receivers_card_as_the_page_does(self) -> None:
        page = (ROOT / "ui/src/haprion_ui/templates/settings-cluster.html").read_text()
        card = re.search(r"<h3>([^<]*log receivers)</h3>", page)
        self.assertIsNotNone(card)
        manual = (ROOT / "docs" / "user-manual.md").read_text()
        self.assertIn(f"- **{card[1] if card else ''}.**", manual)

    def test_the_manual_says_what_a_final_dot_in_mgmt_host_does_to_the_nodes_key(self) -> None:
        """Review 26-12-15, N-2: the refusal and the manual say the same about `known_hosts`."""

        manual = (ROOT / "docs" / "user-manual.md").read_text()
        item = re.search(r"- \*\*`mgmt_host`\*\*.*?(?=\n- \*\*)", manual, re.DOTALL)
        self.assertIsNotNone(item)
        text = item[0] if item else ""
        for part in ("known_hosts", "haprion-node add -c <cluster> --host", "--again"):
            self.assertIn(part, text)
        self.assertNotIn("haprion-node remove", text)


class TheKeyRotationsNameEveryReader(unittest.TestCase):
    """Review 26-12-14, N-06: a sealed secret has a rotation, and the rotation counts each reader of its pair."""

    #
    # Each module that holds the DNS profile pair's private key, and the words the manual's list of what the
    # pair sealed uses for it. The sign-in helper holds a pair of its own, with its own rotation.
    #
    READERS = {
        "blocklist_store": "blocklist's password or token",
        "bmc_targets": "BMC's account",
        "cert_upload": "uploaded certificate file",
        "dns_profiles": "DNS profile",
        "ndes_profiles": "NDES profile's challenge",
        "node_join": "one-time key of a node block",
    }
    OWN_PAIR = {"dns_profile_keys", "oidc"}

    def holders(self) -> set[str]:
        found = set()
        for tree in (ROOT / "src" / "haprion", ROOT / "ui" / "src"):
            for path in tree.rglob("*.py"):
                if "DnsProfilePrivateKey" in path.read_text():
                    found.add(path.stem)
        return found - self.OWN_PAIR

    def test_the_manual_lists_every_module_that_opens_the_dns_profile_pair(self) -> None:
        self.assertEqual(self.holders(), set(self.READERS))
        manual = (ROOT / "docs" / "user-manual.md").read_text()
        start = manual.index("**Replacing the key.**")
        section = " ".join(
            manual[start : manual.index("The private key file is part of", start)].split()
        )
        for module, words in self.READERS.items():
            with self.subTest(module=module):
                self.assertIn(words, section)

    def test_the_sign_in_pair_has_its_own_rotation(self) -> None:
        manual = (ROOT / "docs" / "user-manual.md").read_text()
        start = manual.index("**Replacing the sign-in key.**")
        section = manual[start : manual.index("**Checking the sign-in.**", start)]
        self.assertIn("ROTATE=1 ./17-platform-oidc", section)
        self.assertIn("client secret again", section)


class TheRecoveryOfAManagerChangesKeysBeforeItJoinsNodes(unittest.TestCase):
    """Review 26-12-14, N-02, N-03: a key the join sends to a node is made new before the join runs."""

    def section(self) -> str:
        text = (ROOT / "docs" / "DISASTER-RECOVERY.md").read_text()
        start = text.index("**A management host you suspect is compromised.**")
        return text[start : text.index("**No usable archive.**", start)]

    def test_the_hosts_keys_come_before_the_nodes_new_keys(self) -> None:
        section = self.section()
        joining = section.index("haprion-node-key --new-keys")
        for needle in (
            "ssh-keygen -A",
            "./03-manager-keys",
            "./13-platform-traffic-collector",
            "ROTATE=1 ./15-platform-dns-keys",
            "ROTATE=1 ./17-platform-oidc",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, section)
                self.assertLess(section.index(needle), joining)

    def test_a_host_certificate_file_is_not_among_what_is_removed(self) -> None:
        removing = [line for line in self.section().splitlines() if "rm /etc/ssh/" in line]
        self.assertTrue(removing)
        for line in removing:
            self.assertIsNone(re.search(r"/etc/ssh/ssh_host_\*(?!_key)", line), line)


class NoDocumentClearsANodeOfARootOnTheManager(unittest.TestCase):
    """Review 26-12-14, B-1: a release runs as root on a node, so root on the manager is root on every node."""

    def test_the_privilege_contract_says_root_on_the_manager_is_root_on_every_node(self) -> None:
        text = " ".join((ROOT / "docs" / "PRIVILEGE.md").read_text().split())
        self.assertIn("Root on the manager is therefore root on every node", text)
        for reader in ("HAProxy", "dnsdist", "keepalived", "rsyslog"):
            with self.subTest(reader=reader):
                self.assertIn(reader, text)
        self.assertNotIn("is not root on the nodes", text)

    def test_the_recovery_installs_every_node_that_fetched_again(self) -> None:
        text = " ".join((ROOT / "docs" / "DISASTER-RECOVERY.md").read_text().split())
        self.assertIn("A node that fetched a release after the break-in may have run", text)
        self.assertNotIn("node-guard", text)
        self.assertNotIn("A node without", text)

    def test_the_manual_says_a_node_does_not_protect_itself_against_its_manager(self) -> None:
        text = " ".join((ROOT / "docs" / "user-manual.md").read_text().split())
        self.assertIn("A node does not protect itself against its manager.", text)
        self.assertIn("Whoever has root on the manager has root on the nodes", text)


class AKnownNodesBlockWithoutAOneTimeKeyIsDescribedWhereverNodesPreparedByHandAre(
    unittest.TestCase
):
    """Review 26-12-15, F-1, F-2, F-4, K-1: what a v1 block can do against a known node, said the same everywhere."""

    REPEATS = "only when it repeats the keys the manager holds"

    def flat(self, name: str) -> str:
        return " ".join((ROOT / name).read_text().split())

    def test_every_tracked_document_that_names_the_v1_block_says_what_it_can_do(self) -> None:
        named = [
            path
            for path in markdown_files()
            if "haproxy-node-v1" in path.read_text(encoding="utf-8")
            and path.name != "test_public_docs.py"
        ]
        self.assertGreaterEqual(len(named), 3, named)
        for path in named:
            with self.subTest(path=path.relative_to(ROOT).as_posix()):
                text = " ".join(path.read_text(encoding="utf-8").split())
                self.assertIn("--new-keys", text)
                self.assertIn("one-time key", text)

    def test_the_manual_install_and_node_readme_give_the_limit_and_the_way_out(self) -> None:
        for name in ("docs/user-manual.md", "docs/install.md", "install/node/README.md"):
            with self.subTest(name=name):
                text = self.flat(name)
                self.assertIn(self.REPEATS, text)
                self.assertIn("haprion-node-key", text)
                self.assertIn("--new-keys", text)

    def test_the_recovery_gives_a_node_prepared_by_hand_new_keys_through_the_node_key_command(
        self,
    ) -> None:
        text = self.flat("docs/DISASTER-RECOVERY.md")
        start = text.index("**Then the nodes.**")
        section = text[start : text.index("**Then:**", start)]
        self.assertIn("also one prepared by hand", section)
        self.assertIn("A node prepared by hand takes the same three steps", section)
        self.assertNotIn("MANAGER_HOST_KEY", section)
        self.assertIn("Do not run `04-node-prepare` again for new keys", section)
        self.assertIn("is refused by a manager that already has the node", section)

    def test_a_used_block_of_a_known_node_is_not_said_to_be_addable_again(self) -> None:
        text = self.flat("docs/user-manual.md")
        start = text.index("Add the node again with the same block")
        paragraph = text[start : text.index("The one-time key is valid for 24 hours", start)]
        self.assertIn("already has", paragraph)
        self.assertIn("haprion-node-key --again", paragraph)

    def test_the_fetch_keys_have_one_name_in_the_manual_and_the_install_guide(self) -> None:
        for name in ("docs/user-manual.md", "docs/install.md", "docs/DISASTER-RECOVERY.md"):
            with self.subTest(name=name):
                text = self.flat(name)
                self.assertNotIn("pull keys", text)
                for other in (
                    "node's two lines",
                    "keys the node fetches with",
                    "the node's two keys",
                ):
                    self.assertNotIn(other, text)
