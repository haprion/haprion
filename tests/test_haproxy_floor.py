"""The oldest HAProxy the product is written for, said the same way everywhere (26-12-04).

`haproxy_versions.FLOOR` is the one source. The installation steps install
it, the manager's validator refuses to check with anything older, the deploy
refuses a node below it, and the documents tell a reader what to install. The
copies outside Python cannot import it, so they are held to it here: raising
the floor is one line, and the gate names every other place that still says
the old one.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

from haprion import candidate_validation, haproxy_versions
from haprion.haproxy_versions import FLOOR

BASE = Path(__file__).resolve().parents[1]
BRANCH = FLOOR.rsplit(".", 1)[0]
DOCUMENTS = ("docs/install.md", "docs/user-manual.md")

#
# How the documents state the floor: always with the product's name in front,
# so a reader never meets a bare number, and so that a sentence naming another
# program's version ("Python 3.13 or newer") is not mistaken for it.
#
STATED = re.compile(r"HAProxy\**\s+(\d+(?:\.\d+)+) or newer")
#
# Any "<version> or newer" not preceded by "HAProxy" that still looks like a
# HAProxy release - the floor's major version - is a second way of saying it.
#
BARE = re.compile(r"(?<!HAProxy )(?<!HAProxy\*\* )\b(\d+\.\d+(?:\.\d+)?) or newer")
#
# The repository's own name for the branch, in a file name, a PPA or a sentence.
#
BRANCH_NAMED = re.compile(r"haproxy-(\d+\.\d+)\b|its (\d+\.\d+) branch|the (\d+\.\d+) branch")


class TheFloorIsOneValue(unittest.TestCase):
    def test_it_names_a_patch_release(self) -> None:
        self.assertRegex(FLOOR, r"^\d+\.\d+\.\d+$")

    def test_the_installation_installs_it(self) -> None:
        lib = (BASE / "install" / "node-lib.sh").read_text()
        found = re.findall(r'^HAPROXY_FLOOR="([^"]*)"$', lib, re.MULTILINE)
        self.assertEqual(found, [FLOOR], "install/node-lib.sh must name HAPROXY_FLOOR once")
        #
        # The branch is derived, never written: a second literal is a second
        # place to forget.
        #
        self.assertIn('HAPROXY_BRANCH="${HAPROXY_FLOOR%.*}"\n', lib)
        self.assertNotRegex(lib, r'HAPROXY_BRANCH="\d')

    def test_ci_installs_the_floors_branch(self) -> None:
        #
        # CI read a literal HAPROXY_BRANCH line after it became derived, got an
        # empty branch and a PPA that answers 403 (26-12-09).
        #
        ci = (BASE / ".github" / "workflows" / "ci.yml").read_text()
        self.assertIn(
            """floor=$(sed -n 's/^HAPROXY_FLOOR="\\([0-9.]*\\)"$/\\1/p' install/node-lib.sh)""", ci
        )
        self.assertIn('branch="${floor%.*}"', ci)
        self.assertNotIn("HAPROXY_BRANCH=", ci)

    def test_the_installation_compares_with_the_floor_not_the_branch(self) -> None:
        lib = (BASE / "install" / "node-lib.sh").read_text()
        self.assertNotIn('ge "${HAPROXY_BRANCH}~"', lib)
        self.assertIn('ge "${HAPROXY_FLOOR}~"', lib)

    def test_the_validator_refuses_one_patch_below_and_takes_the_floor(self) -> None:
        major, minor, patch = (int(part) for part in FLOOR.split("."))
        below = f"{major}.{minor}.{patch - 1}" if patch else f"{major}.{minor - 1}.99"
        reason = candidate_validation.too_old(f"{below}-1ppa1~resolute")
        assert reason is not None
        self.assertIn(f"older than {FLOOR}", reason)
        self.assertIsNone(candidate_validation.too_old(f"{FLOOR}-1ppa1~resolute"))

    def test_below_floor_reads_the_upstream_part(self) -> None:
        major, minor, patch = (int(part) for part in FLOOR.split("."))
        self.assertIsNone(haproxy_versions.below_floor(f"{FLOOR}-1~bpo13+1"))
        self.assertIsNone(haproxy_versions.below_floor(f"{major}.{minor + 1}.0"))
        self.assertIsNone(haproxy_versions.below_floor(None))
        self.assertIsNone(haproxy_versions.below_floor("garbage"))
        if patch:
            older = f"{major}.{minor}.{patch - 1}"
            self.assertEqual(haproxy_versions.below_floor(f"{older}-1ppa1~resolute"), older)


class TheDocumentsSayTheFloor(unittest.TestCase):
    def test_each_document_states_it(self) -> None:
        for document in DOCUMENTS:
            with self.subTest(document=document):
                stated = STATED.findall((BASE / document).read_text())
                self.assertTrue(stated, f"{document} never says HAProxy {FLOOR} or newer")
                self.assertEqual(set(stated), {FLOOR})

    def test_no_document_says_it_a_second_way(self) -> None:
        major = FLOOR.split(".", 1)[0]
        for document in DOCUMENTS:
            with self.subTest(document=document):
                text = (BASE / document).read_text()
                bare = [
                    version
                    for version in BARE.findall(text)
                    if version.split(".", 1)[0] == major and not _another_program(text, version)
                ]
                self.assertEqual(bare, [])

    def test_the_branch_they_name_is_the_floors(self) -> None:
        for document in DOCUMENTS:
            with self.subTest(document=document):
                named = {
                    next(part for part in found if part)
                    for found in BRANCH_NAMED.findall((BASE / document).read_text())
                }
                self.assertLessEqual(named, {BRANCH})


def _another_program(text: str, version: str) -> bool:
    """True when every `<version> or newer` in the text names some other program."""

    for found in re.finditer(rf"(\S+)\s*\(?{re.escape(version)} or newer", text):
        if found.group(1).strip("(*") not in {"Python", "PostgreSQL", "dnsdist"}:
            return False
    return True


if __name__ == "__main__":
    unittest.main()
