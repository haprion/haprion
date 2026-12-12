"""A check added to a day-partitioned table reads nothing under the migration's lock (review 26-12-12, D2).

A release's migrations run in one transaction (`migrations/env.py`). A check
added and validated there reads every row of every partition while holding the
lock that keeps the web's reads and the collector's writes out - 0130 did, on
the traffic log - for as long as the log is long. So on a partitioned table a
check is added `not valid`, which reads nothing, and a migration that
validates one commits first (`autocommit_block`), where validating takes a lock
that lets reads and writes go on.

The partitioned tables are read from the migrations themselves, so a table
added later is held to the rule without anybody adding it here.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

VERSIONS = Path(__file__).resolve().parents[1] / "migrations" / "versions"
BASELINE = "0115"

PARTITIONED = re.compile(
    r"create\s+table\s+(?:public\.)?(?P<table>[a-z_][a-z0-9_]*)\s*\((?:[^;]*?)\)\s*partition\s+by",
    re.IGNORECASE | re.DOTALL,
)
ADDED_CHECK = re.compile(
    r"alter\s+table\s+(?:only\s+)?(?:public\.)?(?P<table>[a-z_][a-z0-9_]*)\s+"
    r"add\s+constraint\s+[a-z_][a-z0-9_]*\s+check\b(?P<rest>[^;]*);",
    re.IGNORECASE | re.DOTALL,
)
VALIDATES = re.compile(r"validate\s+constraint", re.IGNORECASE)


def migrations() -> list[Path]:
    return sorted(VERSIONS.glob("[0-9][0-9][0-9][0-9]_*.py"))


def partitioned_tables() -> set[str]:
    return {
        match["table"].lower()
        for path in migrations()
        for match in PARTITIONED.finditer(path.read_text())
    }


class ACheckOnAPartitionedTableIsAddedNotValid(unittest.TestCase):
    def test_the_rule_knows_the_tables_it_is_about(self) -> None:
        self.assertLessEqual({"traffic_log", "waf_match", "connection_error"}, partitioned_tables())

    def test_every_check_added_after_the_baseline_is_not_valid(self) -> None:
        tables = partitioned_tables()
        found = [
            f"{path.name}: {match['table']}"
            for path in migrations()
            if path.name[:4] > BASELINE
            for match in ADDED_CHECK.finditer(path.read_text())
            if match["table"].lower() in tables
            and not re.search(r"\bnot\s+valid\s*$", match["rest"], re.IGNORECASE)
        ]
        self.assertEqual(
            found, [], "add these checks `not valid`, and validate in a later migration"
        )

    def test_a_migration_that_validates_commits_first(self) -> None:
        found = [
            path.name
            for path in migrations()
            if VALIDATES.search(path.read_text()) and "autocommit_block" not in path.read_text()
        ]
        self.assertEqual(found, [], "validate inside `op.get_context().autocommit_block()`")


if __name__ == "__main__":
    unittest.main()
