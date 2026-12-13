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

A migration that commits mid-way (`autocommit_block`) commits everything before
the block, and its stamp is written only after `upgrade()` returns: a stop in
the block leaves what came before and an old stamp, and a run again repeats it
and fails on what is there. So such a revision has nothing before the block
(review 26-12-13, GB-01).
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

VERSIONS = Path(__file__).resolve().parents[1] / "migrations" / "versions"
BASELINE = "0115"
# 0123 added three inline checks to `traffic_log` before the rule existed; it has run everywhere.
INLINE_FROM = "0130"

PARTITIONED = re.compile(
    r"create\s+table\s+(?:public\.)?(?P<table>[a-z_][a-z0-9_]*)\s*\((?:[^;]*?)\)\s*partition\s+by",
    re.IGNORECASE | re.DOTALL,
)
ALTER_TABLE = re.compile(
    r"alter\s+table\s+(?:only\s+)?(?:if\s+exists\s+)?(?:public\.)?(?P<table>[a-z_][a-z0-9_]*)\b"
    r"(?P<body>[^;\"]*)",
    re.IGNORECASE,
)
# A check that can be added `not valid`: `add [constraint <name>] check (...)`.
TABLE_CHECK = re.compile(r"add\s+(?:constraint\s+[a-z_][a-z0-9_]*\s+)?check\b", re.IGNORECASE)
# A check inline in `add column ...`: it cannot be `not valid`, so it reads every row.
INLINE_CHECK = re.compile(r"\bcheck\s*\(", re.IGNORECASE)
NOT_VALID = re.compile(r"\bnot\s+valid\s*$", re.IGNORECASE)
VALIDATES = re.compile(r"validate\s+constraint", re.IGNORECASE)


def migrations() -> list[Path]:
    return sorted(VERSIONS.glob("[0-9][0-9][0-9][0-9]_*.py"))


def clauses(body: str) -> list[str]:
    """The comma-separated actions of an `alter table`, split outside parentheses and quotes."""

    found: list[str] = []
    depth, quoted, start = 0, False, 0
    for position, character in enumerate(body):
        if character == "'":
            quoted = not quoted
        elif quoted:
            continue
        elif character == "(":
            depth += 1
        elif character == ")":
            depth -= 1
        elif character == "," and depth == 0:
            found.append(body[start:position])
            start = position + 1
    found.append(body[start:])
    return [clause.strip() for clause in found if clause.strip()]


def checks_that_read_every_row(source: str, tables: set[str], *, inline: bool = True) -> list[str]:
    """Each check added to one of `tables` in a form that reads every row: not `not valid`,
    or inline in `add column`, which cannot be."""

    found: list[str] = []
    for statement in ALTER_TABLE.finditer(source):
        if statement["table"].lower() not in tables:
            continue
        for clause in clauses(statement["body"]):
            if TABLE_CHECK.match(clause):
                if not NOT_VALID.search(clause):
                    found.append(f"{statement['table']}: {clause[:60]}")
            elif inline and clause[:3].lower() == "add" and INLINE_CHECK.search(clause):
                found.append(f"{statement['table']}: {clause[:60]}")
    return found


def statements_before_an_autocommit_block(source: str) -> list[str]:
    """What runs before the block in each function that has one: anything but its docstring."""

    def commits(node: ast.AST) -> bool:
        return isinstance(node, ast.With) and any(
            isinstance(item.context_expr, ast.Call)
            and isinstance(item.context_expr.func, ast.Attribute)
            and item.context_expr.func.attr == "autocommit_block"
            for item in node.items
        )

    found: list[str] = []
    for function in ast.walk(ast.parse(source)):
        if not isinstance(function, ast.FunctionDef):
            continue
        body = function.body
        if (
            body
            and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)
        ):
            body = body[1:]
        for index, statement in enumerate(body):
            if any(commits(node) for node in ast.walk(statement)):
                found.extend(f"{function.name}: line {before.lineno}" for before in body[:index])
    return found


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
            f"{path.name}: {check}"
            for path in migrations()
            if path.name[:4] > BASELINE
            for check in checks_that_read_every_row(
                path.read_text(), tables, inline=path.name[:4] >= INLINE_FROM
            )
        ]
        self.assertEqual(
            found,
            [],
            "add these checks `not valid` with `add constraint` (not inline in `add column`), "
            "and validate in a later migration",
        )

    def test_the_rule_sees_every_form_that_adds_a_check(self) -> None:
        tables = {"traffic_log"}
        reads = {
            "add constraint": "alter table traffic_log add constraint c check (x > 0);",
            "add check": "alter table public.traffic_log add check (x > 0);",
            "only": "alter table only traffic_log add constraint c check (x > 0) ;",
            "add column check": "alter table traffic_log add column x int check (x > 0);",
            "add column constraint check": (
                "alter table traffic_log add column x int constraint c check (x > 0);"
            ),
            "add column, no add column keyword": "alter table traffic_log add x int check (x>0);",
            "a later clause": (
                "alter table traffic_log add column y int, "
                "add column x int not null default 0 constraint c check (x between 0 and 9)"
            ),
            "no semicolon": 'op.execute("alter table traffic_log add constraint c check (x > 0)")',
            "a comma inside the check": (
                "alter table traffic_log add constraint c check (x in (1, 2));"
            ),
            "mixed case": "ALTER TABLE traffic_log ADD COLUMN x int CHECK (x > 0);",
        }
        for name, source in reads.items():
            with self.subTest(name):
                self.assertTrue(checks_that_read_every_row(source, tables), source)
        quiet = {
            "not valid": "alter table traffic_log add constraint c check (x > 0) not valid;",
            "add check not valid": "alter table traffic_log add check (x > 0) not valid;",
            "no check": "alter table traffic_log add column x int not null default 0;",
            "a name that contains the word": "alter table traffic_log add column checked_at timestamptz;",
            "another table": "alter table blocklist_state add column x int check (x > 0);",
            "a not valid after a comma": (
                "alter table traffic_log add column y int, "
                "add constraint c check (x in (1, 2)) not valid;"
            ),
        }
        for name, source in quiet.items():
            with self.subTest(name):
                self.assertEqual(checks_that_read_every_row(source, tables), [], source)

    def test_a_migration_that_validates_commits_first(self) -> None:
        found = [
            path.name
            for path in migrations()
            if VALIDATES.search(path.read_text()) and "autocommit_block" not in path.read_text()
        ]
        self.assertEqual(found, [], "validate inside `op.get_context().autocommit_block()`")


class ARevisionThatCommitsMidWayHasNothingBeforeTheBlock(unittest.TestCase):
    def test_no_revision_runs_anything_before_its_autocommit_block(self) -> None:
        found = [
            f"{path.name}: {where}"
            for path in migrations()
            if "autocommit_block" in path.read_text()
            for where in statements_before_an_autocommit_block(path.read_text())
        ]
        self.assertEqual(
            found,
            [],
            "the block commits what came before it and the stamp is written after: a stop in "
            "the block cannot be run again; put what precedes it in its own revision",
        )

    def test_the_rule_sees_what_runs_before_the_block(self) -> None:
        before = (
            "def upgrade():\n"
            "    op.execute('alter table t add column x int')\n"
            "    with op.get_context().autocommit_block():\n"
            "        op.execute('select 1')\n"
        )
        helper = (
            "def upgrade():\n"
            "    prepare()\n"
            "    with op.get_context().autocommit_block():\n"
            "        pass\n"
        )
        nested = (
            "def upgrade():\n"
            "    op.execute('x')\n"
            "    if True:\n"
            "        with op.get_context().autocommit_block():\n"
            "            pass\n"
        )
        alone = (
            "def upgrade():\n"
            '    """What it does."""\n'
            "    with op.get_context().autocommit_block():\n"
            "        op.execute('select 1')\n"
        )
        for name, source in {"a statement": before, "a helper": helper, "nested": nested}.items():
            with self.subTest(name):
                self.assertTrue(statements_before_an_autocommit_block(source), source)
        self.assertEqual(statements_before_an_autocommit_block(alone), [])

    def test_the_rule_reads_the_revisions_that_have_a_block(self) -> None:
        with_a_block = {
            path.name[:4] for path in migrations() if "autocommit_block" in path.read_text()
        }
        self.assertLessEqual({"0131", "0135"}, with_a_block)


if __name__ == "__main__":
    unittest.main()
