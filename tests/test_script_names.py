"""No module or script gives one name two meanings.

26-12-23: a second `ADDRESS` in `haprion-node-status` replaced the one that
finds the VIP, and the script would have stopped on every node with one. Each
half's own test passed, since those extract the part they prove, and neither
ruff nor mypy objects to a constant set twice.
"""

from __future__ import annotations

import ast
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
ROOTS = ("install", "src", "tools", "ui/src")


def python_files() -> list[Path]:
    found = []
    for root in ROOTS:
        for path in sorted((BASE / root).rglob("*")):
            if not path.is_file():
                continue
            if path.suffix == ".py":
                found.append(path)
            elif not path.suffix:
                with path.open("rb") as handle:
                    first = handle.readline(200)
                if first.startswith(b"#!") and b"python" in first:
                    found.append(path)
    return found


def set_twice(source: str) -> list[str]:
    """The top-level names given a second value that does not build on the first."""

    seen: set[str] = set()
    twice = []
    for node in ast.parse(source).body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names = [node.name]
        elif isinstance(node, ast.Assign):
            names = [target.id for target in node.targets if isinstance(target, ast.Name)]
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            names = [node.target.id] if isinstance(node.target, ast.Name) else []
        else:
            continue
        read = {
            part.id
            for part in ast.walk(node)
            if isinstance(part, ast.Name) and isinstance(part.ctx, ast.Load)
        }
        twice += [name for name in names if name in seen and name not in read]
        seen.update(names)
    return twice


class OneNameOneMeaning(unittest.TestCase):
    def test_no_top_level_name_is_set_twice(self) -> None:
        files = python_files()
        names = {path.name for path in files}
        self.assertLessEqual({"haprion-node-status", "generate.py", "preview.py"}, names)
        found = {
            str(path.relative_to(BASE)): twice
            for path in files
            if (twice := set_twice(path.read_text(encoding="utf-8")))
        }
        self.assertEqual(found, {})

    def test_a_second_meaning_is_found_and_a_value_built_on_the_first_is_not(self) -> None:
        self.assertEqual(set_twice("A = 1\nB = 2\nA = 3\n"), ["A"])
        self.assertEqual(set_twice("def a(): ...\ndef a(): ...\n"), ["a"])
        self.assertEqual(set_twice("A = {1}\nA = A | {2}\n"), [])


if __name__ == "__main__":
    unittest.main()
