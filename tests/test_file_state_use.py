"""The product asks whether a path is there through `file_state` only (B566).

From Python 3.14 on, `Path.exists`, `is_file`, `is_dir` and `is_symlink` answer
False for every `OSError`; up to 3.13 they raised every fault but a path that is
not there. The code is written and tested on 3.13, and runs on 3.14. So no file
of the product calls them, nor `os.path.exists` and its siblings, which answer
False for every fault on every Python: every such question goes through
`haprion.file_state`, which answers as 3.13 does. A file that runs with the
standard library alone keeps a copy of its five questions as the class
`file_state`, held here to the module.
"""

from __future__ import annotations

import ast
import unittest
from pathlib import Path

from haprion import file_state

BASE = Path(__file__).resolve().parents[1]
ROOTS = ("src/haprion", "ui/src", "tools", "ui/tools", "install")
QUESTIONS = frozenset({"exists", "is_file", "is_dir", "is_symlink"})
OS_PATH = frozenset({"exists", "isfile", "isdir", "lexists", "islink"})
COPIED = ("exists", "lexists", "is_file", "is_dir", "is_symlink")

#
# The calls of those names whose receiver is not a path, by file and by the call
# as written, each with what it is. `os.DirEntry` and `zipfile.ZipInfo` answer the
# same on every Python.
#
NOT_A_PATH = {
    (
        "src/haprion/answer_receipt.py",
        "entry.is_file(follow_symlinks=False)",
    ): "an os.DirEntry from scandir",
    ("tools/install-scep-client.py", "entry.is_dir()"): "a zipfile.ZipInfo of the bundle",
}


def python_files() -> list[Path]:
    found = []
    for root in ROOTS:
        for path in sorted((BASE / root).rglob("*")):
            if not path.is_file() or "__pycache__" in path.parts or "tests" in path.parts:
                continue
            if path.suffix == ".py":
                found.append(path)
            elif not path.suffix:
                with path.open("rb") as handle:
                    if b"python" in handle.readline():
                        found.append(path)
    return found


def is_os_path(node: ast.expr) -> bool:
    return (
        isinstance(node, ast.Attribute)
        and node.attr == "path"
        and isinstance(node.value, ast.Name)
        and node.value.id == "os"
    )


def direct_questions(source: str) -> list[str]:
    """Each call that asks a path directly, as written."""

    found: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom) and node.module in ("os.path", "posixpath"):
            found.extend(
                f"from {node.module} import {alias.name}"
                for alias in node.names
                if alias.name in OS_PATH
            )
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            continue
        receiver, name = node.func.value, node.func.attr
        if is_os_path(receiver):
            if name in OS_PATH:
                found.append(ast.unparse(node))
        elif name in QUESTIONS and not (
            isinstance(receiver, ast.Name) and receiver.id == "file_state"
        ):
            found.append(ast.unparse(node))
    return found


def copy_of(source: str) -> ast.ClassDef | None:
    for node in ast.parse(source).body:
        if isinstance(node, ast.ClassDef) and node.name == "file_state":
            return node
    return None


def body(function: ast.FunctionDef) -> str:
    return "\n".join(ast.dump(statement) for statement in function.body)


class ThePathsAreAskedThroughFileState(unittest.TestCase):
    def test_no_file_asks_a_path_directly(self) -> None:
        found = []
        seen = set()
        for path in python_files():
            where = str(path.relative_to(BASE))
            for call in direct_questions(path.read_text(encoding="utf-8")):
                if (where, call) in NOT_A_PATH:
                    seen.add((where, call))
                else:
                    found.append(f"{where}: {call}")
        self.assertEqual(
            found, [], "ask through haprion.file_state, or name a receiver that is no path"
        )
        self.assertEqual(set(NOT_A_PATH) - seen, set(), "a named call that is gone")

    def test_each_file_that_asks_has_the_module_or_its_copy(self) -> None:
        for path in python_files():
            source = path.read_text(encoding="utf-8")
            if "file_state." not in source or path == BASE / "src/haprion/file_state.py":
                continue
            tree = ast.parse(source)
            imported = any(
                isinstance(node, ast.ImportFrom)
                and node.module == "haprion"
                and any(alias.name == "file_state" for alias in node.names)
                for node in ast.walk(tree)
            )
            with self.subTest(path=str(path.relative_to(BASE))):
                self.assertTrue(imported or copy_of(source) is not None)

    def test_every_copy_is_the_module(self) -> None:
        module = ast.parse((BASE / "src/haprion/file_state.py").read_text(encoding="utf-8"))
        canon = {
            node.name: node
            for node in module.body
            if isinstance(node, ast.FunctionDef) and node.name in COPIED
        }
        self.assertEqual(set(canon), set(COPIED))
        copies = 0
        for path in python_files():
            copy = copy_of(path.read_text(encoding="utf-8"))
            if copy is None:
                continue
            copies += 1
            methods = {node.name: node for node in copy.body if isinstance(node, ast.FunctionDef)}
            with self.subTest(path=str(path.relative_to(BASE))):
                self.assertEqual(set(methods), set(COPIED))
                for name in COPIED:
                    self.assertEqual(body(methods[name]), body(canon[name]), name)
                    self.assertEqual(
                        [ast.unparse(each) for each in methods[name].decorator_list],
                        ["staticmethod"],
                    )
        self.assertGreater(copies, 0)

    def test_a_copy_is_where_the_module_cannot_be_imported(self) -> None:
        # The node's restore agent runs with the target's own python3 and nothing installed.
        source = (BASE / "src/haprion/restore_agent.py").read_text(encoding="utf-8")
        self.assertIsNotNone(copy_of(source))
        self.assertIsNotNone(file_state.exists)

    def test_the_search_finds_each_spelling(self) -> None:
        planted = """
import os
from os.path import isfile
from pathlib import Path
p = Path("x")
p.exists(); p.is_file(); (p / "y").is_dir(); p.parent.is_symlink()
os.path.exists(p); os.path.isdir(p); os.path.lexists(p); os.path.islink(p); isfile(p)
file_state.exists(p)
"""
        self.assertEqual(
            sorted(direct_questions(planted)),
            sorted(
                [
                    "from os.path import isfile",
                    "p.exists()",
                    "p.is_file()",
                    "(p / 'y').is_dir()",
                    "p.parent.is_symlink()",
                    "os.path.exists(p)",
                    "os.path.isdir(p)",
                    "os.path.lexists(p)",
                    "os.path.islink(p)",
                ]
            ),
        )


if __name__ == "__main__":
    unittest.main()
