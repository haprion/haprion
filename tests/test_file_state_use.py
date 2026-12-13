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
import subprocess
import sys
import unittest
from pathlib import Path

from haprion import file_state

BASE = Path(__file__).resolve().parents[1]
ROOTS = (
    "src/haprion",
    "ui/src",
    "tools",
    "ui/tools",
    "install",
    "certbot",
    "contract-tests",
    "examples",
    "ui/migrations",
)
QUESTIONS = frozenset({"exists", "is_file", "is_dir", "is_symlink"})
OS_PATH = frozenset({"exists", "isfile", "isdir", "lexists", "islink"})
COPIED = ("exists", "lexists", "is_file", "is_dir", "is_symlink")
#
# The listings (B590): in a copy only where the file lists a directory, and then
# the module's words.
#
LISTED = ("glob", "rglob")

#
# The calls of those names whose receiver is not a path, by file and by the call
# as written, each with what it is. `os.DirEntry` and `zipfile.ZipInfo` answer the
# same on every Python.
#
NOT_A_PATH = {
    (
        "src/haprion/answer_receipt.py",
        "entry.is_file",
    ): "an os.DirEntry from scandir",
    ("tools/install-scep-client.py", "entry.is_dir"): "a zipfile.ZipInfo of the bundle",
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


PATH_MODULES = frozenset({"os.path", "posixpath", "genericpath"})
#
# What a file under install/ may import when it starts: the standard library and the
# module beside it that the removals share.
#
STARTS_WITH = frozenset(sys.stdlib_module_names) | {"__future__", "removal"}


class Names:
    """What a file calls `os`, `os.path` and `pathlib.Path` by, its import aliases followed."""

    def __init__(self, tree: ast.AST) -> None:
        self.os, self.os_path, self.pathlib, self.path = {"os"}, set(), {"pathlib"}, {"Path"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "os":
                        self.os.add(alias.asname or "os")
                    elif alias.name == "pathlib":
                        self.pathlib.add(alias.asname or "pathlib")
                    elif alias.name == "os.path" and alias.asname:
                        self.os_path.add(alias.asname)
            elif isinstance(node, ast.ImportFrom) and node.module == "pathlib":
                self.path.update(
                    alias.asname or alias.name for alias in node.names if alias.name == "Path"
                )

    def is_os_path(self, node: ast.expr) -> bool:
        return (
            isinstance(node, ast.Attribute)
            and node.attr == "path"
            and isinstance(node.value, ast.Name)
            and node.value.id in self.os
        ) or (isinstance(node, ast.Name) and node.id in self.os_path)


def direct_questions(source: str) -> list[str]:
    """Each place that asks a path directly, as written.

    An import of `os.path`'s questions, `os.path`'s questions themselves, any
    `.exists`, `.is_file`, `.is_dir` or `.is_symlink` but `file_state`'s - called,
    handed on (`filter(p.is_file, ...)`) or on the class (`Path.is_file`) - and a
    `getattr` of one of those names.
    """

    tree = ast.parse(source)
    names = Names(tree)
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.module in PATH_MODULES or (
                node.module == "os" and any(alias.name == "path" for alias in node.names)
            ):
                found.append(ast.unparse(node))
        elif isinstance(node, ast.Import):
            found.extend(
                f"import {alias.name}" for alias in node.names if alias.name in PATH_MODULES
            )
        elif isinstance(node, ast.Attribute):
            if names.is_os_path(node.value):
                if node.attr in OS_PATH:
                    found.append(ast.unparse(node))
            elif node.attr in QUESTIONS and not (
                isinstance(node.value, ast.Name) and node.value.id == "file_state"
            ):
                found.append(ast.unparse(node))
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "getattr"
            and len(node.args) >= 2
            and isinstance(node.args[1], ast.Constant)
            and node.args[1].value in QUESTIONS | OS_PATH
        ):
            found.append(ast.unparse(node))
    return found


def module_level_imports(tree: ast.Module) -> list[tuple[int, str]]:
    """The modules a file imports when it starts: all but a function's body.

    A class body, a decorator and a default are run when the file starts; so is an
    `__import__` or `importlib.import_module` there.
    """

    found: list[tuple[int, str]] = []
    pending: list[ast.AST] = list(tree.body)
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            pending.extend(node.decorator_list)
            pending.extend(node.args.defaults)
            pending.extend(each for each in node.args.kw_defaults if each is not None)
            continue
        if isinstance(node, ast.Lambda):
            pending.extend(node.args.defaults)
            continue
        if isinstance(node, ast.ImportFrom):
            found.append((node.lineno, node.module or ""))
        elif isinstance(node, ast.Import):
            found.extend((node.lineno, alias.name) for alias in node.names)
        elif (
            isinstance(node, ast.Call)
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
            and (
                (isinstance(node.func, ast.Name) and node.func.id == "__import__")
                or (isinstance(node.func, ast.Attribute) and node.func.attr == "import_module")
            )
        ):
            found.append((node.lineno, node.args[0].value))
        pending.extend(ast.iter_child_nodes(node))
    return found


def takes_a_path(function: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Whether a function of one of the five names asks about something: an argument besides `self`."""

    return any(
        arg.arg not in ("self", "cls") for arg in function.args.posonlyargs + function.args.args
    )


def copy_of(source: str) -> ast.ClassDef | None:
    return copy_in(ast.parse(source))


def copy_in(tree: ast.Module) -> ast.ClassDef | None:
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == "file_state":
            return node
    return None


def body(function: ast.FunctionDef) -> str:
    return "\n".join(ast.dump(statement) for statement in function.body)


def silent_listings(source: str) -> list[str]:
    """Each listing that passes over a directory it cannot read without a word (B590).

    `.glob` and `.rglob` on anything but `file_state` (pathlib's, measured
    26-12-13 on 3.13 and 3.14), the `glob` module, and `os.walk` or `.walk`
    without the argument that says what to do with a fault.
    """

    tree = ast.parse(source)
    names = Names(tree)
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.extend(f"import {alias.name}" for alias in node.names if alias.name == "glob")
        elif isinstance(node, ast.ImportFrom) and node.module == "glob":
            found.append(f"from glob import {', '.join(alias.name for alias in node.names)}")
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            receiver, attr = node.func.value, node.func.attr
            keywords = {keyword.arg for keyword in node.keywords}
            if attr in ("glob", "rglob") and not (
                isinstance(receiver, ast.Name) and receiver.id == "file_state"
            ):
                found.append(ast.unparse(node.func))
            elif attr == "walk" and isinstance(receiver, ast.Name) and receiver.id in names.os:
                if "onerror" not in keywords:
                    found.append(ast.unparse(node.func))
            elif (
                attr == "walk"
                and not (isinstance(receiver, ast.Name) and receiver.id == "ast")
                and "on_error" not in keywords
            ):
                found.append(ast.unparse(node.func))
    return found


class ThePathsAreAskedThroughFileState(unittest.TestCase):
    def test_no_file_lists_a_directory_without_saying_a_fault(self) -> None:
        found = [
            f"{path.relative_to(BASE)}: {call}"
            for path in python_files()
            for call in silent_listings(path.read_text(encoding="utf-8"))
        ]
        self.assertEqual(found, [], "list through file_state.glob or rglob, or say onerror=")

    def test_the_search_finds_each_silent_listing(self) -> None:
        planted = """
import os, ast, glob
from glob import iglob
from pathlib import Path
p = Path("x")
p.glob("*"); p.rglob("*.cfg"); (p / "y").glob("a/*"); os.walk(p); p.walk()
os.walk(p, onerror=fail); p.walk(on_error=fail); ast.walk(tree)
file_state.glob(p, "*"); file_state.rglob(p)
"""
        self.assertEqual(
            sorted(silent_listings(planted)),
            sorted(
                [
                    "import glob",
                    "from glob import iglob",
                    "p.glob",
                    "p.rglob",
                    "(p / 'y').glob",
                    "os.walk",
                    "p.walk",
                ]
            ),
        )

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
            # The module, or the copy the removals share (`from removal import file_state`).
            imported = any(
                isinstance(node, ast.ImportFrom)
                and node.module in ("haprion", "removal")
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
            if isinstance(node, ast.FunctionDef) and node.name in COPIED + LISTED
        }
        self.assertEqual(set(canon), set(COPIED + LISTED))
        copies = 0
        for path in python_files():
            copy = copy_of(path.read_text(encoding="utf-8"))
            if copy is None:
                continue
            copies += 1
            methods = {node.name: node for node in copy.body if isinstance(node, ast.FunctionDef)}
            with self.subTest(path=str(path.relative_to(BASE))):
                self.assertEqual(set(methods) - set(LISTED), set(COPIED))
                for name in sorted(set(methods) & set(COPIED + LISTED)):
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

    def test_no_file_answers_the_questions_by_itself(self) -> None:
        # A function of one of the five names is the module's or a copy's: a second answer
        # beside them could answer otherwise (F2-01, 26-12-07).
        found: list[str] = []
        for path in python_files():
            if path == BASE / "src/haprion/file_state.py":
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))
            copy = copy_in(tree)
            allowed = set() if copy is None else {id(node) for node in copy.body}
            found.extend(
                f"{path.relative_to(BASE)}:{node.lineno} {node.name}"
                for node in ast.walk(tree)
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and node.name in COPIED + LISTED
                and takes_a_path(node)
                and id(node) not in allowed
            )
        self.assertEqual(found, [])

    def test_the_search_finds_each_spelling(self) -> None:
        planted = """
import os
import os as o
import genericpath
import posixpath as pp
import pathlib
import pathlib as pl
from os import path as q
from os.path import isfile
from posixpath import isdir
from pathlib import Path
from pathlib import Path as P
p = Path("x")
p.exists(); p.is_file(); (p / "y").is_dir(); p.parent.is_symlink()
os.path.exists(p); os.path.isdir(p); os.path.lexists(p); os.path.islink(p); isfile(p)
list(map(os.path.isfile, [p])); list(map(Path.is_file, [p])); pathlib.Path.exists(p)
list(filter(p.is_dir, [p])); P.is_symlink(p); pl.Path.is_dir(p); o.path.isdir(p)
getattr(p, "is_dir")(); getattr(os.path, "isfile")(p)
file_state.exists(p); p.stat(); p.read_text(); os.stat(p)
"""
        self.assertEqual(
            sorted(direct_questions(planted)),
            sorted(
                [
                    "import genericpath",
                    "import posixpath",
                    "from os import path as q",
                    "from os.path import isfile",
                    "from posixpath import isdir",
                    "p.exists",
                    "p.is_file",
                    "(p / 'y').is_dir",
                    "p.parent.is_symlink",
                    "os.path.exists",
                    "os.path.isdir",
                    "os.path.lexists",
                    "os.path.islink",
                    "os.path.isfile",
                    "Path.is_file",
                    "pathlib.Path.exists",
                    "p.is_dir",
                    "P.is_symlink",
                    "pl.Path.is_dir",
                    "o.path.isdir",
                    "getattr(p, 'is_dir')",
                    "getattr(os.path, 'isfile')",
                ]
            ),
        )

    def test_a_second_answer_beside_the_copy_is_found(self) -> None:
        planted = "class file_state:\n    @staticmethod\n    def is_file(path):\n        return True\n\n\ndef is_file(path):\n    return True\n"
        tree = ast.parse(planted)
        copy = copy_in(tree)
        assert copy is not None
        inside = {id(node) for node in copy.body}
        own = [
            node.lineno
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef)
            and node.name in COPIED
            and takes_a_path(node)
            and id(node) not in inside
        ]
        self.assertEqual(own, [7])


class WhatRunsWithoutThePackageDoesNotImportIt(unittest.TestCase):
    """A script under install/ runs with the system's python3 and no Haprion on its path (F-01, 26-12-07)."""

    def test_what_a_file_under_install_imports_when_it_starts_is_the_standard_library(self) -> None:
        # Inside a function, after the CLI release's directory is put on the path, it may import more.
        found: list[str] = []
        for path in python_files():
            if path.relative_to(BASE).parts[0] != "install":
                continue
            found.extend(
                f"{path.relative_to(BASE)}:{line} {name}"
                for line, name in module_level_imports(ast.parse(path.read_text(encoding="utf-8")))
                if name.split(".")[0] not in STARTS_WITH
            )
        self.assertEqual(found, [])

    def test_the_imports_at_start_are_found_where_they_run(self) -> None:
        planted = """
import json
class Holder:
    import haprion.config
def decorated(f=__import__("haprion.cli")):
    import haprion.inside
@importlib.import_module("haprion.decorator")
def other():
    pass
"""
        self.assertEqual(
            sorted(name for _, name in module_level_imports(ast.parse(planted))),
            ["haprion.cli", "haprion.config", "haprion.decorator", "json"],
        )

    def test_the_removals_start_with_the_standard_library_alone(self) -> None:
        # -S: no site directory, where a development environment's editable Haprion would be.
        for script in ("install/remove-manager", "install/node-remove"):
            with self.subTest(script=script):
                run = subprocess.run(
                    [sys.executable, "-I", "-S", str(BASE / script), "--help"],
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                )
                self.assertEqual(run.returncode, 64, run.stderr)


if __name__ == "__main__":
    unittest.main()
