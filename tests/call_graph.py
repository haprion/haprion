"""A call graph over the modules of `src/haprion` and `ui/src`, by function, across module borders.

Used by the tests of `haprion.stored_documents` to find out, for each reader of a
stored document, which processes reach it: the interface's (`ui/src`) or the
command line's (`src/haprion/cli`). The module imports do not say it: `ui/src`
imports `haprion.reservations` for its constants and `haprion.cli.changes_publish`
for a function it runs in its own process. A function's calls do.

A node is (module, name): a function, a class (which reaches its methods) or
`<module>` for the statements at the top of a module. Methods are named by their
own name, and what shares a name inside a module shares a node: the graph
reaches more than the program does, never less than the code spells. A name that
is imported out of a `haprion` module is followed there, also through a module
that only passes it on. A subprocess or a helper behind `sudo` is no Python call
and is not followed: that process is the command line's own, and is counted
where it is written.
"""

from __future__ import annotations

import ast
import copy
from collections import defaultdict, deque
from collections.abc import Iterable, Mapping
from pathlib import Path

Node = tuple[str, str]
MODULE = "<module>"


def module_name(root: Path, path: Path) -> str:
    parts = list(path.relative_to(root).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def read_sources(*roots: Path) -> dict[str, str]:
    """Every module under the roots (each a directory that holds the package), by dotted name."""

    found: dict[str, str] = {}
    for root in roots:
        for path in sorted(root.rglob("*.py")):
            found[module_name(root, path)] = path.read_text()
    return found


class Graph:
    """The calls between the functions of a set of modules."""

    def __init__(self, sources: Mapping[str, str]) -> None:
        self.modules = set(sources)
        self.defined: set[Node] = set()
        self.classes: dict[Node, set[str]] = {}
        self.functions: dict[Node, list[ast.AST]] = defaultdict(list)
        # (module, local name) -> what an import binds it to: a module, or a (module, name)
        self.bound: dict[Node, Node | str] = {}
        self.edges: dict[Node, set[Node]] = defaultdict(set)
        self.add(sources)

    def add(self, sources: Mapping[str, str]) -> None:
        """Declare, bind and connect the modules of `sources`, which `self.modules` already names."""

        trees = {name: ast.parse(text) for name, text in sources.items()}
        for name, tree in trees.items():
            self.declare(name, tree)
        for name, tree in trees.items():
            self.bind(name, tree)
        for name, tree in trees.items():
            self.connect(name, tree)

    def extended(self, sources: Mapping[str, str]) -> Graph:
        """A copy with more modules, which is not built again from the first ones.

        What a module's functions call does not depend on a module nobody before
        imports, so only the added ones are read; a module that is already there
        is not replaced.
        """

        if self.modules & set(sources):
            raise ValueError("a module that is already in the graph cannot be replaced")
        found = copy.copy(self)
        found.modules = self.modules | set(sources)
        found.defined = set(self.defined)
        found.classes = {key: set(value) for key, value in self.classes.items()}
        found.functions = defaultdict(
            list, {key: list(value) for key, value in self.functions.items()}
        )
        found.bound = dict(self.bound)
        found.edges = defaultdict(set, {key: set(value) for key, value in self.edges.items()})
        found.add(sources)
        return found

    # --- what each module holds ---------------------------------------------------------------

    def declare(self, module: str, tree: ast.Module) -> None:
        self.defined.add((module, MODULE))
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                self.defined.add((module, node.name))
                self.functions[(module, node.name)].append(node)
            elif isinstance(node, ast.ClassDef):
                self.defined.add((module, node.name))
                self.classes[(module, node.name)] = {
                    item.name
                    for item in node.body
                    if isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef)
                }

    def bind(self, module: str, tree: ast.Module) -> None:
        """What each imported name stands for, in the module that imports it."""

        package = (
            module
            if module in self.modules and self.is_package(module)
            else module.rpartition(".")[0]
        )
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    target = alias.name
                    if target.split(".")[0] not in {name.split(".")[0] for name in self.modules}:
                        continue
                    if alias.asname:
                        self.bound[(module, alias.asname)] = target
                    else:
                        # `import haprion.x` binds `haprion`; the chain is followed at the use.
                        self.bound[(module, target.split(".")[0])] = target.split(".")[0]
            elif isinstance(node, ast.ImportFrom):
                base = node.module or ""
                if node.level:
                    parts = package.split(".")
                    parts = parts[: len(parts) - (node.level - 1)]
                    base = ".".join([*parts, *([base] if base else [])])
                for alias in node.names:
                    local = alias.asname or alias.name
                    if f"{base}.{alias.name}" in self.modules:
                        self.bound[(module, local)] = f"{base}.{alias.name}"
                    elif base in self.modules:
                        self.bound[(module, local)] = (base, alias.name)

    def is_package(self, module: str) -> bool:
        return any(name.startswith(module + ".") for name in self.modules)

    # --- following a name ---------------------------------------------------------------------

    def resolve(self, module: str, name: str, seen: set[Node] | None = None) -> Node | str | None:
        """What `name` is in `module`: a node defined there, a module, or where an import took it from."""

        seen = seen if seen is not None else set()
        if (module, name) in seen:
            return None
        seen.add((module, name))
        if (module, name) in self.defined:
            return (module, name)
        bound = self.bound.get((module, name))
        if bound is None:
            return None
        if isinstance(bound, str):
            return bound
        return self.resolve(bound[0], bound[1], seen) or bound

    def chain(self, module: str, node: ast.expr) -> tuple[Node | str | None, str | None]:
        """For `a.b.c`: what `a.b` is (a module or a node) and the last attribute, `c`."""

        if not isinstance(node, ast.Attribute):
            return None, None
        parts: list[str] = []
        base: ast.expr = node
        while isinstance(base, ast.Attribute):
            parts.append(base.attr)
            base = base.value
        if not isinstance(base, ast.Name):
            return None, node.attr
        parts.reverse()
        held = self.resolve(module, base.id)
        for part in parts[:-1]:
            if isinstance(held, str):
                held = (
                    f"{held}.{part}"
                    if f"{held}.{part}" in self.modules
                    else self.resolve(held, part)
                )
            else:
                held = None
        return held, parts[-1]

    # --- the edges ----------------------------------------------------------------------------

    def connect(self, module: str, tree: ast.Module) -> None:
        for (owner, cls), methods in self.classes.items():
            if owner == module:
                for method in methods:
                    self.edges[(module, cls)].add((module, method))
        imported_classes = [
            target
            for (owner, _), bound in self.bound.items()
            if owner == module and isinstance(bound, tuple)
            for target in [self.resolve(*bound)]
            if isinstance(target, tuple) and target in self.classes
        ]
        local = {name for (owner, name) in self.defined if owner == module}

        def uses(owner: Node, body: ast.AST) -> None:
            # A name the function binds itself (a parameter, a variable) is not the imported one.
            own = {
                node.id
                for node in ast.walk(body)
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
            } | {node.arg for node in ast.walk(body) if isinstance(node, ast.arg)}
            for node in ast.walk(body):
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                    if node.id in own:
                        continue
                    found = self.resolve(module, node.id)
                    if isinstance(found, tuple) and found in self.defined:
                        self.edges[owner].add(found)
                elif isinstance(node, ast.Attribute):
                    held, attribute = self.chain(module, node)
                    if attribute is None:
                        continue
                    if isinstance(held, str):
                        found = self.resolve(held, attribute)
                        if isinstance(found, tuple) and found in self.defined:
                            self.edges[owner].add(found)
                    elif (
                        isinstance(held, tuple)
                        and held in self.classes
                        and attribute in self.classes[held]
                    ):
                        self.edges[owner].add((held[0], attribute))
                    if attribute in local:
                        self.edges[owner].add((module, attribute))
                    for cls in imported_classes:
                        if attribute in self.classes[cls]:
                            self.edges[owner].add((cls[0], attribute))

        top = ast.Module(body=[], type_ignores=[])
        for statement in tree.body:
            if isinstance(statement, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                continue
            top.body.append(statement)
        uses((module, MODULE), top)
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                uses((module, node.name), node)
            elif isinstance(node, ast.ClassDef):
                # What a class body runs when it is defined, apart from its methods.
                rest = ast.Module(
                    body=[
                        item
                        for item in node.body
                        if not isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef)
                    ],
                    type_ignores=[],
                )
                uses((module, node.name), rest)

    # --- questions ----------------------------------------------------------------------------

    def reach(self, start: Node) -> set[Node]:
        """Every node a call from `start` can arrive at, `start` included."""

        seen = {start}
        queue = deque([start])
        while queue:
            for nxt in self.edges.get(queue.popleft(), ()):
                if nxt not in seen:
                    seen.add(nxt)
                    queue.append(nxt)
        return seen

    def reachers(self, target: Node) -> set[Node]:
        """Every node a call to `target` can come from, `target` included."""

        back: dict[Node, set[Node]] = defaultdict(set)
        for source, targets in self.edges.items():
            for found in targets:
                back[found].add(source)
        seen = {target}
        queue = deque([target])
        while queue:
            for before in back.get(queue.popleft(), ()):
                if before not in seen:
                    seen.add(before)
                    queue.append(before)
        return seen

    def read_by(self, entry: Node, processes: Mapping[str, Iterable[str]]) -> frozenset[str]:
        """Which of the processes have a function that reaches `entry`.

        `processes` names each by the module prefixes that are its own.
        """

        found = self.reachers(entry)
        return frozenset(
            name
            for name, prefixes in processes.items()
            if any(
                module == prefix or module.startswith(prefix + ".")
                for module, _ in found
                for prefix in prefixes
            )
        )
