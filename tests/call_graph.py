"""A call graph over the modules of `src/haprion` and `ui/src`, by function, across module borders.

Used by the tests of `haprion.stored_documents` to find out, for each reader of a
stored document, which processes reach it: the interface's (`ui/src`) or the
command line's (`src/haprion/cli`). The module imports do not say it: `ui/src`
imports `haprion.reservations` for its constants and `haprion.cli.changes_publish`
for a function it runs in its own process. A function's calls do.

A node is (module, name): a function, a class (which reaches its methods) or
`<module>` for the statements at the top of a module. Methods are named by their
own name, and what shares a name inside a module shares a node, so the graph
reaches more than the program does where it can: a method by its name on any
object. A name that is imported out of a `haprion` module is followed there, also
through a module that only passes it on. A name a function binds itself (a
parameter, a variable) is its own where that function is, and a default or a
decorator is read outside it. A subprocess or a helper behind `sudo` is no Python
call and is not followed: that process is the command line's own, and is counted
where it is written.

What it does not follow, and so reaches less than the code can: a name made at run
time (`getattr` of an import, `importlib.import_module`, `__import__`), and a
method of an object that arrives as an argument when its class is neither imported
by the caller nor made by a function it calls. `unfollowed` finds the first kind
where it is spelled out, together with a name that the module binds twice, which the
graph takes for one; a test holds the sources to none. A reader reached only in
a way the graph does not follow would be taken for no process's.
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


def parameters(arguments: ast.arguments) -> frozenset[str]:
    """The names a function's parameters bind."""

    return frozenset(found.arg for found in ast.walk(arguments) if isinstance(found, ast.arg))


def bound_in(function: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda) -> frozenset[str]:
    """The names a function binds in its own scope, not those of a function or class inside it.

    An import is not one: a name imported inside a function is the module's own
    import, which the graph follows.
    """

    found: set[str] = set()
    declared: set[str] = set()
    stack: list[ast.AST] = (
        list(function.body) if isinstance(function.body, list) else [function.body]
    )
    while stack:
        node = stack.pop()
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            found.add(node.name)
            continue
        if isinstance(
            node, ast.Lambda | ast.ListComp | ast.SetComp | ast.GeneratorExp | ast.DictComp
        ):
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            found.add(node.id)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            found.add(node.name)
        elif isinstance(node, ast.Global | ast.Nonlocal):
            declared.update(node.names)
        stack.extend(ast.iter_child_nodes(node))
    return frozenset(found - declared)


def unfollowed(
    sources: Mapping[str, str], packages: tuple[str, ...] = ("haprion", "haprion_ui")
) -> list[str]:
    """Where the code names something of `packages` in a way the graph cannot follow.

    The graph follows what the code spells: an imported name, a call, an
    attribute of an imported module. It does not follow a name made at run time
    (`getattr` of an import, `importlib.import_module`, `__import__`), and it
    takes a name for the module's import only where nothing else in the module
    binds it: a name imported twice, or defined and imported, is one of them.
    Each place is named `module:line: what`.
    """

    found: list[str] = []
    for module, text in sorted(sources.items()):
        tree = ast.parse(text)
        # Each local name, with what it is imported as; those of the packages are the graph's.
        imported: dict[str, set[tuple[str, ...]]] = defaultdict(set)
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    imported[alias.asname or alias.name].add(
                        (str(node.level), node.module or "", alias.name)
                    )
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    local = (alias.asname or alias.name).split(".")[0]
                    imported[local].add(("", alias.name if alias.asname else local, ""))
        ours = {
            name
            for name, kinds in imported.items()
            if any(kind[1].split(".")[0] in packages or kind[0] not in ("", "0") for kind in kinds)
        }
        for name in sorted(ours):
            if len(imported[name]) > 1:
                found.append(f"{module}: {name} is imported as more than one thing")
        for node in tree.body:
            defined = (
                [node.name]
                if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef)
                else [
                    each.id
                    for each in ast.walk(node)
                    if isinstance(each, ast.Name) and isinstance(each.ctx, ast.Store)
                ]
                if isinstance(node, ast.Assign | ast.AnnAssign | ast.AugAssign)
                else []
            )
            found.extend(
                f"{module}:{node.lineno}: {name} is imported and defined"
                for name in defined
                if name in ours
            )
        dynamic = {"__import__", "import_module"} | {
            name
            for name, kinds in imported.items()
            if any(kind[-1] in ("__import__", "import_module") for kind in kinds)
        }
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            function = node.func
            called = (
                function.id
                if isinstance(function, ast.Name)
                else function.attr
                if isinstance(function, ast.Attribute)
                else ""
            )
            first = node.args[0] if node.args else None
            if called == "getattr" and first is not None:
                root = first
                while isinstance(root, ast.Attribute):
                    root = root.value
                if isinstance(root, ast.Name) and root.id in ours:
                    found.append(f"{module}:{node.lineno}: getattr of {root.id}, an import")
            elif called in dynamic:
                if isinstance(first, ast.Constant) and isinstance(first.value, str):
                    if first.value.split(".")[0] in packages:
                        found.append(f"{module}:{node.lineno}: {called} of {first.value}")
                else:
                    found.append(f"{module}:{node.lineno}: {called} of a name made at run time")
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
            # A name a function binds itself (a parameter, a variable) is not the imported one,
            # where that function is: what is evaluated outside it (a default, a decorator) and
            # the functions beside it see the imported one.
            def visit(node: ast.AST, own: frozenset[str]) -> None:
                if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda):
                    arguments = node.args
                    outside: list[ast.AST] = [
                        *arguments.defaults,
                        *(each for each in arguments.kw_defaults if each is not None),
                        *getattr(node, "decorator_list", []),
                    ]
                    for each in outside:
                        visit(each, own)
                    inner = own | parameters(arguments) | bound_in(node)
                    for each in node.body if isinstance(node.body, list) else [node.body]:
                        visit(each, inner)
                    return
                if isinstance(node, ast.ListComp | ast.SetComp | ast.GeneratorExp | ast.DictComp):
                    targets = frozenset(
                        found.id
                        for generator in node.generators
                        for found in ast.walk(generator.target)
                        if isinstance(found, ast.Name)
                    )
                    for index, generator in enumerate(node.generators):
                        visit(generator.iter, own if index == 0 else own | targets)
                        for each in generator.ifs:
                            visit(each, own | targets)
                    for each in (
                        [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
                    ):
                        visit(each, own | targets)
                    return
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                    if node.id not in own:
                        found = self.resolve(module, node.id)
                        if isinstance(found, tuple) and found in self.defined:
                            self.edges[owner].add(found)
                elif isinstance(node, ast.Attribute):
                    attribute_edges(node, own)
                for child in ast.iter_child_nodes(node):
                    visit(child, own)

            def attribute_edges(node: ast.Attribute, own: frozenset[str]) -> None:
                base: ast.expr = node
                while isinstance(base, ast.Attribute):
                    base = base.value
                held, attribute = self.chain(module, node)
                if isinstance(base, ast.Name) and base.id in own:
                    # An attribute of something the function holds, not of an import.
                    held = None
                if attribute is None:
                    return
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

            visit(body, frozenset())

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
