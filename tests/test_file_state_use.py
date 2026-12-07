"""Where code relies on a fault being raised, a path is not told with `Path.is_file` (B565, J1-04).

`Path.is_file`, `is_dir`, `exists` and `os.path.isfile`, `isdir`, `exists`, `lexists` answer
False for every `OSError` from Python 3.14 on, and raise some of them before it. Code that
names an unreadable file or directory (a `try` around the call that catches `OSError`, or a
docstring or comment that says an unreadable one is not taken for an empty one) then
reads a marker, a state file or a directory it cannot read as nothing, on one Python and
not on the other. `haprion.file_state` (and `removal`'s copy in `install/`) answer False for a
path that is not there and raise the rest.

Every such call is either that, or listed here with why False is the right answer where it is.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
ROOTS = ("src/haprion", "ui/src", "tools", "ui/tools", "install")
CALLS = {"is_file", "is_dir", "exists", "is_symlink", "isfile", "isdir", "lexists", "is_mount"}
SAFE_RECEIVERS = {"file_state"}
OSERRORS = ("OSError", "PermissionError", "IOError", "FileNotFoundError", "EnvironmentError")
PROMISE = re.compile(
    r"cannot be read|can't be read|unreadable|not readable|cannot read|never taken|never treated"
    r"|OSError|PermissionError|unable to read|fails? to read",
    re.IGNORECASE,
)

SAME = "the handler, or the line after, answers the same for a path that cannot be told as for one that is not there"
KEPT: dict[str, str] = {
    "install/node/haprion-node-status:read_authorities": "a file that cannot be read is left out, in the `except` beside it, as when it is not a file",
    "install/node/haprion-node-status:read_blocklists": "a file that cannot be read is left out, in the `except` beside it, as when it is not a file",
    "install/node/haprion-node-status:read_certificates": "a file that cannot be read is left out, in the `except` beside it, as when it is not a file",
    "install/node/haprion-node-status:read_release": "a release file that cannot be read leaves every field None, as the `except` does",
    "install/node/haprion-traffic-log-read:serve": "asked after the files were opened: False says a file was removed meanwhile, and the day is served empty",
    "install/removal.py:remove": "an unlink is tried next and its `OSError` is reported as failed",
    "install/removal.py:size_of": "a size for the plan line; an `OSError` is skipped in the loop",
    "src/haprion/answer_receipt.py:_prune": "an entry that cannot be told is kept, by the `except` around it",
    "src/haprion/backups.py:directories_to_make": "False makes no directory; the listing that follows reads the backups root and says what it cannot read",
    "src/haprion/cert_inventory.py:coverage": "a root that cannot be read leaves every certificate unchecked, which the docstring says an absence is",
    "src/haprion/cert_request_state.py:_bounded_json": SAME,
    "src/haprion/cert_request_state.py:csr_is_pending": "unreadable is not pending, by the `except OSError: return False` beside it",
    "src/haprion/change_journal.py:_leftovers": "a temporary that cannot be told is left where it is",
    "src/haprion/cli/deploy_helper.py:main": "whether there is a blocklists directory to check before the deploy; the check itself reads it and says what it cannot",
    "src/haprion/cli/managed_helper.py:_sweep_stale_check_objects": "a stale directory that cannot be told is not swept",
    "src/haprion/ndes_state.py:_bounded_json": SAME,
    "src/haprion/ndes_state.py:_read_renewal": SAME,
    "src/haprion/ndes_state.py:request_record": SAME,
    "src/haprion/status_collect.py:read_dns_names": SAME,
    "src/haprion/traffic_collector.py:collect_node": "a count of the days still pending: a marker that cannot be told counts as pending",
    "tools/install-release.py:prune_releases": "a directory that cannot be told keeps its mode, and the removal that follows raises and is warned about",
    "tools/secret_scan.py:main": "a repository that cannot be told is `missing`, and the scan fails closed",
    "ui/src/haprion_ui/templates.py:asset_token": "a file that cannot be told is left out of a cache token",
}


def python_files() -> list[Path]:
    found = []
    for root in ROOTS:
        for path in sorted((BASE / root).rglob("*")):
            if not path.is_file() or "__pycache__" in path.parts:
                continue
            if path.suffix == ".py":
                found.append(path)
            elif not path.suffix:
                with path.open("rb") as handle:
                    if b"python" in handle.readline():
                        found.append(path)
    return found


def relied_on(source: str) -> set[str]:
    """The functions with such a call where a fault is expected: in a `try` for it, or said in their text."""

    tree = ast.parse(source)
    lines = source.splitlines()
    parent = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    found: set[str] = set()
    for node in ast.walk(tree):
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in CALLS
            and not (isinstance(node.func.value, ast.Name) and node.func.value.id in SAFE_RECEIVERS)
        ):
            continue
        function: ast.FunctionDef | ast.AsyncFunctionDef | None = None
        expected = False
        child: ast.AST = node
        while child in parent:
            above = parent[child]
            if isinstance(above, ast.Try) and child in above.body:
                expected |= any(
                    handler.type is None
                    or any(name in ast.unparse(handler.type) for name in OSERRORS)
                    for handler in above.handlers
                )
            if function is None and isinstance(above, ast.FunctionDef | ast.AsyncFunctionDef):
                function = above
            child = above
        if function is not None:
            text = ast.get_docstring(function) or ""
            text += " ".join(
                re.findall(r"#.*", "\n".join(lines[function.lineno - 1 : function.end_lineno]))
            )
            expected |= PROMISE.search(text) is not None
        if expected:
            found.add(function.name if function is not None else "<module>")
    return found


class AFaultIsNotTakenForAnAbsence(unittest.TestCase):
    def test_every_such_call_is_file_state_or_is_kept_with_its_reason(self) -> None:
        relied: set[str] = set()
        for path in python_files():
            name = str(path.relative_to(BASE))
            relied |= {f"{name}:{function}" for function in relied_on(path.read_text())}
        self.assertEqual(
            sorted(relied - set(KEPT)),
            [],
            "use haprion.file_state (install/removal.py in the installer), or list it in KEPT with why False is right",
        )
        self.assertEqual(
            sorted(set(KEPT) - relied),
            [],
            "these are no longer such a call: remove them from KEPT",
        )

    def test_the_scan_finds_the_two_forms_and_not_the_helper(self) -> None:
        tried = (
            "def a(p):\n    try:\n        return p.is_file()\n    except OSError:\n        return None\n"
            "def b(p):\n    '''An unreadable one is never taken for an empty one.'''\n    return p.exists()\n"
            "def c(p):\n    return os.path.exists(p)\n"
            "def d(p):\n    try:\n        return file_state.is_file(p)\n    except OSError:\n        return None\n"
        )
        self.assertEqual(relied_on(tried), {"a", "b"})
