"""A file that is not YAML is refused with its line, and the refusal never quotes the file.

PyYAML's reason for a refusal quotes the document: the tag somebody got by writing a
password with a `!` first, the alias a `*` makes, the character it met. A refusal goes
to stderr, to the `--json` answer a playbook reads and to the logs of whatever ran it,
so every reader that says why a file is not YAML says it through `safe_yaml.failure`:
the line, and a reason of this module's own wording, never the text. Each reader is
held to it here, with LibYAML's parser and with PyYAML's own.
"""

from __future__ import annotations

import ast
import contextlib
import importlib
import io
import json
import re
import subprocess
import sys
import tempfile
import traceback
import unittest
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any
from unittest import mock

import yaml

from haprion import (
    cert_registry,
    cluster_settings,
    config,
    dns_provider_catalog,
    golden,
    managed_network,
    ndes_servers,
    node_enrollment,
    path_lists,
    proxy_model,
    reservations,
    restore_plan,
    safe_yaml,
)
from haprion.cli import block_api_helper, network_apply, objects_apply
from haprion.cli import cluster_settings as cluster_settings_command
from tests.test_removal import MANAGER
from tests.test_server_state_command import HelperFixture, commit

HIDDEN = "Xq7mPw4zLk"
ALIAS = "hidden_anchor"
DOCUMENTS = {
    "an untagged secret": f"first: 1\npassword: !{HIDDEN}\n",
    "an alias": f"first: 1\npassword: *{ALIAS}\n",
    "a control character": f"first: 1\npassword: \x01{HIDDEN}\n",
    "a key twice": f"{HIDDEN}: 1\nsecond: 2\n{HIDDEN}: 3\n",
}
LINES = {
    "an untagged secret": 2,
    "an alias": 2,
    "a control character": 2,
    "a key twice": 3,
}


@contextlib.contextmanager
def parser(libyaml: bool) -> Iterator[None]:
    """The reading as PyYAML's Python parser does it, or as LibYAML's."""

    saved = yaml.__dict__.get("CSafeLoader")
    if not libyaml:
        yaml.__dict__.pop("CSafeLoader", None)
        importlib.reload(safe_yaml)
    try:
        yield
    finally:
        if saved is not None:
            yaml.__dict__["CSafeLoader"] = saved
        importlib.reload(safe_yaml)


def in_file(read: Callable[[Path], object]) -> Callable[[bytes], object]:
    def run(data: bytes) -> object:
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / golden.NETWORK
            path.write_bytes(data)
            return read(path)

    return run


def _failure(text: str) -> object:
    try:
        safe_yaml.load(text)
    except yaml.YAMLError as exc:
        raise ValueError(safe_yaml.failure(exc)) from exc
    return None


def _netplan(data: bytes) -> object:
    with (
        mock.patch.object(
            restore_plan, "_netplan_files", return_value=[mock.Mock(path="netplan.yaml")]
        ),
        mock.patch.object(restore_plan, "content", return_value=data),
    ):
        return restore_plan._network(mock.Mock(), mock.Mock(), None)


def _block(data: bytes) -> object:
    with mock.patch.multiple(
        block_api_helper,
        load_policy=mock.Mock(),
        load_runtime_config=mock.Mock(),
        resolve_head=mock.Mock(return_value=("main", "head")),
        read_tree_files=mock.Mock(return_value={str(config.NETWORK_FILE): data}),
        find_object=mock.Mock(),
        managed_proxies=mock.Mock(),
        blocking=mock.Mock(),
    ):
        return block_api_helper.prepare(
            "alpha", "shop", policy_path=Path("policy.yaml"), require_secure=False
        )


def _catalog(path: Path) -> object:
    with mock.patch.object(dns_provider_catalog, "files") as files:
        files.return_value.joinpath.return_value = path
        return dns_provider_catalog.load_full_catalog()


def _remove(path: Path) -> object:
    with mock.patch.object(sys, "path", sys.path.copy()):
        return MANAGER.read_yaml(mock.Mock(path=mock.Mock(return_value=path)), path.name)


ROOT = Path(__file__).resolve().parents[1]
with mock.patch.object(sys, "path", [*sys.path, str(ROOT / "ui/src")]):
    tool_answer = importlib.import_module("haprion_ui.tool_answer")


READERS: dict[tuple[str, str], tuple[type[Exception], Callable[[bytes], object]]] = {
    ("src/haprion/proxy_model.py", "read_document"): (
        proxy_model.ModelError,
        lambda data: proxy_model.read_document("shop", data),
    ),
    ("src/haprion/managed_network.py", "load_document"): (
        config.ConfigError,
        lambda data: managed_network.load_document(
            data, ownership_vip="192.0.2.20", location="managed/network.yaml"
        ),
    ),
    ("src/haprion/cluster_settings.py", "load_document"): (
        config.ConfigError,
        cluster_settings.load_document,
    ),
    ("src/haprion/path_lists.py", "load_snapshot"): (config.ConfigError, path_lists.load_snapshot),
    ("src/haprion/reservations.py", "_load"): (
        reservations.ReservationError,
        reservations.load_reservations,
    ),
    ("src/haprion/config.py", "_secure_yaml"): (
        config.ConfigError,
        in_file(lambda path: config._secure_yaml(path, require_secure=False)),
    ),
    ("src/haprion/cert_registry.py", "read_document"): (
        cert_registry.RegistryError,
        in_file(cert_registry.read_document),
    ),
    ("src/haprion/restore_plan.py", "_network"): (restore_plan.PlanError, _netplan),
    ("src/haprion/cli/block_api_helper.py", "prepare"): (block_api_helper.Refused, _block),
    ("src/haprion/node_enrollment.py", "cluster_document"): (
        node_enrollment.EnrollmentError,
        lambda data: node_enrollment.cluster_document(data),
    ),
    ("src/haprion/ndes_servers.py", "_read_policy"): (
        ndes_servers.NdesServerError,
        in_file(lambda path: ndes_servers._read_policy(path)),
    ),
    ("src/haprion/golden.py", "network"): (
        config.ConfigError,
        in_file(lambda path: golden.network(path.parent)),
    ),
    ("src/haprion/dns_provider_catalog.py", "load_full_catalog"): (
        dns_provider_catalog.ProviderCatalogError,
        in_file(_catalog),
    ),
    ("install/remove-manager", "read_yaml"): (MANAGER.Unreadable, in_file(_remove)),
    ("ui/src/haprion_ui/tool_answer.py", "read_yaml_file"): (
        tool_answer.ToolError,
        in_file(lambda path: tool_answer.read_yaml_file(path, 10000)),
    ),
}
READING = re.compile(r"safe_yaml\.load|yaml\.(\w+_)?(load|compose|parse|scan)(_all)?")
EXEMPT = {
    ("src/haprion/safe_yaml.py", "load"): "The parser supplies errors to the readers.",
    (
        "ui/src/haprion_ui/api_token_apply.py",
        "blocking_objects",
    ): "Unreadable objects are silently skipped.",
}


class ARefusalSaysTheLineAndNothingTheFileHolds(unittest.TestCase):
    def test_inventory(self) -> None:
        found = set()
        for folder in ("src/haprion", "ui/src/haprion_ui", "install"):
            for path in (ROOT / folder).rglob("*"):
                if not path.is_file() or path.suffix not in ("", ".py"):
                    continue
                data = path.read_bytes()
                if not path.suffix and b"python" not in data.partition(b"\n")[0]:
                    continue
                tree = ast.parse(data)
                parents = {
                    child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)
                }
                for node in ast.walk(tree):
                    if isinstance(node, ast.ImportFrom):
                        # A bare `load` would pass by the names looked for below.
                        self.assertNotIn(node.module, ("yaml", "haprion.safe_yaml"), path)
                    if not isinstance(node, ast.Attribute) or not READING.fullmatch(
                        ast.unparse(node)
                    ):
                        continue
                    owner: ast.AST = node
                    while owner in parents and not isinstance(
                        owner, (ast.FunctionDef, ast.AsyncFunctionDef)
                    ):
                        owner = parents[owner]
                    found.add((str(path.relative_to(ROOT)), getattr(owner, "name", "<module>")))
        self.assertEqual(found, set(READERS) | set(EXEMPT))

    def test_old_release(self) -> None:
        with mock.patch.object(safe_yaml, "failure"):
            del safe_yaml.failure
            for data, why in [
                (DOCUMENTS["an alias"].encode(), "not valid YAML at line 2"),
                (b"n: " + b"9" * 5000, "not valid YAML"),
                (b"\xff", "not UTF-8 text"),
            ]:
                with self.assertRaises(MANAGER.Unreadable) as raised:
                    in_file(_remove)(data)
                self.assertEqual(str(raised.exception), f"{golden.NETWORK} cannot be read: {why}")

    def test_every_reader_with_both_parsers(self) -> None:
        cases = {
            key: (value.encode(), f"not valid YAML at line {LINES[key]}")
            for key, value in DOCUMENTS.items()
        }
        cases["large number"] = (
            f"{HIDDEN}: ".encode() + b"9" * 5000,
            "not valid YAML: a value that cannot be read",
        )
        cases["a value its tag refuses"] = (
            f"first: 1\npassword: !!bool {HIDDEN}\n".encode(),
            "not valid YAML: a value that cannot be read",
        )
        cases["encoding"] = (f"first: 1\n{HIDDEN}: ".encode() + b"\xff", "not UTF-8 text at line 2")
        cases["multibyte"] = (
            "# Åtkomst för drift — ändra inte\nname: é\nemoji: 😀\nb: \x01x\n".encode(),
            "not valid YAML at line 4",
        )
        for libyaml in (True, False):
            with parser(libyaml):
                for reader, (error, read) in READERS.items():
                    for what, (data, why) in cases.items():
                        if what == "a key twice" and read is _netplan:
                            continue  # Netplan accepts repeated keys.
                        with self.subTest(libyaml=libyaml, reader=reader, document=what):
                            with self.assertRaises(error) as raised:
                                read(data)
                            message = str(raised.exception)
                            #
                            # The whole report, the causes it was raised from included:
                            # what a program that does not catch the refusal prints.
                            #
                            printed = "".join(traceback.format_exception(raised.exception))
                            self.assertNotIn(HIDDEN, printed)
                            self.assertNotIn(ALIAS, printed)
                            if what == "encoding" and read is _block:
                                self.assertIn("not valid YAML", message)
                            else:
                                self.assertIn(why, message)

    def test_no_tag_and_value_leaves_the_loader_as_another_error(self) -> None:
        """PyYAML's constructors raise KeyError, IndexError, AttributeError and TypeError too."""

        tags = "bool int float timestamp null binary str set omap pairs seq map merge value"
        values = (HIDDEN, '""', "_", "0x", "1:x", "2026-13-45", f"[{HIDDEN}]", f"[[{HIDDEN}]]")
        refused = 0
        for libyaml in (True, False):
            with parser(libyaml):
                for tag in tags.split():
                    for value in (*values, f"{{{HIDDEN}: 1}}"):
                        with self.subTest(libyaml=libyaml, tag=tag, value=value):
                            try:
                                safe_yaml.load(f"password: !!{tag} {value}\n")
                            except yaml.YAMLError as exc:
                                refused += 1
                                printed = "".join(traceback.format_exception(exc))
                                self.assertNotIn(HIDDEN, printed)
        self.assertGreater(refused, 100)

    def test_a_document_nested_too_deep_is_refused(self) -> None:
        with parser(False), self.assertRaises(yaml.YAMLError):
            safe_yaml.load("[" * 5000 + "]" * 5000)

    def test_the_line_is_the_characters_whatever_is_written_before_it(self) -> None:
        """LibYAML counts bytes and PyYAML characters; the line is neither's offset."""

        text = "# Åtkomst för drift — ändra inte\nname: é\nemoji: \U0001f600\nb: \x01x\n"
        for libyaml in (True, False):
            for kind, given in (("str", text), ("bytes", text.encode())):
                with self.subTest(libyaml=libyaml, kind=kind):
                    with parser(libyaml), self.assertRaises(ValueError) as raised:
                        try:
                            safe_yaml.load(given)
                        except yaml.YAMLError as exc:
                            raise ValueError(safe_yaml.failure(exc)) from exc
                    self.assertEqual(
                        str(raised.exception),
                        "not valid YAML at line 4: found a character a YAML document may not hold",
                    )

    def test_an_error_with_only_a_context_mark_keeps_its_line(self) -> None:
        mark = yaml.Mark("document", 0, 6, 0, None, 0)
        error = yaml.MarkedYAMLError(context="while reading", context_mark=mark, problem="x")
        self.assertEqual(safe_yaml.failure(error), "not valid YAML at line 7")

    def test_a_number_too_large_to_read_says_so_without_a_line(self) -> None:
        with self.assertRaises(ValueError) as raised:
            _failure("n: " + "9" * 5000 + "\n")
        self.assertEqual(str(raised.exception), "not valid YAML: a value that cannot be read")

    def test_a_key_given_twice_still_says_so(self) -> None:
        with parser(True), self.assertRaises(Exception) as raised:
            _failure(DOCUMENTS["a key twice"])
        self.assertIn("a second time", str(raised.exception))


class TheClusterBlockReader(HelperFixture):
    def test_the_networks_file_in_the_newest_version(self) -> None:
        commit(self.repo, {"managed/network.yaml": DOCUMENTS["an untagged secret"].encode()})

        with self.assertRaises(block_api_helper.Refused) as raised:
            block_api_helper.prepare(
                "alpha", "store", policy_path=self.policy, require_secure=False
            )

        self.assertNotIn(HIDDEN, str(raised.exception))
        self.assertIn("not valid YAML at line 2", str(raised.exception))


class TheApplyToolsAnswer(unittest.TestCase):
    """The `--json` answer carries the same words as stderr, and neither quotes the file."""

    def answer(self, run: Callable[[Path, io.StringIO, io.StringIO], int], text: str) -> Any:
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "file.yaml"
            path.write_text(text)
            code = run(path, out, err)
        self.assertNotEqual(code, 0)
        for stream in (out.getvalue(), err.getvalue()):
            self.assertNotIn(HIDDEN, stream)
            self.assertNotIn(ALIAS, stream)
        return json.loads(out.getvalue())

    def refusing(self, *_: object) -> subprocess.CompletedProcess[str]:
        raise AssertionError("asked the helper before the file was read")

    def test_objects_apply(self) -> None:
        for what in ("an untagged secret", "an alias"):
            with self.subTest(what):
                document = self.answer(
                    lambda path, out, err: objects_apply.main(
                        "apply",
                        ["-c", "alpha", str(path), "--json"],
                        run_helper=self.refusing,
                        stream_out=out,
                        stream_err=err,
                    ),
                    DOCUMENTS[what],
                )
                self.assertIn("not valid YAML at line 2", document["error"]["message"])

    def test_network_apply(self) -> None:
        reading = subprocess.CompletedProcess(
            [],
            0,
            json.dumps(
                {
                    "schema_version": 1,
                    "ok": True,
                    "outcome": "done",
                    "operation": "network",
                    "cluster": "alpha",
                    "request_id": "r",
                    "result": {
                        "origin": "repository",
                        "ownership_vip": "192.0.2.20",
                        "head": "a" * 40,
                        "document": "networks: {}\n",
                    },
                    "warnings": [],
                    "error": None,
                }
            ),
            "",
        )
        for what in ("an untagged secret", "an alias"):
            with self.subTest(what):
                document = self.answer(
                    lambda path, out, err: network_apply.main(
                        ["-c", "alpha", str(path), "--json"],
                        run_helper=lambda *_: reading,
                        stream_out=out,
                        stream_err=err,
                    ),
                    DOCUMENTS[what],
                )
                self.assertIn("not valid YAML at line 2", document["error"]["message"])

    def test_cluster_settings_apply_names_the_operators_file_once(self) -> None:
        for what in ("an untagged secret", "an alias"):
            with self.subTest(what):
                document = self.answer(
                    lambda path, out, err: cluster_settings_command.main(
                        ["apply", "-c", "alpha", str(path), "--json"],
                        run_helper=self.refusing,
                        stream_out=out,
                        stream_err=err,
                    ),
                    DOCUMENTS[what],
                )
                message = document["error"]["message"]
                self.assertIn("not valid YAML at line 2", message)
                self.assertEqual(message.count(".yaml"), 1, message)
                self.assertNotIn(cluster_settings.LOCATION, message)


if __name__ == "__main__":
    unittest.main()
