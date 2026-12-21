"""A file that is not YAML is refused with its line, and the refusal never quotes the file.

PyYAML's reason for a refusal quotes the document: the tag somebody got by writing a
password with a `!` first, the alias a `*` makes, the character it met. A refusal goes
to stderr, to the `--json` answer a playbook reads and to the logs of whatever ran it,
so every reader that says why a file is not YAML says it through `safe_yaml.failure`:
the line, and a reason of this module's own wording, never the text. Each reader is
held to it here, with LibYAML's parser and with PyYAML's own.
"""

from __future__ import annotations

import contextlib
import importlib
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import yaml

from haprion import (
    cert_registry,
    cluster_settings,
    config,
    managed_network,
    path_lists,
    proxy_model,
    reservations,
    restore_plan,
    restore_source,
    safe_yaml,
)
from haprion.cli import block_api_helper, network_apply, objects_apply
from haprion.cli import cluster_settings as cluster_settings_command
from tests.restore_fixture import FILES, build
from tests.test_restore_plan import TARGET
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


def in_file(read: Callable[[Path], object]) -> Callable[[str], object]:
    def run(text: str) -> object:
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "file.yaml"
            path.write_text(text)
            return read(path)

    return run


def _failure(text: str) -> object:
    try:
        safe_yaml.load(text)
    except yaml.YAMLError as exc:
        raise ValueError(safe_yaml.failure(exc)) from exc
    return None


def _netplan(text: str) -> object:
    work = Path(tempfile.mkdtemp())
    try:
        netplan = "/etc/netplan/50-cloud-init.yaml"
        source = restore_source.read(build(work, files={**FILES, netplan: (text, 0o600)}))
        return restore_plan.build(source, "new_vm", TARGET)
    finally:
        shutil.rmtree(work)


READERS: dict[str, Callable[[str], object]] = {
    "safe_yaml.failure": _failure,
    "proxy object": lambda text: proxy_model.read_document("shop", text.encode()),
    "managed network": lambda text: managed_network.load_document(
        text.encode(), ownership_vip="192.0.2.20", location="managed/network.yaml"
    ),
    "cluster settings": lambda text: cluster_settings.load_document(text.encode()),
    "path list snapshot": lambda text: path_lists.load_snapshot(text.encode()),
    "reservations": lambda text: reservations.load_reservations(text.encode()),
    "runtime policy": in_file(lambda path: config._secure_yaml(path, require_secure=False)),
    "certificate registry": in_file(cert_registry.read_document),
    "a node's Netplan file": _netplan,
}


class ARefusalSaysTheLineAndNothingTheFileHolds(unittest.TestCase):
    def test_every_reader_with_both_parsers(self) -> None:
        for libyaml in (True, False):
            for reader, read in READERS.items():
                for what, text in DOCUMENTS.items():
                    if what == "a key twice" and reader == "a node's Netplan file":
                        continue  # read as netplan reads it: a key given twice is accepted
                    with self.subTest(libyaml=libyaml, reader=reader, document=what):
                        with parser(libyaml), self.assertRaises(Exception) as raised:
                            read(text)
                        message = str(raised.exception)
                        self.assertNotIn(HIDDEN, message)
                        self.assertNotIn(ALIAS, message)
                        self.assertIn(f"not valid YAML at line {LINES[what]}", message)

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

    def test_every_reader_says_the_line_after_multibyte_text(self) -> None:
        text = "# Åtkomst för drift — ändra inte\nname: é\nemoji: \U0001f600\nb: \x01x\n"
        for libyaml in (True, False):
            for reader, read in READERS.items():
                with self.subTest(libyaml=libyaml, reader=reader):
                    with parser(libyaml), self.assertRaises(Exception) as raised:
                        read(text)
                    self.assertIn("not valid YAML at line 4", str(raised.exception))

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
