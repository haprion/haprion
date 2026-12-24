"""What a release is asked of the documents the installed one has stored (B562).

`haprion.stored_documents` is the one command `haprion-rollback`,
`update-platform-release` and the CLI installer run before another release
becomes current. The installed release counts what is stored; the target's own
model functions are asked about what its processes read.
"""

from __future__ import annotations

import argparse
import ast
import base64
import contextlib
import errno
import functools
import io
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import unittest
from collections.abc import Collection, Mapping
from pathlib import Path
from typing import Any
from unittest import mock

from haprion import dns_profile_keys, managed_publish, stored_documents
from haprion.config import ConfigError
from tests.call_graph import Graph, read_sources, unfollowed
from tests.needs_tags import absent, required_in_ci
from tests.stored_documents_fixture import (
    NETWORK,
    NETWORK_PATH,
    NEWER,
    NEWER_NETWORK,
    NEWER_RESERVATIONS,
    NEWER_SETTINGS,
    PROXY,
    RESERVATIONS,
    RESERVATIONS_PATH,
    ROOT,
    SETTINGS,
    SETTINGS_PATH,
    SHOP,
    Fixture,
    change,
    drafts,
    last_release,
    row,
    rows_json,
    saved_list,
    tag_sources,
)

TREE = {PROXY + "shop.yaml": SHOP, NETWORK_PATH: NETWORK, SETTINGS_PATH: SETTINGS}


def passed_on(
    real: Any,
    command: list[str],
    kwargs: Mapping[str, object],
    withheld: Collection[str] = (),
) -> subprocess.CompletedProcess[str]:
    """What `subprocess.run` does with these arguments, less the ones a test cannot give."""

    kept = {key: value for key, value in kwargs.items() if key not in withheld}
    done: subprocess.CompletedProcess[str] = real(command, **kept)
    return done


def faults() -> list[str]:
    """The exceptions the program reads as "could not ask", as the program names them."""

    found = re.search(r"FAULTS = \((.*?)\)", stored_documents.ASSESSMENT)
    if found is None:
        raise AssertionError("the program names no faults")
    return re.findall(r"\w+", found.group(1))


class EveryDocumentATargetReadsIsAsked(Fixture):
    """D01, G01, G06: every document a target's processes read strictly is asked."""

    #
    # Every document a publish or an editor reads with a reader that refuses a
    # field it does not know, and where it is stored. The line each is named by
    # is the label; `rows` is what the database holds.
    #
    IN_THE_TREE = {
        "a committed object": ({PROXY + "shop.yaml": NEWER}, "shop in cluster alpha:"),
        "the committed network": ({NETWORK_PATH: NEWER_NETWORK}, "network of cluster alpha:"),
        "the committed settings": ({SETTINGS_PATH: NEWER_SETTINGS}, "settings of cluster alpha:"),
        "the committed reservations": (
            {RESERVATIONS_PATH: NEWER_RESERVATIONS},
            "reservations of cluster alpha:",
        ),
    }
    IN_THE_DATABASE = {
        "a draft": (drafts(("alpha", "blog", "draft", NEWER)), "blog in cluster alpha (draft):"),
        "a saved object": (
            drafts(("alpha", "blog", "saved", NEWER)),
            "blog in cluster alpha (saved):",
        ),
        "a saved network": (
            rows_json(changes=[change("alpha", "network", NEWER_NETWORK)]),
            "network of cluster alpha (saved):",
        ),
        "saved settings": (
            rows_json(changes=[change("alpha", "settings", NEWER_SETTINGS)]),
            "settings of cluster alpha (saved):",
        ),
    }

    def test_each_is_refused_by_the_target_and_named(self) -> None:
        for what, (document, label) in self.IN_THE_TREE.items():
            with self.subTest(what):
                # The reservations are read by the command line only: the installer asks them.
                cli = label.startswith("reservations")
                done = self.check(self.committed({**TREE, **document}), rows_json(), cli=cli)
                self.assertRefused(done, label)
        for what, (rows, label) in self.IN_THE_DATABASE.items():
            with self.subTest(what):
                self.assertRefused(self.check(self.committed(TREE), rows), label)

    def assertRefused(self, done: subprocess.CompletedProcess[str], label: str) -> None:
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn(f"refused {label}", done.stdout)
        self.assertTrue(done.stdout.rstrip().endswith("outcome: refused"))

    def test_an_exception_for_an_uploaded_file_is_refused_and_named(self) -> None:
        """B604: a stored object that names `FILES:x` is stopped with the exception in the message."""

        shop = SHOP.replace(
            "routes:", "waf:\n  exceptions:\n    - {rule: 933110, field: 'FILES:upload'}\nroutes:"
        )
        done = self.check(self.committed({**TREE, PROXY + "shop.yaml": shop}), rows_json())
        self.assertRefused(done, "shop in cluster alpha:")
        self.assertIn("'FILES:upload' cannot be named", done.stdout)
        self.assertIn("does not reach the field of an upload", done.stdout)

    def test_a_stored_object_with_two_spellings_of_one_field_is_refused(self) -> None:
        """O1-P3-1: `ARGS:Q` and `ARGS:q` on one scope are one exception twice."""

        shop = SHOP.replace(
            "routes:",
            "waf:\n  exceptions:\n    - {rule: 942100, field: 'ARGS:Q', paths: [/a]}\n"
            "    - {rule: 942100, field: 'ARGS:q', paths: [/a]}\nroutes:",
        )
        done = self.check(self.committed({**TREE, PROXY + "shop.yaml": shop}), rows_json())
        self.assertRefused(done, "shop in cluster alpha:")
        self.assertIn("same rule through on the same scope twice", done.stdout)

    def test_an_exception_for_a_response_rule_is_refused_and_named(self) -> None:
        """B609: a stored object that excepts 951120 is stopped with the exception in the message."""

        shop = SHOP.replace("routes:", "waf:\n  exceptions:\n    - {rule: 951120}\nroutes:")
        done = self.check(self.committed({**TREE, PROXY + "shop.yaml": shop}), rows_json())
        self.assertRefused(done, "shop in cluster alpha:")
        self.assertIn("951120 inspects the response", done.stdout)

    def test_what_the_target_reads_is_counted_and_is_ok(self) -> None:
        rows = rows_json(
            drafts=[
                row("alpha", "a", "draft", SHOP),
                row("alpha", "b", "saved", SHOP),
            ],
            changes=[change("alpha", "network", NETWORK), change("alpha", "settings", SETTINGS)],
        )
        done = self.check(self.committed({**TREE, RESERVATIONS_PATH: RESERVATIONS}), rows)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(
            done.stdout.splitlines(),
            [
                "read 1 object, 1 network description and 1 cluster settings file in 1 cluster; "
                "1 draft and 3 saved changes",
                "outcome: ok",
            ],
        )
        done = self.check(
            self.committed({**TREE, RESERVATIONS_PATH: RESERVATIONS}), rows_json(), cli=True
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(
            done.stdout.splitlines()[0],
            "read 1 object, 1 network description, 1 cluster settings file and "
            "1 reservations file in 1 cluster; 0 saved changes",
        )

    # --- G01: the command line's own files, asked by the installer ---------------------------------

    NEWER_FILES = {
        "path list": ("path lists in ", "does not have the path list shape"),
        "blocklist": ("blocklists in ", "does not have the blocklist shape"),
        "blocklist state": ("the blocklist state in ", "does not have its shape"),
        "BMC state": ("the BMC state in ", "is not the BMC state file"),
        "DNS profile": ("DNS profiles in ", "main: the DNS profile metadata has the wrong shape"),
        "NDES profile": ("NDES profiles in ", "main: NDES profile record has an invalid shape"),
        "BMC account": (
            "the BMC accounts in ",
            "bmc-a.example.com: the opened account has an invalid shape",
        ),
    }

    def command_line_files(self, policy: Path, *, newer: str = "") -> None:
        """Each kind of file the command line keeps, written as this release writes it."""

        self.path_list(newer=newer == "path list")
        self.blocklist(newer=newer == "blocklist")
        self.blocklist_state(newer=newer == "blocklist state")
        self.bmc_state(newer=newer == "BMC state")
        self.bmc_account(policy, newer=newer == "BMC account")
        self.dns_profile(policy, newer=newer == "DNS profile")
        self.ndes_profile(policy, newer=newer == "NDES profile")

    def test_each_file_the_command_line_keeps_is_read_and_counted(self) -> None:
        policy = self.committed(TREE)
        self.command_line_files(policy)
        done = self.check(policy, rows_json(), cli=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(
            done.stdout.splitlines()[0],
            "read 1 object, 1 network description, 1 cluster settings file and 0 reservations "
            "files in 1 cluster; 1 path list, 1 blocklist, 1 blocklist state, 1 DNS profile, 1 NDES profile, "
            "1 BMC state file, 1 BMC account; 0 saved changes",
        )
        self.assertTrue(done.stdout.rstrip().endswith("outcome: ok"))

    def test_each_file_the_command_line_keeps_is_refused_by_the_target_and_named(self) -> None:
        for newer, (label, why) in self.NEWER_FILES.items():
            with self.subTest(newer):
                policy = self.committed(TREE)
                self.command_line_files(policy, newer=newer)
                done = self.check(policy, rows_json(), cli=True)
                self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                self.assertIn(f"refused {label}", done.stdout)
                self.assertIn(why, done.stdout)
                self.assertTrue(done.stdout.rstrip().endswith("outcome: refused"))

    def test_the_files_are_the_installers_and_not_the_interfaces(self) -> None:
        """The interface's processes read none of them (root 0700, only through helpers)."""

        policy = self.committed(TREE)
        self.command_line_files(policy, newer="path list")
        done = self.check(policy, rows_json())
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertNotIn("path list", done.stdout)

    def test_the_copy_of_the_lists_a_version_carries_is_read_as_a_publish_reads_it(self) -> None:
        copy = "managed/path-lists.yaml"
        policy = self.committed({**TREE, copy: "schema: 1\nlists: {scanners: [/.env]}\n"})
        done = self.check(policy, rows_json(), cli=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("1 copy of the path lists", done.stdout)
        policy = self.committed({**TREE, copy: "schema: 1\nlists: {}\nfuture: 1\n"})
        done = self.check(policy, rows_json(), cli=True)
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("refused path lists of cluster alpha:", done.stdout)

    def test_a_target_without_the_module_of_a_sort_does_not_read_it_and_is_not_stopped(
        self,
    ) -> None:
        policy = self.committed(TREE)
        self.path_list()
        done = self.check(policy, rows_json(), cli=True, target=self.fake_target("target"))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn(
            "skipped path lists in "
            f"{self.root / 'path-lists'}: the target release has no haprion.path_lists "
            "and does not read it",
            done.stdout,
        )
        self.assertTrue(done.stdout.rstrip().endswith("outcome: partly"))

    def test_a_target_with_the_module_and_without_the_reader_could_not_be_asked(self) -> None:
        policy = self.committed(TREE)
        self.path_list()
        target = self.fake_target("target", path_lists="def listing(directory):\n    return []\n")
        done = self.check(policy, rows_json(), cli=True, target=target)
        self.assertEqual(done.returncode, 3, done.stdout + done.stderr)
        self.assertIn("could not be asked: path lists in", done.stdout)
        self.assertIn("read_all", done.stdout)

    def test_a_target_without_the_reader_and_without_the_files_is_not_asked(self) -> None:
        done = self.check(self.committed(TREE), rows_json(), cli=True, target=self.fake_target("t"))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_a_directory_that_cannot_be_read_is_named_and_is_not_an_empty_one(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("root reads every directory")
        policy = self.committed(TREE)
        written = self.path_list()
        written.parent.chmod(0)
        self.addCleanup(written.parent.chmod, 0o700)
        done = self.check(policy, rows_json(), cli=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("skipped path lists in", done.stdout)
        self.assertIn("outcome: partly", done.stdout)

    def test_a_file_the_target_cannot_open_is_named_as_skipped_and_is_not_a_refusal(self) -> None:
        self.path_list()
        target = self.fake_target(
            "target",
            path_lists="def read_all(directory):\n    raise PermissionError('denied')\n",
        )
        done = self.check(self.committed(TREE), rows_json(), cli=True, target=target)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("skipped path lists in", done.stdout)
        self.assertIn("denied", done.stdout)
        self.assertIn("outcome: partly", done.stdout)

    def test_the_last_release_reads_what_this_one_writes_and_refuses_a_newer_field(self) -> None:
        """B563: each sort is put to `v1.3.7`'s own readers, which are those of its helpers."""

        source = last_release()
        if source is None:
            absent(self, "the tag v1.3.7 is not in this clone")
        last = self.interpreter("last-python", source=source)
        policy = self.committed(TREE)
        self.command_line_files(policy)
        done = self.check(policy, rows_json(), cli=True, target=last)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn(
            "1 path list, 1 blocklist, 1 blocklist state, 1 DNS profile, 1 NDES profile, 1 BMC state file, "
            "1 BMC account",
            done.stdout,
        )
        for newer, (label, _) in self.NEWER_FILES.items():
            with self.subTest(newer):
                policy = self.committed(TREE)
                self.command_line_files(policy, newer=newer)
                done = self.check(policy, rows_json(), cli=True, target=last)
                self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                self.assertIn(f"refused {label}", done.stdout)

    def test_no_document_and_no_secret_crosses_a_process_to_read_a_file_of_the_command_line(
        self,
    ) -> None:
        """G11: the target reads the file itself, by path; what is asked carries no secret."""

        from haprion import blocklist_store, blocklists

        policy = self.committed(TREE)
        definition = blocklists.definition(
            name="feed", url="https://example.com/feed.txt", every_hours=24
        )
        (self.root / "blocklists").mkdir()
        kept = f"kept-text-{os.getpid()}"
        blocklist_store.write(
            blocklist_store.Stored(definition=definition, secret=kept, revision=1),
            directory=self.root / "blocklists",
            require_secure=False,
        )
        sent: list[str] = []
        real = subprocess.run

        def spy(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            sent.append(str(kwargs.get("input", "")))
            return passed_on(real, command, kwargs)

        argv = [
            "check",
            "--target-python",
            str(self.interpreter()),
            "--policy",
            str(policy),
            "--plain",
            "--cli",
            "--blocklists",
            str(self.root / "blocklists"),
            "--path-lists",
            str(self.root / "none"),
            "--bmc-state",
            str(self.root / "none"),
            "--bmc-accounts",
            str(self.root / "none"),
            "--blocklist-state",
            str(self.root / "none"),
        ]
        with (
            mock.patch.object(subprocess, "run", spy),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(stored_documents.main(argv), 0)
        self.assertTrue(sent)
        self.assertNotIn(kept, "".join(sent))
        self.assertIn(str(self.root / "blocklists"), "".join(sent))


class EveryStrictReaderOfAStoredDocumentIsAskedOrNamed(unittest.TestCase):
    """G08: the table is held against every strict reader in `src/haprion`, by (module, function)."""

    @staticmethod
    def sources() -> dict[str, str]:
        return {
            str(path.relative_to(ROOT / "src")): path.read_text()
            for path in sorted((ROOT / "src/haprion").rglob("*.py"))
        }

    @staticmethod
    def is_strict(function: ast.AST) -> bool:
        """A strict check of the keys of a document, or a reader of a state file."""

        if getattr(function, "name", "") == "read_state":
            return True
        for node in ast.walk(function):
            if isinstance(node, ast.Call):
                called = node.func
                name = called.id if isinstance(called, ast.Name) else getattr(called, "attr", "")
                if name == "_only_keys":
                    return True
            elif (
                (
                    isinstance(node, ast.Compare)
                    and isinstance(node.left, ast.Call)
                    and getattr(node.left.func, "id", "") == "set"
                    and any(isinstance(op, ast.NotEq) for op in node.ops)
                )
                or (
                    isinstance(node, ast.Constant)
                    and isinstance(node.value, str)
                    and "unknown field" in node.value
                )
                or isinstance(node, ast.JoinedStr)
                and any(
                    isinstance(part, ast.Constant) and "unknown " in str(part.value)
                    for part in node.values
                )
            ):
                return True
        return False

    @classmethod
    def climb(
        cls,
        name: str,
        seen: set[str],
        callers: Mapping[str, set[str]],
        module: str,
        found: set[tuple[str, str]],
    ) -> None:
        """Up from a strict check to the first public function: the one an operator's data reaches."""

        if name in seen:
            return
        seen.add(name)
        if not name.startswith("_") or not callers[name]:
            found.add((module, name))
            return
        for caller in callers[name]:
            cls.climb(caller, seen, callers, module, found)

    @classmethod
    def readers(cls, sources: Mapping[str, str]) -> set[tuple[str, str]]:
        """The public function each strict check is reached through, in the module that holds it."""

        found: set[tuple[str, str]] = set()
        for relative, text in sources.items():
            module = ".".join(Path(relative).with_suffix("").parts)
            functions: dict[str, ast.AST] = {}
            for node in ast.walk(ast.parse(text)):
                if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                    functions.setdefault(node.name, node)
            callers: dict[str, set[str]] = {name: set() for name in functions}
            for name, function in functions.items():
                for node in ast.walk(function):
                    used = None
                    if isinstance(node, ast.Call):
                        called = node.func
                        used = (
                            called.id
                            if isinstance(called, ast.Name)
                            else getattr(called, "attr", None)
                        )
                    elif isinstance(node, ast.Name):
                        used = node.id
                    if used in functions and used != name:
                        callers[used].add(name)

            for name, function in functions.items():
                if cls.is_strict(function):
                    cls.climb(name, set(), callers, module, found)
        return found

    def test_every_strict_reader_is_in_the_table_as_asked_or_named_with_its_reason(self) -> None:
        found = self.readers(self.sources())
        self.assertGreater(len(found), 30, "the scan found too few readers to be trusted")
        known = set(stored_documents.ASKED) | set(stored_documents.NOT_ASKED)
        self.assertEqual(sorted(found - known), [], "readers in neither ASKED nor NOT_ASKED")
        self.assertEqual(sorted(known - found), [], "entries for readers that are not there")
        self.assertEqual(set(stored_documents.ASKED) & set(stored_documents.NOT_ASKED), set())

    def test_the_scan_sees_a_reader_added_to_a_copy_of_the_source(self) -> None:
        sources = self.sources()
        sources["haprion/waf_rules.py"] = (
            "from haprion.config import _only_keys\n"
            "def load_waf(document):\n    _only_keys(document, {'a'}, 'waf')\n"
        )
        sources["haprion/newer.py"] = (
            "def _check(data):\n    if set(data) != {'a'}:\n        raise ValueError\n"
            "def read_all(directory):\n    return _check({})\n"
        )
        found = self.readers(sources)
        known = set(stored_documents.ASKED) | set(stored_documents.NOT_ASKED)
        self.assertEqual(
            sorted(found - known),
            [("haprion.newer", "read_all"), ("haprion.waf_rules", "load_waf")],
        )

    def test_a_kind_that_is_asked_has_a_reader_in_the_program_and_each_reason_is_said(self) -> None:
        program = stored_documents.ASSESSMENT
        for key, kind in stored_documents.ASKED.items():
            if kind == "policy":
                continue
            with self.subTest(key):
                self.assertIn(f'"{kind}":', program)
        for key, (reason, manual) in stored_documents.NOT_ASKED.items():
            with self.subTest(key):
                self.assertTrue(reason)
                self.assertNotIn("\n", manual)
        self.assertTrue(all(stored_documents.NOT_ASKED_MORE.values()))

    def test_the_key_is_the_module_and_the_function_and_not_the_name_alone(self) -> None:
        """A `load_document` of another module is not the asked one."""

        self.assertIn(("haprion.cluster_settings", "load_mapping"), stored_documents.ASKED)
        self.assertNotIn(("haprion.waf_rules", "load_document"), stored_documents.ASKED)


class TheTargetIsAskedWhatItsOwnProcessesRead(Fixture):
    """D03: the interface reads the runtime policy; the cluster file and the registry are the CLI's."""

    def test_a_cluster_file_only_the_command_line_reads_does_not_stop_the_target(self) -> None:
        policy = self.committed(TREE)
        target = self.fake_target(
            "target",
            config=(
                "def load_policy(path, require_secure=True):\n    return path\n"
                "def load_runtime_config(policy, require_secure=True):\n"
                "    raise ValueError('clusters.alpha contains unknown field: future_cluster_key')\n"
            ),
        )
        done = self.check(policy, rows_json(), target=target)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("outcome: ok", done.stdout)

    def test_a_policy_the_target_refuses_stops_it_naming_the_policy_file(self) -> None:
        policy = self.committed(TREE)
        target = self.fake_target(
            "target",
            config=(
                "def load_policy(path, require_secure=True):\n"
                "    raise ValueError('runtime policy contains unknown field: future_key')\n"
            ),
        )
        done = self.check(policy, rows_json(), target=target)
        self.assertEqual(done.returncode, 2)
        self.assertIn(f"refused the runtime policy {policy}", done.stdout)
        self.assertIn("future_key", done.stdout)
        self.assertTrue(done.stdout.rstrip().endswith("outcome: policy"))
        self.assertNotIn("Traceback", done.stdout + done.stderr)

    def test_a_cluster_file_the_counter_cannot_read_is_not_the_targets_fault(self) -> None:
        policy = self.committed(TREE)
        (self.root / "clusters.yaml").write_text(
            "schema_version: 1\nfuture_cluster_key: 1\nclusters: {}\n"
        )
        done = self.check(policy, rows_json())
        self.assertEqual(done.returncode, 3, done.stdout)
        self.assertIn("the release that counts cannot read", done.stdout)
        self.assertIn("future_cluster_key", done.stdout)
        self.assertTrue(done.stdout.rstrip().endswith("outcome: unasked"))

    def test_a_fault_of_the_asking_is_the_same_outcome_in_the_policy_and_in_a_reader(self) -> None:
        """G03: a changed signature or a failed import is that the target could not be asked."""

        policy = self.committed(TREE)
        self.assertGreaterEqual(len(faults()), 5)
        for name in faults():
            with self.subTest(f"{name} in the policy"):
                target = self.fake_target(
                    "target",
                    config=f"def load_policy(path, require_secure=True):\n    raise {name}('x')\n",
                )
                done = self.check(policy, rows_json(), target=target)
                self.assertEqual(done.returncode, 3, done.stdout + done.stderr)
                self.assertIn("could not be asked", done.stdout)
                self.assertNotIn("refused the runtime policy", done.stdout)
                self.assertTrue(done.stdout.rstrip().endswith("outcome: unasked"))
            with self.subTest(f"{name} in a reader"):
                target = self.fake_target(
                    "target",
                    proxy_model=f"def load_proxy(name, document):\n    raise {name}('x')\n",
                )
                again = self.check(policy, rows_json(), target=target)
                self.assertEqual(again.returncode, 3, again.stdout)
                self.assertTrue(again.stdout.rstrip().endswith("outcome: unasked"))

    def test_a_target_whose_load_policy_takes_no_secure_flag_is_not_a_refused_policy(self) -> None:
        policy = self.committed(TREE)
        target = self.fake_target("target", config="def load_policy(path):\n    return path\n")
        done = self.check(policy, rows_json(), target=target)
        self.assertEqual(done.returncode, 3, done.stdout)
        self.assertIn("TypeError", done.stdout)
        self.assertNotIn("refused the runtime policy", done.stdout)


class OnlyARefusalByTheTargetsModelIsARefusal(Fixture):
    """D04: that the target could not be asked is said as that, and never as a refused object."""

    def refused_as_unasked(self, done: subprocess.CompletedProcess[str]) -> None:
        self.assertEqual(done.returncode, 3, done.stdout + done.stderr)
        self.assertIn("could not be asked", done.stdout)
        self.assertNotIn("refused ", done.stdout)
        self.assertTrue(done.stdout.rstrip().endswith("outcome: unasked"))

    def test_a_model_function_the_target_lacks_for_a_stored_kind_is_named(self) -> None:
        policy = self.committed(TREE)
        target = self.fake_target("target", managed_network="def location():\n    return 'x'\n")
        done = self.check(policy, rows_json(), target=target)
        self.refused_as_unasked(done)
        self.assertIn("network of cluster alpha", done.stdout)
        self.assertIn("load_document", done.stdout)

    def test_a_model_the_target_lacks_for_a_stored_kind_is_one_it_does_not_read(self) -> None:
        policy = self.committed(TREE)
        target = self.fake_target("target", managed_network=None)
        done = self.check(policy, rows_json(), target=target)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn(
            "skipped network of cluster alpha: the target release has no haprion.managed_network "
            "and does not read it",
            done.stdout,
        )
        self.assertIn("outcome: partly", done.stdout)
        # A module that is there and imports one that is not is not the sort's own module missing.
        broken = self.fake_target(
            "other",
            managed_network="import haprion.not_a_module\ndef location():\n    return 'x'\n",
        )
        self.refused_as_unasked(self.check(policy, rows_json(), target=broken))

    def test_a_function_the_target_lacks_for_a_kind_nothing_stores_is_not_asked(self) -> None:
        policy = self.committed({PROXY + "shop.yaml": SHOP})
        target = self.fake_target("target", managed_network=None, cluster_settings=None)
        done = self.check(policy, rows_json(), target=target)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_a_target_that_crashes_at_start_is_not_a_refused_object(self) -> None:
        policy = self.committed({PROXY + "shop.yaml": NEWER})
        target = self.fake_target(
            "target", config="raise ImportError('cannot import name read_tree_files')\n"
        )
        done = self.check(policy, rows_json(), target=target)
        self.refused_as_unasked(done)
        self.assertIn("ImportError", done.stdout)
        self.assertIn("cannot import name", done.stdout)

    def test_a_target_that_signature_changed_is_not_a_refused_object(self) -> None:
        policy = self.committed({PROXY + "shop.yaml": SHOP})
        target = self.fake_target("target", proxy_model="def load_proxy(name):\n    return None\n")
        self.refused_as_unasked(self.check(policy, rows_json(), target=target))

    def test_an_interpreter_that_is_not_there_is_not_a_refused_object(self) -> None:
        policy = self.committed(TREE)
        done = self.check(policy, rows_json(), target=self.root / "nowhere")
        self.refused_as_unasked(done)
        self.assertIn("could not be asked: the target release:", done.stdout)

    def test_a_target_that_does_not_answer_in_time_is_not_a_refused_object(self) -> None:
        policy = self.committed(TREE)
        target = self.fake_target(
            "target",
            config="import time\ndef load_policy(path, require_secure=True):\n    time.sleep(30)\n",
        )
        argv = [
            "check",
            "--target-python",
            str(target),
            "--policy",
            str(policy),
            "--plain",
        ]
        printed = io.StringIO()
        with (
            mock.patch.object(stored_documents, "ASK_SECONDS", 1),
            contextlib.redirect_stdout(printed),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            code = stored_documents.main(argv)
        self.assertEqual(code, 3)
        self.assertIn("it did not answer within 1 s, asked 3 documents", printed.getvalue())

    def test_a_counter_that_crashes_is_said_as_that_and_with_the_outcome(self) -> None:
        """G02: Python ends with 1 on a crash; the command says it could not ask, and ends on its word."""

        policy = self.committed(TREE)
        argv = [
            "check",
            "--target-python",
            str(self.interpreter()),
            "--policy",
            str(policy),
            "--plain",
        ]
        printed = io.StringIO()
        with (
            mock.patch.object(
                stored_documents, "read_tree_files", side_effect=RuntimeError("boom")
            ),
            contextlib.redirect_stdout(printed),
        ):
            code = stored_documents.main(argv)
        self.assertEqual(code, 3)
        self.assertIn(
            "counting the stored documents failed: RuntimeError: boom", printed.getvalue()
        )
        self.assertTrue(printed.getvalue().rstrip().endswith("outcome: unasked"))

    def test_a_file_name_that_is_no_text_is_a_skipped_cluster_and_not_a_crash(self) -> None:
        """G02, E5: a Latin-1 byte in a name under managed/proxies/ made `ls-tree` undecodable."""

        policy = self.committed({PROXY + "shop.yaml": SHOP, PROXY + "\udce9.yaml": "x"})
        done = self.check(policy, rows_json())
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("skipped cluster alpha:", done.stdout)
        self.assertNotIn("Traceback", done.stdout + done.stderr)
        self.assertTrue(done.stdout.rstrip().endswith("outcome: skipped"))

    def test_a_target_that_is_not_asked_still_shows_what_it_has_refused_so_far(self) -> None:
        """What is known is said with what could not be asked, and not left for the next run."""

        policy = self.committed({**TREE, PROXY + "shop.yaml": NEWER})
        target = self.fake_target("target", cluster_settings="def other():\n    return 1\n")
        done = self.check(policy, rows_json(), target=target)
        self.assertEqual(done.returncode, 3, done.stdout)
        self.assertIn("refused shop in cluster alpha:", done.stdout)
        self.assertIn("could not be asked: settings of cluster alpha", done.stdout)

    def test_saved_path_lists_are_read_with_the_targets_match(self) -> None:
        policy = self.committed(TREE)
        source = last_release()
        older = (
            self.interpreter("older", source=source)
            if source is not None
            else self.fake_target(
                "older", path_lists="def path_list(name, paths, description, revision): pass\n"
            )
        )
        for target in (older, self.interpreter("newer")):
            for match in ("contains", "prefix", None):
                with self.subTest(target=target, match=match):
                    rows = rows_json(path_lists=[saved_list(match)] if match else [])
                    done = self.check(policy, rows, target=target)
                    refused = target == older and match == "contains"
                    self.assertEqual(done.returncode, int(refused), done.stdout + done.stderr)
                    if refused:
                        self.assertIn("refused saved path list scanners", done.stdout)
                        self.assertIn("contains", done.stdout)
                    else:
                        self.assertIn("outcome: ok", done.stdout)
                        if match:
                            self.assertIn("1 saved path list", done.stdout)

    def test_the_command_reads_what_the_last_release_made(self) -> None:
        """The program is this tree's and runs in the target's interpreter: ask the last release."""

        source = last_release()
        if source is None:
            absent(self, "the tag v1.3.7 is not in this clone")
        last = self.interpreter("last-python", source=source)
        tree = {**TREE, RESERVATIONS_PATH: RESERVATIONS}
        rows = rows_json(
            path_lists=[saved_list("prefix")],
            drafts=[row("alpha", "a", "draft", SHOP), row("alpha", "b", "saved", SHOP)],
            changes=[change("alpha", "network", NETWORK), change("alpha", "settings", SETTINGS)],
        )
        done = self.check(self.committed(tree), rows, target=last)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("outcome: ok", done.stdout)
        newer = self.committed(
            {
                **tree,
                PROXY + "shop.yaml": NEWER,
                NETWORK_PATH: NEWER_NETWORK,
                RESERVATIONS_PATH: NEWER_RESERVATIONS,
            }
        )
        newer_rows = rows_json(
            drafts=[row("alpha", "a", "draft", NEWER), row("alpha", "b", "saved", NEWER)],
            changes=[
                change("alpha", "network", NEWER_NETWORK),
                change("alpha", "settings", NEWER_SETTINGS),
            ],
        )
        done = self.check(newer, newer_rows, target=last)
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        for label in (
            "shop in cluster alpha:",
            "network of cluster alpha:",
            "a in cluster alpha (draft):",
        ):
            self.assertIn(f"refused {label}", done.stdout)
        # The reservations are the installer's.
        done = self.check(newer, rows_json(), target=last, cli=True)
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("refused reservations of cluster alpha:", done.stdout)
        # What is stored in the database is asked in its own run: the lines are limited to five.
        done = self.check(self.committed(tree), newer_rows, target=last)
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        for label in (
            "b in cluster alpha (saved):",
            "network of cluster alpha (saved):",
            "settings of cluster alpha (saved):",
        ):
            self.assertIn(f"refused {label}", done.stdout)


class OnlyWhatTheTargetCannotOpenStopsIt(Fixture):
    """G04: what a write is held to is said and goes on; what the editor cannot open stops."""

    HOST_BITS = SHOP.replace("routes:", "allow_from: [192.0.2.1/24]\nroutes:")

    def test_a_saved_change_only_a_write_refuses_is_named_and_does_not_stop(self) -> None:
        policy = self.committed(TREE)
        done = self.check(policy, drafts(("alpha", "blog", "saved", self.HOST_BITS)))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn(
            "will be refused at publish until corrected: blog in cluster alpha (saved):",
            done.stdout,
        )
        self.assertNotIn(
            "refused blog",
            done.stdout.replace("will be refused at publish until corrected: blog", ""),
        )
        self.assertTrue(done.stdout.rstrip().endswith("outcome: partly"))
        draft = self.check(policy, drafts(("alpha", "blog", "draft", self.HOST_BITS)))
        self.assertIn("outcome: ok", draft.stdout)

    def test_a_saved_change_the_editor_cannot_open_stops_and_is_named_once(self) -> None:
        done = self.check(self.committed(TREE), drafts(("alpha", "blog", "saved", NEWER)))
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertEqual(done.stdout.count("blog in cluster alpha (saved)"), 1)
        self.assertNotIn("will be refused at publish", done.stdout)

    def fake_with_write_rules(self) -> Path:
        return self.fake_target(
            "target",
            address_ranges=(
                "import contextlib\nHELD = []\n"
                "@contextlib.contextmanager\n"
                "def writing():\n    HELD.append(1)\n    try:\n        yield\n"
                "    finally:\n        HELD.pop()\n"
            ),
            managed_network=(
                "from haprion import address_ranges\n"
                "def location():\n    return 'managed/network.yaml'\n"
                "def load_document(document, *, ownership_vip, location):\n"
                "    if b'hostbits' in document and address_ranges.HELD:\n"
                "        raise ValueError('a range host bits must be zero')\n"
            ),
        )

    def test_a_saved_network_is_read_inside_the_write_rules_and_only_that_does_not_stop(
        self,
    ) -> None:
        target = self.fake_with_write_rules()
        rows = rows_json(changes=[change("alpha", "network", "hostbits: 1\n")])
        done = self.check(self.committed(TREE), rows, target=target)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn(
            "will be refused at publish until corrected: network of cluster alpha (saved): "
            "a range host bits must be zero",
            done.stdout,
        )
        tree = self.committed({**TREE, NETWORK_PATH: "hostbits: 1\n"})
        self.assertIn("outcome: ok", self.check(tree, rows_json(), target=target).stdout)

    def test_the_lines_that_will_be_refused_are_limited(self) -> None:
        rows = rows_json(
            drafts=[row("alpha", f"s{number}", "saved", self.HOST_BITS) for number in range(7)]
        )
        done = self.check(self.committed(TREE), rows)
        lines = done.stdout.splitlines()
        self.assertEqual(sum(line.startswith("will be refused") for line in lines), 5)
        self.assertIn("and 2 more will be refused at publish", lines)


class TheTargetIsNeverAskedAgainstItself(Fixture):
    """G05: a release asked as the target and as the running one is one release."""

    def test_the_same_interpreter_twice_means_what_it_refuses_both_refuse(self) -> None:
        policy = self.committed(TREE)
        both = self.fake_target("target-python")
        done = self.check(
            policy, drafts(("alpha", "blog", "saved", NEWER)), target=both, running=both
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("nothing to compare", done.stdout)
        self.assertIn("refused by both, not held back: blog in cluster alpha (saved):", done.stdout)
        self.assertIn("outcome: partly", done.stdout)

    def test_the_same_release_by_another_path_to_it_is_the_same_release(self) -> None:
        policy = self.committed(TREE)
        target = self.fake_target("target-python")
        link = self.root / "link-python"
        link.symlink_to(target)
        done = self.check(
            policy, drafts(("alpha", "blog", "saved", NEWER)), target=target, running=link
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("nothing to compare", done.stdout)

    def test_two_environments_that_share_an_interpreter_are_two_releases(self) -> None:
        shared = self.root / "python3.99"
        shared.write_text("")
        releases = []
        for name in ("one", "two"):
            (self.root / name / "bin").mkdir(parents=True)
            (self.root / name / "pyvenv.cfg").write_text("home = x\n")
            (self.root / name / "bin" / "python").symlink_to(shared)
            releases.append(str(self.root / name / "bin" / "python"))
        self.assertNotEqual(
            stored_documents.identity(releases[0], ""), stored_documents.identity(releases[1], "")
        )
        (self.root / "current").symlink_to(self.root / "one")
        self.assertEqual(
            stored_documents.identity(releases[0], ""),
            stored_documents.identity(str(self.root / "current" / "bin" / "python"), ""),
        )

    def test_the_same_interpreter_with_another_library_is_another_release(self) -> None:
        self.assertNotEqual(
            stored_documents.identity(sys.executable, str(self.root)),
            stored_documents.identity(sys.executable, str(ROOT)),
        )


class EveryTextNamesTheReleaseItIsAbout(Fixture):
    """G07: the counter is the target in an update and the installer; the running release is another."""

    def named(self) -> list[str]:
        return [
            "--target-name",
            "rel-old",
            "--running-name",
            "rel-now",
            "--counter-name",
            "rel-new",
        ]

    def test_the_names_the_caller_gives_are_the_ones_the_lines_use(self) -> None:
        policy = self.committed(TREE)
        crashing = self.fake_target("target", config="raise ImportError('x')\n")
        done = self.check(policy, rows_json(), target=crashing, extra=self.named())
        self.assertIn("could not be asked: rel-old:", done.stdout)
        self.assertNotIn("the target release", done.stdout)
        done = self.check(
            policy,
            drafts(("alpha", "blog", "saved", NEWER)),
            target=self.fake_target("target"),
            running=self.root / "nowhere",
            extra=self.named(),
        )
        self.assertIn("not compared: rel-now could not be asked", done.stdout)
        self.assertNotIn("the running release", done.stdout)
        done = self.check(
            policy, rows_json(changes=[change("alpha", "dns", "x: 1\n")]), extra=self.named()
        )
        self.assertIn("rel-new does not know that kind of change", done.stdout)
        (self.root / "clusters.yaml").write_text("schema_version: 1\nfuture: 1\nclusters: {}\n")
        done = self.check(policy, rows_json(), extra=self.named())
        self.assertIn("could not be asked: rel-new cannot read the runtime policy", done.stdout)

    def test_a_policy_the_target_refuses_names_the_target(self) -> None:
        target = self.fake_target(
            "t", config="def load_policy(path, require_secure=True):\n    raise ValueError('k')\n"
        )
        done = self.check(self.committed(TREE), rows_json(), target=target, extra=self.named())
        self.assertIn("rel-old says k", done.stdout)

    def test_no_text_calls_the_counter_the_running_release(self) -> None:
        source = (ROOT / "src/haprion/stored_documents.py").read_text()
        self.assertNotIn("the running release cannot", source)
        self.assertNotIn("The installed release counts", source)

    def test_a_policy_the_counter_cannot_read_does_not_call_it_the_running_release(self) -> None:
        policy = self.committed(TREE)
        (self.root / "clusters.yaml").write_text("schema_version: 1\nfuture: 1\nclusters: {}\n")
        done = self.check(policy, rows_json(), running=self.fake_target("running-python"))
        self.assertNotIn("the running release", done.stdout)


class TheDatabaseIsAskedByTheCommand(Fixture):
    """G01, G10: the query is the module's, once; a database that does not answer is that."""

    def test_a_database_that_does_not_answer_is_said_and_stops_the_asking(self) -> None:
        done = self.check(self.committed(TREE), rows_json(), fails=True)
        self.assertEqual(done.returncode, 3, done.stdout + done.stderr)
        self.assertIn(
            "could not be asked: the database did not say its drafts and saved changes: "
            "psql: error: connection to server failed",
            done.stdout,
        )
        self.assertTrue(done.stdout.rstrip().endswith("outcome: unasked"))

    def test_rows_that_are_not_rows_are_not_asked(self) -> None:
        done = self.check(self.committed(TREE), "not json")
        self.assertEqual(done.returncode, 3)
        self.assertIn("the rows from the database could not be read", done.stdout)

    def test_no_admin_file_is_no_database_for_the_interface_and_none_to_ask_for_the_installer(
        self,
    ) -> None:
        policy = self.committed(TREE)
        base = ["--rows-from-database", "--admin-file", str(self.root / "none.conf")]
        done = self.check(policy, extra=base)
        self.assertEqual(done.returncode, 3, done.stdout)
        self.assertIn("none.conf is not there", done.stdout)
        done = self.check(policy, extra=[*base, "--cli"])
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertIn(
            "not asked: drafts and saved changes (no interface database on this manager)",
            done.stdout,
        )
        self.assertNotIn("0 saved", done.stdout)

    def test_a_broken_admin_file_is_named(self) -> None:
        policy = self.committed(TREE)
        (self.root / "bad.conf").write_text("DB_NAME=a b\n")
        done = self.check(
            policy, extra=["--rows-from-database", "--admin-file", str(self.root / "bad.conf")]
        )
        self.assertEqual(done.returncode, 3)
        self.assertIn("bad.conf:1: not a plain assignment", done.stdout)

    def test_the_installer_asks_the_saved_changes_and_the_interface_the_drafts_as_well(
        self,
    ) -> None:
        queries: list[str] = []
        real = subprocess.run

        def spy(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            if command[0] == "psql":
                queries.append(command[-1])
                return subprocess.CompletedProcess(command, 0, stdout=rows_json(), stderr="")
            return passed_on(real, command, kwargs)

        policy = self.committed(TREE)
        (self.root / "ui-admin.conf").write_text("DB_NAME=d\nDB_ROLE=r\n")
        for cli in (False, True):
            argv = [
                "check",
                "--target-python",
                str(self.interpreter()),
                "--policy",
                str(policy),
                "--plain",
                "--rows-from-database",
                "--admin-file",
                str(self.root / "ui-admin.conf"),
                *(["--cli"] if cli else []),
                "--path-lists",
                str(self.root / "path-lists"),
                "--blocklists",
                str(self.root / "blocklists"),
                "--blocklist-state",
                str(self.root / "blocklist-state"),
                "--bmc-state",
                str(self.root / "bmc"),
                "--bmc-accounts",
                str(self.root / "bmc-accounts"),
            ]
            with (
                mock.patch.object(subprocess, "run", spy),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                stored_documents.main(argv)
        self.assertEqual(len(queries), 2)
        self.assertNotIn("stage = 'saved'", queries[0])
        self.assertIn("stage = 'saved'", queries[1])
        self.assertIn("from public.path_list", queries[0])
        self.assertNotIn("public.path_list", queries[1])
        for query in queries:
            self.assertIn("from proxy_draft where not deleted", query)
            self.assertIn("from cluster_change", query)

    def test_the_question_uses_only_columns_the_first_schema_has(self) -> None:
        """G10: it runs before the candidate's migration, against the schema the release runs on."""

        query = stored_documents.rows_query(saved_only=False)
        self.assertIn("to_regclass('public.path_list') is null", query)
        self.assertIn("coalesce(to_jsonb(p)->>'match', 'prefix')", query)
        query = query.removesuffix(stored_documents.PATH_LISTS_QUERY)
        columns = set(re.findall(r"'\w+', (\w+)", query)) - {"coalesce"}
        self.assertEqual(columns, {"cluster", "object_id", "stage", "yaml", "kind", "document"})


class TheTargetIsAskedAsTheAccountThatReadsTheDocument(Fixture):
    """G11: the interface's processes read the documents as the web account."""

    @staticmethod
    def another_account() -> str:
        return "root" if os.geteuid() != 0 else "nobody"

    def argv(self, policy: Path, account: str) -> list[str]:
        return [
            "check",
            "--target-python",
            str(self.interpreter()),
            "--running-python",
            str(self.interpreter("running-python")),
            "--policy",
            str(policy),
            "--plain",
            "--ask-as",
            account,
        ]

    def run_main(
        self, policy: Path, account: str
    ) -> tuple[int, str, list[tuple[list[str], dict[str, object]]]]:
        calls: list[tuple[list[str], dict[str, object]]] = []
        real = subprocess.run

        def spy(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            calls.append((command, dict(kwargs)))
            withheld = {"user", "group", "extra_groups"}
            return passed_on(real, command, kwargs, withheld)

        printed = io.StringIO()
        with (
            mock.patch.object(subprocess, "run", spy),
            contextlib.redirect_stdout(printed),
        ):
            code = stored_documents.main(self.argv(policy, account))
        return code, printed.getvalue(), calls

    def test_the_target_and_the_comparison_are_asked_as_the_account_its_group_and_its_groups(
        self,
    ) -> None:
        # A document the target refuses makes the running release asked as well.
        policy = self.committed({**TREE, PROXY + "shop.yaml": NEWER})
        account = self.another_account()
        entry = pwd.getpwnam(account)
        code, _, calls = self.run_main(policy, account)
        self.assertEqual(code, 0)
        asked = [kwargs for command, kwargs in calls if "-I" in command]
        self.assertEqual(len(asked), 2)
        for kwargs in asked:
            self.assertEqual(kwargs["user"], entry.pw_uid)
            self.assertEqual(kwargs["group"], entry.pw_gid)
            self.assertIn(entry.pw_gid, list(kwargs["extra_groups"]))  # type: ignore[call-overload]
            self.assertEqual(kwargs["cwd"], "/")

    def test_the_account_that_already_runs_it_is_not_switched_to(self) -> None:
        code, _, calls = self.run_main(self.committed(TREE), pwd.getpwuid(os.geteuid()).pw_name)
        self.assertEqual(code, 0)
        asked = [kwargs for command, kwargs in calls if "-I" in command]
        self.assertTrue(asked)
        self.assertIsNone(asked[0]["user"])

    def test_an_account_that_is_not_there_could_not_be_asked_as(self) -> None:
        code, said, _ = self.run_main(self.committed(TREE), "no-such-account-example")
        self.assertEqual(code, 3)
        self.assertIn("the account no-such-account-example does not exist", said)

    def test_a_manager_that_cannot_switch_accounts_says_so_and_does_not_refuse(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("root may switch to any account")
        done = subprocess.run(
            [
                str(self.interpreter()),
                "-m",
                "haprion.stored_documents",
                *self.argv(self.committed(TREE), self.another_account()),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(done.returncode, 3, done.stdout + done.stderr)
        self.assertIn("PermissionError", done.stdout)


class WhatTheRunningReleaseRefusesToo(Fixture):
    """D06: a document both releases refuse is named and does not hold the way back."""

    def test_a_saved_change_both_refuse_is_named_and_does_not_stop(self) -> None:
        policy = self.committed(TREE)
        both = self.fake_target("target-python")
        running = self.fake_target("running-python")
        done = self.check(
            policy, drafts(("alpha", "blog", "saved", NEWER)), target=both, running=running
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("refused by both, not held back: blog in cluster alpha (saved):", done.stdout)
        self.assertIn("outcome: partly", done.stdout)

    def test_a_document_only_the_target_refuses_stops_it(self) -> None:
        policy = self.committed(TREE)
        running = self.fake_target(
            "running-python", proxy_model="def load_proxy(name, document):\n    return None\n"
        )
        done = self.check(
            policy,
            drafts(("alpha", "blog", "saved", NEWER)),
            target=self.fake_target("target-python"),
            running=running,
        )
        self.assertEqual(done.returncode, 1)
        self.assertIn("refused blog in cluster alpha (saved):", done.stdout)
        self.assertNotIn("by both", done.stdout)

    def test_a_running_release_that_cannot_be_asked_is_said_and_the_refusal_stands(self) -> None:
        policy = self.committed(TREE)
        crashing = self.fake_target("running-python", config="raise ImportError('x')\n")
        done = self.check(
            policy,
            drafts(("alpha", "blog", "saved", NEWER)),
            target=self.fake_target("target-python"),
            running=crashing,
        )
        self.assertEqual(done.returncode, 1)
        self.assertIn("not compared: the running release could not be asked", done.stdout)
        self.assertIn("refused blog in cluster alpha (saved):", done.stdout)
        # The crash of the running release is in the line, not as a traceback in the middle of them.
        self.assertEqual(done.stderr, "")

    def test_a_running_release_that_is_not_there_is_not_compared(self) -> None:
        done = self.check(
            self.committed(TREE),
            drafts(("alpha", "blog", "saved", NEWER)),
            target=self.fake_target("target-python"),
            running=self.root / "nowhere",
        )
        self.assertEqual(done.returncode, 1)
        self.assertIn("not compared:", done.stdout)


class WhatIsSaid(Fixture):
    """The lines, their order, their limits and what is skipped."""

    def test_a_cluster_that_could_not_be_read_is_named_and_nothing_is_called_clean(self) -> None:
        done = self.check(self.committed(NEWER, detached=True), rows_json())
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertEqual(
            done.stdout.splitlines(),
            [
                "skipped cluster alpha: the repository is not on a branch. Publishing moves a "
                "branch, so a branch must be checked out.",
                "read 0 objects, 0 network descriptions and 0 cluster settings files in 0 clusters; "
                "0 drafts and 0 saved changes",
                "outcome: skipped",
            ],
        )

    def test_a_cluster_skipped_beside_one_that_was_read_is_partly(self) -> None:
        done = self.check(self.committed(TREE, beta=TREE), rows_json())
        self.assertIn("outcome: ok", done.stdout)
        done = self.check(self.committed(TREE, beta={}), rows_json())
        self.assertIn("in 2 clusters", done.stdout)
        policy = self.committed(TREE, detached=True, beta=TREE)
        done = self.check(policy, rows_json())
        self.assertIn("in 1 cluster;", done.stdout)
        self.assertIn("outcome: partly", done.stdout)

    def test_a_repository_that_git_cannot_run_in_is_skipped_not_a_crash(self) -> None:
        policy = self.committed(TREE)
        (self.root / "config" / "alpha" / ".git" / "HEAD").write_text("garbage\n")
        done = self.check(policy, rows_json())
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("skipped cluster alpha:", done.stdout)
        self.assertNotIn("Traceback", done.stdout + done.stderr)

    def test_a_git_that_cannot_be_started_is_a_skipped_cluster_and_not_a_crash(self) -> None:
        policy = self.committed(TREE)
        argv = [
            "check",
            "--target-python",
            str(self.interpreter()),
            "--policy",
            str(policy),
            "--plain",
        ]
        printed = io.StringIO()
        with (
            mock.patch.object(
                stored_documents, "resolve_head", side_effect=FileNotFoundError("no git here")
            ),
            contextlib.redirect_stdout(printed),
        ):
            code = stored_documents.main(argv)
        self.assertEqual(code, 0)
        self.assertIn("skipped cluster alpha: no git here", printed.getvalue())
        self.assertIn("outcome: skipped", printed.getvalue())

    def test_a_manager_with_no_clusters_has_nothing_to_ask_and_says_ok(self) -> None:
        policy = self.committed(TREE)
        (self.root / "clusters.yaml").write_text("schema_version: 1\nclusters: {}\n")
        done = self.check(policy, rows_json())
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn(
            "read 0 objects, 0 network descriptions and 0 cluster settings files in 0 clusters",
            done.stdout,
        )
        self.assertTrue(done.stdout.rstrip().endswith("outcome: ok"))

    def test_a_file_that_is_no_object_is_named_and_the_placeholder_is_not(self) -> None:
        done = self.check(
            self.committed({**TREE, PROXY + "notes.txt": "x", PROXY + ".gitkeep": ""}), rows_json()
        )
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertIn(
            "skipped managed/proxies/notes.txt in cluster alpha: not an object file", done.stdout
        )
        self.assertNotIn(".gitkeep", done.stdout)
        self.assertIn("outcome: partly", done.stdout)

    def test_a_draft_of_a_cluster_the_policy_does_not_list_holds_nothing_back(self) -> None:
        rows = rows_json(
            drafts=[row("gamma", "blog", "draft", NEWER)],
            changes=[change("gamma", "settings", NEWER_SETTINGS)],
        )
        done = self.check(self.committed(TREE), rows)
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertIn(
            "skipped blog in cluster gamma (draft): the cluster is not in the policy", done.stdout
        )
        self.assertIn("skipped the saved settings of cluster gamma:", done.stdout)

    def test_a_kind_of_saved_change_the_installed_release_does_not_know_is_named(self) -> None:
        rows = rows_json(changes=[change("alpha", "dns", "x: 1\n")])
        done = self.check(self.committed(TREE), rows)
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertIn("skipped the saved dns of cluster alpha:", done.stdout)

    def test_no_policy_skips_the_whole_step_and_says_so(self) -> None:
        done = self.check(self.root / "none.yaml", rows_json())
        self.assertEqual(done.returncode, 0)
        self.assertEqual(
            done.stdout.splitlines(),
            [
                f"skipped  no readable {self.root / 'none.yaml'}: no cluster's objects and no "
                "saved change were asked",
                "outcome: skipped",
            ],
        )

    def test_without_rows_the_drafts_are_said_not_asked_and_not_counted_as_none(self) -> None:
        done = self.check(self.committed(TREE))
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertIn("not asked: drafts and saved changes", done.stdout)
        self.assertNotIn("0 drafts", done.stdout)
        self.assertNotIn("saved change", done.stdout.replace("drafts and saved changes", ""))

    def test_the_installer_says_that_the_drafts_are_the_interfaces(self) -> None:
        done = self.check(self.committed(TREE), rows_json(), cli=True)
        self.assertIn(
            "not asked: drafts; the interface's update and rollback ask them", done.stdout
        )
        self.assertIn("0 saved changes", done.stdout)
        self.assertNotIn("0 drafts", done.stdout)

    def test_the_lines_are_all_on_stdout_in_one_order_and_the_outcome_is_last(self) -> None:
        policy = self.committed({**TREE, PROXY + "shop.yaml": NEWER, PROXY + "notes.txt": "x"})
        rows = rows_json(drafts=[row("gamma", "blog", "draft", SHOP)])
        done = self.check(policy, rows)
        self.assertEqual(done.returncode, 1)
        self.assertEqual(done.stderr, "")
        lines = done.stdout.splitlines()
        order = [
            next(number for number, line in enumerate(lines) if line.startswith(prefix))
            for prefix in ("skipped", "read ", "refused", "outcome:")
        ]
        self.assertEqual(order, sorted(order))
        self.assertEqual(lines[-1], "outcome: refused")

    def test_each_kind_of_line_is_limited_and_says_how_many_more(self) -> None:
        policy = self.committed(TREE)
        rows = rows_json(
            drafts=[row("gamma", f"n{number}", "draft", SHOP) for number in range(7)]
            + [row("alpha", f"r{number}", "saved", NEWER) for number in range(8)]
        )
        done = self.check(policy, rows)
        lines = done.stdout.splitlines()
        self.assertEqual(sum(line.startswith("skipped ") for line in lines), 5)
        self.assertIn("and 2 more skipped", lines)
        self.assertEqual(sum(line.startswith("refused ") for line in lines), 5)
        self.assertIn("and 3 more refused", lines)
        both = self.check(
            policy,
            rows,
            target=self.fake_target("target-python"),
            running=self.fake_target("running-python"),
        )
        self.assertEqual(both.stdout.count("refused by both, not held back: "), 5)
        self.assertIn("and 3 more not held back", both.stdout)

    def test_a_count_of_one_is_not_a_plural(self) -> None:
        rows = rows_json(drafts=[row("alpha", "b", "draft", SHOP)])
        done = self.check(self.committed(TREE), rows)
        self.assertIn("1 draft and 0 saved changes", done.stdout)
        rows = rows_json(drafts=[row("alpha", "b", "saved", SHOP)])
        done = self.check(self.committed(TREE), rows)
        self.assertIn("0 drafts and 1 saved change", done.stdout)


PROCESSES = {stored_documents.UI: ("haprion_ui",), stored_documents.CLI: ("haprion.cli",)}
# The releases of the interface, as tagged; an older one has no more to say than the first of its kind.
RELEASED_INTERFACES = ("v1.0.0", "v1.1.0", "v1.2.0", "v1.2.1", "v1.3.2", "v1.3.7")


@functools.cache
def base_graph() -> Graph:
    return Graph(read_sources(ROOT / "src", ROOT / "ui/src"))


def call_graph(extra: Mapping[str, str] | None = None) -> Graph:
    """The calls between the modules of `src/haprion` and `ui/src`, with modules added to a copy."""

    found = base_graph()
    return found.extended(extra) if extra else found


def readers_of(graph: Graph, kind: str) -> set[tuple[str, str]]:
    """What reads a sort: the entry the target is asked through, and every reader `ASKED` names for it."""

    # The helper and the UI both validate lists with path_list, but only
    # callers of the database readers consume saved rows.
    if kind == "saved_path_list":
        return {
            ("haprion_ui.db.path_lists", name)
            for name in ("path_lists", "path_list", "applied_path_list")
        } & graph.defined
    entry = stored_documents.ENTRY[kind]
    return {entry} | {key for key, sort in stored_documents.ASKED.items() if sort == kind}


def derived_read_by(graph: Graph) -> dict[str, frozenset[str]]:
    """For each sort, the processes with a function that reaches one of its readers."""

    found: dict[str, frozenset[str]] = {}
    for kind in stored_documents.ENTRY:
        processes: set[str] = set()
        for reader in readers_of(graph, kind):
            processes |= graph.read_by(reader, PROCESSES)
        found[kind] = frozenset(processes)
    return found


def unreached(graph: Graph, asked: Mapping[tuple[str, str], str]) -> list[tuple[str, str]]:
    """The readers a table names under a sort that the sort's entry does not reach.

    A reader is reached when the entry calls it, or the two are in one module, end in
    the same strict check of the keys of a document (`read_all` and `listing` of a
    store both end in its one reader of a file), and every strict check the reader
    reaches is one that the entry of some sort reaches: a check of its own that no
    entry reaches is a document the target is never asked (I09).
    """

    def strict(start: tuple[str, str]) -> set[tuple[str, str]]:
        return {
            node
            for node in graph.reach(start)
            if any(
                EveryStrictReaderOfAStoredDocumentIsAskedOrNamed.is_strict(function)
                for function in graph.functions.get(node, ())
            )
        }

    asked_by_some_entry: set[tuple[str, str]] = set()
    for entry in set(stored_documents.ENTRY.values()):
        asked_by_some_entry |= strict(entry)
    lost = []
    for key, kind in asked.items():
        if kind == "policy":
            continue
        entry = stored_documents.ENTRY[kind]
        if key not in graph.defined or not (
            key == entry
            or key in graph.reach(entry)
            or (
                key[0] == entry[0]
                and strict(key) & strict(entry)
                and strict(key) <= asked_by_some_entry
            )
        ):
            lost.append(key)
    return sorted(lost)


class TheReaderColumnIsWhatTheCallsSay(unittest.TestCase):
    """B564: which process reads a sort is derived from the calls between the modules, not held by hand."""

    def test_every_sort_has_an_entry_a_reader_and_a_place_in_the_program(self) -> None:
        found = re.search(r"BUILDERS = \{(.*?)\n\}", stored_documents.ASSESSMENT, re.DOTALL)
        self.assertIsNotNone(found)
        built = set(re.findall(r'^    "(\w+)":', found.group(1) if found else "", re.MULTILINE))
        self.assertEqual(built, set(stored_documents.ENTRY))
        self.assertEqual(set(stored_documents.READ_BY), set(stored_documents.ENTRY))
        self.assertEqual(stored_documents.KINDS, frozenset(stored_documents.ENTRY))
        graph = call_graph()
        for kind, entry in stored_documents.ENTRY.items():
            with self.subTest(kind):
                self.assertIn(entry, graph.defined, "the entry is not a function of the module")

    def test_the_table_is_the_one_the_calls_give_for_every_sort(self) -> None:
        graph = call_graph()
        derived = derived_read_by(graph)
        ever = stored_documents.EVER_UI
        self.assertLessEqual(ever, set(stored_documents.ENTRY))
        for kind, processes in stored_documents.READ_BY.items():
            with self.subTest(kind):
                # What the calls say, and the interface besides for a sort a release of it has read.
                wanted = derived[kind] | ({stored_documents.UI} if kind in ever else frozenset())
                self.assertEqual(sorted(wanted), sorted(processes))
        # The interface's sorts are at least those it has read, and the rest are the graph's.
        ui_sorts = {kind for kind, by in stored_documents.READ_BY.items() if "ui" in by}
        self.assertGreaterEqual(ui_sorts, ever)
        for kind in set(stored_documents.ENTRY) - ever:
            self.assertEqual(stored_documents.READ_BY[kind], derived[kind], kind)
        # What the module imports do not say: the interface imports the reservations for constants.
        self.assertEqual(stored_documents.READ_BY["reservations"], frozenset({"cli"}))
        for kind in ("path_list", "blocklist", "dns_profile", "ndes_profile", "bmc_state"):
            self.assertEqual(stored_documents.READ_BY[kind], frozenset({"cli"}), kind)
        self.assertEqual(stored_documents.READ_BY["bmc_account"], frozenset({"cli"}))

    def plant(self, process: str, kind: str, *, lazily: bool) -> dict[str, str]:
        """A module of a process that calls the entry of a sort, as the code could spell it."""

        module, function = stored_documents.ENTRY[kind]
        if kind == "saved_path_list":
            module, function = "haprion_ui.db.path_lists", "applied_path_list"
        spelled = (
            f"def planted(argument):\n    from {module} import {function}\n    return {function}(argument)\n"
            if lazily
            else f"import {module} as reader\n\ndef planted(argument):\n    return reader.{function}(argument)\n"
        )
        return {f"{'haprion_ui' if process == 'ui' else 'haprion.cli'}.planted": spelled}

    def test_a_caller_in_a_process_the_table_does_not_name_fails_the_test_for_every_sort(
        self,
    ) -> None:
        for kind, processes in stored_documents.READ_BY.items():
            for process in {"ui", "cli"} - processes:
                for lazily in (True, False):
                    with self.subTest(f"{kind} called from {process}, lazily={lazily}"):
                        graph = call_graph(self.plant(process, kind, lazily=lazily))
                        self.assertIn(process, derived_read_by(graph)[kind])
                        self.assertNotEqual(derived_read_by(graph)[kind], processes)

    def test_a_caller_through_another_module_is_followed_too(self) -> None:
        module, function = stored_documents.ENTRY["reservations"]
        graph = call_graph(
            {
                "haprion.middle": f"from {module} import {function} as get\n\ndef through(x):\n    return get(x)\n",
                "haprion_ui.planted": "from haprion import middle\n\ndef planted(x):\n    return middle.through(x)\n",
            }
        )
        self.assertIn("ui", derived_read_by(graph)["reservations"])

    def test_every_asked_reader_is_reached_from_the_entry_of_its_sort(self) -> None:
        graph = call_graph()
        self.assertEqual(unreached(graph, stored_documents.ASKED), [])

    def test_a_reader_under_the_wrong_sort_or_one_that_is_not_there_fails(self) -> None:
        graph = call_graph()
        wrong = {
            **stored_documents.ASKED,
            ("haprion.cluster_settings", "load_mapping"): "proxy",
            ("haprion.foo", "load_x"): "network",
        }
        self.assertEqual(
            unreached(graph, wrong),
            [("haprion.cluster_settings", "load_mapping"), ("haprion.foo", "load_x")],
        )

    def test_a_sort_the_interface_has_read_stays_the_interfaces_when_the_code_stops(self) -> None:
        """B565: a rollback's target may be an older interface, which reads what it read."""

        without = Graph(read_sources(ROOT / "src"))
        derived = derived_read_by(without)
        for kind in stored_documents.EVER_UI:
            with self.subTest(kind):
                self.assertNotIn("ui", derived[kind])
                self.assertIn("ui", stored_documents.READ_BY[kind])

    def test_what_every_released_interface_read_is_the_frozen_set(self) -> None:
        """B565: the graph of `ui/src` in each tag, from `v1.0.0` to `v1.3.7`, gives the set."""

        found: set[str] = set()
        read = 0
        for tag in RELEASED_INTERFACES:
            sources = tag_sources(tag)
            if sources is None:
                required_in_ci(self, f"the tag {tag} is not in this clone")
                continue
            read += 1
            graph = Graph(sources)
            found |= {
                kind
                for kind, processes in derived_read_by(graph).items()
                if stored_documents.UI in processes
            }
        if not read:
            absent(self, "no release tag is in this clone")
        self.assertEqual(found, set(stored_documents.EVER_UI))

    def test_nothing_in_the_sources_is_spelled_so_that_the_graph_cannot_follow_it(self) -> None:
        """I08: a reader reached by `getattr` or an import made at run time would be read as no process's."""

        sources = read_sources(ROOT / "src", ROOT / "ui/src")
        self.assertEqual(unfollowed(sources), [])

    def test_the_guard_names_each_spelling_it_stands_for(self) -> None:
        planted = {
            "getattr of an import": (
                "from haprion import reservations\n\n"
                "def f(x):\n    return getattr(reservations, 'load_reservations')(x)\n"
            ),
            "getattr of an attribute of an import": (
                "from haprion import reservations\n\n"
                "def f(x):\n    return getattr(reservations.module, 'load')(x)\n"
            ),
            "import_module of the package": (
                "import importlib\n\n"
                "def f(x):\n    return importlib.import_module('haprion.reservations')\n"
            ),
            "__import__ of the package": "def f(x):\n    return __import__('haprion.reservations')\n",
            "import_module of a computed name": (
                "from importlib import import_module\n\n"
                "def f(name):\n    return import_module(name)\n"
            ),
            "import_module under another name": (
                "from importlib import import_module as load\n\n"
                "def f():\n    return load('haprion.reservations')\n"
            ),
            "a name imported as two things": (
                "from haprion.reservations import load_reservations\n\n"
                "def f(x):\n    from haprion.other import load_reservations\n    return load_reservations(x)\n"
            ),
            "a name imported and defined": (
                "from haprion.reservations import load_reservations\n\n"
                "def load_reservations(x):\n    return x\n"
            ),
            "a name imported and assigned": (
                "from haprion.reservations import load_reservations\n\nload_reservations = None\n"
            ),
        }
        for what, text in planted.items():
            with self.subTest(what):
                self.assertTrue(unfollowed({"haprion_ui.planted": text}), what)
        not_planted = {
            "getattr of an object": "def f(row, name):\n    return getattr(row, name)\n",
            "the version of a package": (
                "from importlib import metadata\n\n"
                "def f():\n    return metadata.version('haprion')\n"
            ),
            "import_module of another package": (
                "import importlib\n\ndef f():\n    return importlib.import_module('json')\n"
            ),
        }
        for what, text in not_planted.items():
            with self.subTest(what):
                self.assertEqual(unfollowed({"haprion_ui.planted": text}), [])

    def test_a_default_that_names_the_reader_is_followed(self) -> None:
        """I08: a parameter of the same name hides the import only inside the function."""

        module, function = stored_documents.ENTRY["reservations"]
        graph = call_graph(
            {
                "haprion_ui.planted": (
                    f"from {module} import {function}\n\n"
                    f"def planted(x, {function}={function}):\n    return {function}(x)\n"
                )
            }
        )
        self.assertIn("ui", derived_read_by(graph)["reservations"])

    def test_a_parameter_of_the_name_of_an_import_is_not_the_import(self) -> None:
        module, function = stored_documents.ENTRY["reservations"]
        graph = call_graph(
            {
                "haprion_ui.planted": (
                    f"from {module} import {function}\n\n"
                    f"def planted({function}):\n    return {function}(1)\n"
                )
            }
        )
        self.assertNotIn("ui", derived_read_by(graph)["reservations"])

    def test_a_name_is_local_only_in_the_body_that_binds_it(self) -> None:
        """I08: a variable, an inner function's own binding and a held object, each for what it is."""

        module, function = stored_documents.ENTRY["reservations"]
        package, _, leaf = module.rpartition(".")
        planted = {
            # Bound by the function itself: not the import, so no call to the reader.
            "variable": (
                f"from {module} import {function}\n\n"
                f"def planted():\n    {function} = len\n    return {function}(1)\n",
                False,
            ),
            # Bound by a function inside it: the outer one still calls the import.
            "inner": (
                f"from {module} import {function}\n\n"
                f"def planted():\n    def inner():\n        {function} = len\n"
                f"        return {function}\n    inner()\n    return {function}(1)\n",
                True,
            ),
            # An attribute of a thing the function holds, though it is named as the module is.
            "held": (
                f"from {package} import {leaf}\n\n"
                f"def planted():\n    {leaf} = object()\n    return {leaf}.{function}(1)\n",
                False,
            ),
            # And the module itself, called by its attribute, is the reader.
            "module": (
                f"from {package} import {leaf}\n\n"
                f"def planted():\n    return {leaf}.{function}(1)\n",
                True,
            ),
        }
        for name, (source, reaches) in planted.items():
            with self.subTest(name):
                graph = call_graph({"haprion_ui.planted": source})
                self.assertEqual("ui" in derived_read_by(graph)["reservations"], reaches)

    def test_a_reader_with_a_strict_check_no_entry_reaches_is_unreached(self) -> None:
        """I09: E5, a reader that shares one check with its entry and has one of its own."""

        sources = read_sources(ROOT / "src", ROOT / "ui/src")
        sources["haprion.path_lists"] += (
            "\n\ndef _parse_v2(document):\n    if set(document) != {'a'}:\n"
            "        raise ValueError('unknown field')\n"
            "\n\ndef read_v2(path):\n    _parse_v2({})\n    return _read_one(path)\n"
        )
        graph = Graph(sources)
        planted = {**stored_documents.ASKED, ("haprion.path_lists", "read_v2"): "path_list"}
        self.assertEqual(unreached(graph, planted), [("haprion.path_lists", "read_v2")])
        self.assertEqual(unreached(graph, stored_documents.ASKED), [])


class TheDatabaseNotAnsweringDoesNotStopTheInstaller(Fixture):
    """H01: the command line needs nothing the interface keeps; the interface's ways need the database."""

    def test_the_counters_own_fault_in_asking_is_said_as_that_and_not_as_no_answer(self) -> None:
        """Cosmetic 5: the database may have answered; what failed is the asking."""

        args = argparse.Namespace(cli=True, rows_from_database=True)
        for fault in (RuntimeError("the counter broke"), KeyError("DB_NAME")):
            with (
                self.subTest(type(fault).__name__),
                mock.patch.object(stored_documents, "database_rows", side_effect=fault),
            ):
                rows, noted, failed = stored_documents.rows_or_note(args)
                self.assertIsNone(rows)
                self.assertEqual(noted, "")
                self.assertTrue(
                    failed.startswith("not asked: saved changes (asking the database failed: "),
                    failed,
                )
                self.assertNotIn("did not answer", failed)
        with (
            mock.patch.object(stored_documents, "database_rows", side_effect=RuntimeError("x")),
            self.assertRaises(RuntimeError),
        ):
            stored_documents.rows_or_note(argparse.Namespace(cli=False))

    def broken_admin_file(self, text: str) -> list[str]:
        (self.root / "bad.conf").write_text(text)
        return ["--rows-from-database", "--admin-file", str(self.root / "bad.conf")]

    def failures(self) -> dict[str, tuple[str | None, bool, list[str]]]:
        """Each way the database can fail to answer: (rows the stub answers, whether it fails, arguments)."""

        directory = self.root / "a-directory"
        directory.mkdir()
        return {
            "psql fails": (rows_json(), True, []),
            "an answer that is not JSON": ("not json", False, []),
            "an answer that is not an object": ("[]", False, []),
            "an answer whose rows have no names": ('{"drafts": [{"cluster": "alpha"}]}', False, []),
            "an answer whose changes are not a list": ('{"changes": 1}', False, []),
            "an admin file that is not the grammar": (
                None,
                False,
                self.broken_admin_file("DB_NAME=a b\n"),
            ),
            "an admin file without the names": (None, False, self.broken_admin_file("X=1\n")),
            "an admin file that is a directory": (
                None,
                False,
                ["--rows-from-database", "--admin-file", str(directory)],
            ),
            "an admin file that is no text": (
                None,
                False,
                [
                    *self.broken_admin_bytes(b"DB_NAME=\xff\xfe\n"),
                ],
            ),
        }

    def broken_admin_bytes(self, content: bytes) -> list[str]:
        (self.root / "binary.conf").write_bytes(content)
        return ["--rows-from-database", "--admin-file", str(self.root / "binary.conf")]

    def test_every_way_the_database_fails_is_a_note_and_partly_for_the_installer(self) -> None:
        policy = self.committed(TREE)
        for what, (rows, fails, extra) in self.failures().items():
            with self.subTest(what):
                done = self.check(policy, rows, cli=True, fails=fails, extra=extra)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertIn("not asked: saved changes (asking the database failed: ", done.stdout)
                self.assertIn(
                    "not asked: drafts; the interface's update and rollback ask them", done.stdout
                )
                self.assertNotIn("saved change", done.stdout.split("\n")[0])
                self.assertTrue(done.stdout.rstrip().endswith("outcome: partly"), done.stdout)
                self.assertNotIn("could not be asked", done.stdout)

    def test_every_way_the_database_fails_stops_the_interfaces_ways(self) -> None:
        policy = self.committed(TREE)
        for what, (rows, fails, extra) in self.failures().items():
            with self.subTest(what):
                done = self.check(policy, rows, fails=fails, extra=extra)
                self.assertEqual(done.returncode, 3, done.stdout + done.stderr)
                self.assertIn("could not be asked: ", done.stdout)
                self.assertTrue(done.stdout.rstrip().endswith("outcome: unasked"))

    def test_a_database_that_does_not_answer_in_time_is_the_same(self) -> None:
        policy = self.committed(TREE)
        stub = self.root / "bin"
        stub.mkdir(exist_ok=True)
        (stub / "psql").write_text("#!/bin/bash\nexec sleep 20\n")
        (stub / "psql").chmod(0o755)
        (self.root / "ui-admin.conf").write_text("DB_NAME=d\nDB_ROLE=r\n")
        for cli, code in ((True, 0), (False, 3)):
            with self.subTest(f"cli={cli}"):
                argv = [
                    "check",
                    "--target-python",
                    str(self.interpreter()),
                    "--policy",
                    str(policy),
                    "--plain",
                    "--rows-from-database",
                    "--admin-file",
                    str(self.root / "ui-admin.conf"),
                    "--path-lists",
                    str(self.root / "none"),
                    "--blocklists",
                    str(self.root / "none"),
                    "--blocklist-state",
                    str(self.root / "none"),
                    "--bmc-state",
                    str(self.root / "none"),
                    "--bmc-accounts",
                    str(self.root / "none"),
                    *(["--cli"] if cli else []),
                ]
                printed = io.StringIO()
                with (
                    mock.patch.object(stored_documents, "DATABASE_SECONDS", 1),
                    mock.patch.dict(os.environ, {"PATH": f"{stub}:{os.environ['PATH']}"}),
                    contextlib.redirect_stdout(printed),
                ):
                    self.assertEqual(stored_documents.main(argv), code, printed.getvalue())
                self.assertIn("no answer within 1 s", printed.getvalue())

    def test_a_psql_that_is_not_there_is_the_same(self) -> None:
        policy = self.committed(TREE)
        (self.root / "ui-admin.conf").write_text("DB_NAME=d\nDB_ROLE=r\n")
        done = self.check(
            policy,
            extra=[
                "--rows-from-database",
                "--admin-file",
                str(self.root / "ui-admin.conf"),
                "--cli",
            ],
            env={**os.environ, "PATH": str(self.root / "empty")},
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("not asked: saved changes (asking the database failed: ", done.stdout)

    def test_a_manager_without_the_interface_is_as_before(self) -> None:
        done = self.check(
            self.committed(TREE),
            extra=["--rows-from-database", "--admin-file", str(self.root / "none.conf"), "--cli"],
        )
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertIn("(no interface database on this manager)", done.stdout)
        self.assertTrue(done.stdout.rstrip().endswith("outcome: ok"))


class AWayAsksOnlyTheSortsItsTargetReads(Fixture):
    """B564, H02, H04: the sorts a way asks are those `READ_BY` names for it, and saved changes are the installer's to publish."""

    def sorts_asked(self, *, cli: bool) -> set[str]:
        """Every kind of document a way puts to the target, with each kind of stored document present."""

        policy = self.committed(
            {
                **TREE,
                RESERVATIONS_PATH: RESERVATIONS,
                "managed/path-lists.yaml": "schema: 1\nlists: {}\n",
            }
        )
        self.path_list()
        self.blocklist()
        self.blocklist_state()
        self.bmc_state()
        self.bmc_account(policy)
        self.dns_profile(policy)
        self.ndes_profile(policy)
        rows = rows_json(
            path_lists=[saved_list("prefix")],
            drafts=[row("alpha", "a", "draft", SHOP), row("alpha", "b", "saved", SHOP)],
            changes=[change("alpha", "network", NETWORK), change("alpha", "settings", SETTINGS)],
        )
        asked: list[str] = []

        def record(
            python: str, path: str, policy: Path, **kwargs: Any
        ) -> tuple[str | None, list[tuple[str, str]]]:
            asked.extend(item.kind for item in kwargs["items"])
            return None, [("ok", "")] * len(kwargs["items"])

        done = io.StringIO()
        with (
            mock.patch.object(stored_documents, "ask", record),
            mock.patch.dict(os.environ, self.database(rows)),
            contextlib.redirect_stdout(done),
        ):
            code = stored_documents.main(
                [
                    "check",
                    "--target-python",
                    "x",
                    "--policy",
                    str(policy),
                    "--plain",
                    "--rows-from-database",
                    "--admin-file",
                    str(self.root / "ui-admin.conf"),
                    "--path-lists",
                    str(self.root / "path-lists"),
                    "--blocklists",
                    str(self.root / "blocklists"),
                    "--blocklist-state",
                    str(self.root / "blocklist-state"),
                    "--bmc-state",
                    str(self.root / "bmc"),
                    "--bmc-accounts",
                    str(self.root / "bmc-accounts"),
                    *(["--cli"] if cli else []),
                ]
            )
        self.assertEqual(code, 0, done.getvalue())
        return set(asked)

    def test_the_interfaces_ways_ask_the_sorts_the_interface_reads_and_no_other(self) -> None:
        wanted = {kind for kind, by in stored_documents.READ_BY.items() if "ui" in by}
        self.assertEqual(self.sorts_asked(cli=False), wanted)
        self.assertNotIn("reservations", wanted)

    def test_the_installer_asks_the_sorts_the_command_line_reads_and_no_other(self) -> None:
        wanted = {kind for kind, by in stored_documents.READ_BY.items() if "cli" in by}
        self.assertEqual(self.sorts_asked(cli=True), wanted)
        self.assertEqual(set(stored_documents.ENTRY) - wanted, {"saved_path_list"})

    def test_the_reservations_stop_only_the_installer(self) -> None:
        policy = self.committed({**TREE, RESERVATIONS_PATH: NEWER_RESERVATIONS})
        done = self.check(policy, rows_json())
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertNotIn("reservations", done.stdout)
        self.assertEqual(self.check(policy, rows_json(), cli=True).returncode, 1)

    SAVED = {
        "a saved object": (
            drafts(("alpha", "blog", "saved", NEWER)),
            "blog in cluster alpha (saved)",
        ),
        "a saved network": (
            rows_json(changes=[change("alpha", "network", NEWER_NETWORK)]),
            "network of cluster alpha (saved)",
        ),
        "saved settings": (
            rows_json(changes=[change("alpha", "settings", NEWER_SETTINGS)]),
            "settings of cluster alpha (saved)",
        ),
    }

    def test_a_saved_change_the_command_line_reads_only_at_a_publish_does_not_stop_it(self) -> None:
        for what, (rows, label) in self.SAVED.items():
            with self.subTest(what):
                done = self.check(self.committed(TREE), rows, cli=True)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertIn(f"will be refused at publish until corrected: {label}: ", done.stdout)
                self.assertNotIn("\nrefused ", "\n" + done.stdout)
                self.assertTrue(done.stdout.rstrip().endswith("outcome: partly"))
                self.assertEqual(done.stdout.count(label), 1)
                again = self.check(self.committed(TREE), rows)
                self.assertEqual(again.returncode, 1, again.stdout)
                self.assertIn(f"refused {label}", again.stdout)

    def test_a_draft_the_database_answers_is_not_the_installers(self) -> None:
        done = self.check(self.committed(TREE), drafts(("alpha", "blog", "draft", NEWER)), cli=True)
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertNotIn("blog", done.stdout)

    def test_there_is_no_sort_for_a_saved_change_that_only_a_publish_refuses(self) -> None:
        """I07: "only at a publish" is a property of an item, which `row_items` sets, not a sort."""

        for table in (
            stored_documents.ENTRY,
            stored_documents.READ_BY,
            stored_documents.PUBLISH_KINDS,
        ):
            self.assertNotIn("settings_saved", table)
        self.assertNotIn("settings_saved", stored_documents.ASSESSMENT)

    def test_row_items_say_which_items_a_refusal_holds_nothing_back_for(self) -> None:
        """Every sort of every row, on both ways: the sort asked by `READ_BY`, `publish_only` by the way."""

        rows = {
            "drafts": [row("alpha", "a", "draft", SHOP), row("alpha", "b", "saved", SHOP)],
            "changes": [change("alpha", "network", NETWORK), change("alpha", "settings", SETTINGS)],
        }
        names = stored_documents.Names("the counter", "the target", "the running one")
        for cli in (False, True):
            with self.subTest(cli=cli):
                items, drafts, saved = stored_documents.row_items(
                    rows, {"alpha": "192.0.2.20"}, [], names, cli=cli
                )
                self.assertEqual((drafts, saved), (1, 3))
                for item in items:
                    self.assertTrue(stored_documents.asked(item.kind, cli=cli), item.kind)
                    self.assertEqual(
                        item.publish_only,
                        cli or item.kind in ("written", "network_saved"),
                        (cli, item.kind),
                    )
                self.assertEqual(
                    {item.kind for item in items},
                    {"written", "network_saved", "settings"}
                    if cli
                    else {"proxy", "written", "network", "network_saved", "settings"},
                )

    def test_the_saved_settings_are_counted_on_both_ways_and_read_as_the_settings_are(self) -> None:
        rows = rows_json(changes=[change("alpha", "settings", SETTINGS)])
        for cli in (False, True):
            done = self.check(self.committed(TREE), rows, cli=cli)
            self.assertEqual(done.returncode, 0, done.stdout)
            self.assertIn("1 saved change", done.stdout)


class ASortTheTargetHasNoModuleFor(Fixture):
    """B564: a target without the module of a sort does not read the sort, which is said and does not stop."""

    def scenario(self, kind: str, policy: Path) -> tuple[str | None, bool, Path]:
        """What makes the installed release hold a document of the sort: (rows, installer, policy)."""

        tree = {
            "proxy": {PROXY + "shop.yaml": SHOP},
            "network": {NETWORK_PATH: NETWORK},
            "settings": {SETTINGS_PATH: SETTINGS},
            "reservations": {RESERVATIONS_PATH: RESERVATIONS},
            "path_lists_copy": {"managed/path-lists.yaml": "schema: 1\nlists: {}\n"},
        }
        rows = {
            "saved_path_list": rows_json(path_lists=[saved_list("contains")]),
            "written": drafts(("alpha", "blog", "saved", SHOP)),
            "network_saved": rows_json(changes=[change("alpha", "network", NETWORK)]),
        }
        files = {
            "path_list": lambda: self.path_list(),
            "blocklist": lambda: self.blocklist(),
            "blocklist_state": lambda: self.blocklist_state(),
            "dns_profile": lambda: self.dns_profile(policy),
            "ndes_profile": lambda: self.ndes_profile(policy),
            "bmc_state": lambda: self.bmc_state(),
            "bmc_account": lambda: self.bmc_account(policy),
        }
        if kind in files:
            files[kind]()
        needs_cli = kind in files or kind in ("reservations", "path_lists_copy")
        document = tree.get(kind, {})
        return (
            rows.get(kind, rows_json()),
            needs_cli,
            self.committed({**document}) if document else policy,
        )

    def test_every_sort_is_skipped_for_a_target_without_its_module(self) -> None:
        for kind, (module, _) in stored_documents.ENTRY.items():
            with self.subTest(kind):
                policy = self.committed({PROXY + "keep.yaml": SHOP})
                rows, cli, held = self.scenario(kind, self.committed({}))
                if kind in ("dns_profile", "ndes_profile", "bmc_account"):
                    held = policy = self.committed({})
                    self.scenario(kind, policy)
                held = held if held != policy else policy
                short = module.removeprefix("haprion.")
                done = self.check(
                    held, rows, cli=cli, target=self.fake_target("target", **{short: None})
                )
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertIn(f"has no {module} and does not read it", done.stdout)
                self.assertTrue(done.stdout.rstrip().endswith("outcome: partly"), done.stdout)
                self.assertNotIn("could not be asked", done.stdout)
                self.assertNotIn("refused", done.stdout)

    def test_every_sort_is_unasked_for_a_target_that_has_the_module_and_not_the_reader(
        self,
    ) -> None:
        for kind, (module, _) in stored_documents.ENTRY.items():
            with self.subTest(kind):
                policy = self.committed({})
                rows, cli, held = self.scenario(kind, policy)
                short = module.removeprefix("haprion.")
                done = self.check(
                    held, rows, cli=cli, target=self.fake_target("target", **{short: "pass\n"})
                )
                self.assertEqual(done.returncode, 3, done.stdout + done.stderr)
                self.assertIn("could not be asked: ", done.stdout)
                self.assertTrue(done.stdout.rstrip().endswith("outcome: unasked"), done.stdout)

    def test_every_sort_has_a_scenario(self) -> None:
        for kind in stored_documents.ENTRY:
            with self.subTest(kind):
                self.scenario(kind, self.committed({}))


class TheBmcAccountsAreOpenedByTheTargetAndSayNothingOfWhatIsInThem(Fixture):
    """H03: the accounts are stored sealed and opened at every install; the target opens them as root."""

    def check_accounts(self, policy: Path, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return self.check(policy, rows_json(), cli=True, **kwargs)

    def assert_silent(self, done: subprocess.CompletedProcess[str]) -> None:
        for value in (self.BMC_USER, self.BMC_PHRASE):
            self.assertNotIn(value, done.stdout + done.stderr)

    def test_an_account_the_target_opens_is_counted(self) -> None:
        policy = self.committed(TREE)
        self.bmc_account(policy)
        self.bmc_account(policy, "bmc-b.example.com")
        done = self.check_accounts(policy)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("2 BMC accounts", done.stdout)
        self.assertTrue(done.stdout.rstrip().endswith("outcome: ok"))
        self.assert_silent(done)

    def test_a_form_the_target_refuses_stops_it_and_names_the_file_and_not_the_account(
        self,
    ) -> None:
        for what, flags, why in (
            ("a newer form", {"newer": True}, "the opened account has an invalid shape"),
            (
                "another BMC's",
                {"sealed_for": "bmc-z.example.com"},
                "the sealed account belongs to another BMC",
            ),
        ):
            with self.subTest(what):
                policy = self.committed(TREE)
                self.bmc_account(policy, **flags)
                done = self.check_accounts(policy)
                self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                self.assertIn(
                    f"refused the BMC accounts in {self.root / 'bmc-accounts'}: bmc-a.example.com: {why}",
                    done.stdout,
                )
                self.assertTrue(done.stdout.rstrip().endswith("outcome: refused"))
                self.assert_silent(done)

    def test_an_account_no_key_of_the_installation_opens_is_named_as_skipped(self) -> None:
        policy = self.committed(TREE)
        self.bmc_account(policy, other_key=True)
        done = self.check_accounts(policy)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("skipped the BMC accounts in ", done.stdout)
        self.assertIn(
            "bmc-a.example.com: the key the account was sealed with is not this installation's",
            done.stdout,
        )
        self.assertTrue(done.stdout.rstrip().endswith("outcome: partly"))
        self.assert_silent(done)

    def test_a_policy_with_no_key_or_a_key_that_cannot_be_read_is_skipped_and_named(self) -> None:
        policy = self.committed(TREE)
        self.bmc_account(policy)
        key, _ = self.installation_key()
        for what, change_it in (
            ("an unreadable key", lambda: key.write_text("not a key\n")),
            ("no key file", lambda: key.unlink()),
        ):
            with self.subTest(what):
                change_it()
                done = self.check_accounts(policy)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertIn("skipped the BMC accounts in ", done.stdout)
                self.assertIn("a key that opens the accounts cannot be read", done.stdout)
                self.assertTrue(done.stdout.rstrip().endswith("outcome: partly"))
        shutil.rmtree(self.root / "bmc-accounts")
        bare = self.committed(TREE)
        done = self.check_accounts(bare)
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertNotIn("BMC account", done.stdout)
        self.assertIn("outcome: ok", done.stdout)

    def test_a_policy_that_names_no_profiles_skips_the_accounts(self) -> None:
        policy = self.committed(TREE)
        self.bmc_account(policy)
        import yaml

        document = yaml.safe_load(policy.read_text())
        del document["acme"]
        policy.write_text(yaml.safe_dump(document))
        done = self.check_accounts(policy)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("the runtime policy names no key that opens an account", done.stdout)
        self.assertIn("outcome: partly", done.stdout)

    def test_a_file_that_is_no_account_is_refused_and_a_name_that_is_no_bmc_is_skipped(
        self,
    ) -> None:
        policy = self.committed(TREE)
        directory = self.bmc_account(policy).parent
        self.register(policy, "bmc-b.example.com")
        (directory / "bmc-b.example.com.json").write_text("not json")
        done = self.check_accounts(policy)
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("bmc-b.example.com: ", done.stdout)
        self.assertIn("is not an account file", done.stdout)
        (directory / "bmc-b.example.com.json").unlink()
        (directory / "notes.json").write_text("x")
        done = self.check_accounts(policy)
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertIn(
            f"skipped notes.json in {directory}: no BMC in the registry names it; nothing reads it",
            done.stdout,
        )
        self.assertIn("outcome: partly", done.stdout)

    def test_what_the_target_cannot_open_is_told_by_the_code_and_not_by_the_words(self) -> None:
        """An older release words its errors otherwise; the classification must not hang on the words."""

        reworded = self.release_copy(
            "reworded",
            bmc_targets=(
                "_read_account = read_account\n"
                "def read_account(*args, **kwargs):\n"
                "    try:\n"
                "        return _read_account(*args, **kwargs)\n"
                "    except TargetError as exc:\n"
                "        raise TargetError(exc.code, 'worded otherwise') from None\n"
                "_open_account = open_account\n"
                "def open_account(*args, **kwargs):\n"
                "    try:\n"
                "        return _open_account(*args, **kwargs)\n"
                "    except TargetError as exc:\n"
                "        raise TargetError(exc.code, 'worded otherwise') from None\n"
            ),
        )
        older = self.interpreter("reworded-python", source=reworded)
        policy = self.committed(TREE)
        directory = self.bmc_account(policy, newer=True).parent
        self.bmc_account(policy, "bmc-b.example.com", other_key=True)
        done = self.check_accounts(policy, target=older)
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("bmc-a.example.com: worded otherwise", done.stdout)
        self.assertNotIn("bmc-b.example.com", done.stdout.split("refused")[-1])
        (directory / "bmc-a.example.com.json").unlink()
        done = self.check_accounts(policy, target=older)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn(
            "bmc-b.example.com: the key the account was sealed with is not this installation's",
            done.stdout,
        )
        self.assertIn("outcome: partly", done.stdout)
        self.assert_silent(done)

    def test_no_directory_or_an_empty_one_is_no_row(self) -> None:
        policy = self.committed(TREE)
        done = self.check_accounts(policy)
        self.assertNotIn("BMC account", done.stdout)
        (self.root / "bmc-accounts").mkdir()
        self.assertNotIn("BMC account", self.check_accounts(policy).stdout)

    def test_each_account_the_target_refuses_is_named_up_to_five_and_how_many_more(self) -> None:
        policy = self.committed(TREE)
        for number in range(7):
            self.bmc_account(policy, f"bmc-{number}.example.com", newer=True)
        done = self.check_accounts(policy)
        line = next(line for line in done.stdout.splitlines() if line.startswith("refused the BMC"))
        for number in range(5):
            self.assertIn(f"bmc-{number}.example.com: ", line)
        self.assertNotIn("bmc-5.example.com: ", line)
        self.assertTrue(line.endswith("and 2 more"), line)
        self.assertLess(line.index("bmc-0.example.com: "), line.index("bmc-1.example.com: "))
        self.assert_silent(done)

    def test_the_last_release_opens_what_this_one_keeps(self) -> None:
        source = last_release()
        if source is None:
            absent(self, "the tag v1.3.7 is not in this clone")
        last = self.interpreter("last-python", source=source)
        policy = self.committed(TREE)
        self.bmc_account(policy)
        done = self.check_accounts(policy, target=last)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("1 BMC account", done.stdout)
        self.assert_silent(done)
        self.bmc_account(policy, "bmc-b.example.com", newer=True)
        done = self.check_accounts(policy, target=last)
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("bmc-b.example.com: the opened account has an invalid shape", done.stdout)
        self.assert_silent(done)

    def test_the_account_is_opened_in_the_targets_process_and_nothing_secret_is_sent(self) -> None:
        policy = self.committed(TREE)
        self.bmc_account(policy)
        key, _ = self.installation_key()
        sent: list[str] = []
        real = subprocess.run

        def spy(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            sent.append(str(kwargs.get("input", "")) + " ".join(command[:5]))
            return passed_on(real, command, kwargs)

        argv = [
            "check",
            "--target-python",
            str(self.interpreter()),
            "--policy",
            str(policy),
            "--plain",
            "--cli",
            "--bmc-accounts",
            str(self.root / "bmc-accounts"),
            "--path-lists",
            str(self.root / "none"),
            "--blocklists",
            str(self.root / "none"),
            "--blocklist-state",
            str(self.root / "none"),
            "--bmc-state",
            str(self.root / "none"),
        ]
        with mock.patch.object(subprocess, "run", spy), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(stored_documents.main(argv), 0)
        joined = "".join(sent)
        self.assertNotIn(self.BMC_USER, joined)
        self.assertNotIn(self.BMC_PHRASE, joined)
        self.assertNotIn(key.read_text().strip(), joined)
        self.assertIn(str(self.root / "bmc-accounts"), joined)

    def test_two_bmcs_in_the_state_file_are_one_state_file(self) -> None:
        """H08: the label says files; the count is of files."""

        from haprion import bmc_targets

        policy = self.committed(TREE)
        self.bmc_state()
        bmc_targets.write_state(
            {
                "bmc-a.example.com": bmc_targets.TargetState(address="192.0.2.30", port=443),
                "bmc-b.example.com": bmc_targets.TargetState(address="192.0.2.31", port=443),
            },
            self.root / "bmc",
        )
        done = self.check(policy, rows_json(), cli=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("1 BMC state file", done.stdout)
        self.assertNotIn("2 BMC", done.stdout)


class TheBmcAccountsAreThoseTheRegistryNames(Fixture):
    """I01: the command line opens the account of each BMC in the registry and no other file."""

    POOL = ("bmc-a.example.com", "bmc-b.example.com", "bmc-c.example.com")

    def put(self, policy: Path, registered: Collection[str], files: Collection[str]) -> None:
        """The registry names `registered`, and the directory holds an account file for each of `files`."""

        shutil.rmtree(self.root / "bmc-accounts", ignore_errors=True)
        (self.root / "certificates.yaml").unlink(missing_ok=True)
        self.register(policy)
        for name in sorted(set(registered) | set(files)):
            if name in files:
                self.bmc_account(policy, name, registered=False)
        if registered:
            self.register(policy, *sorted(registered))

    def counted(self, policy: Path) -> tuple[list[str], list[str]]:
        """What the installer asks of the accounts, with the target put aside: (the names asked, the lines)."""

        asked: list[str] = []

        def record(
            python: str, path: str, policy: Path, **kwargs: Any
        ) -> tuple[str | None, list[tuple[str, str]]]:
            for item in kwargs["items"]:
                if item.kind == "bmc_account":
                    asked.extend(json.loads(item.document))
            return None, [("ok", "")] * len(kwargs["items"])

        said = io.StringIO()
        with mock.patch.object(stored_documents, "ask", record), contextlib.redirect_stdout(said):
            code = stored_documents.main(
                [
                    "check",
                    "--target-python",
                    "x",
                    "--policy",
                    str(policy),
                    "--plain",
                    "--cli",
                    "--path-lists",
                    str(self.root / "none"),
                    "--blocklists",
                    str(self.root / "none"),
                    "--blocklist-state",
                    str(self.root / "none"),
                    "--bmc-state",
                    str(self.root / "none"),
                    "--bmc-accounts",
                    str(self.root / "bmc-accounts"),
                ]
            )
        self.assertEqual(code, 0, said.getvalue())
        return asked, said.getvalue().splitlines()

    def test_a_file_is_asked_exactly_when_the_registry_names_its_bmc(self) -> None:
        """Every registry over the pool against every directory over it, not the one case."""

        policy = self.committed(TREE)
        self.acme(policy)
        subsets = [
            {name for number, name in enumerate(self.POOL) if bits >> number & 1}
            for bits in range(1 << len(self.POOL))
        ]
        for registered in subsets:
            for files in subsets:
                with self.subTest(registered=sorted(registered), files=sorted(files)):
                    self.put(policy, registered, files)
                    asked, lines = self.counted(policy)
                    self.assertEqual(asked, sorted(registered & files))
                    named = {
                        line.split()[1].removesuffix(".json")
                        for line in lines
                        if line.startswith("skipped ") and "no BMC in the registry" in line
                    }
                    self.assertEqual(named, files - registered)
                    for line in lines:
                        self.assertNotIn("refused", line)

    def test_a_schema_1_file_beside_a_registered_account_is_named_and_does_not_stop(self) -> None:
        """E6: the file 1.3.4's migration leaves when the new one was already there."""

        policy = self.committed(TREE)
        directory = self.bmc_account(policy).parent
        _, public = self.installation_key()
        record = {
            "schema_version": 1,
            "certificate_id": "bmc-cert.example.com",
            "address": "192.0.2.30",
            "key_id": public.key_id,
            "username": self.BMC_USER,
            "password": self.BMC_PHRASE,
        }
        box = dns_profile_keys.seal(public, json.dumps(record).encode())
        (directory / "bmc-cert.example.com.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "certificate_id": "bmc-cert.example.com",
                    "key_id": public.key_id,
                    "ciphertext": base64.b64encode(box).decode(),
                }
            )
        )
        done = self.check(policy, rows_json(), cli=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn(
            f"skipped bmc-cert.example.com.json in {directory}: no BMC in the registry names it; "
            "nothing reads it",
            done.stdout,
        )
        self.assertIn("1 BMC account", done.stdout)
        self.assertTrue(done.stdout.rstrip().endswith("outcome: partly"), done.stdout)
        self.assertNotIn("refused", done.stdout)
        self.assertNotIn(self.BMC_PHRASE, done.stdout)

    def test_no_registry_names_no_bmc_and_every_file_is_named(self) -> None:
        policy = self.committed(TREE)
        self.bmc_account(policy, registered=False)
        done = self.check(policy, rows_json(), cli=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("skipped bmc-a.example.com.json in ", done.stdout)
        self.assertNotIn("BMC account", done.stdout.replace("no BMC in the registry", ""))
        self.assertTrue(done.stdout.rstrip().endswith("outcome: partly"))

    def test_a_file_that_is_gone_when_the_target_reads_it_is_skipped_and_not_refused(self) -> None:
        """Between the counter's listing and the target's reading, a BMC and its account may be removed."""

        policy = self.committed(TREE)
        self.acme(policy)
        directory = self.root / "bmc-accounts"
        directory.mkdir()
        item = stored_documents.Item(
            "bmc_account",
            "the BMC accounts",
            "",
            "",
            json.dumps(["gone.example.com"]).encode(),
            str(directory),
        )
        _, answers = stored_documents.ask(
            str(self.interpreter()), "", policy, secure=False, items=[item]
        )
        self.assertEqual([answer[0] for answer in answers], ["skipped"])
        self.assertIn("gone.example.com", answers[0][1])

    def test_a_registered_bmc_without_a_file_is_no_row_and_no_line(self) -> None:
        policy = self.committed(TREE)
        self.acme(policy)
        self.register(policy, "bmc-a.example.com")
        done = self.check(policy, rows_json(), cli=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertNotIn("bmc-a", done.stdout)
        self.assertNotIn("BMC account", done.stdout)
        self.assertTrue(done.stdout.rstrip().endswith("outcome: ok"))

    def test_a_directory_that_cannot_be_read_is_named_for_the_accounts_too(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("root reads every directory")
        policy = self.committed(TREE)
        written = self.bmc_account(policy)
        written.parent.chmod(0)
        self.addCleanup(written.parent.chmod, 0o700)
        done = self.check(policy, rows_json(), cli=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("skipped the BMC accounts in ", done.stdout)
        self.assertIn("outcome: partly", done.stdout)

    def test_a_file_or_directory_that_fails_to_be_told_is_named_for_every_sort_on_every_python(
        self,
    ) -> None:
        """J1-04: `Path.is_file` and `is_dir` say False for any `OSError` from Python 3.14 on."""

        policy = self.committed(TREE)
        self.blocklist_state()
        self.bmc_state()
        self.path_list()
        self.bmc_account(policy)
        args = argparse.Namespace(
            path_lists=str(self.root / "path-lists"),
            blocklists=str(self.root / "blocklists"),
            blocklist_state=str(self.root / "blocklist-state"),
            bmc_state=str(self.root / "bmc"),
            bmc_accounts=str(self.root / "bmc-accounts"),
        )
        real = os.stat
        for name, where, said in (
            ("the blocklist state", "blocklist-state/state.json", "the blocklist state in "),
            ("the BMC state", "bmc/state.json", "the BMC state in "),
            ("the path lists", "path-lists", "path lists in "),
            ("the BMC accounts", "bmc-accounts", "the BMC accounts in "),
        ):
            target = str(self.root / where)

            def failing(path: Any, *rest: Any, _target: str = target, **keywords: Any) -> Any:
                if str(path) == _target:
                    raise OSError(errno.EIO, "Input/output error")
                return real(path, *rest, **keywords)

            with self.subTest(name), mock.patch.object(os, "stat", failing):
                skipped: list[str] = []
                items = stored_documents.cli_items(args, None, {"bmc-a.example.com"}, skipped)
                self.assertTrue(
                    any(
                        line.startswith(f"skipped {said}") and "Input/output" in line
                        for line in skipped
                    ),
                    skipped,
                )
                self.assertFalse(any(item.label.startswith(said) for item in items))


class RefusedByBothIsDecidedFileByFile(Fixture):
    """I02: what is let through as refused by both is what the running release refuses too, file by file."""

    ONLY, BOTH = "only", "both"

    #
    # Each sort of file that can hold several: how a file of it is made, and the running release's
    # reader that refuses the file called `both` and reads the others (module, tail of its text).
    #
    def sorts(self, policy: Path) -> dict[str, tuple[str, Any, tuple[str, str]]]:
        pardon = "name != 'both'"
        return {
            "path_list": (
                "path lists in ",
                lambda name, newer: self.path_list(newer=newer, name=name),
                (
                    "path_lists",
                    "_read_one_ = _read_one\n"
                    "def _read_one(path):\n"
                    "    if path.name != 'both.json':\n        return None\n"
                    "    return _read_one_(path)\n",
                ),
            ),
            "blocklist": (
                "blocklists in ",
                lambda name, newer: self.blocklist(newer=newer, name=name),
                (
                    "blocklist_store",
                    "_read_one_ = _read_one\n"
                    "def _read_one(path):\n"
                    "    if path.name != 'both.json':\n        return None\n"
                    "    return _read_one_(path)\n",
                ),
            ),
            "dns_profile": (
                "DNS profiles in ",
                lambda name, newer: self.dns_profile(policy, newer=newer, name=name),
                (
                    "dns_profiles",
                    "_read_materialized = read_materialized\n"
                    "def read_materialized(policy, name, require_secure=True):\n"
                    f"    if {pardon}:\n        return None\n"
                    "    return _read_materialized(policy, name, require_secure=require_secure)\n",
                ),
            ),
            "ndes_profile": (
                "NDES profiles in ",
                lambda name, newer: self.ndes_profile(policy, newer=newer, name=name),
                (
                    "ndes_profiles",
                    "_resolve = resolve\n"
                    "def resolve(policy, name, require_secure=True):\n"
                    f"    if {pardon}:\n        return None\n"
                    "    return _resolve(policy, name, require_secure=require_secure)\n",
                ),
            ),
            "bmc_account": (
                "the BMC accounts in ",
                lambda name, newer: self.bmc_account(policy, f"{name}.example.com", newer=newer),
                (
                    "bmc_targets",
                    "_open_account = open_account\n"
                    "def open_account(*args, receiver_id=None, **kwargs):\n"
                    "    if receiver_id != 'both.example.com':\n        return None\n"
                    "    return _open_account(*args, receiver_id=receiver_id, **kwargs)\n",
                ),
            ),
        }

    #: A sort that is one file in one item has nothing to decide file by file.
    ONE_FILE = {"path_lists_copy", "blocklist_state", "bmc_state"}

    def test_every_sort_of_file_is_either_one_file_or_decided_by_file(self) -> None:
        held = set(self.sorts(self.committed(TREE))) | self.ONE_FILE
        self.assertEqual(held, {kind for kind, _, _ in stored_documents.FILE_SORTS})

    def running(self, kind: str, policy: Path) -> Path:
        module, tail = self.sorts(policy)[kind][2]
        return self.interpreter(
            "running-python", source=self.release_copy("running", **{module: tail})
        )

    def put(self, kind: str, policy: Path, files: Mapping[str, bool]) -> None:
        make = self.sorts(policy)[kind][1]
        for name, newer in files.items():
            make(name, newer)

    def test_a_file_only_the_target_refuses_stops_it_beside_one_both_refuse(self) -> None:
        for kind, (label, _, _) in self.sorts(self.committed(TREE)).items():
            with self.subTest(kind):
                self.fresh()
                policy = self.committed(TREE)
                self.put(kind, policy, {self.ONLY: True, self.BOTH: True})
                done = self.check(policy, rows_json(), cli=True, running=self.running(kind, policy))
                self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                lines = done.stdout.splitlines()
                stopped = [line for line in lines if line.startswith(f"refused {label}")]
                both = [line for line in lines if line.startswith("refused by both")]
                self.assertEqual(len(stopped), 1, done.stdout)
                self.assertEqual(len(both), 1, done.stdout)
                self.assertIn(f"{self.ONLY}", stopped[0])
                self.assertNotIn(f"{self.BOTH}", stopped[0])
                self.assertIn(f"{self.BOTH}", both[0])
                self.assertNotIn(f"{self.ONLY}", both[0])
                self.assertTrue(done.stdout.rstrip().endswith("outcome: refused"))

    def test_files_both_refuse_do_not_stop_it(self) -> None:
        for kind in self.sorts(self.committed(TREE)):
            with self.subTest(kind):
                self.fresh()
                policy = self.committed(TREE)
                self.put(kind, policy, {self.BOTH: True})
                done = self.check(policy, rows_json(), cli=True, running=self.running(kind, policy))
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertIn("refused by both, not held back: ", done.stdout)
                self.assertIn(f"{self.BOTH}", done.stdout)
                self.assertTrue(done.stdout.rstrip().endswith("outcome: partly"))

    def test_every_file_the_target_alone_refuses_is_named_in_the_stop_line(
        self,
    ) -> None:
        """The stop line names every file the target alone refuses, up to five."""

        policy = self.committed(TREE)
        for name in ("one", "two", self.BOTH):
            self.path_list(newer=True, name=name)
        done = self.check(policy, rows_json(), cli=True, running=self.running("path_list", policy))
        self.assertEqual(done.returncode, 1, done.stdout)
        stopped = next(line for line in done.stdout.splitlines() if line.startswith("refused path"))
        self.assertIn("one.json: ", stopped)
        self.assertIn("two.json: ", stopped)
        self.assertNotIn("both.json", stopped)

    def test_a_running_release_that_cannot_name_the_file_does_not_let_one_through(self) -> None:
        """G05: its refusal of the directory says no file, so the file the target refuses stops."""

        self.path_list(newer=True, name="main")
        running = self.fake_target(
            "running", path_lists="def read_all(directory):\n    raise ValueError('not read')\n"
        )
        done = self.check(self.committed(TREE), rows_json(), cli=True, running=running)
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        stopped = next(line for line in done.stdout.splitlines() if line.startswith("refused path"))
        self.assertIn("main.json: ", stopped)
        self.assertNotIn("refused by both", done.stdout)

    def test_a_target_without_the_reader_of_one_file_refuses_the_directory_as_before(self) -> None:
        self.path_list()
        target = self.fake_target(
            "target", path_lists="def read_all(directory):\n    raise ValueError('not read')\n"
        )
        done = self.check(self.committed(TREE), rows_json(), cli=True, target=target)
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn(f"refused path lists in {self.root / 'path-lists'}: not read", done.stdout)


class AFileTheTargetCannotOpenIsNotAFileItRead(Fixture):
    """Cosmetic 2: a sort with files read and files not opened counts the files read."""

    def test_the_files_read_are_counted_beside_the_one_not_opened(self) -> None:
        for name in ("a", "b", "c"):
            self.path_list(name=name)
        target = self.fake_target(
            "target",
            path_lists="SUFFIX = '.json'\n"
            "def _read_one(path):\n"
            "    if path.name.startswith('b'):\n        raise PermissionError('denied')\n",
        )
        done = self.check(self.committed(TREE), rows_json(), cli=True, target=target)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("b.json: denied", done.stdout)
        self.assertIn("2 path lists", done.stdout)
        self.assertTrue(done.stdout.rstrip().endswith("outcome: partly"))

    def test_the_profiles_and_accounts_are_counted_the_same_way(self) -> None:
        policy = self.committed(TREE)
        self.dns_profile(policy, name="a")
        self.dns_profile(policy, name="b")
        self.ndes_profile(policy, name="a")
        self.ndes_profile(policy, name="b")
        self.bmc_account(policy, "a.example.com")
        self.bmc_account(policy, "b.example.com")
        release = self.release_copy(
            "denied",
            dns_profiles=(
                "_rm = read_materialized\n"
                "def read_materialized(policy, name, require_secure=True):\n"
                "    if name == 'b':\n        raise PermissionError('denied')\n"
                "    return _rm(policy, name, require_secure=require_secure)\n"
            ),
            ndes_profiles=(
                "_resolve = resolve\n"
                "def resolve(policy, name, require_secure=True):\n"
                "    if name == 'b':\n        raise PermissionError('denied')\n"
                "    return _resolve(policy, name, require_secure=require_secure)\n"
            ),
            bmc_targets=(
                "_read_account = read_account\n"
                "def read_account(name, *args, **kwargs):\n"
                "    if name == 'b.example.com':\n        raise PermissionError('denied')\n"
                "    return _read_account(name, *args, **kwargs)\n"
            ),
        )
        done = self.check(
            policy,
            rows_json(),
            cli=True,
            target=self.interpreter("denied-python", source=release),
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        for counted in ("1 DNS profile,", "1 NDES profile,", "1 BMC account"):
            self.assertIn(counted, done.stdout)


class AStateDirectoryWithoutItsStateFileHoldsNoState(Fixture):
    """I05: the count says what the label says."""

    def test_a_lock_or_a_kept_list_is_no_state_file(self) -> None:
        policy = self.committed(TREE)
        (self.root / "bmc").mkdir()
        (self.root / "bmc" / "install.lock").write_text("")
        (self.root / "blocklist-state").mkdir()
        (self.root / "blocklist-state" / "feed.lst").write_text("192.0.2.0/24\n")
        done = self.check(policy, rows_json(), cli=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertNotIn("state", done.stdout.replace("saved", ""))
        self.assertTrue(done.stdout.rstrip().endswith("outcome: ok"))
        self.blocklist_state()
        self.bmc_state()
        done = self.check(policy, rows_json(), cli=True)
        self.assertIn("1 blocklist state, 1 BMC state file", done.stdout)


class WhatTheFilesAreCountedAs(Fixture):
    """Cosmetic: a refusal names each file of a sort, not the first only."""

    def test_two_profiles_the_target_refuses_are_both_named(self) -> None:
        policy = self.committed(TREE)
        directory = self.dns_profile(policy, newer=True)
        (directory / ".other.profile.json").write_text(
            (directory / ".main.profile.json").read_text()
        )
        done = self.check(policy, rows_json(), cli=True)
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        line = next(line for line in done.stdout.splitlines() if line.startswith("refused DNS"))
        self.assertIn("main: ", line)
        self.assertIn("other: ", line)
        self.assertLess(line.index("main: "), line.index("other: "))


class NoSealedBoxIsStoredWhereTheReasonSaysItIsNot(unittest.TestCase):
    """H03: a reader that is named as not asked because its box is not stored must not have it stored."""

    @staticmethod
    def stores_a_box(source: str) -> bool:
        """Whether a module has a function that writes a sealed box to a file."""

        for function in ast.walk(ast.parse(source)):
            if not isinstance(function, ast.FunctionDef) or not function.name.startswith("write"):
                continue
            names = {node.id for node in ast.walk(function) if isinstance(node, ast.Name)} | {
                node.arg for node in ast.walk(function) if isinstance(node, ast.arg)
            }
            writes = any(
                isinstance(node, ast.Call)
                and getattr(node.func, "attr", "") in ("write", "write_bytes", "write_text")
                for node in ast.walk(function)
            )
            if writes and "ciphertext" in names:
                return True
        return False

    def sealed(self) -> list[tuple[str, str]]:
        return sorted(
            key
            for key, (reason, _) in stored_documents.NOT_ASKED.items()
            if reason == stored_documents._SEALED
        )

    def test_no_reader_named_for_a_sealed_box_is_in_a_module_that_stores_one(self) -> None:
        sealed = self.sealed()
        self.assertGreaterEqual(len(sealed), 4)
        for module, function in sealed:
            with self.subTest(f"{module}.{function}"):
                path = ROOT / "src" / (module.replace(".", "/") + ".py")
                self.assertFalse(self.stores_a_box(path.read_text()))

    def test_the_scan_sees_a_module_that_stores_one(self) -> None:
        text = (ROOT / "src/haprion/bmc_targets.py").read_text()
        self.assertTrue(self.stores_a_box(text))
        planted = (ROOT / "src/haprion/blocklist_store.py").read_text() + (
            "\n\ndef write_box(path, ciphertext):\n    path.write_bytes(ciphertext)\n"
        )
        self.assertTrue(self.stores_a_box(planted))
        self.assertNotIn(("haprion.bmc_targets", "open_account"), self.sealed())
        self.assertIn(("haprion.bmc_targets", "open_account"), stored_documents.ASKED)


class TheFileFilterIsOne(unittest.TestCase):
    """Which files in the tree are objects is `managed_publish`'s rule, and the counter has no copy."""

    def test_the_counter_uses_the_publishers_filter(self) -> None:
        source = (ROOT / "src/haprion/stored_documents.py").read_text()
        self.assertNotIn('.endswith(".yaml")', source)
        self.assertNotIn("removesuffix", source)
        self.assertIn("proxy_documents", source)

    def test_the_publish_loads_what_the_filter_names(self) -> None:
        files = {PROXY + "a.yaml": b"x", PROXY + ".gitkeep": b""}
        self.assertEqual(managed_publish.proxy_documents(files), [("a", b"x")])
        for path in (PROXY + "a/b.yaml", PROXY + "a.txt", PROXY + ".yaml"):
            with self.subTest(path), self.assertRaises(ConfigError):
                managed_publish.proxy_documents({path: b"x"})
            with self.subTest(path), self.assertRaises(ConfigError):
                managed_publish.managed_proxies({path: b"x"})


class TheCommandIsInTheReleasesThatNeedIt(unittest.TestCase):
    def test_it_runs_isolated_as_a_module(self) -> None:
        done = subprocess.run(
            [
                sys.executable,
                "-I",
                "-c",
                "import sys;sys.path.insert(0, sys.argv[1]);"
                "from haprion.stored_documents import main;raise SystemExit(main(sys.argv[2:]))",
                str(ROOT / "src"),
                "check",
                "--help",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("--target-python", done.stdout)


if __name__ == "__main__":
    unittest.main()
