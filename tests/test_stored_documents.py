"""What a release is asked of the documents the installed one has stored (B562).

`haprion.stored_documents` is the one command `haprion-rollback`,
`update-platform-release` and the CLI installer run before another release
becomes current. The installed release counts what is stored; the target's own
model functions are asked about what its processes read.
"""

from __future__ import annotations

import ast
import contextlib
import io
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from haprion import managed_publish, stored_documents
from haprion.config import ConfigError
from tests.stored_documents_fixture import (
    NETWORK,
    NETWORK_PATH,
    NEWER,
    NEWER_NETWORK,
    NEWER_SETTINGS,
    PROXY,
    ROOT,
    SETTINGS,
    SETTINGS_PATH,
    SHOP,
    Fixture,
    change,
    drafts,
    row,
    rows_json,
)

TREE = {PROXY + "shop.yaml": SHOP, NETWORK_PATH: NETWORK, SETTINGS_PATH: SETTINGS}


class EveryDocumentATargetReadsIsAsked(Fixture):
    """D01: the objects were the only documents asked, because the exploit was an object."""

    #
    # Every document a publish or an editor reads with a reader that refuses a
    # field it does not know, and where it is stored. The line each is named by
    # is the label; `rows` is what the database holds.
    #
    IN_THE_TREE = {
        "a committed object": ({PROXY + "shop.yaml": NEWER}, "shop in cluster alpha:"),
        "the committed network": ({NETWORK_PATH: NEWER_NETWORK}, "network of cluster alpha:"),
        "the committed settings": ({SETTINGS_PATH: NEWER_SETTINGS}, "settings of cluster alpha:"),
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
                done = self.check(self.committed({**TREE, **document}), rows_json())
                self.assertRefused(done, label)
        for what, (rows, label) in self.IN_THE_DATABASE.items():
            with self.subTest(what):
                self.assertRefused(self.check(self.committed(TREE), rows), label)

    def assertRefused(self, done: subprocess.CompletedProcess[str], label: str) -> None:
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn(f"refused {label}", done.stdout)
        self.assertTrue(done.stdout.rstrip().endswith("outcome: refused"))

    def test_what_the_target_reads_is_counted_and_is_ok(self) -> None:
        rows = rows_json(
            drafts=[
                row("alpha", "a", "draft", SHOP),
                row("alpha", "b", "saved", SHOP),
            ],
            changes=[change("alpha", "network", NETWORK), change("alpha", "settings", SETTINGS)],
        )
        done = self.check(self.committed(TREE), rows)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(
            done.stdout.splitlines(),
            [
                "read 1 object, 1 network description and 1 cluster settings file in 1 cluster; "
                "1 draft and 3 saved changes",
                "outcome: ok",
            ],
        )

    def test_every_loader_a_publish_or_an_editor_calls_is_asked_or_named_as_not_asked(self) -> None:
        """The next reader of a stored document fails this until it is in the table or named here."""

        # What the assessment asks, by the model function it calls.
        asked = {"load_proxy", "load_written", "load_document"}
        for name in asked:
            self.assertIn(name, stored_documents.ASSESSMENT)
        # What is read and is not a stored document, or is not written by a release.
        named = {
            "load_mapping": "the form's values and the cluster file's own mapping, never stored text",
            "load_reservations": "manual/reservations.yaml is written by hand, by no release",
        }
        called: set[str] = set()
        for text in (
            self.function("src/haprion/managed_publish.py", "managed_files"),
            (ROOT / "src/haprion/cli/changes_publish.py").read_text(),
        ):
            called |= set(re.findall(r"\b(?:\w+\.)?(load_\w+)\(", text))
        called |= self.imported_loaders()
        self.assertTrue(called, "found no loaders; the scan is broken")
        self.assertEqual(sorted(called - asked - set(named)), [])
        for name in set(named) & called:
            self.assertTrue(named[name])

    @staticmethod
    def function(path: str, name: str) -> str:
        tree = ast.parse((ROOT / path).read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == name:
                return ast.get_source_segment((ROOT / path).read_text(), node) or ""
        raise AssertionError(f"no {name} in {path}")

    @staticmethod
    def imported_loaders() -> set[str]:
        """The `load_*` functions of the three document models, wherever the code or the interface uses them."""

        models = {"haprion.proxy_model", "haprion.cluster_settings", "haprion.managed_network"}
        found: set[str] = set()
        for path in [*(ROOT / "src/haprion").rglob("*.py"), *(ROOT / "ui/src").rglob("*.py")]:
            for node in ast.walk(ast.parse(path.read_text())):
                if isinstance(node, ast.ImportFrom) and node.module in models:
                    found |= {alias.name for alias in node.names if alias.name.startswith("load_")}
                elif (
                    isinstance(node, ast.Attribute)
                    and node.attr.startswith("load_")
                    and isinstance(node.value, ast.Name)
                    and node.value.id
                    in {
                        "cluster_settings",
                        "cluster_settings_module",
                        "managed_network",
                        "proxy_model",
                    }
                ):
                    found.add(node.attr)
        return found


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

    def test_a_cluster_file_the_installed_release_cannot_read_is_not_the_targets_fault(
        self,
    ) -> None:
        policy = self.committed(TREE)
        (self.root / "clusters.yaml").write_text(
            "schema_version: 1\nfuture_cluster_key: 1\nclusters: {}\n"
        )
        done = self.check(policy, rows_json())
        self.assertEqual(done.returncode, 3, done.stdout)
        self.assertIn("the running release cannot read", done.stdout)
        self.assertIn("future_cluster_key", done.stdout)
        self.assertTrue(done.stdout.rstrip().endswith("outcome: unasked"))


class OnlyARefusalByTheTargetsModelIsARefusal(Fixture):
    """D04: that the target could not be asked is said as that, and never as a refused object."""

    def refused_as_unasked(self, done: subprocess.CompletedProcess[str]) -> None:
        self.assertEqual(done.returncode, 3, done.stdout + done.stderr)
        self.assertIn("could not be asked", done.stdout)
        self.assertNotIn("refused ", done.stdout)
        self.assertTrue(done.stdout.rstrip().endswith("outcome: unasked"))

    def test_a_model_function_the_target_lacks_for_a_stored_kind_is_named(self) -> None:
        policy = self.committed(TREE)
        target = self.fake_target("target", managed_network=None)
        done = self.check(policy, rows_json(), target=target)
        self.refused_as_unasked(done)
        self.assertIn("network of cluster alpha", done.stdout)
        self.assertIn("managed_network", done.stdout)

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
        self.assertIn("it did not answer within 1 s", printed.getvalue())

    def test_the_command_reads_what_the_last_release_made(self) -> None:
        """The program is this tree's and runs in the target's interpreter: ask the last release."""

        archive = subprocess.run(
            ["git", "-C", str(ROOT), "archive", "v1.3.7", "src/haprion"],  # noqa: S607 - git on PATH
            capture_output=True,
            check=False,
        )
        if archive.returncode != 0:
            self.skipTest("the tag v1.3.7 is not in this clone")
        with tempfile.TemporaryDirectory() as raw:
            extracted = Path(raw).resolve()
            with tarfile.open(fileobj=io.BytesIO(archive.stdout)) as tar:
                tar.extractall(extracted, filter="data")
            last = self.interpreter("last-python", source=extracted / "src")
            policy = self.committed(TREE)
            done = self.check(policy, rows_json(), target=last)
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            self.assertIn("outcome: ok", done.stdout)
            newer = self.committed(
                {**TREE, PROXY + "shop.yaml": NEWER, NETWORK_PATH: NEWER_NETWORK}
            )
            done = self.check(newer, rows_json(), target=last)
            self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
            self.assertIn("refused shop in cluster alpha:", done.stdout)
            self.assertIn("refused network of cluster alpha:", done.stdout)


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
        done = self.check(
            policy,
            drafts(("alpha", "blog", "saved", NEWER)),
            target=self.fake_target("target-python"),
            running=self.root / "nowhere",
        )
        self.assertEqual(done.returncode, 1)
        self.assertIn("not compared: the running release could not be asked", done.stdout)
        self.assertIn("refused blog in cluster alpha (saved):", done.stdout)

    def test_a_draft_is_read_as_the_editor_opens_it_and_a_saved_change_as_a_write_is_held(
        self,
    ) -> None:
        """A range with host bits: `load_proxy` reads it, `load_written` refuses it (26-10-25)."""

        document = SHOP.replace("routes:", "allow_from: [192.0.2.1/24]\nroutes:")
        policy = self.committed(TREE)
        draft = self.check(policy, drafts(("alpha", "blog", "draft", document)))
        saved = self.check(policy, drafts(("alpha", "blog", "saved", document)))
        if draft.returncode == 0:
            self.assertEqual(saved.returncode, 1, saved.stdout)
        else:
            self.skipTest("this tree reads host bits in no stored document")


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
        self.assertIn(
            "not asked: drafts and saved changes; the interface's update and rollback ask them",
            done.stdout,
        )
        self.assertNotIn("0 drafts", done.stdout)
        self.assertNotIn("saved change", done.stdout.replace("drafts and saved changes", ""))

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

    def test_rows_that_are_not_rows_are_not_asked(self) -> None:
        done = self.check(self.committed(TREE), "not json")
        self.assertEqual(done.returncode, 3)
        self.assertIn("the rows from the database could not be read", done.stdout)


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
