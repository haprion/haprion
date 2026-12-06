"""A way back that asks the release it goes to whether it reads the stored documents.

A field a newer release added to a stored document (`waf.observe` in an object,
a setting in the cluster settings) is refused by an older release's model, and
the cluster then cannot be published. Every way of making an older release
active runs the one command `haprion.stored_documents` before `current` moves:
`haprion-rollback` for the interface, `update-platform-release` for the
package's own activation and the installer for the command line. The command's
own behaviour is in `test_stored_documents`; here is how the three run it.
"""

from __future__ import annotations

import contextlib
import io
import os
import re
import shlex
import subprocess
import sys
import unittest
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from typing import Any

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
    SOURCE,
    Fixture,
    change,
    drafts,
    rows_json,
)

INSTALLER = ROOT / "tools" / "install-release.py"
ROLLBACK = ROOT / "install/platform/bin/haprion-rollback"
LIB = ROOT / "install/lib.sh"
UPDATE = ROOT / "install/platform/update-platform-release"
SPEC = spec_from_file_location("install_release_objects", INSTALLER)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("cannot load release installer")
installer = module_from_spec(SPEC)
SPEC.loader.exec_module(installer)

TREE = {PROXY + "shop.yaml": SHOP, NETWORK_PATH: NETWORK, SETTINGS_PATH: SETTINGS}
FUNCTION = re.compile(r"^stored_documents_check\(\) \{\n.*?^\}\n", re.M | re.S)


class TheInstallerAsksTheRelease(Fixture):
    def ask(self, policy: Path, **more: Path | None) -> str:
        """What the installer prints for `policy`; the lines are the test's, not the run's."""

        with contextlib.redirect_stdout(io.StringIO()) as printed:
            installer._verify_objects(
                Path(sys.executable), SOURCE, policy, release_id="rel", secure=False, **more
            )
        return printed.getvalue()

    def said(self, policy: Path) -> str:
        return self.ask(policy)

    def test_a_tree_the_release_reads_lets_it_become_current(self) -> None:
        self.ask(self.committed(TREE))

    def test_a_document_the_release_refuses_is_named_with_its_field_and_does_not_say_back(
        self,
    ) -> None:
        for document, label, field in (
            ({PROXY + "shop.yaml": NEWER}, "shop in cluster alpha", "unknown_newer_field"),
            ({NETWORK_PATH: NEWER_NETWORK}, "network of cluster alpha", "future"),
            ({SETTINGS_PATH: NEWER_SETTINGS}, "settings of cluster alpha", "future_setting"),
        ):
            with self.subTest(label), self.assertRaises(installer.InstallError) as raised:
                self.ask(self.committed({**TREE, **document}))
            said = str(raised.exception)
            self.assertIn(label, said)
            self.assertIn(field, said)
            self.assertIn("current is not moved", said)
            # D08: a forward upgrade is refused for the same reason, so the text names no direction.
            self.assertIn("release rel", said)
            self.assertNotIn("going back", said)
            self.assertNotIn("back past", said)

    def test_a_policy_the_installed_release_cannot_read_is_not_called_an_object(self) -> None:
        policy = self.root / "runtime-policy.yaml"
        policy.write_text("schema_version: 99\nunknown: 1\n")
        with self.assertRaises(installer.InstallError) as raised:
            self.ask(policy)
        said = str(raised.exception)
        self.assertIn("could not be asked about the stored documents", said)
        self.assertIn("runtime policy", said)
        self.assertNotIn("Traceback", said)

    def test_what_was_asked_is_counted_and_what_was_not_is_said(self) -> None:
        printed = self.said(self.committed(TREE))
        self.assertIn(
            "install-release: read 1 object, 1 network description and 1 cluster settings file "
            "in 1 cluster",
            printed,
        )
        # D02: no database is read here, and "0 drafts" would read as "there are none".
        self.assertIn("install-release: not asked: drafts and saved changes", printed)
        self.assertNotIn("0 drafts", printed)
        self.assertNotIn("outcome", printed)

    def test_a_manager_without_a_policy_says_that_it_asked_nothing(self) -> None:
        printed = self.said(self.root / "none.yaml")
        self.assertIn("install-release: skipped  no readable", printed)

    def test_a_cluster_that_could_not_be_read_is_named_and_not_called_clean(self) -> None:
        printed = self.said(self.committed(NEWER, detached=True))
        self.assertIn("skipped cluster alpha: the repository is not on a branch", printed)
        self.assertIn("read 0 objects", printed)

    def test_a_document_the_running_release_refuses_too_does_not_hold_the_install_back(
        self,
    ) -> None:
        policy = self.committed({**TREE, PROXY + "shop.yaml": NEWER})
        # The running release is any other tree this interpreter reads: here the editable install's.
        printed = self.ask(policy, running_lib=self.root)
        self.assertIn("refused by both", printed)

    def test_the_question_is_the_last_thing_before_current_moves(self) -> None:
        text = INSTALLER.read_text()
        asked = text.index("    _verify_objects(\n        python,")
        self.assertLess(text.index("    _verify_configuration("), asked)
        self.assertLess(asked, text.index("temporary_link.symlink_to"))

    def test_the_installer_runs_the_command_with_what_the_target_is(self) -> None:
        text = INSTALLER.read_text()
        self.assertIn("haprion.stored_documents import main", text)
        self.assertNotIn("OBJECTS_CHECK", text)
        self.assertNotIn("load_proxy", text)


class TheInterfaceRollbackAsksTheRelease(Fixture):
    def step(self) -> str:
        text = ROLLBACK.read_text()
        start = text.index('step "Can the target read the stored documents?"')
        return text[start : text.index('step "Switching"', start)]

    def function(self) -> str:
        found = FUNCTION.search(ROLLBACK.read_text())
        if found is None:
            self.fail("the rollback has no stored_documents_check")
        return found.group(0)

    def run_step(
        self,
        policy: Path,
        rows: str,
        *,
        target: Path | None = None,
        running: Path | None = None,
        psql: str | None = None,
        enumerator: Path | None = None,
        prelude: str = "",
    ) -> subprocess.CompletedProcess[str]:
        """The script's own step and function, with a target whose model is this tree's."""

        wrapper = self.interpreter("packaged-python")
        (self.root / "rows.json").write_text(rows)
        link = self.root / "current"
        (link / "venv" / "bin").mkdir(parents=True, exist_ok=True)
        if running is not None:
            (link / "venv" / "bin" / "python").symlink_to(running)
        script = (
            "set -Eeuo pipefail\n"
            'step() { echo "== $*"; }; log() { echo "$*"; }; die() { echo "ERROR: $*" >&2; exit 1; }\n'
            # The admin file is root's, and read by a function tested elsewhere.
            'read_admin_file() { printf -v "$2" d; printf -v "$3" r; }\n'
            f"psql() {{ {psql or f'printf %s\\\\n {shlex.quote(rows)}'}; }}\n"
            + prelude
            + self.function()
            # Run as root over root-owned files, the script asks for `secure`; a test is neither.
            .replace("--secure", "--plain")
            + f"target=old; target_python={shlex.quote(str(target or wrapper))}\n"
            f"packaged_python={shlex.quote(str(enumerator or wrapper))}; link={shlex.quote(str(link))}\n"
            + self.step().replace("/etc/haprion/runtime-policy.yaml", str(policy))
        )
        return subprocess.run(
            ["bash", "-c", script],  # noqa: S607 - bash on PATH
            capture_output=True,
            text=True,
            check=False,
            env=os.environ,
        )

    def test_a_tree_and_rows_the_target_reads_let_the_rollback_go_on(self) -> None:
        done = self.run_step(self.committed(TREE), rows_json())
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("ok       the target reads the stored documents", done.stdout)

    def test_each_kind_of_document_the_target_refuses_stops_it_naming_it(self) -> None:
        """D01 on the rollback's own path: the tree and every kind of row."""

        cases = {
            "an object": ({PROXY + "shop.yaml": NEWER}, rows_json(), "shop"),
            "the network": ({NETWORK_PATH: NEWER_NETWORK}, rows_json(), "network of cluster alpha"),
            "the settings": (
                {SETTINGS_PATH: NEWER_SETTINGS},
                rows_json(),
                "settings of cluster alpha",
            ),
            "a saved change": (
                {},
                drafts(("alpha", "blog", "saved", NEWER)),
                "blog in cluster alpha (saved)",
            ),
            "a saved network": (
                {},
                rows_json(changes=[change("alpha", "network", NEWER_NETWORK)]),
                "network of cluster alpha (saved)",
            ),
            "saved settings": (
                {},
                rows_json(changes=[change("alpha", "settings", NEWER_SETTINGS)]),
                "settings of cluster alpha (saved)",
            ),
        }
        for what, (tree, rows, label) in cases.items():
            with self.subTest(what):
                done = self.run_step(self.committed({**TREE, **tree}), rows)
                self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                self.assertIn(f"refused {label}", done.stdout)
                self.assertIn("old cannot read the stored documents", done.stderr)
                self.assertIn(
                    "publish the object, the network or the", " ".join(done.stderr.split())
                )
                self.assertIn("discard a draft", done.stderr)
                self.assertNotIn("back past", done.stderr)

    def test_a_document_the_running_release_refuses_too_does_not_stop_it(self) -> None:
        policy = self.committed(TREE)
        rows = drafts(("alpha", "blog", "saved", NEWER))
        done = self.run_step(policy, rows, running=self.fake_target("running-python"))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("refused by both, not held back: blog in cluster alpha (saved)", done.stdout)
        self.assertIn("partly", done.stdout)
        self.assertNotRegex(done.stdout, r"\bok\b")

    def test_a_manager_without_a_policy_says_it_asked_nothing_and_not_ok(self) -> None:
        done = self.run_step(self.root / "none.yaml", rows_json())
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("skipped  nothing was asked", done.stdout)
        self.assertIn("no readable", done.stdout)
        self.assertNotRegex(done.stdout, r"\bok\b")

    def test_a_cluster_that_could_not_be_read_is_named_and_the_step_is_not_ok(self) -> None:
        done = self.run_step(self.committed(NEWER, detached=True), rows_json())
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("skipped cluster alpha: the repository is not on a branch", done.stdout)
        self.assertIn("skipped  nothing was asked", done.stdout)
        self.assertNotRegex(done.stdout, r"\bok\b")

    def test_a_cluster_skipped_beside_one_that_was_read_is_partly(self) -> None:
        done = self.run_step(self.committed(TREE, detached=True, beta=TREE), rows_json())
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("partly", done.stdout)

    def test_a_policy_the_target_refuses_is_named_as_the_policy(self) -> None:
        policy = self.committed(TREE)
        target = self.fake_target(
            "target",
            config=(
                "def load_policy(path, require_secure=True):\n"
                "    raise ValueError('runtime policy contains unknown field: future_key')\n"
            ),
        )
        done = self.run_step(policy, rows_json(), target=target)
        self.assertEqual(done.returncode, 1)
        self.assertIn("future_key", done.stdout)
        self.assertIn("old refuses the runtime policy in force", done.stderr)
        self.assertIn(str(policy), done.stderr)
        self.assertNotIn("stored documents", done.stderr)

    def test_a_cluster_file_only_the_command_line_reads_does_not_stop_the_interface(self) -> None:
        """D03: the interface's processes read the policy; the cluster file is the command line's."""

        target = self.fake_target(
            "target",
            config=(
                "def load_policy(path, require_secure=True):\n    return path\n"
                "def load_runtime_config(policy, require_secure=True):\n"
                "    raise ValueError('clusters.alpha contains unknown field: future_cluster_key')\n"
            ),
        )
        done = self.run_step(self.committed(TREE), rows_json(), target=target)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertNotIn("runtime-policy", done.stderr)

    def test_a_target_that_could_not_be_asked_is_not_a_refused_object(self) -> None:
        """D04: the first stop used to say "publish the object without it" for a crash."""

        target = self.fake_target("target", config="raise ImportError('cannot import name x')\n")
        done = self.run_step(
            self.committed({PROXY + "shop.yaml": NEWER}), rows_json(), target=target
        )
        self.assertEqual(done.returncode, 1)
        self.assertIn("cannot import name x", done.stdout)
        self.assertIn("old could not be asked about the stored documents", done.stderr)
        self.assertIn("nothing was switched", done.stderr)
        self.assertNotIn("cannot read the stored documents", done.stderr)
        self.assertNotIn("publish the object", done.stderr)

    def test_a_command_that_is_cut_off_by_its_time_limit_is_not_a_yes(self) -> None:
        done = self.run_step(
            self.committed(TREE), rows_json(), prelude="timeout() { return 124; }\n"
        )
        self.assertEqual(done.returncode, 1)
        self.assertIn("old could not be asked about the stored documents", done.stderr)

    def test_a_database_that_does_not_answer_stops_it_saying_so(self) -> None:
        done = self.run_step(self.committed(TREE), "", psql="return 1")
        self.assertEqual(done.returncode, 1)
        self.assertIn("the database did not say its drafts and saved changes", done.stderr)

    def test_an_outcome_the_command_did_not_say_is_not_taken_for_a_yes(self) -> None:
        done = self.run_step(self.committed(TREE), rows_json(), psql="printf '[]\\\\n'")
        self.assertEqual(done.returncode, 1)
        self.assertIn("the rows from the database could not be read", done.stdout)
        self.assertIn("could not be asked", done.stderr)

    def test_the_question_asks_both_tables_the_web_writes(self) -> None:
        function = self.function()
        self.assertIn("from proxy_draft where not deleted", function)
        self.assertIn("from cluster_change", function)

    def test_the_step_is_after_the_wait_and_before_anything_is_switched(self) -> None:
        """D07: what is saved while the worker's jobs finish is asked too."""

        text = ROLLBACK.read_text()
        asked = text.index('step "Can the target read the stored documents?"')
        self.assertLess(text.index('step "Can the target run on the database'), asked)
        self.assertLess(text.index('step "Holding the worker'), asked)
        self.assertLess(text.index('"$drain" pause --wait'), asked)
        self.assertLess(asked, text.index('step "Switching"'))
        # A way out of the step lifts the pause the wait took.
        self.assertLess(text.index("trap '\"$drain\" resume || true' EXIT"), asked)
        self.assertEqual(text.count("haprion.stored_documents"), 2)

    def test_no_refusal_here_talks_of_a_direction(self) -> None:
        """D08: `--to` names a newer release as well as an older one."""

        text = ROLLBACK.read_text()
        self.assertNotIn("rolling back past", text)
        self.assertNotIn("back past the release that introduced", text)
        done = subprocess.run(
            ["bash", "-n", str(ROLLBACK)],  # noqa: S607 - bash on PATH
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(done.returncode, 0, done.stderr)


class OneCommandInThreePlaces(unittest.TestCase):
    """D02: every way of making a release active asks the same, or says what it did not ask."""

    def test_the_two_copies_of_the_function_are_the_same(self) -> None:
        copies = [FUNCTION.search(path.read_text()) for path in (LIB, ROLLBACK)]
        self.assertTrue(all(copies))
        self.assertEqual(copies[0].group(0), copies[1].group(0))  # type: ignore[union-attr]

    def test_the_rollback_and_the_update_run_the_function_and_the_installer_the_module(
        self,
    ) -> None:
        self.assertIn(
            'stored_documents_check "$packaged_python" "$target_python"', ROLLBACK.read_text()
        )
        self.assertIn("stored_documents_check", UPDATE.read_text())
        self.assertIn("-m haprion.stored_documents check", LIB.read_text())
        self.assertIn("haprion.stored_documents import main", INSTALLER.read_text())

    def test_no_program_text_is_left_in_bash_or_the_installer(self) -> None:
        for path in (LIB, ROLLBACK, UPDATE, INSTALLER):
            with self.subTest(path=path.name):
                text = path.read_text()
                self.assertNotIn("OBJECTS_CHECK", text)
                self.assertNotIn("load_proxy", text)

    def test_the_update_asks_after_the_second_pause_and_before_anything_moves(self) -> None:
        """D02, D07: before Migrating, with the database as it was; the pause is the second one."""

        text = UPDATE.read_text()
        asked = text.index('step "Can ${release_id} read the stored documents?"')
        second_pause = text.rindex(
            '/usr/sbin/haprion-drain pause --wait "${DRAIN_SECONDS:-900}"', 0, asked
        )
        self.assertGreater(second_pause, text.index("dump-before-migration"))
        self.assertLess(second_pause, asked)
        self.assertLess(asked, text.index('step "Migrating from the prepared release"'))
        self.assertLess(asked, text.index('./install-ui-release --held "$release_id"'))
        self.assertIn('"${current}/venv/bin/python"', text[asked : text.index('step "Migrating')])

    def test_the_update_says_what_stands_when_the_check_refuses_it(self) -> None:
        text = UPDATE.read_text()
        body = text[text.index('step "Can ${release_id} read the stored documents?"') :]
        body = body[: body.index('step "Migrating')]
        for word in ("1)", "2)", "*)"):
            self.assertIn(word, body)
        self.assertEqual(body.count("nothing was migrated or switched"), 4)
        # `where_it_stands` ends every failed update with the dpkg command.
        self.assertIn("sudo dpkg --configure -a", text)
        self.assertNotIn("back past", body)


def builder(name: str) -> Any:
    spec = spec_from_file_location(name.replace("-", "_"), ROOT / "tools" / f"{name}.py")
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {name}")
    module = module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class EveryRefusalInAPackageScriptSaysHowItIsFinished(unittest.TestCase):
    """D09: a script that fails leaves a package unpacked or not at all; the way on is said."""

    def test_every_exit_of_a_packages_scripts_says_what_stands_and_the_command(self) -> None:
        checked = 0
        for tool_name in ("build-cli-package", "build-ui-package"):
            module = builder(tool_name)
            for script in ("PREINST", "POSTINST"):
                lines = getattr(module, script).splitlines()
                for number, line in enumerate(lines):
                    if line.strip() != "exit 1":
                        continue
                    checked += 1
                    said = " ".join(lines[max(0, number - 6) : number])
                    with self.subTest(tool=tool_name, script=script, line=number):
                        self.assertTrue(
                            "nothing was changed" in said or "dpkg --configure -a" in said, said
                        )
                        self.assertTrue(
                            "upgrade again" in said or "dpkg --configure -a" in said, said
                        )
        self.assertGreaterEqual(checked, 4)

    def test_the_command_line_installer_says_it_when_the_package_script_runs_it(self) -> None:
        # The CLI package's postinst has no `exit`: `set -e` ends it with the installer's own code.
        self.assertNotIn("exit 1", builder("build-cli-package").POSTINST)
        text = INSTALLER.read_text()
        self.assertIn("DPKG_MAINTSCRIPT_PACKAGE", text)
        self.assertIn("sudo dpkg --configure -a", text)


class EveryPythonARootScriptStartsIsIsolated(unittest.TestCase):
    """D05: a Python started with -c, -m or - looks in the working directory unless it is isolated."""

    INTERPRETER = re.compile(
        r"""(?<![\w.-])(?:(?:/usr/bin/)?python3?|"?\$\{?\w*python\w*\}?"?|\S*venv/bin/python\}?"?)(?=[ \t]+-)"""
    )

    def test_every_one_is_isolated_or_run_from_a_directory_the_script_changed_to(self) -> None:
        found = 0
        missing: list[str] = []
        for path in sorted((ROOT / "install").rglob("*")):
            if (
                not path.is_file()
                or path.suffix in {".md", ".pyc", ".py"}
                or {"__pycache__", "examples"} & set(path.parts)
            ):
                continue
            try:
                lines = path.read_text().splitlines()
            except UnicodeDecodeError:
                continue
            for number, line in enumerate(lines, 1):
                if line.lstrip().startswith("#"):
                    continue
                for match in self.INTERPRETER.finditer(line):
                    flags = []
                    for token in line[match.end() :].split():
                        if not token.startswith("-"):
                            break
                        flags.append(token)
                    short = [flag[1:] for flag in flags if not flag.startswith("--")]
                    if not any(flag in {"", "c", "m"} or set(flag) & set("cm") for flag in short):
                        continue
                    found += 1
                    changed = any(re.match(r"cd\s", earlier) for earlier in lines[: number - 1])
                    if not any("I" in flag for flag in short) and not changed:
                        missing.append(f"{path.relative_to(ROOT)}:{number}: {line.strip()[:80]}")
        self.assertGreater(found, 20, "the scan found too few interpreters to be trusted")
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()
