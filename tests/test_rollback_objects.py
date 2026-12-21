"""A way back that asks the release it goes to whether it reads the stored documents.

A field a newer release added to a stored document (`waf.observe` in an object,
a setting in the cluster settings) is refused by an older release's model, and
the cluster then cannot be published. Every way of making another release
active runs the one command `haprion.stored_documents` before `current` moves:
`haprion-rollback` for the interface, `update-platform-release` for the
package's own activation and the installer for the command line. The command's
own behaviour is in `test_stored_documents`; here is how the three run it, and
what each does with the answer.
"""

from __future__ import annotations

import contextlib
import io
import os
import pwd
import re
import shlex
import subprocess
import sys
import unittest
from collections.abc import Mapping
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from typing import Any
from unittest import mock

from tests.stored_documents_fixture import (
    NETWORK,
    NETWORK_PATH,
    NEWER,
    NEWER_NETWORK,
    NEWER_RESERVATIONS,
    NEWER_SETTINGS,
    PROXY,
    RESERVATIONS_PATH,
    ROOT,
    SETTINGS,
    SETTINGS_PATH,
    SHOP,
    SOURCE,
    Fixture,
    change,
    drafts,
    rows_json,
    saved_list,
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

#
# What a command that is not the command can do, and each of the three callers
# must read as "could not be asked": Python gives 1 for a crash and a module that
# is missing, argparse gives 2, and a time limit gives 124. None says its word.
#
IMPOSTORS = {
    "a crash": "echo 'Traceback (most recent call last):' >&2\necho 'RuntimeError: boom' >&2\nexit 1\n",
    "a module that is not there": "echo 'No module named haprion.stored_documents' >&2\nexit 1\n",
    "a usage error": "echo 'usage: stored_documents' >&2\nexit 2\n",
    "a refusal without its word": "echo 'refused shop in cluster alpha: x'\nexit 1\n",
    "a policy refusal without its word": "echo 'refused the runtime policy p: x'\nexit 2\n",
    "its word and another code": "echo 'refused shop in cluster alpha: x'\necho 'outcome: refused'\nexit 0\n",
    "ok and a refusing code": "echo 'outcome: ok'\nexit 1\n",
    "nothing at all": "exit 0\n",
}
# What an operator is told that the command refused, and the words an assumption would use.
ASSUMPTIONS = ("does not know", "A field", "A key")


class TheInstallerAsksTheRelease(Fixture):
    def ask(self, policy: Path, **more: Any) -> str:
        """What the installer prints for `policy`; the lines are the test's, not the run's.

        The command line's own directories and the database are the fixture's:
        the real ones are this machine's.
        """

        with_what = [
            "--admin-file",
            str(more.pop("admin_file", self.root / "ui-admin.conf")),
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
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            installer._verify_objects(
                Path(sys.executable),
                more.pop("lib", SOURCE),
                policy,
                release_id="rel",
                secure=False,
                ask_with=with_what,
                **more,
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
            (
                {RESERVATIONS_PATH: NEWER_RESERVATIONS},
                "reservations of cluster alpha",
                "future_key",
            ),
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
            for assumed in ASSUMPTIONS:
                self.assertNotIn(assumed, said)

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
            "install-release: read 1 object, 1 network description, 1 cluster settings file and "
            "0 reservations files in 1 cluster",
            printed,
        )
        # The installer has no interface here: the drafts are not its, and it says what it did not ask.
        self.assertIn(
            "install-release: not asked: drafts and saved changes (no interface database",
            printed,
        )
        self.assertNotIn("0 drafts", printed)
        self.assertNotIn("outcome", printed)

    def test_a_manager_without_a_policy_says_that_it_asked_nothing(self) -> None:
        printed = self.said(self.root / "none.yaml")
        self.assertIn("install-release: skipped  no readable", printed)

    def test_a_cluster_that_could_not_be_read_is_named_and_not_called_clean(self) -> None:
        printed = self.said(self.committed(NEWER, detached=True))
        self.assertIn("skipped cluster alpha: the repository is not on a branch", printed)
        self.assertIn("read 0 objects", printed)

    def test_the_files_of_the_command_line_are_asked_and_a_refusal_of_them_stops_the_install(
        self,
    ) -> None:
        """G01: a path list, a blocklist, a profile and the BMC state are the command line's own."""

        policy = self.committed(TREE)
        self.path_list(newer=True)
        with self.assertRaises(installer.InstallError) as raised:
            self.ask(policy)
        said = str(raised.exception)
        self.assertIn("refused path lists in", said)
        self.assertIn("current is not moved", said)

    def test_every_stop_of_the_installer_says_a_way_out_that_works_for_what_it_stops_on(
        self,
    ) -> None:
        """I03: the installer has no draft or saved change to stop on, so it says nothing of discarding."""

        policy_tree = self.committed(TREE)
        self.path_list(newer=True)
        for held in (
            self.committed({**TREE, NETWORK_PATH: NEWER_NETWORK}),
            self.committed({**TREE, RESERVATIONS_PATH: NEWER_RESERVATIONS}),
            policy_tree,
        ):
            with self.subTest(str(held)), self.assertRaises(installer.InstallError) as raised:
                self.ask(held)
            said = str(raised.exception)
            self.assertIn("corrected and published", said)
            self.assertIn(
                "A list, a profile or a BMC (its account goes with it) is to be removed", said
            )
            self.assertIn("a state file moved aside", said)
            self.assertIn("or the release that runs stays", said)
            self.assertNotIn("discarded", said)
            self.assertNotIn("published or", said)

    def test_a_saved_change_is_named_and_does_not_stop_the_install(self) -> None:
        """H02: a command-line downgrade reads a saved change only at a publish, with `load_written`."""

        policy = self.committed(TREE)
        env = self.database(
            rows_json(
                path_lists=[saved_list("contains")],
                drafts=[{"cluster": "alpha", "name": "blog", "stage": "saved", "yaml": NEWER}],
            )
        )
        with mock.patch.dict(os.environ, {"PATH": env["PATH"]}):
            printed = self.ask(policy)
        self.assertIn(
            "install-release: will be refused at publish until corrected: "
            "blog in cluster alpha (saved)",
            printed,
        )
        self.assertNotIn("saved path list", printed)
        self.assertNotIn("refused blog", printed.replace("will be refused", ""))

    def test_a_database_that_does_not_answer_does_not_stop_the_install(self) -> None:
        """H01: the command line needs nothing the interface keeps; every way it can fail is a note."""

        policy = self.committed(TREE)
        broken = self.root / "bad.conf"
        broken.write_text("X=1\n")
        cases: dict[str, tuple[str, bool, Path | None]] = {
            "psql fails": (rows_json(), True, None),
            "an answer that is not JSON": ("not json", False, None),
            "an admin file that is not the grammar": (rows_json(), False, broken),
        }
        for what, (rows, fails, admin) in cases.items():
            with self.subTest(what):
                env = self.database(rows, fails=fails)
                with mock.patch.dict(os.environ, {"PATH": env["PATH"]}):
                    printed = self.ask(policy, **({"admin_file": admin} if admin else {}))
                self.assertIn(
                    "install-release: not asked: saved changes (asking the database failed: ",
                    printed,
                )

    def test_a_database_that_does_not_answer_in_time_does_not_stop_the_install(self) -> None:
        stub = self.root / "bin"
        stub.mkdir(exist_ok=True)
        (stub / "psql").write_text("#!/bin/bash\nexec sleep 20\n")
        (stub / "psql").chmod(0o755)
        (self.root / "ui-admin.conf").write_text("DB_NAME=d\nDB_ROLE=r\n")
        # The command is another process, so its time limit is set where it is read.
        lib = self.release_copy("quick", stored_documents="DATABASE_SECONDS = 1\n")
        env = {"PATH": f"{stub}:{os.environ['PATH']}"}
        with mock.patch.dict(os.environ, env):
            printed = self.ask(self.committed(TREE), lib=lib)
        self.assertIn("asking the database failed: no answer within 1 s", printed)

    def test_a_document_the_running_release_refuses_too_does_not_hold_the_install_back(
        self,
    ) -> None:
        policy = self.committed({**TREE, PROXY + "shop.yaml": NEWER})
        # The running release is any other tree this interpreter reads: here the editable install's.
        printed = self.ask(policy, running_lib=self.root)
        self.assertIn("refused by both", printed)

    def test_a_release_installed_again_is_not_asked_against_itself(self) -> None:
        """G05: `apt install --reinstall` and `dpkg --configure -a` install the release that is current."""

        policy = self.committed({**TREE, PROXY + "shop.yaml": NEWER})
        for same in (SOURCE, self.linked(SOURCE)):
            with self.subTest(str(same)):
                printed = self.ask(policy, running_lib=same, running_name="rel")
                self.assertIn("nothing to compare", printed)
                self.assertIn("refused by both", printed)

    def linked(self, target: Path) -> Path:
        link = self.root / "same-lib"
        link.unlink(missing_ok=True)
        link.symlink_to(target)
        return link

    def test_an_answer_that_is_not_the_commands_is_not_a_refusal_or_a_yes(self) -> None:
        """G02: Python ends with 1 on a crash; the installer acts on the command's word and its code."""

        for what, program in {
            "a crash": "def main(argv):\n    raise RuntimeError('boom')\n",
            "a refusal without its word": "def main(argv):\n    print('refused shop: x')\n    return 1\n",
            "its word and another code": (
                "def main(argv):\n    print('outcome: refused')\n    return 0\n"
            ),
            "a usage error": "def main(argv):\n    return 2\n",
            "ok and a refusing code": "def main(argv):\n    print('outcome: ok')\n    return 1\n",
        }.items():
            with self.subTest(what):
                lib = self.root / f"lib-{len(what)}-{abs(hash(what)) % 997}"
                (lib / "haprion").mkdir(parents=True)
                (lib / "haprion" / "__init__.py").write_text("")
                (lib / "haprion" / "stored_documents.py").write_text(program)
                with self.assertRaises(installer.InstallError) as raised:
                    self.ask(self.committed(TREE), lib=lib)
                said = str(raised.exception)
                self.assertIn("could not be asked about the stored documents", said)
                self.assertNotIn("cannot read the stored documents", said)
                self.assertNotIn("cannot read the runtime policy", said)

    def test_a_fault_of_the_asking_is_never_a_refusal_of_the_policy(self) -> None:
        """G03 on the installer: the release counts and is asked, and a fault is that it could not be asked."""

        from tests.test_stored_documents import faults

        for name in faults():
            with self.subTest(name):
                lib = self.release_copy(f"rel-{name}", **self.raising(name))
                with self.assertRaises(installer.InstallError) as raised:
                    self.ask(self.committed(TREE), lib=lib)
                said = str(raised.exception)
                self.assertIn("could not be asked about the stored documents", said)
                self.assertNotIn("cannot read the runtime policy in force", said)
                self.assertNotIn("refused the runtime policy", said)

    def test_every_text_names_the_release_it_is_about(self) -> None:
        """G07 on the installer: the release installed is the target and the counter, the other the one that runs."""

        lib = self.root / "recording-lib"
        (lib / "haprion").mkdir(parents=True)
        (lib / "haprion" / "__init__.py").write_text("")
        (lib / "haprion" / "stored_documents.py").write_text(
            "def main(argv):\n"
            f"    open({str(self.root / 'argv')!r}, 'w').write(' '.join(argv))\n"
            "    print('outcome: ok')\n    return 0\n"
        )
        self.ask(self.committed(TREE), lib=lib, running_lib=self.root, running_name="rel-now")
        argv = (self.root / "argv").read_text().split(" --")
        said = {part.split(" ", 1)[0]: part.split(" ", 1)[1] for part in argv if " " in part}
        self.assertEqual(said["target-name"], "release rel")
        self.assertEqual(said["counter-name"], "release rel")
        self.assertEqual(said["running-name"], "rel-now")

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
        # Root, as the command line's helpers are: nobody else's account reads the files it asks.
        self.assertNotIn("--ask-as", text)
        self.assertIn('"--cli"', text)


def script_run(
    script: str, *, env: Mapping[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", "-c", script],  # noqa: S607 - bash on PATH
        capture_output=True,
        text=True,
        check=False,
        env=env or os.environ,
    )


class WhatTheCallersDoWithTheAnswer(Fixture):
    """The two scripts, each run on its own step and the function they share, with a target that is this tree's."""

    PRELUDE = (
        "set -Eeuo pipefail\n"
        'step() { echo "== $*"; }; log() { echo "$*"; }; die() { echo "ERROR: $*" >&2; exit 1; }\n'
    )

    def account(self) -> str:
        return pwd.getpwuid(os.geteuid()).pw_name

    def function(self, path: Path = ROLLBACK) -> str:
        found = FUNCTION.search(path.read_text())
        if found is None:
            self.fail(f"{path.name} has no stored_documents_check")
        # Run over root-owned files, the script asks for `secure`; a test is neither. The admin file is the fixture's.
        return (
            found.group(0)
            .replace("--secure", "--plain")
            .replace(
                "--rows-from-database",
                f"--rows-from-database --admin-file {shlex.quote(str(self.root / 'ui-admin.conf'))}",
            )
        )

    def impostor(self, program: str, name: str = "impostor") -> Path:
        """A command in place of the counter that does not say what the real one says."""

        path = self.root / name
        path.write_text("#!/bin/bash\n" + program)
        path.chmod(0o755)
        return path

    def recorder(self) -> Path:
        """A counter that only records what it was asked, as which account, and says ok."""

        return self.impostor(
            f'printf "%s\\n" "$@" > {shlex.quote(str(self.root / "argv"))}\necho "outcome: ok"\n',
            "recorder",
        )


class TheInterfaceRollbackAsksTheRelease(WhatTheCallersDoWithTheAnswer):
    def step(self) -> str:
        text = ROLLBACK.read_text()
        start = text.index('step "Can the target read the stored documents?"')
        return text[start : text.index('step "Switching"', start)]

    def run_step(
        self,
        policy: Path,
        rows: str,
        *,
        target: Path | None = None,
        running: Path | None = None,
        psql_fails: bool = False,
        enumerator: Path | None = None,
        prelude: str = "",
    ) -> subprocess.CompletedProcess[str]:
        """The script's own step and function, with a target whose model is this tree's."""

        wrapper = self.interpreter("packaged-python")
        env = self.database(rows, fails=psql_fails)
        link = self.root / "current"
        (link / "venv" / "bin").mkdir(parents=True, exist_ok=True)
        if running is not None:
            (link / "venv" / "bin" / "python").symlink_to(running)
        script = (
            self.PRELUDE
            + f"WEB_USER={self.account()}\n"
            + prelude
            + self.function()
            + f"target=old; current=cur; packaged=new; target_python={shlex.quote(str(target or wrapper))}\n"
            f"packaged_python={shlex.quote(str(enumerator or wrapper))}; link={shlex.quote(str(link))}\n"
            + self.step().replace("/etc/haprion/runtime-policy.yaml", str(policy))
        )
        return script_run(script, env=env)

    def test_a_tree_and_rows_the_target_reads_let_the_rollback_go_on(self) -> None:
        done = self.run_step(self.committed(TREE), rows_json())
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("ok       old reads the stored documents", done.stdout)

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
                self.assertIn("nothing was switched", done.stderr)
                self.assertIn("correct it, publish it or discard it", " ".join(done.stderr.split()))
                self.assertNotIn("back past", done.stderr)
                for assumed in ASSUMPTIONS:
                    self.assertNotIn(assumed, done.stderr)

    def test_a_saved_fragment_stops_a_prefix_only_target_before_switching(self) -> None:
        target = self.fake_target("older", path_lists="def path_list(name, paths): pass\n")
        done = self.run_step(
            self.committed(TREE),
            rows_json(path_lists=[saved_list("contains")]),
            target=target,
            running=self.interpreter("running-python"),
        )
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("refused saved path list scanners", done.stdout)
        self.assertIn("nothing was switched", done.stderr)

    def test_the_reservations_are_not_the_interfaces_and_do_not_stop_its_rollback(self) -> None:
        """H04: the interface's processes never read them; only the command line does."""

        done = self.run_step(
            self.committed({**TREE, RESERVATIONS_PATH: NEWER_RESERVATIONS}), rows_json()
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertNotIn("reservations", done.stdout)

    def test_a_document_the_running_release_refuses_too_does_not_stop_it(self) -> None:
        policy = self.committed(TREE)
        rows = drafts(("alpha", "blog", "saved", NEWER))
        done = self.run_step(policy, rows, running=self.fake_target("running-python"))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("refused by both, not held back: blog in cluster alpha (saved)", done.stdout)
        self.assertIn("partly", done.stdout)
        self.assertNotRegex(done.stdout, r"\bok\b")

    def test_a_saved_change_only_a_write_refuses_is_said_and_the_rollback_goes_on(self) -> None:
        """G04: the target's editor opens it and corrects it; only a publish refuses it."""

        document = SHOP.replace("routes:", "allow_from: [192.0.2.1/24]\nroutes:")
        done = self.run_step(self.committed(TREE), drafts(("alpha", "blog", "saved", document)))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn(
            "will be refused at publish until corrected: blog in cluster alpha", done.stdout
        )
        self.assertIn("partly", done.stdout)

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
        self.assertIn("nothing was switched", done.stderr)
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
        self.assertNotIn("publish it", done.stderr)

    def test_a_fault_of_the_command_is_not_taken_for_a_refusal_or_a_yes(self) -> None:
        """G02: the code Python gives for a crash is the code of a refused document, and of a refused policy."""

        for what, program in IMPOSTORS.items():
            with self.subTest(what):
                done = self.run_step(
                    self.committed(TREE), rows_json(), enumerator=self.impostor(program)
                )
                self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                self.assertIn("old could not be asked about the stored documents", done.stderr)
                self.assertNotIn("cannot read the stored documents", done.stderr)
                self.assertNotIn("refuses the runtime policy", done.stderr)

    def test_a_fault_of_the_asking_is_the_same_in_the_policy_as_in_a_reader(self) -> None:
        """G03 on the rollback: each exception the program reads as "could not ask"."""

        from tests.test_stored_documents import faults

        for name in faults():
            with self.subTest(name):
                lib = self.release_copy(f"target-{name}", **self.raising(name))
                done = self.run_step(
                    self.committed(TREE),
                    rows_json(),
                    target=self.interpreter("target-python", source=lib),
                )
                self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                self.assertIn("old could not be asked about the stored documents", done.stderr)
                self.assertNotIn("refuses the runtime policy", done.stderr)

    def test_a_command_that_is_cut_off_by_its_time_limit_is_not_a_yes(self) -> None:
        done = self.run_step(
            self.committed(TREE), rows_json(), prelude="timeout() { return 124; }\n"
        )
        self.assertEqual(done.returncode, 1)
        self.assertIn("old could not be asked about the stored documents", done.stderr)

    def test_a_database_that_does_not_answer_stops_it_saying_so(self) -> None:
        done = self.run_step(self.committed(TREE), "", psql_fails=True)
        self.assertEqual(done.returncode, 1)
        self.assertIn("the database did not say its drafts and saved changes", done.stdout)
        self.assertIn("old could not be asked about the stored documents", done.stderr)

    def test_an_outcome_the_command_did_not_say_is_not_taken_for_a_yes(self) -> None:
        done = self.run_step(self.committed(TREE), "[]")
        self.assertEqual(done.returncode, 1)
        self.assertIn("the rows from the database could not be read", done.stdout)
        self.assertIn("could not be asked", done.stderr)

    def test_the_question_is_the_modules_and_the_two_tables_are_not_in_bash(self) -> None:
        for path in (LIB, ROLLBACK, UPDATE):
            with self.subTest(path.name):
                self.assertNotIn("proxy_draft", path.read_text())
                self.assertNotIn("cluster_change", path.read_text())

    def test_the_target_is_asked_as_the_account_that_reads_the_documents(self) -> None:
        """G11: the web account, named by the interface's own files, for the rollback and the update."""

        recorder = self.recorder()
        done = self.run_step(self.committed(TREE), rows_json(), enumerator=recorder)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        argv = (self.root / "argv").read_text().split()
        self.assertEqual(argv[argv.index("--ask-as") + 1], self.account())
        self.assertIn("--rows-from-database", argv)
        # The names the lines call the releases by.
        self.assertEqual(argv[argv.index("--target-name") + 1], "old")
        self.assertEqual(argv[argv.index("--counter-name") + 1], "new")

    def test_the_web_account_is_the_one_the_units_and_the_accounts_file_name(self) -> None:
        accounts = (ROOT / "install/manager-accounts.sh").read_text()
        unit = (ROOT / "install/platform/examples/haprion-web.service.example").read_text()
        named = re.search(r"^WEB_USER=(\S+)$", ROLLBACK.read_text(), re.M)
        self.assertIsNotNone(named)
        self.assertIn(f"readonly WEB_USER={named.group(1)}\n", accounts)  # type: ignore[union-attr]
        self.assertIn(f"User={named.group(1)}\n", unit)  # type: ignore[union-attr]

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


class TheUpdateAsksTheRelease(WhatTheCallersDoWithTheAnswer):
    """The package's own activation: the candidate counts and is asked, before the dump and the migration."""

    def step(self) -> str:
        text = UPDATE.read_text()
        start = text.index('step "Can ${release_id} read the stored documents?"')
        return text[start : text.index("# A dump before a schema change", start)]

    def accepting(self) -> Path:
        """A release that is running and reads what the candidate refuses."""

        return self.fake_target(
            "old-python", proxy_model="def load_proxy(name, document):\n    return None\n"
        )

    def run_step(
        self,
        policy: Path,
        rows: str,
        *,
        running: Path | None = None,
        enumerator: Path | None = None,
        current_release: str = "old",
    ) -> subprocess.CompletedProcess[str]:
        env = self.database(rows)
        ui = self.root / "ui"
        for release in ("cand", "old"):
            (ui / "releases" / release / "venv" / "bin").mkdir(parents=True, exist_ok=True)
        wrapper = enumerator or self.interpreter("cand-python")
        for release, python in (
            ("cand", wrapper),
            ("old", running or self.interpreter("old-python")),
        ):
            link = ui / "releases" / release / "venv" / "bin" / "python"
            link.unlink(missing_ok=True)
            link.symlink_to(python)
        (ui / "current").unlink(missing_ok=True)
        (ui / "current").symlink_to(ui / "releases" / current_release)
        script = (
            self.PRELUDE
            + f"WEB_USER={self.account()}\nUI_ROOT={ui}\nrelease_id=cand\ncurrent={ui / 'current'}\n"
            + self.function(LIB)
            + self.step().replace("/etc/haprion/runtime-policy.yaml", str(policy))
        )
        return script_run(script, env=env)

    def test_a_tree_and_rows_the_candidate_reads_let_the_update_go_on(self) -> None:
        done = self.run_step(self.committed(TREE), rows_json())
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("ok       cand reads the stored documents", done.stdout)

    def test_what_the_candidate_refuses_stops_it_and_says_what_stands(self) -> None:
        done = self.run_step(
            self.committed({**TREE, PROXY + "shop.yaml": NEWER}),
            rows_json(),
            running=self.accepting(),
        )
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("refused shop in cluster alpha:", done.stdout)
        self.assertIn("nothing was migrated or switched", done.stderr)
        for assumed in ASSUMPTIONS:
            self.assertNotIn(assumed, done.stderr)

    def test_a_fault_of_the_asking_is_the_same_in_the_policy_as_in_a_reader(self) -> None:
        """G03 on the update: the candidate counts and is asked, and a fault is never a refusal."""

        from tests.test_stored_documents import faults

        for name in faults():
            with self.subTest(name):
                lib = self.release_copy(f"cand-{name}", **self.raising(name))
                done = self.run_step(
                    self.committed(TREE),
                    rows_json(),
                    enumerator=self.interpreter("cand-python", source=lib),
                )
                self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                self.assertIn("could not be asked about the stored documents", done.stderr)
                self.assertNotIn("refuses the runtime policy", done.stderr)
                self.assertNotIn("cannot read the stored documents", done.stderr)

    def test_the_release_that_runs_is_not_asked_against_itself(self) -> None:
        """G05 on the update: `current` and the release it points at are two paths to one release."""

        ui = self.root / "ui"
        done = self.run_step(
            self.committed({**TREE, PROXY + "shop.yaml": NEWER}),
            rows_json(),
            running=ui / "releases" / "cand" / "venv" / "bin" / "python",
            current_release="cand",
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("nothing to compare", done.stdout)
        self.assertIn("refused by both", done.stdout)

    def test_a_fault_of_the_command_is_not_taken_for_a_refusal_or_a_yes(self) -> None:
        for what, program in IMPOSTORS.items():
            with self.subTest(what):
                done = self.run_step(
                    self.committed(TREE), rows_json(), enumerator=self.impostor(program)
                )
                self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                self.assertIn("could not be asked about the stored documents", done.stderr)
                self.assertNotIn("cannot read the stored documents", done.stderr)
                self.assertNotIn("refuses the runtime policy", done.stderr)

    def test_the_candidate_is_asked_as_the_web_account_and_named_as_every_release_it_is(
        self,
    ) -> None:
        recorder = self.recorder()
        done = self.run_step(self.committed(TREE), rows_json(), enumerator=recorder)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        argv = (self.root / "argv").read_text().split()
        self.assertEqual(argv[argv.index("--ask-as") + 1], self.account())
        self.assertEqual(argv[argv.index("--target-name") + 1], "cand")
        self.assertEqual(argv[argv.index("--counter-name") + 1], "cand")
        self.assertEqual(argv[argv.index("--running-name") + 1], "old")

    def test_a_stop_leaves_no_trace_of_the_update_no_dump_and_no_migration(self) -> None:
        """G09: an update that is refused again and again must not push the older dumps out."""

        text = UPDATE.read_text()
        first = text.index('if systemctl cat "$WORKER_UNIT"')
        region = text[
            first : text.index('step "Migrating', first)
        ]  # the pauses, the check, the dump
        region = (
            region.replace("/usr/sbin/haprion-drain", "drain")
            .replace("/usr/sbin/haprion-backup", "backup")
            .replace("./migrate", "migrate")
        )
        for refused, wanted in ((True, False), (False, True)):
            with self.subTest("refused" if refused else "read"):
                log = self.root / "calls"
                log.write_text("")
                shop = NEWER if refused else SHOP
                policy = self.committed({**TREE, PROXY + "shop.yaml": shop})
                script = (
                    self.PRELUDE
                    + f"WEB_USER={self.account()}\nUI_ROOT={self.root / 'ui'}\nrelease_id=cand\n"
                    f"current={self.root / 'ui' / 'current'}\nWORKER_UNIT=x\n"
                    f'drain() {{ echo "drain $*" >> {shlex.quote(str(log))}; }}\n'
                    f'backup() {{ echo "backup $*" >> {shlex.quote(str(log))}; }}\n'
                    "systemctl() { return 0; }\n"
                    f'migrate() {{ echo "migrate $*" >> {shlex.quote(str(log))}; case "$*" in *current) echo a;; *) echo b;; esac; }}\n'
                    + self.function(LIB)
                    + region.replace("/etc/haprion/runtime-policy.yaml", str(policy))
                )
                ui = self.root / "ui"
                for release in ("cand", "old"):
                    (ui / "releases" / release / "venv" / "bin").mkdir(parents=True, exist_ok=True)
                for release in ("cand", "old"):
                    link = ui / "releases" / release / "venv" / "bin" / "python"
                    link.unlink(missing_ok=True)
                    link.symlink_to(
                        self.accepting()
                        if refused and release == "old"
                        else self.interpreter(f"{release}-python")
                    )
                current = ui / "current"
                current.unlink(missing_ok=True)
                current.symlink_to(ui / "releases" / "old")
                done = script_run(script, env=self.database(rows_json()))
                calls = log.read_text()
                self.assertEqual(done.returncode, 0 if wanted else 1, done.stdout + done.stderr)
                self.assertIn("drain pause", calls)
                self.assertEqual("backup dump-before-migration" in calls, wanted, calls)
                self.assertNotIn("migrate cand\n", calls)

    def test_the_update_asks_after_the_first_pause_and_before_the_dump_and_anything_moves(
        self,
    ) -> None:
        """G09, D02: asked when the claims are held and before the dump; a refusal costs nothing."""

        text = UPDATE.read_text()
        asked = text.index('step "Can ${release_id} read the stored documents?"')
        first_pause = text.index('/usr/sbin/haprion-drain pause --wait "${DRAIN_SECONDS:-900}"')
        self.assertLess(first_pause, asked)
        self.assertLess(asked, text.index("dump-before-migration"))
        self.assertLess(asked, text.index('step "Migrating from the prepared release"'))
        self.assertLess(asked, text.index('./install-ui-release --held "$release_id"'))
        self.assertIn('"${current}/venv/bin/python"', text[asked : text.index('step "Migrating')])

    def test_the_update_says_what_stands_when_the_check_refuses_it(self) -> None:
        text = UPDATE.read_text()
        body = text[text.index('step "Can ${release_id} read the stored documents?"') :]
        body = body[: body.index("# A dump before a schema change")]
        for word in ("policy)", "refused)", "*)"):
            self.assertIn(word, body)
        self.assertEqual(body.count("nothing was migrated or switched"), 3)
        # `where_it_stands` ends every failed update with the dpkg command.
        self.assertIn("sudo dpkg --configure -a", text)
        self.assertNotIn("back past", body)
        for assumed in ASSUMPTIONS:
            self.assertNotIn(assumed, body)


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

    def test_no_callers_stop_text_assumes_a_cause(self) -> None:
        """G04: a refusal by a stricter rule is not "a field the target does not know"."""

        def between(path: Path, start: str, end: str) -> str:
            text = path.read_text()
            begin = text.index(start)
            return text[begin : text.index(end, begin)]

        stops = {
            "rollback": between(ROLLBACK, 'step "Can the target read', 'step "Switching"'),
            "update": between(
                UPDATE, 'step "Can ${release_id} read', "# A dump before a schema change"
            ),
            "installer": between(INSTALLER, "def _verify_objects(", "def _verify_node_package("),
        }
        for what, text in stops.items():
            with self.subTest(what):
                self.assertIn("could not be asked", text)
                for assumed in ASSUMPTIONS:
                    self.assertNotIn(assumed, text)

    def test_every_caller_acts_on_the_commands_own_word_and_not_on_its_code_alone(self) -> None:
        """G02: bash reads a verdict and not `$?`; the installer reads the last line with the code."""

        for path in (LIB, ROLLBACK):
            function = FUNCTION.search(path.read_text())
            self.assertIsNotNone(function)
            self.assertIn("STORED_VERDICT", function.group(0))  # type: ignore[union-attr]
        for path in (ROLLBACK, UPDATE):
            text = path.read_text()
            self.assertIn('case "$STORED_VERDICT" in', text)
            self.assertNotIn("asked=$?", text)
        self.assertIn("def _verdict(", INSTALLER.read_text())
        self.assertIn("_verdict(completed.returncode, lines)", INSTALLER.read_text())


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
    """D05, G13: a Python started with -c, -m or - looks in the working directory unless it is isolated."""

    #
    # A command word, and the flags that follow it. A Python is found by its name,
    # or by how it is started and not by what a variable is called: `-I` and `-m`
    # first among the flags, and `-c` or `-` where the program is Python text (the
    # lines after it say `import`, `print(`, a heredoc named PY ...).
    #
    WORD = re.compile(
        r"""(?<![\w.$-])("?\$\{?\w+\}?"?|(?:\S*/)?python[0-9.]*\}?"?)(?=[ \t]+-\S*)"""
    )
    PROGRAM = re.compile(
        r"\bimport\b|print\(|sys\.argv|<<-?\s*'?PY|\bfrom \w+ import\b|raise SystemExit"
    )

    @classmethod
    def starts(cls, lines: list[str]) -> tuple[int, list[str]]:
        """(how many Python starts, and those that are neither isolated nor after a `cd`)."""

        found = 0
        missing: list[str] = []
        for number, line in enumerate(lines, 1):
            if line.lstrip().startswith("#"):
                continue
            for match in cls.WORD.finditer(line):
                flags: list[str] = []
                for token in line[match.end() :].split():
                    if not token.startswith("-"):
                        break
                    flags.append(token)
                first = flags[0]
                short = [flag[1:] for flag in flags if not flag.startswith("--")]
                named = "python" in match.group(1)
                by_flag = "I" in "".join(short[:1]) or short[:1] == ["m"] or first == "-"
                program = first in {"-c", "-"} and cls.PROGRAM.search(
                    "\n".join(lines[number - 1 : number + 6])
                )
                if not (named or by_flag or program):
                    continue
                if not any(set(flag) & set("cmI") or flag == "" for flag in short):
                    continue
                found += 1
                changed = any(re.match(r"cd\s", earlier) for earlier in lines[: number - 1])
                if not any("I" in flag for flag in short) and not changed:
                    missing.append(f"{number}: {line.strip()[:80]}")
        return found, missing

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
            counted, short = self.starts(lines)
            found += counted
            missing += [f"{path.relative_to(ROOT)}:{line}" for line in short]
        self.assertGreater(found, 30, "the scan found too few interpreters to be trusted")
        self.assertEqual(missing, [])

    def test_a_python_without_the_flag_is_found_whatever_its_variable_is_called(self) -> None:
        """G13: the old scan saw only variables with "python" in the name."""

        for line in (
            '"$enumerator" -m haprion.stored_documents check',
            "\"${interp}\" -c 'import sys; print(1)'",
            "\"$1\" - <<'PY'",
            'result="$("$tool" -m json.tool < "$file")"',
            "/usr/bin/python3 -c 'print(1)'",
            "python3 -m venv /x",
        ):
            with self.subTest(line):
                found, missing = self.starts([line])
                self.assertEqual((found, len(missing)), (1, 1), line)
        for line in (
            '"$enumerator" -I -m haprion.stored_documents check',
            '"$how" -d "$database" -c "select count(*) from t"',
            '"$CLUSTER_CONFIG" -c "$1" --field nodes',
        ):
            with self.subTest(line):
                self.assertEqual(self.starts([line])[1], [], line)

    def test_a_change_of_directory_before_the_start_excuses_the_missing_flag(self) -> None:
        self.assertEqual(self.starts(["cd /opt/x", '"$tool" -m json.tool'])[1], [])


if __name__ == "__main__":
    unittest.main()
