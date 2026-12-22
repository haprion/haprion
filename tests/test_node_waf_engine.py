"""The node's WAF engine steps, exercised as the shell they actually are.

The functions are extracted from `install/node/haprion-pull-deploy` verbatim and
run with `systemctl`, `journalctl`, `ss` and the engine replaced by recording
stubs - the same method as the keepalived step. The engine's own answers are
the lines it was measured to log (2026-10-02, Coraza SPOA v0.9.0):
"Configuration successfully reloaded" and "Failed to reload configuration".

What this does not prove is systemd itself - DynamicUser, the unit's sandbox,
the journal reaching the unit's lines. That is measured on the first node.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

SCRIPT = Path(__file__).resolve().parents[1] / "install" / "node" / "haprion-pull-deploy"
FUNCTIONS = (
    "waf_name",
    "validate_waf_candidate",
    "waf_listening",
    "waf_journal",
    "sync_waf_engine",
    "sync_waf_engines",
    "replace_file",
    "take_vpatch_rules",
)

#
# systemctl answers from the state in the environment and records every call;
# a reload appends the engine's answer to the journal, as the real engine does.
#
SYSTEMCTL = """#!/bin/bash
echo "systemctl $*" >> "$RECORD"
quiet=""
[[ "$2" == --quiet ]] && quiet=1
case "$1" in
    is-active) [[ "${ACTIVE:-0}" == 1 ]] ;;
    is-enabled) [[ "${ENABLED:-0}" == 1 ]] ;;
    reload) [[ -z "${REPLY_LINE:-}" ]] || echo "$REPLY_LINE" >> "$JOURNAL"; exit "${RELOAD_EXIT:-0}" ;;
    show) echo "${NAMESPACE:-}" ;;
    *) exit "${SYSTEMCTL_EXIT:-0}" ;;
esac
"""
JOURNALCTL = """#!/bin/bash
echo "journalctl $*" >> "$RECORD"
for argument in "$@"; do
    [[ "$argument" == --show-cursor ]] && { echo "-- cursor: s=example"; exit 0; }
done
cat "$JOURNAL" 2>/dev/null || true
"""
SS = """#!/bin/bash
echo "ss $*" >> "$RECORD"
[[ "${LISTEN:-0}" == 1 ]] && echo "LISTEN 0 4096 127.0.0.1:12345 0.0.0.0:* users:((\\"${ENGINE:-coraza}-spoa\\",pid=7,fd=3))"
[[ "${LISTEN:-0}" == other ]] && echo "LISTEN 0 4096 127.0.0.1:12345 0.0.0.0:* users:((\\"python3\\",pid=8,fd=3))"
exit 0
"""
ENGINE = """#!/bin/bash
echo "engine $*" >> "$RECORD"
exit "${VALIDATE_EXIT:-0}"
"""


#
# Ownership takes root. A full disk is the source named in the environment:
# half the file, and the exit status that says so.
#
INSTALL = """install() {
    if [[ -n "${INSTALL_FAILS:-}" && "${@: -2:1}" == *"$INSTALL_FAILS" ]]; then
        echo half > "${@: -1}"
        return 1
    fi
    cp "${@: -2:1}" "${@: -1}"
}"""


def extract(name: str, text: str) -> str:
    found = re.search(rf"^{name}\(\) \{{.*?^\}}$", text, re.DOTALL | re.MULTILINE)
    assert found, f"{name} is no longer where the test extracts it from"
    return found.group(0)


class TheWafEngineSteps(unittest.TestCase):
    def setUp(self) -> None:
        text = SCRIPT.read_text()
        self.functions = "\n".join(extract(name, text) for name in FUNCTIONS)
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        for name, body in (("systemctl", SYSTEMCTL), ("journalctl", JOURNALCTL), ("ss", SS)):
            (self.bin / name).write_text(body)
            (self.bin / name).chmod(0o755)
        self.sbin = self.root / "sbin"
        self.sbin.mkdir()
        for name in ("coraza", "vpatch"):
            (self.sbin / f"{name}-spoa").write_text(ENGINE)
            (self.sbin / f"{name}-spoa").chmod(0o755)
        self.rules = self.root / "vpatch"
        self.validate = self.root / "validate"
        self.validate.mkdir()
        self.current = self.root / "current"
        self.current.mkdir()
        self.candidate = self.root / "candidate"
        self.candidate.mkdir()
        self.record = self.root / "record"
        self.journal = self.root / "journal"

    def with_rules(self, release: Path, engine: str = "coraza") -> None:
        (release / "waf").mkdir(exist_ok=True)
        (release / "waf" / f"{engine}.yaml").write_text(
            "bind: 127.0.0.1:12345\napplications:\n  - Include /etc/haproxy/vpatch/*.conf\n"
        )

    def run_step(
        self, call: str, *, sbin: Path | None = None, **environment: str
    ) -> tuple[int, str]:
        script = self.root / "step.sh"
        script.write_text(
            "set -Eeuo pipefail\n"
            'log() { echo "$*"; }\n'
            f'CURRENT="{self.current}"\n'
            f'WAF_SBIN="{sbin or self.sbin}"\n'
            f'VALIDATE="{self.validate}"\n'
            f'VPATCH_RULES="{self.rules}"\n'
            f'VPATCH_PENDING="{self.root}/vpatch.pending"\n'
            f"{INSTALL}\n"
            "WAF_WAIT_SECONDS=1\n"
            f"{self.functions}\n"
            f"{call}\n"
        )
        finished = subprocess.run(
            ["/bin/bash", str(script)],
            capture_output=True,
            text=True,
            env={
                "PATH": f"{self.bin}:/usr/bin:/bin",
                "RECORD": str(self.record),
                "JOURNAL": str(self.journal),
                **environment,
            },
            check=False,
            timeout=30,
        )
        return finished.returncode, finished.stdout

    def calls(self) -> str:
        return self.record.read_text() if self.record.exists() else ""

    # - validation -----------------------------------------------------------

    def test_a_candidate_without_rules_is_not_shown_to_the_engine(self) -> None:
        code, _ = self.run_step(f'validate_waf_candidate "{self.candidate}"')

        self.assertEqual(code, 0)
        self.assertEqual(self.calls(), "")

    def test_rules_on_a_node_without_the_engine_are_refused(self) -> None:
        self.with_rules(self.candidate)

        code, output = self.run_step(
            f'validate_waf_candidate "{self.candidate}"', sbin=self.root / "absent"
        )

        self.assertEqual(code, 1)
        self.assertIn("haprion-coraza-spoa", output)

    def test_rules_the_engine_rejects_are_refused(self) -> None:
        self.with_rules(self.candidate)

        code, output = self.run_step(
            f'validate_waf_candidate "{self.candidate}"', VALIDATE_EXIT="1"
        )

        self.assertEqual(code, 1)
        self.assertIn("rejected the candidate rules", output)

    def test_the_engine_compiles_the_candidate_and_not_the_live_rules(self) -> None:
        self.with_rules(self.candidate)

        code, _ = self.run_step(f'validate_waf_candidate "{self.candidate}"')

        self.assertEqual(code, 0)
        self.assertEqual(
            self.calls(), f"engine -validate -config {self.candidate}/waf/coraza.yaml\n"
        )

    # - a release without rules ----------------------------------------------

    def test_without_rules_an_engine_that_never_ran_is_left_alone(self) -> None:
        code, _ = self.run_step("sync_waf_engine coraza 1")

        self.assertEqual(code, 0)
        self.assertNotIn("disable", self.calls())

    def test_without_rules_a_running_engine_is_stopped_and_disabled(self) -> None:
        code, _ = self.run_step("sync_waf_engine coraza 1", ACTIVE="1", ENABLED="1")

        self.assertEqual(code, 0)
        self.assertIn("systemctl disable --quiet --now coraza-spoa.service", self.calls())

    # - a release with rules -------------------------------------------------

    def test_the_first_release_with_rules_starts_and_enables_the_engine(self) -> None:
        self.with_rules(self.current)

        code, output = self.run_step("sync_waf_engine coraza 1", LISTEN="1")

        self.assertEqual(code, 0)
        self.assertIn("systemctl enable --quiet --now coraza-spoa.service", self.calls())
        self.assertIn("sport = :12345", self.calls())
        self.assertIn("The WAF engine is listening", output)

    def test_another_process_on_the_port_is_not_the_engine(self) -> None:
        self.with_rules(self.current)

        code, output = self.run_step("sync_waf_engine coraza 1", LISTEN="other")

        self.assertEqual(code, 1)
        self.assertIn("did not start listening", output)

    def test_an_engine_that_never_listens_fails_the_deploy(self) -> None:
        self.with_rules(self.current)

        code, output = self.run_step("sync_waf_engine coraza 1", LISTEN="0")

        self.assertEqual(code, 1)
        self.assertIn("did not start listening", output)

    def test_a_running_engine_takes_new_rules_when_it_says_so(self) -> None:
        self.with_rules(self.current)

        code, output = self.run_step(
            "sync_waf_engine coraza 1",
            ACTIVE="1",
            ENABLED="1",
            REPLY_LINE='{"level":"info","message":"Configuration successfully reloaded"}',
        )

        self.assertEqual(code, 0)
        self.assertIn("systemctl reload coraza-spoa.service", self.calls())
        self.assertIn("took the new rules", output)

    def test_the_answer_is_read_from_the_journal_the_unit_logs_to(self) -> None:
        # Package revision 2 logs into a namespace; revision 1 into the system journal.
        self.with_rules(self.current)
        for namespace, wanted in (("haprion-waf", "--namespace=haprion-waf -u"), ("", "-u")):
            with self.subTest(namespace=namespace or "system journal"):
                self.record.unlink(missing_ok=True)
                self.journal.unlink(missing_ok=True)
                code, _ = self.run_step(
                    "sync_waf_engine coraza 1",
                    ACTIVE="1",
                    ENABLED="1",
                    NAMESPACE=namespace,
                    REPLY_LINE='{"level":"info","message":"Configuration successfully reloaded"}',
                )
                reads = [c for c in self.calls().splitlines() if c.startswith("journalctl ")]
                self.assertEqual(code, 0)
                self.assertTrue(reads)
                for read in reads:
                    self.assertTrue(
                        read.startswith(f"journalctl {wanted} coraza-spoa.service"), read
                    )

    def test_an_engine_that_keeps_its_old_rules_fails_the_deploy(self) -> None:
        self.with_rules(self.current)

        code, output = self.run_step(
            "sync_waf_engine coraza 1",
            ACTIVE="1",
            ENABLED="1",
            REPLY_LINE='{"level":"error","message":"Failed to reload configuration, using old configuration"}',
        )

        self.assertEqual(code, 1)
        self.assertIn("kept the previous ones", output)

    def test_an_engine_that_says_nothing_fails_the_deploy(self) -> None:
        self.with_rules(self.current)

        code, output = self.run_step("sync_waf_engine coraza 1", ACTIVE="1", ENABLED="1")

        self.assertEqual(code, 1)
        self.assertIn("did not confirm", output)

    def test_an_unchanged_release_does_not_signal_the_engine(self) -> None:
        self.with_rules(self.current)

        code, _ = self.run_step("sync_waf_engine coraza 0", ACTIVE="1", ENABLED="1")

        self.assertEqual(code, 0)
        self.assertNotIn("reload", self.calls())

    def test_a_running_engine_that_is_not_enabled_is_enabled(self) -> None:
        # A person who started it by hand left a node that loses it at reboot.
        self.with_rules(self.current)

        code, _ = self.run_step("sync_waf_engine coraza 0", ACTIVE="1", ENABLED="0")

        self.assertEqual(code, 0)
        self.assertIn("systemctl enable --quiet coraza-spoa.service", self.calls())

    # - the virtual patching engine (B628) ------------------------------------

    TOOK = '{"level":"info","message":"Configuration successfully reloaded"}'
    KEPT = '{"level":"error","message":"Failed to reload configuration, using old configuration"}'

    def new_rules(self, text: str = "SecRule new\n") -> str:
        path = self.root / "fetched.conf"
        path.write_text(text)
        return f'take_vpatch_rules "{path}"'

    def in_force(self, text: str = "SecRule old\n") -> None:
        self.rules.mkdir()
        (self.rules / "rules.conf").write_text(text)

    def pending(self) -> bool:
        return (self.root / "vpatch.pending").exists()

    def test_each_engine_is_validated_with_its_own_file(self) -> None:
        self.with_rules(self.candidate)
        self.with_rules(self.candidate, "vpatch")
        self.in_force()

        code, output = self.run_step(f'validate_waf_candidate "{self.candidate}"')

        self.assertEqual(code, 0, output)
        self.assertEqual(
            self.calls().splitlines(),
            [
                f"engine -validate -config {self.candidate}/waf/{name}.yaml"
                for name in ("coraza", "vpatch")
            ],
        )

    def test_virtual_patching_without_rules_on_the_node_is_refused(self) -> None:
        self.with_rules(self.candidate, "vpatch")

        code, output = self.run_step(f'validate_waf_candidate "{self.candidate}"')

        self.assertEqual((code, self.calls()), (1, ""))
        self.assertIn("haprion-cert-deploy", output)

    def test_the_two_engines_follow_the_release_apart(self) -> None:
        self.with_rules(self.current, "vpatch")

        code, output = self.run_step(
            "sync_waf_engines 1 1", ACTIVE="1", ENABLED="1", REPLY_LINE=self.TOOK
        )

        self.assertEqual(code, 0, output)
        self.assertIn("systemctl disable --quiet --now coraza-spoa.service", self.calls())
        self.assertIn("systemctl reload vpatch-spoa.service", self.calls())

    def test_one_engine_failing_does_not_leave_the_other_undone(self) -> None:
        self.with_rules(self.current)
        self.with_rules(self.current, "vpatch")

        code, _ = self.run_step(
            "sync_waf_engines 1 1", ACTIVE="1", ENABLED="1", REPLY_LINE=self.KEPT
        )

        self.assertEqual(code, 1)
        self.assertIn("reload coraza-spoa.service", self.calls())
        self.assertIn("reload vpatch-spoa.service", self.calls())

    def test_new_patches_reload_their_engine_and_nothing_else(self) -> None:
        self.with_rules(self.current)
        self.with_rules(self.current, "vpatch")
        self.in_force()

        code, output = self.run_step(
            self.new_rules(), ACTIVE="1", ENABLED="1", REPLY_LINE=self.TOOK
        )

        self.assertEqual(code, 0, output)
        self.assertEqual((self.rules / "rules.conf").read_text(), "SecRule new\n")
        self.assertNotIn("coraza", self.calls())
        self.assertNotIn("haproxy", self.calls())
        self.assertFalse(self.pending())
        checked = (self.validate / "vpatch.yaml").read_text()
        self.assertIn(f"Include {self.validate}/vpatch/*.conf", checked)

    def test_patches_the_engine_rejects_never_replace_the_file(self) -> None:
        self.with_rules(self.current, "vpatch")
        self.in_force()

        code, output = self.run_step(self.new_rules(), ACTIVE="1", ENABLED="1", VALIDATE_EXIT="1")

        self.assertEqual(code, 1)
        self.assertIn("left untouched", output)
        self.assertEqual((self.rules / "rules.conf").read_text(), "SecRule old\n")
        self.assertNotIn("reload", self.calls())
        self.assertFalse(self.pending())

    def test_patches_the_running_engine_does_not_take_are_put_back(self) -> None:
        #
        # The stub refuses every reload, so going back is refused too: the file
        # is the old one and the marker stays, and the manager sends them again.
        #
        self.with_rules(self.current, "vpatch")
        self.in_force()

        code, output = self.run_step(
            self.new_rules(), ACTIVE="1", ENABLED="1", REPLY_LINE=self.KEPT
        )

        self.assertEqual(code, 1)
        self.assertEqual((self.rules / "rules.conf").read_text(), "SecRule old\n")
        self.assertIn("could not be returned", output)
        self.assertTrue(self.pending())

    def test_patches_that_could_not_be_written_never_replace_the_file(self) -> None:
        """Review 2026-12-22, V01: `|| exit 1` turns `set -e` off inside the function."""

        self.with_rules(self.current, "vpatch")
        self.in_force()
        for pending in (False, True):
            with self.subTest(pending=pending):
                if pending:
                    (self.root / "vpatch.pending").touch()
                code, output = self.run_step(
                    f"{self.new_rules()} || exit 1",
                    ACTIVE="1",
                    ENABLED="1",
                    REPLY_LINE=self.TOOK,
                    INSTALL_FAILS="fetched.conf",
                )
                self.assertEqual(code, 1)
                self.assertIn("could not be written", output)
                self.assertEqual((self.rules / "rules.conf").read_text(), "SecRule old\n")
                self.assertEqual([p.name for p in self.rules.iterdir()], ["rules.conf"])
                self.assertNotIn("reload", self.calls())
                # The engine still has not taken the file an earlier run left.
                self.assertEqual(self.pending(), pending)

    def test_previous_patches_that_could_not_be_put_back_leave_the_marker(self) -> None:
        self.with_rules(self.current, "vpatch")
        self.in_force()

        code, output = self.run_step(
            f"{self.new_rules()} || exit 1",
            ACTIVE="1",
            ENABLED="1",
            REPLY_LINE=self.KEPT,
            INSTALL_FAILS="previous.conf",
        )

        self.assertEqual(code, 1)
        self.assertIn("could not be returned", output)
        self.assertEqual((self.rules / "rules.conf").read_text(), "SecRule new\n")
        self.assertEqual(self.calls().count("systemctl reload"), 1)
        self.assertTrue(self.pending())

    def test_the_same_patches_after_a_run_that_was_stopped_are_loaded(self) -> None:
        self.with_rules(self.current, "vpatch")
        self.in_force("SecRule new\n")
        for pending in (False, True):
            with self.subTest(pending=pending):
                if pending:
                    (self.root / "vpatch.pending").touch()
                code, _ = self.run_step(
                    self.new_rules(), ACTIVE="1", ENABLED="1", REPLY_LINE=self.TOOK
                )
                self.assertEqual(code, 0)
                self.assertEqual("reload" in self.calls(), pending)
                self.assertFalse(self.pending())

    def test_patches_reach_a_node_whose_release_uses_none(self) -> None:
        code, output = self.run_step(self.new_rules())

        self.assertEqual(code, 0, output)
        self.assertEqual((self.rules / "rules.conf").read_text(), "SecRule new\n")
        self.assertNotIn("engine", self.calls())
        self.assertNotIn("enable --", self.calls())


STATUS = Path(__file__).resolve().parents[1] / "install" / "node" / "haprion-node-status"


class TheStatusReport(unittest.TestCase):
    """What the node tells the manager about its engine (B230, B231)."""

    def report(self, dpkg: tuple[int, str], active: bool) -> dict[str, object]:
        text = STATUS.read_text()
        found = re.search(
            r"^CONFIGURED_STATES = .*?^def read_waf_engine\(.*?(?=^\S)",
            text,
            re.DOTALL | re.MULTILINE,
        )
        assert found, "read_waf_engine is no longer where the test extracts it from"
        namespace: dict[str, Any] = {
            "WAF_PACKAGE": "haprion-coraza-spoa",
            "WAF_UNIT": "coraza-spoa.service",
            "run": lambda *argv: subprocess.CompletedProcess(argv, dpkg[0], dpkg[1], ""),
            "service_active": lambda name: active,
        }
        exec(found.group(0), namespace)  # noqa: S102 - the script's own function, verbatim
        report: dict[str, object] = namespace["read_waf_engine"]()
        return report

    def test_an_installed_engine_reports_its_package_version(self) -> None:
        self.assertEqual(
            self.report((0, "install ok installed\t0.9.0-1"), True),
            {"version": "0.9.0-1", "active": True},
        )

    def test_a_missing_or_removed_package_reports_no_engine(self) -> None:
        for dpkg in ((1, ""), (0, "deinstall ok config-files\t0.9.0-1")):
            with self.subTest(dpkg=dpkg):
                self.assertEqual(self.report(dpkg, False), {"version": None, "active": False})


class TheOrderInTheDeploy(unittest.TestCase):
    """Where the steps sit decides what a failure leaves behind."""

    def setUp(self) -> None:
        self.text = SCRIPT.read_text()

    def position(self, needle: str) -> int:
        index = self.text.find(needle)
        self.assertNotEqual(index, -1, needle)
        return index

    def test_the_rules_are_compiled_before_the_release_is_written(self) -> None:
        self.assertLess(
            self.position('validate_waf_candidate "$VALIDATE" || exit 1'),
            self.position('if ! RELEASE="$(new_release)"; then'),
        )

    def test_the_engine_takes_the_rules_before_haproxy_reloads(self) -> None:
        self.assertLess(
            self.position('if ! sync_waf_engines "$WAF_CHANGED" "$VPATCH_CHANGED"; then'),
            self.position('log "Reloading HAProxy..."'),
        )

    def test_the_validation_copy_points_the_engine_at_the_candidate(self) -> None:
        self.assertIn('-e "s#/etc/haproxy/waf/#${VALIDATE}/waf/#g"', self.text)
        self.assertIn("--include='*.yaml'", self.text)


class TheRulesAreReloadedOnlyWhenTheyChange(unittest.TestCase):
    """R5 (26-10-08): `waf_differs` decides whether a new release reloads the engine."""

    def setUp(self) -> None:
        found = re.search(r"^waf_differs\(\) \{.*?^\}$", SCRIPT.read_text(), re.DOTALL | re.M)
        assert found, "the function is no longer where the test extracts it from"
        self.function = found.group(0)
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)

    def release(self, name: str, rules: str | None) -> Path:
        path = self.root / name
        path.mkdir()
        if rules is not None:
            (path / "waf").mkdir()
            (path / "waf" / "coraza.yaml").write_text(rules)
        return path

    def differs(self, old: Path, new: Path) -> bool:
        finished = subprocess.run(
            [
                "/bin/bash",
                "-c",
                f'{self.function}\nwaf_differs coraza "$0" "$1"',
                str(old),
                str(new),
            ],
            check=False,
        )
        return finished.returncode == 0

    def test_the_same_rules_are_no_reason_to_reload(self) -> None:
        self.assertFalse(
            self.differs(self.release("a", "rules: 1\n"), self.release("b", "rules: 1\n"))
        )

    def test_changed_rules_reload(self) -> None:
        self.assertTrue(
            self.differs(self.release("a", "rules: 1\n"), self.release("b", "rules: 2\n"))
        )

    def test_rules_appearing_or_going_count_as_a_change(self) -> None:
        self.assertTrue(self.differs(self.release("a", None), self.release("b", "rules: 1\n")))
        self.assertTrue(self.differs(self.release("c", "rules: 1\n"), self.release("d", None)))
        self.assertFalse(self.differs(self.release("e", None), self.release("f", None)))

    def test_each_engine_is_reloaded_for_its_own_file(self) -> None:
        """A virtual patching change never has the rule set compiled again, nor the other way."""

        old, patched, ruled = (self.release(name, "rules: 1\n") for name in ("a", "b", "c"))
        for release in (old, ruled):
            (release / "waf" / "vpatch.yaml").write_text("patches: 1\n")
        (patched / "waf" / "vpatch.yaml").write_text("patches: 2\n")
        (ruled / "waf" / "coraza.yaml").write_text("rules: 2\n")

        def changed(new: Path) -> list[bool]:
            return [
                subprocess.run(
                    [
                        "/bin/bash",
                        "-c",
                        f'{self.function}\nwaf_differs "$0" "$1" "$2"',
                        engine,
                        str(old),
                        str(new),
                    ],
                    check=False,
                ).returncode
                == 0
                for engine in ("coraza", "vpatch")
            ]

        self.assertEqual(changed(patched), [False, True])
        self.assertEqual(changed(ruled), [True, False])

    def test_a_new_release_asks_with_what_it_found(self) -> None:
        """The call site passes the comparison, and an interrupted run forces the reload."""

        source = SCRIPT.read_text()
        self.assertRegex(
            source,
            r"(?s)WAF_CHANGED=1\nVPATCH_CHANGED=1\nif \(\( ! WAS_PENDING \)\); then\n"
            r'    waf_differs coraza "\$RUNNING" "\$RELEASE" \|\| WAF_CHANGED=0\n'
            r'    waf_differs vpatch "\$RUNNING" "\$RELEASE" \|\| VPATCH_CHANGED=0\n',
        )
        self.assertIn('if ! sync_waf_engines "$WAF_CHANGED" "$VPATCH_CHANGED"; then', source)


if __name__ == "__main__":
    unittest.main()
