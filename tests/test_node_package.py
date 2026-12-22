"""The node package is built from one commit, reproducibly, and verified before use."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from haprion import debian_package, node_package, restore_agent

BASE = Path(__file__).resolve().parents[1]
COMMIT = "0123456789ab" + "0" * 28


def contents(deb: Path) -> dict[str, str]:
    """Path -> 'mode owner' for every file, as dpkg-deb lists it."""

    listed = subprocess.run(  # fixed reader, test package
        ["/usr/bin/dpkg-deb", "--contents", str(deb)], check=True, capture_output=True, text=True
    ).stdout
    rows = {}
    for line in listed.splitlines():
        fields = line.split()
        if not fields[0].startswith("d"):
            rows[fields[5].removeprefix("./")] = f"{fields[0]} {fields[1]}"
    return rows


def field(deb: Path, name: str) -> str:
    return subprocess.run(  # fixed reader, test package
        ["/usr/bin/dpkg-deb", "--field", str(deb), name], check=True, capture_output=True, text=True
    ).stdout.strip()


class NodePackageBuildTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "source"
        for relative, mode in node_package.CONTENTS.values():
            path = self.source / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"payload:{relative}\n")
            path.chmod(mode)
        (self.source / "pyproject.toml").write_text(
            '[project]\nname = "haprion"\nversion = "1.2.3"\n'
        )
        self.git("init", "-q")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "payload")

    def git(self, *arguments: str) -> str:
        return subprocess.run(  # fixed executable, test repository
            ["/usr/bin/git", "-C", str(self.source), *arguments],
            check=True,
            capture_output=True,
            text=True,
            env={
                **os.environ,
                "GIT_AUTHOR_NAME": "Node package test",
                "GIT_AUTHOR_EMAIL": "node-package@example.invalid",
                "GIT_COMMITTER_NAME": "Node package test",
                "GIT_COMMITTER_EMAIL": "node-package@example.invalid",
                "GIT_AUTHOR_DATE": "2026-10-09T12:00:00+00:00",
                "GIT_COMMITTER_DATE": "2026-10-09T12:00:00+00:00",
            },
        ).stdout.strip()

    def build(self, output: str = "out") -> tuple[Path, node_package.PackageFacts]:
        return node_package.build_package(self.source, self.root / output)

    def test_it_holds_the_scripts_in_usr_sbin_and_the_step_beside_its_library(self) -> None:
        deb, facts = self.build()
        commit = self.git("rev-parse", "HEAD")

        self.assertEqual(facts.version, f"1.2.3+git20261009120000.{commit[:12]}")
        self.assertEqual(facts.commit, commit)
        self.assertEqual(deb.name, f"haprion-node_{facts.version}_all.deb")
        rows = contents(deb)
        self.assertEqual(set(rows), set(node_package.FILES))
        for name in node_package.NODE_SCRIPTS:
            self.assertEqual(rows[f"usr/sbin/{name}"], "-rwxr-xr-x root/root")
        install = "usr/share/haprion-node/install"
        self.assertEqual(rows[f"{install}/04-node-prepare"], "-rwxr-xr-x root/root")
        self.assertEqual(rows[f"{install}/node-lib.sh"], "-rw-r--r-- root/root")
        self.assertEqual(field(deb, "Architecture"), "all")
        self.assertIn("python3", field(deb, "Depends"))
        # The product writes keepalived.conf on the nodes it set up (B313).
        self.assertIn("keepalived", [name.strip() for name in field(deb, "Depends").split(",")])

    def test_two_builds_of_the_same_commit_are_byte_identical(self) -> None:
        first, _ = self.build("a")
        second, _ = self.build("b")

        self.assertEqual(first.read_bytes(), second.read_bytes())

    def test_a_release_is_a_clean_commit(self) -> None:
        (self.source / "install/node-lib.sh").write_text("changed\n")

        with self.assertRaisesRegex(node_package.PackageError, "uncommitted"):
            self.build()

    def test_a_payload_file_with_the_wrong_mode_is_refused(self) -> None:
        (self.source / "install/node-lib.sh").chmod(0o755)
        self.git("add", "install/node-lib.sh")
        self.git("commit", "-q", "-m", "mode")

        with self.assertRaisesRegex(node_package.PackageError, "Git mode"):
            self.build()

    def test_an_existing_package_is_not_overwritten(self) -> None:
        self.build()

        with self.assertRaisesRegex(node_package.PackageError, "exists"):
            self.build()


class NodePackageVerifyTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.deb = node_package.write_package(
            self.root / "out",
            {path: f"# {path}\n".encode() for path in node_package.CONTENTS},
            upstream="0.1.0",
            epoch=1_790_000_000,
            commit=COMMIT,
        )

    def test_it_answers_the_version_and_commit(self) -> None:
        facts = node_package.verify_package(self.deb)

        self.assertEqual(facts.version, f"0.1.0+git20260921141320.{COMMIT[:12]}")
        self.assertEqual(facts.commit, COMMIT)

    def test_it_answers_each_attested_script_s_digest(self) -> None:
        """B335: what a node running this package reports installed, per script."""

        facts = node_package.verify_package(self.deb)

        self.assertEqual(set(facts.scripts), set(node_package.NODE_SCRIPTS))
        name = node_package.NODE_SCRIPTS[0]
        self.assertEqual(
            facts.scripts[name], hashlib.sha256(f"# usr/sbin/{name}\n".encode()).hexdigest()
        )

    def test_a_wrong_digest_is_refused(self) -> None:
        with self.assertRaisesRegex(node_package.PackageError, "SHA-256"):
            node_package.verify_package(self.deb, "0" * 64)

    def test_another_package_is_refused(self) -> None:
        tree = self.root / "other"
        debian_package.write(tree, "usr/sbin/haprion-pull-deploy", b"x", 0o755)
        other = debian_package.package(
            tree,
            {"Package": "haprion-other", "Version": "1.0", "Architecture": "all"},
            self.root,
            1_790_000_000,
        )

        with self.assertRaisesRegex(node_package.PackageError, "not a haprion-node"):
            node_package.verify_package(other)

    def test_a_package_with_a_file_more_is_refused(self) -> None:
        files = {path: b"x" for path in node_package.CONTENTS}
        with patch.dict(node_package.CONTENTS, {"usr/sbin/extra": ("install/extra", 0o755)}):
            deb = node_package.write_package(
                self.root / "extra",
                {**files, "usr/sbin/extra": b"x"},
                upstream="0.1.0",
                epoch=1_790_000_000,
                commit=COMMIT,
            )

        with self.assertRaisesRegex(node_package.PackageError, "exactly the node files"):
            node_package.verify_package(deb)

    def test_the_restore_agent_knows_the_versions_this_module_builds(self) -> None:
        # The agent imports nothing from the package (it runs on the node alone).
        self.assertEqual(restore_agent.PACKAGE_VERSION.pattern, node_package.VERSION.pattern)
        self.assertEqual(restore_agent.PACKAGE_FILE, node_package.RELEASE_PACKAGE)
        self.assertEqual(restore_agent.NODE_PREPARE, f"{node_package.INSTALL_DIR}/04-node-prepare")


class NodeCommandPathTests(unittest.TestCase):
    """Every node command the manager's side names is one the package installs, where it does.

    26-10-09: the collector's forced command still named /usr/local/sbin after
    the scripts moved, and no test read that step.
    """

    FILES = (
        "install/03-manager-keys",
        "install/04-node-prepare",
        # The table of the manager's keys and their forced commands (B317).
        "install/node-lib.sh",
        "install/platform/13-platform-traffic-collector",
        "install/examples/keepalived.conf.example",
    )

    def test_each_named_node_command_is_in_the_package_s_directory(self) -> None:
        found = 0
        for name in self.FILES:
            text = (BASE / name).read_text()
            for path in re.findall(r"(/[a-z/]+/haprion-[a-z-]+)", text):
                if Path(path).name not in node_package.NODE_SCRIPTS:
                    continue
                found += 1
                with self.subTest(file=name, path=path):
                    self.assertEqual(str(Path(path).parent), node_package.SBIN)
        self.assertGreater(found, 8)

    def test_the_step_s_own_directory_is_the_package_s(self) -> None:
        text = (BASE / "install/04-node-prepare").read_text()
        self.assertIn(f'SBIN="{node_package.SBIN}"', text)


class NodePackageTransportContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.script = (BASE / "tools" / "install-node-package").read_text()

    def test_one_shared_ssh_session_carries_the_install(self) -> None:
        self.assertIn("ControlMaster=auto", self.script)
        self.assertIn("ControlPersist=180", self.script)
        self.assertIn("ControlPath=${control_dir}/%r@%h", self.script)

    def test_the_package_is_verified_before_any_remote_staging(self) -> None:
        verify = self.script.index('verify --package "$node_package" --sha256 "$expected_sha"')
        staging = self.script.index("mktemp -d /tmp/haprion-node-package")
        self.assertLess(verify, staging)

    def test_state_is_backed_up_on_both_sides_of_the_remote_install(self) -> None:
        before, after = [
            index
            for index, line in enumerate(self.script.splitlines())
            if line.strip() == 'sudo "$STATE_BACKUP" -c "$cluster"'
        ]
        install = self.script.splitlines().index(
            'ssh -tt "${ssh_opts[@]}" "$node" "$remote_install"'
        )
        self.assertLess(before, install)
        self.assertGreater(after, install)
        self.assertIn("STATE_BACKUP=/opt/haprion/current/bin/haprion-state-backup", self.script)

    def test_staging_has_a_narrow_shape_and_is_deleted(self) -> None:
        self.assertIn("^/tmp/haprion-node-package\\.[A-Za-z0-9]+$", self.script)
        self.assertIn("find '$remote_dir' -depth -delete", self.script)

    def test_dry_run_stops_before_backups_and_staging(self) -> None:
        dry_run = self.script.index('if [[ "$dry_run" == "yes" ]]')
        backup = self.script.index('sudo "$STATE_BACKUP" -c "$cluster"')
        staging = self.script.index("mktemp -d /tmp/haprion-node-package")
        self.assertLess(dry_run, backup)
        self.assertLess(dry_run, staging)

    def test_an_extra_package_is_verified_and_its_architecture_checked_before_any_write(
        self,
    ) -> None:
        verify = self.script.index("sha256sum -c --quiet -")
        arch = self.script.index("the package is built for")
        dry_run = self.script.index('if [[ "$dry_run" == "yes" ]]')
        self.assertLess(verify, dry_run)
        self.assertLess(arch, dry_run)
        self.assertIn("^haprion-[a-z0-9-]+$", self.script)

    def test_both_packages_are_checked_on_the_node_and_installed_before_the_step(self) -> None:
        node_check = self.script.index("'$expected_sha' node.deb | sha256sum -c -")
        install = self.script.index("sudo apt-get install ${apt_options} ${packages}")
        prepare = self.script.index("sudo '${NODE_PREPARE}'")
        self.assertLess(node_check, install)
        self.assertLess(install, prepare)
        self.assertIn("NODE_PREPARE=/usr/share/haprion-node/install/04-node-prepare", self.script)

    def test_going_back_to_an_older_package_is_asked_for_by_name(self) -> None:
        self.assertIn('apt_options="-y --no-install-recommends"', self.script)
        self.assertIn(
            '[[ "$downgrade" == "yes" ]] && apt_options+=" --allow-downgrades"', self.script
        )
        self.assertEqual(self.script.count("--allow-downgrades"), 1)


class AnUpgradeRecordsTheScriptsItInstalled(unittest.TestCase):
    """Review 26-10-24, 03-01: after apt upgrade the record named the old scripts."""

    BASE = Path(__file__).resolve().parents[1]

    def test_the_record_is_written_from_the_scripts_on_disk(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            sbin = Path(raw) / "sbin"
            sbin.mkdir()
            for name in node_package.NODE_SCRIPTS:
                (sbin / name).write_text(f"# {name}, upgraded\n")
            record = Path(raw) / "node-installation.json"
            install = self.BASE / "install"
            subprocess.run(  # fixed interpreter, the package's own files
                [
                    "/bin/bash",
                    "-c",
                    f'. "{install}/node-lib.sh" && . "{install}/node-installation.sh" '
                    '&& chown() { :; } && record_node_installation "$1"',
                    "record",
                    str(sbin),
                ],
                env={**os.environ, "NODE_INSTALLATION": str(record)},
                capture_output=True,
                text=True,
                check=True,
            )
            written = json.loads(record.read_text())
        self.assertEqual(
            written["scripts"],
            {
                name: hashlib.sha256(f"# {name}, upgraded\n".encode()).hexdigest()
                for name in node_package.NODE_SCRIPTS
            },
        )

    def test_the_postinst_writes_it_on_a_joined_node_only(self) -> None:
        script = node_package.POSTINST
        guard = script.index("if [ -f /etc/haprion/node.conf ]; then")
        self.assertLess(guard, script.index("record_node_installation /usr/sbin"))
        self.assertIn(f"{node_package.INSTALL_DIR}/node-installation.sh", script)
        self.assertIn("usr/share/haprion-node/install/node-installation.sh", node_package.CONTENTS)


class ThePostinstAsksWhetherTheStepRan(unittest.TestCase):
    """0.99.1 -> 0.99.2 in the lab: a step that differs printed an ERROR line from
    node-lib.sh's trap above the advice, for what is the answer and not a failure."""

    def postinst(
        self, *, current: bool, started: bool, before: str = "1.4.0"
    ) -> tuple[str, str, list[str]]:
        """The part after the question, run with a stand-in for it and for systemctl."""

        script = node_package.POSTINST
        begins = script.index("        bash -c", script.index("record_node_installation"))
        part = script[begins : script.index("    fi\n    /usr/sbin/haprion-node-key")]
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            for name, body in (
                ("bash", f"exit {0 if current else 1}"),
                ("systemctl", f'echo "$*" >> {root}/asked; exit {0 if started else 1}'),
            ):
                (root / name).write_text(f"#!/bin/sh\n{body}\n")
                (root / name).chmod(0o755)
            done = subprocess.run(
                [
                    "/bin/sh",
                    "-e",
                    "-c",
                    part.replace("/run/systemd/system", raw),
                    "postinst",
                    "configure",
                    before,
                ],
                capture_output=True,
                text=True,
                check=True,
                env={"PATH": f"{raw}:/usr/bin:/bin"},
            )
            asked = root / "asked"
            return (
                done.stdout,
                done.stderr,
                asked.read_text().splitlines() if asked.exists() else [],
            )

    def test_another_step_is_run_by_the_unit(self) -> None:
        """B617: `apt upgrade` is the one command; the step waits for it and then runs."""

        said, refused, asked = self.postinst(current=False, started=True)
        self.assertEqual(asked, ["daemon-reload", "start --no-block haprion-node-prepare.service"])
        self.assertIn("preparing this node again when apt has ended", said)
        self.assertEqual(refused, "")

    def test_a_unit_that_cannot_be_started_leaves_the_command(self) -> None:
        said, refused, _ = self.postinst(current=False, started=False)
        self.assertEqual(said, "")
        self.assertIn("run  sudo haprion-node-prepare", refused)

    def test_an_installation_on_a_restored_node_starts_nothing(self) -> None:
        """Codex review 26-12-22: a restore puts node.conf there first, and runs the step itself."""

        said, refused, asked = self.postinst(current=False, started=True, before="")
        self.assertEqual((said, asked), ("", []))
        self.assertIn("run  sudo haprion-node-prepare", refused)

    def test_the_same_step_starts_nothing(self) -> None:
        self.assertEqual(self.postinst(current=True, started=True), ("", "", []))

    def test_it_says_what_it_knows_and_no_more(self) -> None:
        """The check knows the step differs from the one last run here, not what it sets up."""

        self.assertIn(
            "haprion-node: this release's preparation step differs from the one last run on"
            " this node; run  sudo haprion-node-prepare",
            node_package.POSTINST,
        )
        self.assertNotIn("sets up", node_package.POSTINST)

    def asked(self, *, current: bool) -> subprocess.CompletedProcess[str]:
        command = re.search(r"bash -c '([^']*node_prepared_by[^']*)'", node_package.POSTINST)
        if command is None:
            self.fail("the postinst no longer asks node_prepared_by")
        install = Path(__file__).resolve().parents[1] / "install"
        with tempfile.TemporaryDirectory() as raw:
            step = Path(raw) / "install"
            step.mkdir()
            for name in ("node-lib.sh", "node-installation.sh", "accounts.sh"):
                shutil.copy(install / name, step / name)
            prepared = Path(raw) / "prepared"
            environment = {**os.environ, "NODE_PREPARED": str(prepared)}
            if current:
                subprocess.run(
                    [
                        "/bin/bash",
                        "-c",
                        f". {step}/node-lib.sh && . {step}/node-installation.sh"
                        f" && record_node_prepared {step}",
                    ],
                    capture_output=True,
                    check=True,
                    env=environment,
                )
            else:
                prepared.write_text("another step\n")
            return subprocess.run(
                ["/bin/bash", "-c", command[1].replace(node_package.INSTALL_DIR, str(step))],
                capture_output=True,
                text=True,
                check=False,
                env=environment,
            )

    def test_a_step_that_differs_is_an_answer_not_an_error(self) -> None:
        done = self.asked(current=False)
        self.assertEqual((done.returncode, done.stderr), (1, ""))

    def test_the_step_that_ran_is_current(self) -> None:
        done = self.asked(current=True)
        self.assertEqual((done.returncode, done.stderr), (0, ""))


if __name__ == "__main__":
    unittest.main()


class TheCarriedVersion(unittest.TestCase):
    """26-10-29: what the nodes' haprion-node is read against."""

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.release = Path(temporary.name)

    def record(self, document: object) -> None:
        (self.release / "INSTALLATION.json").write_text(json.dumps(document))

    def test_the_record_names_the_version(self) -> None:
        version = "0.99.6+git20261029120000.0123456789ab"
        self.record({"node_package": {"file": "haprion-node.deb", "version": version}})
        self.assertEqual(node_package.carried_version(self.release), version)

    def test_a_release_without_a_package_or_a_record_names_none(self) -> None:
        self.assertIsNone(node_package.carried_version(self.release))
        self.record({"version": "0.99.6"})
        self.assertIsNone(node_package.carried_version(self.release))

    def test_an_unreadable_record_names_none_rather_than_failing(self) -> None:
        (self.release / "INSTALLATION.json").write_text("{")
        self.assertIsNone(node_package.carried_version(self.release))
        self.record({"node_package": "haprion-node.deb"})
        self.assertIsNone(node_package.carried_version(self.release))
        self.record({"node_package": {"version": "anything"}})
        self.assertIsNone(node_package.carried_version(self.release))


class AShortVersion(unittest.TestCase):
    def test_a_build_s_version_is_its_release_and_its_commit(self) -> None:
        """The full one did not fit the row (26-10-23): the time and the distribution say nothing."""

        for full, shown in (
            ("0.99.0+git20261101120000.0123456789ab~ubuntu26.04", "0.99.0 (01234567)"),
            ("0.9.2+git20261022062952.7163b160d187", "0.9.2 (7163b160)"),
            ("0.99.0", "0.99.0"),
            ("0.99.0~debian13", "0.99.0"),
            ("0.9.1-1", "0.9.1-1"),
            ("2026.10.17", "2026.10.17"),
        ):
            with self.subTest(full):
                self.assertEqual(node_package.short_version(full), shown)
