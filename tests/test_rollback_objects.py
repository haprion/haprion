"""A way back that asks the release it goes to whether it reads the stored objects.

A field a newer release added to an object (`waf.observe`) is refused by an
older release's model, and the cluster then cannot be published. Both ways back
ask the target's own `load_proxy` before `current` moves: the installer, for the
command line, and `haprion-rollback`, for the interface.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

import yaml

import haprion

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path(haprion.__file__).resolve().parents[1]
INSTALLER = ROOT / "tools" / "install-release.py"
ROLLBACK = ROOT / "install/platform/bin/haprion-rollback"
SPEC = spec_from_file_location("install_release_objects", INSTALLER)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("cannot load release installer")
installer = module_from_spec(SPEC)
SPEC.loader.exec_module(installer)

SHOP = """\
schema: 1
name: shop
hostnames: [shop.example.com]
listen:
  protocol: http
routes:
  - path: /
    backend: web
backends:
  web:
    balance: roundrobin
    health:
      type: disabled
    servers:
      - host: 192.0.2.10
        port: 8080
"""
# What an older release's model refuses: a key it does not know.
NEWER = SHOP + "unknown_newer_field: 1\n"
GIT = ("git", "-c", "user.name=t", "-c", "user.email=t@example.com")


def check_text(text: str) -> str:
    found = re.search(r"# OBJECTS_CHECK_BEGIN\n.*?# OBJECTS_CHECK_END\n", text, re.S)
    if found is None:
        raise AssertionError("no objects check in the text")
    return found.group(0)


class Cluster(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()

    def committed(self, document: str, *, detached: bool = False) -> Path:
        """A policy over one cluster whose committed tree holds `document` as `shop`.

        `detached` leaves the repository on no branch, which publishing refuses to read.
        """

        repo = self.root / "config" / "alpha"
        (repo / "managed" / "proxies").mkdir(parents=True)
        (repo / "managed" / "proxies" / "shop.yaml").write_text(document)
        git_init = ["git", "init", "-q", "-b", "main", str(repo)]
        subprocess.run(git_init, check=True)
        subprocess.run([*GIT, "-C", str(repo), "add", "-A"], check=True)
        subprocess.run([*GIT, "-C", str(repo), "commit", "-q", "-m", "x"], check=True)
        if detached:
            subprocess.run([*GIT, "-C", str(repo), "checkout", "-q", "--detach"], check=True)
        publish, certs = self.root / "published", self.root / "certs"
        for directory in (publish, certs):
            directory.mkdir()
        (certs / "validation.pem").write_text("dummy PEM\n")
        clusters = yaml.safe_load((ROOT / "examples/clusters.yaml").read_text())
        entry = clusters["clusters"]["alpha"]
        entry["config_path"] = str(repo)
        entry["publish_path"] = str(publish / "alpha")
        entry["validation_certs"] = str(certs)
        (self.root / "clusters.yaml").write_text(yaml.safe_dump(clusters))
        policy = {
            "schema_version": 1,
            "cluster_file": str(self.root / "clusters.yaml"),
            "config_root": str(self.root / "config"),
            "publish_root": str(publish),
            "validation_certs_root": str(certs),
        }
        path = self.root / "runtime-policy.yaml"
        path.write_text(yaml.safe_dump(policy))
        return path


class TheInstallerAsksTheRelease(Cluster):
    def ask(self, policy: Path) -> None:
        installer._verify_objects(
            Path(sys.executable), SOURCE, policy, release_id="rel", secure=False
        )

    def test_an_object_the_release_reads_lets_it_become_current(self) -> None:
        self.ask(self.committed(SHOP))

    def test_an_object_the_release_refuses_is_named_with_its_field(self) -> None:
        with self.assertRaises(installer.InstallError) as raised:
            self.ask(self.committed(NEWER))
        said = str(raised.exception)
        self.assertIn("shop in cluster alpha", said)
        self.assertIn("unknown_newer_field", said)
        self.assertIn("current is not moved", said)

    def test_a_policy_the_release_refuses_is_named_as_the_policy_and_not_as_an_object(self) -> None:
        policy = self.root / "runtime-policy.yaml"
        policy.write_text("schema_version: 99\nunknown: 1\n")
        with self.assertRaises(installer.InstallError) as raised:
            self.ask(policy)
        said = str(raised.exception)
        self.assertIn("cannot read the runtime policy in force", said)
        self.assertIn("the target release refuses the runtime policy", said)
        self.assertNotIn("Traceback", said)
        self.assertNotIn("a field a newer release added to an object", said)

    def test_what_was_asked_is_counted(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            self.ask(self.committed(SHOP))
        self.assertIn(
            "install-release: read 1 object in 1 cluster, 0 drafts and saved changes",
            printed.getvalue(),
        )

    def test_a_manager_without_a_policy_says_that_it_asked_nothing(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            installer._verify_objects(
                Path(sys.executable), SOURCE, self.root / "none.yaml", release_id="r", secure=False
            )
        self.assertIn("skipped the stored objects", printed.getvalue())
        self.assertIn("no runtime policy", printed.getvalue())

    def test_a_cluster_that_could_not_be_read_is_named_and_not_called_clean(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            self.ask(self.committed(NEWER, detached=True))
        self.assertIn(
            "skipped cluster alpha: the repository is not on a branch", printed.getvalue()
        )
        self.assertIn("read 0 objects in 0 clusters", printed.getvalue())


class TheInterfaceRollbackAsksTheRelease(Cluster):
    def step(self) -> str:
        text = ROLLBACK.read_text()
        start = text.index('step "Can the target read the stored objects?"')
        return text[start : text.index('step "Holding the worker', start)]

    def run_step(self, policy: Path, drafts: str) -> subprocess.CompletedProcess[str]:
        """The script's own step, with a target whose model is this tree's."""

        wrapper = self.root / "target-python"
        # -I ignores PYTHONPATH, and the editable install points at another tree.
        wrapper.write_text(
            "#!/bin/bash\n"
            "args=()\n"
            'for a in "$@"; do [[ "$a" == -I ]] || args+=("$a"); done\n'
            f"export PYTHONPATH={shlex.quote(str(SOURCE))}\n"
            f'exec {shlex.quote(sys.executable)} -s "${{args[@]}}"\n'
        )
        wrapper.chmod(0o755)
        script = (
            "set -Eeuo pipefail\n"
            'step() { echo "== $*"; }; log() { echo "$*"; }; die() { echo "ERROR: $*" >&2; exit 1; }\n'
            f"psql() {{ printf '%s\\n' {shlex.quote(drafts)}; }}\n"
            f"target=old; target_python={shlex.quote(str(wrapper))}; DB_ROLE=r; DB_NAME=d\n"
            # Run as root over root-owned files, the script asks for `secure`; a test is neither.
            + self.step()
            .replace("/etc/haprion/runtime-policy.yaml", str(policy))
            .replace('" secure "', '" plain "')
        )
        command = ["bash", "-c", script]
        return subprocess.run(command, capture_output=True, text=True, check=False, env=os.environ)

    def test_a_stored_object_the_target_reads_lets_the_rollback_go_on(self) -> None:
        done = self.run_step(self.committed(SHOP), "[]")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("the target reads the stored objects", done.stdout)
        self.assertIn("read 1 object in 1 cluster, 0 drafts and saved changes", done.stdout)

    def test_a_stored_object_the_target_refuses_stops_it_naming_object_and_field(self) -> None:
        done = self.run_step(self.committed(NEWER), "[]")
        self.assertEqual(done.returncode, 1)
        self.assertIn("shop in cluster alpha", done.stdout)
        self.assertIn("unknown_newer_field", done.stdout)
        self.assertIn("old cannot read the stored objects", done.stderr)
        self.assertIn("publish the object without it", done.stderr)
        self.assertIn("discard a draft", done.stderr)

    def test_a_saved_change_the_target_refuses_stops_it_too(self) -> None:
        drafts = json.dumps([{"cluster": "alpha", "name": "blog", "stage": "saved", "yaml": NEWER}])
        done = self.run_step(self.committed(SHOP), drafts)
        self.assertEqual(done.returncode, 1)
        self.assertIn("blog in cluster alpha (saved)", done.stdout)
        self.assertIn("unknown_newer_field", done.stdout)

    def test_a_manager_without_a_policy_says_it_asked_nothing_and_not_ok(self) -> None:
        done = self.run_step(self.root / "none.yaml", "[]")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("skipped  no readable", done.stdout)
        self.assertNotRegex(done.stdout, r"\bok\b")

    def test_a_cluster_that_could_not_be_read_is_named_and_the_step_is_not_ok(self) -> None:
        done = self.run_step(self.committed(NEWER, detached=True), "[]")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("skipped cluster alpha: the repository is not on a branch", done.stdout)
        self.assertIn("read 0 objects in 0 clusters, 0 drafts and saved changes", done.stdout)
        self.assertIn("skipped  nothing was read", done.stdout)
        self.assertNotIn("partly", done.stdout)
        self.assertNotRegex(done.stdout, r"\bok\b")

    def test_a_cluster_skipped_beside_one_that_was_read_is_partly(self) -> None:
        drafts = json.dumps([{"cluster": "beta", "name": "blog", "stage": "draft", "yaml": SHOP}])
        done = self.run_step(self.committed(SHOP), drafts)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("read 1 object in 1 cluster, 0 drafts and saved changes", done.stdout)
        self.assertIn("partly", done.stdout)

    def test_a_policy_the_target_refuses_is_named_as_the_policy_without_a_traceback(self) -> None:
        policy = self.root / "runtime-policy.yaml"
        policy.write_text("schema_version: 99\nunknown: 1\n")
        done = self.run_step(policy, "[]")
        self.assertEqual(done.returncode, 1)
        self.assertIn("the target release refuses the runtime policy", done.stdout)
        self.assertNotIn("Traceback", done.stdout + done.stderr)
        self.assertIn("old refuses the runtime policy in force", done.stderr)
        self.assertNotIn("a field a newer release added to an object", done.stderr)

    def test_a_draft_of_a_cluster_the_policy_no_longer_lists_holds_nothing_back(self) -> None:
        drafts = json.dumps([{"cluster": "beta", "name": "blog", "stage": "draft", "yaml": NEWER}])
        done = self.run_step(self.committed(SHOP), drafts)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn(
            "skipped blog in cluster beta (draft): the cluster is not in the policy", done.stdout
        )

    def test_the_step_comes_after_the_schema_and_before_anything_is_switched(self) -> None:
        text = ROLLBACK.read_text()
        asked = text.index('step "Can the target read the stored objects?"')
        self.assertLess(text.index('step "Can the target run on the database'), asked)
        self.assertLess(asked, text.index('step "Holding the worker'))
        self.assertLess(asked, text.index('step "Switching"'))


class OneProgramInBothPlaces(unittest.TestCase):
    def test_the_installer_and_the_rollback_ask_the_same_thing(self) -> None:
        self.assertEqual(
            check_text(INSTALLER.read_text()).replace("\\\\", "\\"),
            check_text(ROLLBACK.read_text()),
        )

    def test_both_start_it_the_same_way_isolated_with_policy_then_mode_then_the_text(self) -> None:
        rollback = re.search(
            r"-I -c 'import sys; exec\(sys\.argv\[3\]\)' \"\$objects_policy\" secure \"\$objects_check\"",
            ROLLBACK.read_text(),
        )
        self.assertIsNotNone(rollback, "the rollback starts the check some other way")
        call = (
            r'"-I",\s+"-c",\s+"import sys;sys\.path\.insert\(0,sys\.argv\[3\]\);exec\(sys\.argv\[4\]\)",'
            r'\s+str\(policy\),\s+"secure" if secure else "plain",\s+str\(lib_dir\),\s+OBJECTS_CHECK,'
        )
        self.assertIsNotNone(
            re.search(call, INSTALLER.read_text()), "the installer starts the check some other way"
        )
