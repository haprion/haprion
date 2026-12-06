"""A way back that asks the release it goes to whether it reads the stored objects.

A field a newer release added to an object (`waf.observe`) is refused by an
older release's model, and the cluster then cannot be published. Both ways back
ask the target's own `load_proxy` before `current` moves: the installer, for the
command line, and `haprion-rollback`, for the interface.
"""

from __future__ import annotations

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

    def committed(self, document: str) -> Path:
        """A policy over one cluster whose committed tree holds `document` as `shop`."""

        repo = self.root / "config" / "alpha"
        (repo / "managed" / "proxies").mkdir(parents=True)
        (repo / "managed" / "proxies" / "shop.yaml").write_text(document)
        git_init = ["git", "init", "-q", "-b", "main", str(repo)]
        subprocess.run(git_init, check=True)
        subprocess.run([*GIT, "-C", str(repo), "add", "-A"], check=True)
        subprocess.run([*GIT, "-C", str(repo), "commit", "-q", "-m", "x"], check=True)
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

    def test_a_manager_without_a_policy_has_nothing_to_ask(self) -> None:
        installer._verify_objects(
            Path(sys.executable), SOURCE, self.root / "none.yaml", release_id="r", secure=False
        )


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

    def test_a_stored_object_the_target_refuses_stops_it_naming_object_and_field(self) -> None:
        done = self.run_step(self.committed(NEWER), "[]")
        self.assertEqual(done.returncode, 1)
        self.assertIn("shop in cluster alpha", done.stdout)
        self.assertIn("unknown_newer_field", done.stdout)
        self.assertIn("old cannot read the stored objects", done.stderr)

    def test_a_saved_change_the_target_refuses_stops_it_too(self) -> None:
        drafts = json.dumps([{"cluster": "alpha", "name": "blog", "stage": "saved", "yaml": NEWER}])
        done = self.run_step(self.committed(SHOP), drafts)
        self.assertEqual(done.returncode, 1)
        self.assertIn("blog in cluster alpha (saved)", done.stdout)
        self.assertIn("unknown_newer_field", done.stdout)

    def test_a_manager_without_a_policy_has_no_objects_to_ask_about(self) -> None:
        done = self.run_step(self.root / "none.yaml", "[]")
        self.assertEqual(done.returncode, 0, done.stderr)


class OneProgramInBothPlaces(unittest.TestCase):
    def test_the_installer_and_the_rollback_ask_the_same_thing(self) -> None:
        self.assertEqual(
            check_text(INSTALLER.read_text()).replace("\\\\", "\\"),
            check_text(ROLLBACK.read_text()),
        )
