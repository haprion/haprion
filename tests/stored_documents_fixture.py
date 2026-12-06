"""A manager's clusters, committed, for the tests of what a release reads of them.

Shared by the tests of `haprion.stored_documents`, of the rollback step that
runs it and of the installer that does. Not a test module itself.
"""

from __future__ import annotations

import copy
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Mapping, Sequence
from pathlib import Path

import yaml

import haprion

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path(haprion.__file__).resolve().parents[1]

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
NETWORK = "vips:\n  main:\n    address: 192.0.2.20\n"
SETTINGS = "log_targets: {}\n"
# What an older release's model refuses: a key it does not know.
NEWER = SHOP + "unknown_newer_field: 1\n"
NEWER_NETWORK = NETWORK + "future: 1\n"
NEWER_SETTINGS = "future_setting: 1\n"
GIT = ("git", "-c", "user.name=t", "-c", "user.email=t@example.com")

PROXY = "managed/proxies/"
NETWORK_PATH = "managed/network.yaml"
SETTINGS_PATH = "managed/cluster.yaml"


def row(cluster: str, name: str, stage: str, text: str) -> dict[str, str]:
    """A draft or saved object as the database holds it; the document says the name it is stored under."""

    return {
        "cluster": cluster,
        "name": name,
        "stage": stage,
        "yaml": text.replace("name: shop\n", f"name: {name}\n"),
    }


def drafts(*rows: tuple[str, str, str, str]) -> str:
    """The database's answer: (cluster, name, stage, yaml) as drafts and saved objects."""

    return rows_json(drafts=[row(*one) for one in rows])


def rows_json(
    *, drafts: Sequence[Mapping[str, str]] = (), changes: Sequence[Mapping[str, str]] = ()
) -> str:
    return json.dumps({"drafts": list(drafts), "changes": list(changes)})


def change(cluster: str, kind: str, document: str) -> dict[str, str]:
    return {"cluster": cluster, "kind": kind, "document": document}


# A release's model as far as the target is asked: the functions the assessment imports, each
# refusing a document that carries the marker a newer release would have added.
FAKE_MODULES: dict[str, str] = {
    "__init__": "",
    "config": (
        "def load_policy(path, require_secure=True):\n    return path\n"
        "def load_runtime_config(policy, require_secure=True):\n    return policy\n"
    ),
    "proxy_model": (
        "def load_proxy(name, document):\n"
        "    if b'unknown_newer_field' in document:\n"
        "        raise ValueError(f'{name} contains unknown field: unknown_newer_field')\n"
        "def load_written(name, document):\n    return load_proxy(name, document)\n"
    ),
    "managed_network": (
        "def location():\n    return 'managed/network.yaml'\n"
        "def load_document(document, *, ownership_vip, location):\n"
        "    if b'future' in document:\n"
        "        raise ValueError(f'{location} contains unknown field: future')\n"
    ),
    "cluster_settings": (
        "def load_document(document):\n"
        "    if b'future_setting' in document:\n"
        "        raise ValueError('managed/cluster.yaml has unknown field: future_setting')\n"
    ),
}


class Fixture(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()

    def committed(
        self,
        files: Mapping[str, str] | str | None = None,
        *,
        detached: bool = False,
        beta: Mapping[str, str] | None = None,
    ) -> Path:
        """A runtime policy over `alpha`, whose committed tree holds `files`.

        A string is one object, `shop`. `detached` leaves alpha on no branch,
        which publishing refuses to read. `beta` adds a second cluster.
        """

        shutil.rmtree(self.root / "config", ignore_errors=True)
        if files is None:
            files = {}
        if isinstance(files, str):
            files = {f"{PROXY}shop.yaml": files}
        publish, certs = self.root / "published", self.root / "certs"
        for directory in (publish, certs):
            directory.mkdir(exist_ok=True)
        (certs / "validation.pem").write_text("dummy PEM\n")
        clusters = yaml.safe_load((ROOT / "examples/clusters.yaml").read_text())
        alpha = clusters["clusters"]["alpha"]
        for cluster_id, tree, off_branch in (("alpha", files, detached), ("beta", beta, False)):
            if tree is None:
                continue
            repo = self.root / "config" / cluster_id
            self.repository(repo, tree, detached=off_branch)
            entry = copy.deepcopy(alpha)
            entry["config_path"] = str(repo)
            entry["publish_path"] = str(publish / cluster_id)
            entry["validation_certs"] = str(certs)
            clusters["clusters"][cluster_id] = entry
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

    @staticmethod
    def repository(repo: Path, tree: Mapping[str, str], *, detached: bool) -> None:
        for relative, text in tree.items():
            (repo / relative).parent.mkdir(parents=True, exist_ok=True)
            (repo / relative).write_text(text)
        (repo / "managed" / "proxies").mkdir(parents=True, exist_ok=True)
        (repo / "managed" / "proxies" / ".gitkeep").write_text("")
        subprocess.run(
            ["git", "init", "-q", "-b", "main", str(repo)],  # noqa: S607 - git on PATH
            check=True,
        )
        subprocess.run([*GIT, "-C", str(repo), "add", "-A"], check=True)
        subprocess.run([*GIT, "-C", str(repo), "commit", "-q", "-m", "x"], check=True)
        if detached:
            subprocess.run([*GIT, "-C", str(repo), "checkout", "-q", "--detach"], check=True)

    def interpreter(self, name: str = "target-python", *, source: Path = SOURCE) -> Path:
        """A Python whose `haprion` is `source`; the editable install points at another tree.

        `-I` ignores PYTHONPATH, so a script that asks for it is run without.
        """

        wrapper = self.root / name
        wrapper.write_text(
            "#!/bin/bash\n"
            "args=()\n"
            'for a in "$@"; do [[ "$a" == -I ]] || args+=("$a"); done\n'
            f"export PYTHONPATH={shlex.quote(str(source))}\n"
            f'exec {shlex.quote(sys.executable)} -s "${{args[@]}}"\n'
        )
        wrapper.chmod(0o755)
        return wrapper

    def fake_target(self, name: str, **replaced: str | None) -> Path:
        """An interpreter whose `haprion` is the model above, with modules replaced or (None) left out."""

        package = self.root / f"{name}-tree" / "haprion"
        package.mkdir(parents=True)
        for module, source in {**FAKE_MODULES, **replaced}.items():
            if source is not None:
                (package / f"{module}.py").write_text(source)
        return self.interpreter(name, source=package.parent)

    def check(
        self,
        policy: Path,
        rows: str | None = None,
        *,
        target: Path | None = None,
        running: Path | None = None,
        extra: Sequence[str] = (),
    ) -> subprocess.CompletedProcess[str]:
        """`python -m haprion.stored_documents check`, as the three callers run it."""

        wrapper = self.interpreter()
        command = [
            str(wrapper),
            "-m",
            "haprion.stored_documents",
            "check",
            "--target-python",
            str(target or wrapper),
            "--policy",
            str(policy),
            "--plain",
            *extra,
        ]
        if running is not None:
            command += ["--running-python", str(running)]
        if rows is not None:
            command.append("--rows-on-stdin")
        return subprocess.run(
            command,
            input=rows or "",
            capture_output=True,
            text=True,
            check=False,
            env=os.environ,
        )
