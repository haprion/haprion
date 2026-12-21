"""A manager's clusters, committed, for the tests of what a release reads of them.

Shared by the tests of `haprion.stored_documents`, of the rollback step that
runs it and of the installer that does. Not a test module itself.
"""

from __future__ import annotations

import atexit
import copy
import io
import json
import os
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from collections.abc import Mapping, Sequence
from pathlib import Path

import yaml

import haprion
from haprion import bmc_targets, dns_profile_keys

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
RESERVATIONS = "hostnames: []\n"
NEWER_RESERVATIONS = "future_key: 1\n"
GIT = ("git", "-c", "user.name=t", "-c", "user.email=t@example.com")

PROXY = "managed/proxies/"
NETWORK_PATH = "managed/network.yaml"
SETTINGS_PATH = "managed/cluster.yaml"
RESERVATIONS_PATH = "manual/reservations.yaml"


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


def saved_list(match: str) -> dict[str, str]:
    # The same entry is valid as a prefix and a fragment. Only Match tells them apart.
    return {
        "name": "scanners",
        "document": json.dumps(
            {"paths": ["/admin"], "match": match, "description": "", "revision": 1}
        ),
    }


def rows_json(
    *,
    drafts: Sequence[Mapping[str, str]] = (),
    changes: Sequence[Mapping[str, str]] = (),
    path_lists: Sequence[Mapping[str, str]] = (),
) -> str:
    return json.dumps(
        {"drafts": list(drafts), "changes": list(changes), "path_lists": list(path_lists)}
    )


def change(cluster: str, kind: str, document: str) -> dict[str, str]:
    return {"cluster": cluster, "kind": kind, "document": document}


_LAST: list[Path | None] = []


def last_release() -> Path | None:
    """The source of the last tagged release (`v1.3.7`), or None where the clone has not got the tag.

    The program asks a release its own readers, so this release's questions are
    put to the last one's code: extracted once for the whole run.
    """

    if _LAST:
        return _LAST[0]
    archive = subprocess.run(
        ["git", "-C", str(ROOT), "archive", "v1.3.7", "src/haprion"],  # noqa: S607 - git on PATH
        capture_output=True,
        check=False,
    )
    if archive.returncode != 0:
        _LAST.append(None)
        return None
    extracted = Path(tempfile.mkdtemp(prefix="haprion-last-")).resolve()
    atexit.register(shutil.rmtree, extracted, ignore_errors=True)
    with tarfile.open(fileobj=io.BytesIO(archive.stdout)) as tar:
        tar.extractall(extracted, filter="data")
    _LAST.append(extracted / "src")
    return _LAST[0]


_TAGS: dict[str, dict[str, str] | None] = {}


def tag_sources(tag: str) -> dict[str, str] | None:
    """The modules of `src/haprion` and `ui/src` as a tag has them, or None where the clone has not got the tag."""

    from tests.call_graph import read_sources

    if tag in _TAGS:
        return _TAGS[tag]
    archive = subprocess.run(
        ["git", "-C", str(ROOT), "archive", tag, "src/haprion", "ui/src"],  # noqa: S607 - git on PATH
        capture_output=True,
        check=False,
    )
    if archive.returncode != 0:
        _TAGS[tag] = None
        return None
    with (
        tempfile.TemporaryDirectory() as directory,
        tarfile.open(fileobj=io.BytesIO(archive.stdout)) as tar,
    ):
        tar.extractall(directory, filter="data")
        _TAGS[tag] = read_sources(Path(directory) / "src", Path(directory) / "ui/src")
    return _TAGS[tag]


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
    "reservations": (
        "def load_reservations(document):\n"
        "    if b'future_key' in document:\n"
        "        raise ValueError('manual/reservations.yaml has unknown field: future_key')\n"
    ),
}


class Fixture(unittest.TestCase):
    _public: dns_profile_keys.DnsProfilePublicKey | None = None

    def setUp(self) -> None:
        self._public = None
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()

    def fresh(self) -> None:
        """A directory of its own for what the next case makes, as a test of its own would have."""

        self.root = Path(tempfile.mkdtemp(dir=self.root)).resolve()
        self._public = None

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
        shutil.rmtree(package.parent, ignore_errors=True)
        package.mkdir(parents=True)
        for module, source in {**FAKE_MODULES, **replaced}.items():
            if source is not None:
                (package / f"{module}.py").write_text(source)
        return self.interpreter(name, source=package.parent)

    def release_copy(self, name: str, **appended: str) -> Path:
        """This tree's `haprion` as a release of its own, with some text added to the end of modules.

        What a release that read differently would be: the same command in it, and a changed reader.
        """

        lib = self.root / f"{name}-lib"
        shutil.rmtree(lib, ignore_errors=True)
        shutil.copytree(
            SOURCE / "haprion", lib / "haprion", ignore=shutil.ignore_patterns("__pycache__")
        )
        for module, tail in appended.items():
            with (lib / "haprion" / f"{module}.py").open("a") as handle:
                handle.write("\n" + tail)
        return lib

    @staticmethod
    def raising(name: str) -> dict[str, str]:
        """A release whose runtime-policy reader and object reader fail the way the asking can fail."""

        return {
            "config": f"_load_policy = load_policy\n"
            f"def load_policy(path, require_secure=True):\n    raise {name}('x')\n",
        }

    # --- the command line's own files, as the releases write them ---------------------------------

    def add_to_policy(self, policy: Path, **sections: object) -> None:
        """The runtime policy with more sections: where the command line keeps its profiles."""

        document = yaml.safe_load(policy.read_text())
        for name, value in sections.items():
            document.setdefault(name, value)
        policy.write_text(yaml.safe_dump(document))

    @staticmethod
    def newer_json(path: Path) -> None:
        """A file as a newer release would have written it: one more key."""

        document = json.loads(path.read_text())
        document["future_key"] = 1
        path.write_text(json.dumps(document))

    def path_list(self, *, newer: bool = False, name: str = "scanners") -> Path:
        from haprion import path_lists

        (self.root / "path-lists").mkdir(exist_ok=True)
        written = path_lists.write(
            path_lists.path_list(name, ["/.env"]),
            directory=self.root / "path-lists",
            require_secure=False,
        )
        if newer:
            self.newer_json(written)
        return written

    def blocklist(self, *, newer: bool = False, name: str = "feed") -> Path:
        from haprion import blocklist_store, blocklists

        definition = blocklists.definition(
            name=name, url="https://example.com/feed.txt", every_hours=24
        )
        (self.root / "blocklists").mkdir(exist_ok=True)
        written = blocklist_store.write(
            blocklist_store.Stored(definition=definition, secret="", revision=1),
            directory=self.root / "blocklists",
            require_secure=False,
        )
        if newer:
            self.newer_json(written)
        return written

    def blocklist_state(self, *, newer: bool = False) -> Path:
        directory = self.root / "blocklist-state"
        directory.mkdir(exist_ok=True)
        entry: dict[str, object] = {"entries": 3}
        if newer:
            entry["future_key"] = 1
        (directory / "state.json").write_text(
            json.dumps({"schema_version": 1, "lists": {"feed": entry}})
        )
        return directory / "state.json"

    def bmc_state(self, *, newer: bool = False) -> Path:
        from haprion import bmc_targets

        directory = self.root / "bmc"
        bmc_targets.write_state(
            {"bmc-a.example.com": bmc_targets.TargetState(address="192.0.2.30", port=443)},
            directory,
        )
        if newer:
            document = json.loads((directory / "state.json").read_text())
            document["targets"]["bmc-a.example.com"]["future_key"] = 1
            (directory / "state.json").write_text(json.dumps(document))
        return directory / "state.json"

    def installation_key(self) -> tuple[Path, dns_profile_keys.DnsProfilePublicKey]:
        """The installation's key pair: the private key's file, which the policy names, and the public key."""

        path = self.root / "installation.key"
        if self._public is None:
            private, public = dns_profile_keys.generate()
            path.write_text(dns_profile_keys.render_private_key(private))
            path.chmod(0o600)
            self._public = public
        return path, self._public

    def acme(self, policy: Path) -> Path:
        """The runtime policy's `acme.dns_profiles`: the profiles' directory and the installation's key."""

        directory = self.root / "dns-profiles"
        directory.mkdir(exist_ok=True)
        path, _ = self.installation_key()
        self.add_to_policy(
            policy,
            acme={"dns_profiles": {"directory": str(directory), "private_keys": [str(path)]}},
        )
        return directory

    def register(self, policy: Path, *receivers: str) -> Path:
        """The certificate registry the runtime policy names, with these BMCs among its receivers."""

        path = self.root / "certificates.yaml"
        document = yaml.safe_load(path.read_text()) if path.exists() else {}
        document.setdefault("schema_version", 1)
        held = document.setdefault("receivers", {})
        for receiver in receivers:
            held[receiver] = {
                "transport": "redfish",
                "fingerprint_sha256": "0" * 64,
                "username": "admin",
            }
        path.write_text(yaml.safe_dump(document))
        document = yaml.safe_load(policy.read_text())
        document["certificate_registry"] = str(path)
        policy.write_text(yaml.safe_dump(document))
        # With a registry the cluster file names no certificates: the registry does.
        clusters_file = self.root / "clusters.yaml"
        clusters = yaml.safe_load(clusters_file.read_text())
        for each in clusters["clusters"].values():
            each.pop("certificate_ids", None)
            each.pop("default_certificate", None)
        clusters_file.write_text(yaml.safe_dump(clusters))
        return path

    #: What a BMC account holds, made up; no output of the check may carry either.
    BMC_USER = "known-user-example"
    BMC_PHRASE = "known-phrase-example"

    def bmc_account(
        self,
        policy: Path,
        receiver: str = "bmc-a.example.com",
        *,
        newer: bool = False,
        sealed_for: str | None = None,
        other_key: bool = False,
        registered: bool = True,
    ) -> Path:
        """A BMC's account as the installation keeps it: sealed with its key, in a file of its own.

        `newer` seals one more key into the box, as a newer release would;
        `sealed_for` binds the box to another BMC; `other_key` seals it with a key
        that is not the installation's. The BMC is in the certificate registry,
        as the command line opens an account only for a BMC that is, unless
        `registered` is false.
        """

        self.acme(policy)
        if registered:
            self.register(policy, receiver)
        _, public = self.installation_key()
        if other_key:
            public = dns_profile_keys.generate()[1]
        record: dict[str, object] = {
            "schema_version": bmc_targets.ACCOUNT_SCHEMA,
            "receiver_id": sealed_for or receiver,
            "key_id": public.key_id,
            "username": self.BMC_USER,
            "password": self.BMC_PHRASE,
        }
        if newer:
            record["future_key"] = 1
        box = dns_profile_keys.seal(public, json.dumps(record).encode())
        directory = self.root / "bmc-accounts"
        bmc_targets.write_account(receiver, public.key_id, box, directory=directory)
        return directory / f"{receiver}.json"

    def dns_profile(self, policy: Path, *, newer: bool = False, name: str = "main") -> Path:
        directory = self.acme(policy)
        (directory / name).write_text("credentials\n")
        document = {
            "schema_version": 1,
            "profile": name,
            "provider": "azure",
            "key_id": "0123456789abcdef",
            "revision": 1,
        }
        if newer:
            document["future_key"] = 1
        (directory / f".{name}.profile.json").write_text(json.dumps(document))
        return directory

    def ndes_profile(self, policy: Path, *, newer: bool = False, name: str = "main") -> Path:
        directory = self.root / "ndes-profiles"
        directory.mkdir(exist_ok=True)
        endpoint = "https://ndes.example.com/certsrv/mscep/mscep.dll"
        self.acme(policy)
        self.add_to_policy(
            policy,
            ndes={
                "servers": [{"endpoint": endpoint, "issuing_ca": str(self.root / "ca.pem")}],
                "client_root": str(self.root / "ndes-client"),
                "state_root": str(self.root / "ndes-state"),
                "profiles": {"directory": str(directory)},
            },
        )
        document = {
            "profile_type": "ndes",
            "schema_version": 1,
            "profile_id": name,
            "key_id": "0123456789abcdef",
            "revision": 1,
            "endpoint": endpoint,
            "challenge": "secret challenge",
        }
        if newer:
            document["future_key"] = 1
        (directory / f"{name}.json").write_text(json.dumps(document))
        return directory

    def database(self, rows: str, *, fails: bool = False) -> dict[str, str]:
        """A `psql` that answers `rows`, and the admin file that names the database, as an environment."""

        stub = self.root / "bin"
        stub.mkdir(exist_ok=True)
        (self.root / "rows.json").write_text(rows)
        (stub / "psql").write_text(
            "#!/bin/bash\n"
            + (
                "echo 'psql: error: connection to server failed' >&2\nexit 2\n"
                if fails
                else f"cat {shlex.quote(str(self.root / 'rows.json'))}\n"
            )
        )
        (stub / "psql").chmod(0o755)
        (self.root / "ui-admin.conf").write_text("DB_NAME=d\nDB_ROLE=r\n")
        return {**os.environ, "PATH": f"{stub}:{os.environ['PATH']}"}

    def check(
        self,
        policy: Path,
        rows: str | None = None,
        *,
        target: Path | None = None,
        running: Path | None = None,
        extra: Sequence[str] = (),
        cli: bool = False,
        fails: bool = False,
        env: Mapping[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        """`python -m haprion.stored_documents check`, as the three callers run it.

        `rows` is what the database answers; the command line's own directories
        are the fixture's, never `/etc`.
        """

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
            *extra,
        ]
        if running is not None:
            command += ["--running-python", str(running)]
        if cli:
            command.append("--cli")
        environment = env
        if rows is not None:
            environment = self.database(rows, fails=fails)
            command += ["--rows-from-database", "--admin-file", str(self.root / "ui-admin.conf")]
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=False,
            env=environment or os.environ,
        )
