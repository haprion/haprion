"""The watch over the WAF packages' upstream sources (B323, B337), offline."""

from __future__ import annotations

import hashlib
import importlib.machinery
import importlib.util
import io
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar
from unittest import mock

import yaml

BASE = Path(__file__).resolve().parents[1]
COMMIT = "a" * 40
LATER_COMMIT = "b" * 40
OUTSIDE_COMMIT = "c" * 40


def load(name: str, relative: Path) -> Any:
    loader = importlib.machinery.SourceFileLoader(name, str(relative))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    loader.exec_module(module)
    return module


WATCH = load("upstream_watch", BASE / "tools" / "upstream-watch")


def archive(top: str, members: dict[str, bytes] | None = None, *, mode: int = 0o644) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, data in (members or {"README": b"x\n"}).items():
            info = tarfile.TarInfo(f"{top}/{name}")
            info.size = len(data)
            info.mode = mode
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


TESTS = b"""tests:
  - test_id: 1
    stages: []
  - test_id: 2
    stages: []
"""


MODULE = "replace github.com/corazawaf/coraza/v3 => github.com/crowdsecurity/coraza/v3 {}\n"


#
# A Go that does what `go mod tidy` is asked for here: it refuses without the
# converter in the tree, as the real one would leave out what only that needs.
#
GO = archive(
    "go",
    {
        "bin/go": b"""#!/bin/sh
[ "$*" = "mod tidy" ] && [ "$GOFLAGS" = -mod=mod ] && [ -f convert/main.go ] || exit 1
echo "// tidied" >> go.mod
echo "tidied" >> go.sum
"""
    },
    mode=0o755,
)
CROWDSEC_COMMIT = "9" * 40
CROWDSEC = archive(
    f"crowdsec-{CROWDSEC_COMMIT}",
    {
        f"pkg/appsec/appsec_rule/{name}": b"package appsec_rule\n"
        for name in ("appsec_rule.go", "modsecurity.go", "types.go")
    },
)


class Upstream:
    """Upstream as the tests set it: releases, tags, files, signatures."""

    def __init__(self, signer: Signer, sources: Path) -> None:
        self.signer = signer
        self.sources = sources
        self.coraza: list[dict[str, Any]] = []
        self.crs: list[dict[str, Any]] = []
        self.go: list[dict[str, Any]] = []
        self.vuln: list[str] = []
        self.tag_commits: dict[str, str] = {}
        self.containing: set[str] = set()
        self.files: dict[str, bytes] = {}
        self.plugins: dict[str, list[dict[str, Any]]] = {}
        self.plugin_tag_commits: dict[tuple[str, str], str] = {}
        self.unanswered: set[str] = set()
        self.certbot = ("5.11.0", "2026-12-09T00:00:00.000000Z")
        self.crowdsec: list[dict[str, Any]] = []
        self.crowdsec_release("v1.8.3", "v3.8.1-crowdsec.1")

    def releases(self, repository: str) -> list[dict[str, Any]]:
        if repository in self.unanswered:
            raise OSError("HTTP Error 502: Bad Gateway")
        if repository.startswith("coreruleset/") and repository.endswith("-plugin"):
            return self.plugins.get(repository, [])
        return {
            WATCH.CORAZA_REPOSITORY: self.coraza,
            WATCH.CRS_REPOSITORY: self.crs,
            WATCH.CROWDSEC_REPOSITORY: self.crowdsec,
        }[repository]

    def contains(self, repository: str, tag: str, commit: str) -> bool:
        return tag in self.containing

    def tag_commit(self, repository: str, tag: str) -> str:
        if (repository, tag) in self.plugin_tag_commits:
            return self.plugin_tag_commits[(repository, tag)]
        return self.tag_commits.get(tag, LATER_COMMIT)

    def commit_date(self, repository: str, commit: str) -> str:
        return "2026-10-01T00:00:00Z"

    def tags(self, repository: str) -> list[str]:
        return self.vuln

    def go_releases(self) -> list[dict[str, Any]]:
        return self.go

    def pypi_release(self, name: str) -> tuple[str, str]:
        if "pypi" in self.unanswered:
            raise OSError("HTTP Error 503: Service Unavailable")
        return self.certbot

    def download(self, url: str) -> bytes:
        return self.files[url]

    # Setting it up

    def crowdsec_release(self, tag: str, fork: str) -> None:
        self.crowdsec.append({"tag_name": tag, "published_at": "2026-12-01T00:00:00Z"})
        url = f"https://raw.githubusercontent.com/{WATCH.CROWDSEC_REPOSITORY}/{tag}/go.mod"
        self.files[url] = MODULE.format(fork).encode()

    def coraza_release(
        self, tag: str, *, contains: bool = True, commit: str = LATER_COMMIT
    ) -> None:
        self.coraza.append({"tag_name": tag, "published_at": "2026-10-01T00:00:00Z"})
        self.tag_commits[tag] = commit
        if contains:
            self.containing.add(tag)
        url = f"https://github.com/{WATCH.CORAZA_REPOSITORY}/archive/{commit}.tar.gz"
        engine = {"go.mod": f"module engine {tag}\n".encode(), "go.sum": b"sums\n"}
        self.files[url] = archive(f"coraza-spoa-{commit}", engine)
        # Read once more, through the cache, for virtual patching's module files.
        (self.sources / f"coraza-spoa-{commit}.tar.gz").write_bytes(self.files[url])

    def crs_release(self, text: str, *, lts: bool = True, signed: bool = True) -> None:
        tag = f"v{text}"
        self.crs.append(
            {
                "tag_name": tag,
                "name": f"{tag} (LTS)" if lts else tag,
                "published_at": "2026-10-01T00:00:00Z",
            }
        )
        file = f"coreruleset-{text}-minimal.tar.gz"
        url = f"https://github.com/{WATCH.CRS_REPOSITORY}/releases/download/{tag}/{file}"
        data = archive(f"coreruleset-{text}")
        self.files[url] = data
        self.files[url + ".asc"] = self.signer.sign(data if signed else data + b"tampered")

    def plugin_release(
        self, name: str, text: str, *, commit: str = LATER_COMMIT, tests: bytes | None = None
    ) -> None:
        repository = WATCH.PLUGIN_REPOSITORY.format(name=name)
        tag = f"v{text}"
        self.plugins.setdefault(repository, []).append(
            {"tag_name": tag, "published_at": "2026-12-01T00:00:00Z"}
        )
        self.plugin_tag_commits[(repository, tag)] = commit
        top = f"{name}-rule-exclusions-plugin-{commit}"
        self.files[f"https://github.com/{repository}/archive/{commit}.tar.gz"] = archive(top)
        members = {"plugins/README.md": b"x\n"}
        if tests is not None:
            members[f"tests/regression/{name}-plugin/9500100.yaml"] = tests
        self.files[f"https://github.com/{repository}/archive/refs/tags/{tag}.tar.gz"] = archive(
            f"{name}-rule-exclusions-plugin-{text}", members
        )

    def go_release(self, name: str) -> None:
        (self.sources.parent / f"{name}.linux-amd64.tar.gz").write_bytes(GO)
        self.go.append(
            {
                "version": name,
                "stable": True,
                "files": [
                    {
                        "os": "linux",
                        "arch": "amd64",
                        "kind": "archive",
                        "sha256": hashlib.sha256(GO).hexdigest(),
                    },
                    {"os": "darwin", "arch": "arm64", "kind": "archive", "sha256": "e" * 64},
                ],
            }
        )


class Signer:
    """A throwaway key standing in for the rule set's release key."""

    def __init__(self, work: Path) -> None:
        self.home = work / "gnupg"
        self.home.mkdir(mode=0o700)
        self.env = {"PATH": "/usr/bin:/bin", "GNUPGHOME": str(self.home)}
        self.gpg = ["/usr/bin/gpg", "--batch", "--quiet", "--pinentry-mode", "loopback"]
        subprocess.run(
            [*self.gpg, "--passphrase", "", "--quick-gen-key", "test", "ed25519", "sign", "1d"],
            check=True,
            env=self.env,
        )
        self.public = subprocess.run(
            [*self.gpg, "--armor", "--export"], check=True, env=self.env, capture_output=True
        ).stdout

    def sign(self, data: bytes) -> bytes:
        return subprocess.run(
            [*self.gpg, "--passphrase", "", "--armor", "--detach-sign"],
            input=data,
            check=True,
            env=self.env,
            capture_output=True,
        ).stdout

    def close(self) -> None:
        subprocess.run(["/usr/bin/gpgconf", "--kill", "all"], check=False, env=self.env)


@unittest.skipUnless(shutil.which("gpg") and shutil.which("gpgv"), "needs gpg")
class TheWatch(unittest.TestCase):
    work: ClassVar[Path]
    signer: ClassVar[Signer]

    @classmethod
    def setUpClass(cls) -> None:
        cls.work = Path(tempfile.mkdtemp(prefix="upstream-watch-test-"))
        cls.signer = Signer(cls.work)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.signer.close()
        shutil.rmtree(cls.work)

    def setUp(self) -> None:
        self.tree = Path(tempfile.mkdtemp(prefix="tree-", dir=self.work))
        (self.tree / "tools").mkdir()
        for name in ("build-coraza-package.py", "build-release-packages"):
            shutil.copy(BASE / "tools" / name, self.tree / "tools" / name)
        shutil.copytree(BASE / "src", self.tree / "src")
        module = self.tree / "tools" / "vpatch-engine"
        (module / "convert").mkdir(parents=True)
        (module / "convert" / "main.go").write_text("package main\n")
        (module / "go.mod").write_text(MODULE.format("v3.8.1-crowdsec.1"))
        (module / "go.sum").write_text("old sums\n")
        (self.tree / "certbot").mkdir()
        (self.tree / "certbot" / "pyproject.toml").write_text(
            '[project]\ndependencies = [\n    "certbot==5.11.0",\n    "certbot-dns-ovh==5.11.0",\n]\n'
        )
        (self.tree / "keys" / "upstream").mkdir(parents=True)
        (self.tree / "keys" / "upstream" / "coreruleset.asc").write_bytes(self.signer.public)
        # The pins as a known starting point, whatever the tree pins today.
        engine = self.tree / "tools" / "build-coraza-package.py"
        WATCH.replace_source(
            engine,
            "CORAZA",
            revision=("CORAZA_REVISION", "8"),
            comment="The pin the tests start from.",
            file=f"coraza-spoa-{COMMIT}.tar.gz",
            sha256="f" * 64,
            top=f"coraza-spoa-{COMMIT}",
            version="0.9.0",
            url=f"https://github.com/{WATCH.CORAZA_REPOSITORY}/archive/{COMMIT}.tar.gz",
        )
        WATCH.replace_source(
            engine,
            "CRS",
            revision=("CRS_REVISION", "1"),
            file="coreruleset-4.25.2-minimal.tar.gz",
            sha256="f" * 64,
            top="coreruleset-4.25.2",
            version="4.25.2",
            url="https://example.com/coreruleset-4.25.2-minimal.tar.gz",
        )
        WATCH.replace_constant(engine, "GO_VERSION", "go1.26.9")
        WATCH.replace_constant(engine, "GOVULNCHECK_VERSION", "v1.8.0")
        WATCH.replace_constant(engine, "VPATCH_REVISION", "5")
        WATCH.replace_go_archives(
            self.tree / "tools" / "build-release-packages",
            "go1.26.9",
            hashlib.sha256(GO).hexdigest(),
        )
        WATCH.replace_source(
            engine,
            "CROWDSEC",
            revision=None,
            file="crowdsec.tar.gz",
            sha256=hashlib.sha256(CROWDSEC).hexdigest(),
            top=f"crowdsec-{CROWDSEC_COMMIT}",
            version="1.8.3",
            url="https://example.com/crowdsec.tar.gz",
        )
        self.cache = Path(tempfile.mkdtemp(prefix="cache-", dir=self.work))
        (self.cache / "sources").mkdir()
        (self.cache / "sources" / "crowdsec.tar.gz").write_bytes(CROWDSEC)
        (self.cache / "go1.26.9.linux-amd64.tar.gz").write_bytes(GO)
        self.upstream = Upstream(self.signer, self.cache / "sources")

    def engine(self) -> Any:
        return WATCH.load(self.tree / "tools" / "build-coraza-package.py", "test_engine")

    def release(self) -> Any:
        return WATCH.load(self.tree / "tools" / "build-release-packages", "test_release")

    def check(self, **kwargs: bool) -> dict[str, Any]:
        cache = self.cache if kwargs.pop("apply", True) else None
        options = {"security_only": False, **kwargs}
        result: dict[str, Any] = WATCH.check(self.tree, self.upstream, cache=cache, **options)
        return result

    def test_nothing_newer_proposes_nothing(self) -> None:
        self.upstream.coraza_release("v0.9.0")
        self.upstream.crs_release("4.25.2")
        self.upstream.go_release("go1.26.9")
        self.upstream.vuln.append("v1.8.0")
        self.assertEqual(
            self.check(),
            {
                "proposed": [],
                "held": [],
                "tests": {"found": [], "unasked": []},
                "certbot": {"newer": None, "unasked": None},
                "vpatch": {"newer": None, "unasked": None},
            },
        )

    def test_another_fork_in_crowdsec_s_newest_release_is_reported_for_a_person(self) -> None:
        """B628: the fork, the converter and the parser are lifted together, by hand."""

        self.upstream.crowdsec_release("v1.8.10", "v3.8.1-crowdsec.2")
        self.upstream.crowdsec_release("v1.8.9", "v3.8.1-crowdsec.1")
        self.upstream.crowdsec.append({"tag_name": "v1.9.0-rc1", "published_at": "x"})
        self.assertEqual(
            self.check()["vpatch"],
            {
                "newer": {
                    "pinned": "v3.8.1-crowdsec.1",
                    "fork": "v3.8.1-crowdsec.2",
                    "release": "v1.8.10",
                    "released_at": "2026-12-01T00:00:00Z",
                },
                "unasked": None,
            },
        )

    def test_a_crowdsec_that_could_not_be_asked_is_said_as_that(self) -> None:
        self.upstream.unanswered.add(WATCH.CROWDSEC_REPOSITORY)
        report = self.check()["vpatch"]
        self.assertIsNone(report["newer"])
        self.assertIn("502", report["unasked"])

    def test_the_fork_is_read_from_the_tree(self) -> None:
        self.assertIsNotNone(WATCH.FORK.search((BASE / WATCH.VPATCH_MODULE).read_text()))

    def test_a_newer_certbot_is_reported_for_a_person_and_written_nowhere(self) -> None:
        """Sec-review 26-12-12, K4: the environment runs as root with the providers' credentials."""

        before = (self.tree / "certbot" / "pyproject.toml").read_text()
        self.upstream.certbot = ("5.12.0", "2027-01-10T00:00:00.000000Z")
        self.assertEqual(
            self.check()["certbot"],
            {
                "newer": {
                    "pinned": "5.11.0",
                    "release": "5.12.0",
                    "released_at": "2027-01-10T00:00:00.000000Z",
                },
                "unasked": None,
            },
        )
        self.assertEqual((self.tree / "certbot" / "pyproject.toml").read_text(), before)

    def test_a_certbot_that_could_not_be_asked_is_said_as_that(self) -> None:
        self.upstream.unanswered.add("pypi")
        report = self.check()["certbot"]
        self.assertIsNone(report["newer"])
        self.assertIn("503", report["unasked"])

    def test_the_pin_is_read_from_the_certbot_environment(self) -> None:
        pinned = WATCH.CERTBOT_PIN.search((BASE / WATCH.CERTBOT_PROJECT).read_text())
        assert pinned is not None
        self.assertRegex(pinned.group(1), r"^\d+\.\d+\.\d+$")

    def test_an_engine_release_with_the_pinned_commit_is_pinned_by_its_commit(self) -> None:
        self.upstream.coraza_release("v0.9.1")
        result = self.check()
        self.assertEqual(
            [(c["component"], c["proposed"], c["kind"]) for c in result["proposed"]],
            [("coraza", "0.9.1", "patch")],
        )
        engine = self.engine()
        self.assertEqual(engine.CORAZA.version, "0.9.1")
        self.assertEqual(engine.CORAZA.top, f"coraza-spoa-{LATER_COMMIT}")
        self.assertIn(LATER_COMMIT, engine.CORAZA.url)
        self.assertEqual(engine.CORAZA_REVISION, "1")
        self.assertEqual(engine.VPATCH_REVISION, "1")
        # The comment that explained the old pin does not stay with the new one.
        text = (self.tree / "tools" / "build-coraza-package.py").read_text()
        self.assertNotIn("The pin the tests start from.", text)
        self.assertIn("Release v0.9.1", text)

    def test_a_new_engine_release_takes_virtual_patching_s_module_files_with_it(self) -> None:
        # 0.9.2 moved its own dependencies, and the build refused the old list (PR #24).
        self.upstream.coraza_release("v0.9.1")
        self.check()
        module = self.tree / "tools" / "vpatch-engine"
        self.assertEqual(
            (module / "go.mod").read_text(),
            "module engine v0.9.1\n\n" + MODULE.format("v3.8.1-crowdsec.1") + "// tidied\n",
        )
        self.assertEqual((module / "go.sum").read_text(), "sums\ntidied\n")

    def test_every_file_a_proposal_changes_is_one_the_release_plan_knows(self) -> None:
        # One it does not know is a person's change there, and blocks the automatic release.
        def held() -> dict[str, bytes]:
            return {
                str(path.relative_to(self.tree)): path.read_bytes()
                for path in self.tree.rglob("*")
                if path.is_file()
            }

        before = held()
        self.upstream.coraza_release("v0.9.1")
        self.upstream.crs_release("4.25.3")
        self.upstream.go_release("go1.26.10")
        self.upstream.plugin_release("phpmyadmin", "9.0.0")
        self.upstream.vuln = ["v1.99.0"]
        self.check()
        changed = {name for name, data in held().items() if before.get(name) != data}
        self.assertIn("tools/vpatch-engine/go.sum", changed)
        plan = WATCH.load(BASE / "tools" / "release-plan", "test_release_plan_files")
        self.assertLessEqual(changed, plan.WAF_FILES)

    def test_the_module_files_stay_when_the_engine_source_does(self) -> None:
        module = self.tree / "tools" / "vpatch-engine" / "go.mod"
        before = module.read_text()
        self.upstream.crs_release("4.25.3")
        self.check()
        self.upstream.coraza_release("v0.9.1")
        self.check(apply=False)
        self.assertEqual(module.read_text(), before)

    def test_a_release_without_the_pinned_commit_is_not_a_candidate(self) -> None:
        # The engine is on a commit for a security fix (S04); a release that
        # leaves it out would take the fix away again.
        self.upstream.coraza_release("v0.9.1", contains=False)
        self.assertEqual(self.check()["proposed"], [])

    def test_an_engine_minor_step_below_one_waits_for_a_person(self) -> None:
        self.upstream.coraza_release("v0.10.0")
        result = self.check()
        self.assertEqual(result["proposed"], [])
        self.assertEqual([c["proposed"] for c in result["held"]], ["0.10.0"])
        self.assertEqual(self.engine().CORAZA.version, "0.9.0")

    def test_the_rule_set_follows_its_lts_line(self) -> None:
        self.upstream.crs_release("4.30.0", lts=False)
        self.upstream.crs_release("4.25.3")
        self.upstream.crs_release("4.31.0")  # a new LTS line
        result = self.check()
        self.assertEqual(
            [(c["proposed"], c["kind"]) for c in result["proposed"]], [("4.25.3", "patch")]
        )
        self.assertEqual([c["proposed"] for c in result["held"]], ["4.31.0"])
        engine = self.engine()
        self.assertEqual(engine.CRS.version, "4.25.3")
        self.assertEqual(engine.CRS_REVISION, "1")

    def test_a_rule_set_its_key_did_not_sign_is_refused(self) -> None:
        self.upstream.crs_release("4.25.3", signed=False)
        before = (self.tree / "tools" / "build-coraza-package.py").read_bytes()
        with self.assertRaisesRegex(WATCH.WatchError, "signature does not verify"):
            self.check()
        self.assertEqual((self.tree / "tools" / "build-coraza-package.py").read_bytes(), before)

    def test_a_go_patch_moves_the_digest_and_the_engine_revision(self) -> None:
        self.upstream.go_release("go1.26.10")
        self.upstream.go_release("go1.27.0")
        result = self.check()
        self.assertEqual([c["proposed"] for c in result["proposed"]], ["go1.26.10"])
        self.assertEqual([c["proposed"] for c in result["held"]], ["go1.27.0"])
        engine, release = self.engine(), self.release()
        self.assertEqual(engine.GO_VERSION, "go1.26.10")
        self.assertEqual(release.GO_ARCHIVES, {"go1.26.10": hashlib.sha256(GO).hexdigest()})
        # Another Go is another binary: apt takes it only under a new version.
        self.assertEqual(engine.CORAZA_REVISION, "9")
        self.assertEqual(engine.VPATCH_REVISION, "6")

    def test_a_new_engine_release_with_a_new_go_starts_its_revision_over(self) -> None:
        self.upstream.go_release("go1.26.10")
        self.upstream.coraza_release("v0.9.1")
        self.check()
        self.assertEqual(self.engine().CORAZA_REVISION, "1")

    def test_a_new_scanner_changes_no_package(self) -> None:
        self.upstream.vuln.extend(["v1.9.0", "v1.8.0", "v2.0.0", "v1.9.0-rc1"])
        result = self.check()
        self.assertEqual([c["proposed"] for c in result["proposed"]], ["v1.9.0"])
        self.assertEqual([c["proposed"] for c in result["held"]], ["v2.0.0"])
        engine = self.engine()
        self.assertEqual(engine.GOVULNCHECK_VERSION, "v1.9.0")
        self.assertEqual(engine.CORAZA_REVISION, "8")

    def test_a_security_proposal_leaves_the_rules_out(self) -> None:
        self.upstream.go_release("go1.26.10")
        self.upstream.crs_release("4.25.3")
        result = self.check(security_only=True)
        self.assertEqual([c["component"] for c in result["proposed"]], ["go"])
        self.assertEqual(self.engine().CRS.version, "4.25.2")

    def test_without_apply_the_tree_is_left_alone(self) -> None:
        self.upstream.go_release("go1.26.10")
        before = (self.tree / "tools" / "build-coraza-package.py").read_bytes()
        self.assertEqual(len(self.check(apply=False)["proposed"]), 1)
        self.assertEqual((self.tree / "tools" / "build-coraza-package.py").read_bytes(), before)

    def test_a_plugin_release_is_pinned_by_its_commit_and_moves_the_package_revision(
        self,
    ) -> None:
        """B569: the rule set's version stays, so the package moves by its own revision."""

        self.upstream.plugin_release("nextcloud", "1.8.2")
        self.upstream.plugin_release("nextcloud", "2.0.0")
        result = self.check()
        self.assertEqual(
            [(c["component"], c["proposed"], c["kind"]) for c in result["proposed"]],
            [("nextcloud-plugin", "1.8.2", "patch")],
        )
        self.assertEqual(
            [(c["component"], c["proposed"]) for c in result["held"]],
            [("nextcloud-plugin", "2.0.0")],
        )
        engine = self.engine()
        self.assertEqual(engine.NEXTCLOUD_PLUGIN.version, "1.8.2")
        self.assertEqual(
            engine.NEXTCLOUD_PLUGIN.top, f"nextcloud-rule-exclusions-plugin-{LATER_COMMIT}"
        )
        self.assertIs(engine.PLUGINS["nextcloud"], engine.NEXTCLOUD_PLUGIN)
        self.assertEqual((engine.CRS.version, engine.CRS_REVISION), ("4.25.2", "2"))
        # The others are left as they were.
        self.assertEqual(
            repr(engine.WORDPRESS_PLUGIN),
            repr(WATCH.load(BASE / WATCH.ENGINE_TOOL, "unchanged_engine").WORDPRESS_PLUGIN),
        )

    def test_a_rule_set_and_a_plugin_together_start_the_revision_over_once(self) -> None:
        self.upstream.crs_release("4.25.3")
        self.upstream.plugin_release("wordpress", "1.2.1")
        self.check()
        engine = self.engine()
        self.assertEqual((engine.CRS.version, engine.CRS_REVISION), ("4.25.3", "2"))

    def test_a_plugin_proposal_is_read_again_from_upstream(self) -> None:
        base = self.tree
        self.upstream.plugin_release("phpmyadmin", "1.1.1")
        head = Path(tempfile.mkdtemp(prefix="head-", dir=self.work))
        shutil.copytree(base, head, dirs_exist_ok=True)
        WATCH.check(head, self.upstream, cache=self.cache, security_only=False)
        changes = WATCH.changes_between(base, head, self.upstream)
        self.assertEqual(
            [(c.component, c.proposed) for c in changes], [("phpmyadmin-plugin", "1.1.1")]
        )
        repository = WATCH.PLUGIN_REPOSITORY.format(name="phpmyadmin")
        self.upstream.plugin_tag_commits[(repository, "v1.1.1")] = OUTSIDE_COMMIT
        with self.assertRaisesRegex(WATCH.WatchError, "does not name"):
            WATCH.changes_between(base, head, self.upstream)

    def test_a_security_proposal_leaves_the_plugins_out(self) -> None:
        self.upstream.go_release("go1.26.10")
        self.upstream.plugin_release("nextcloud", "1.8.2")
        result = self.check(security_only=True)
        self.assertEqual([c["component"] for c in result["proposed"]], ["go"])
        self.assertEqual(self.engine().NEXTCLOUD_PLUGIN.version, "1.8.1")

    def test_a_plugin_left_out_for_want_of_tests_is_named_once_a_release_has_them(self) -> None:
        """26-12-10: we hear of it when the plugins without tests get some."""

        self.upstream.plugin_release("drupal", "1.1.0", tests=TESTS)
        self.upstream.plugin_release("phpbb", "1.1.0", tests=None)  # newer, still no tests
        self.upstream.plugin_release("xenforo", "1.0.0", tests=TESTS)  # the one looked at
        self.upstream.unanswered.add(WATCH.PLUGIN_REPOSITORY.format(name="cpanel"))
        report = self.check(apply=False)["tests"]
        self.assertEqual(
            report["found"],
            [
                {
                    "plugin": "drupal",
                    "looked_at": "1.0.0",
                    "release": "1.1.0",
                    "released_at": "2026-12-01T00:00:00Z",
                    "tests": 2,
                }
            ],
        )
        self.assertEqual([entry["plugin"] for entry in report["unasked"]], ["cpanel"])
        self.assertIn("502", report["unasked"][0]["reason"])

    def test_the_change_between_trees_is_read_again_from_upstream(self) -> None:
        base = self.tree
        self.upstream.go_release("go1.26.10")
        self.upstream.coraza_release("v0.9.1")
        head = Path(tempfile.mkdtemp(prefix="head-", dir=self.work))
        shutil.copytree(base, head, dirs_exist_ok=True)
        WATCH.check(head, self.upstream, cache=self.cache, security_only=False)
        changes = WATCH.changes_between(base, head, self.upstream)
        self.assertEqual(sorted(c.component for c in changes), ["coraza", "go"])
        # A head pinned at a commit the tag does not name is not merged.
        self.upstream.tag_commits["v0.9.1"] = OUTSIDE_COMMIT
        with self.assertRaisesRegex(WATCH.WatchError, "does not name"):
            WATCH.changes_between(base, head, self.upstream)


class WhenItIsDue(unittest.TestCase):
    RELEASED = datetime(2026, 10, 1, tzinfo=UTC)

    def change(self, component: str, kind: str = "patch") -> Any:
        return WATCH.Change(component, "1", "2", kind, self.RELEASED.isoformat())

    def test_two_days_after_the_upstream_release(self) -> None:
        """Seven until 26-10-23 (B354): 99 of 100 updates are taken as they come."""

        changes = [self.change("crs")]
        at = self.RELEASED + timedelta(days=2)
        self.assertFalse(WATCH.due(changes, vulnerable=False, now=at - timedelta(minutes=1))[0])
        self.assertTrue(WATCH.due(changes, vulnerable=False, now=at)[0])

    def test_two_days_when_the_pinned_engine_is_vulnerable(self) -> None:
        changes = [self.change("go"), self.change("coraza")]
        self.assertTrue(
            WATCH.due(changes, vulnerable=True, now=self.RELEASED + timedelta(days=2))[0]
        )

    def test_the_rules_never_ride_on_a_security_wait(self) -> None:
        changes = [self.change("go"), self.change("crs")]
        at = self.RELEASED + timedelta(days=1)
        with mock.patch.object(WATCH, "SECURITY_WAIT", timedelta(days=1)):
            self.assertFalse(WATCH.due(changes, vulnerable=True, now=at)[0])
            self.assertTrue(WATCH.due(changes[:1], vulnerable=True, now=at)[0])

    def test_a_major_change_is_never_due(self) -> None:
        changes = [self.change("go", "major")]
        ready, reason = WATCH.due(changes, vulnerable=True, now=self.RELEASED + timedelta(days=99))
        self.assertFalse(ready)
        self.assertIn("person", reason)

    def test_a_person_can_lift_the_cooldown_but_not_the_major_rule(self) -> None:
        self.assertTrue(
            WATCH.due([self.change("crs")], vulnerable=False, now=self.RELEASED, cooldown=False)[0]
        )
        major = [self.change("go", "major")]
        self.assertFalse(WATCH.due(major, vulnerable=False, now=self.RELEASED, cooldown=False)[0])

    def test_nothing_is_not_due(self) -> None:
        self.assertFalse(WATCH.due([], vulnerable=False, now=self.RELEASED)[0])


class WhetherTheWatchStillRuns(unittest.TestCase):
    REGISTERED = datetime(2026, 10, 19, 19, 1, 3, tzinfo=UTC)
    WORKFLOW: ClassVar[dict[str, Any]] = {
        "state": "active",
        "created_at": "2026-10-19T21:01:03.000+02:00",
    }

    def run_at(self, at: datetime) -> dict[str, Any]:
        return {"created_at": at.strftime("%Y-%m-%dT%H:%M:%SZ"), "event": "schedule"}

    def test_a_scheduled_run_inside_the_window(self) -> None:
        last = self.REGISTERED + timedelta(days=3)
        self.assertTrue(WATCH.ran(self.WORKFLOW, self.run_at(last), last + timedelta(hours=47))[0])

    def test_two_nights_without_a_run_is_a_watch_that_stopped(self) -> None:
        last = self.REGISTERED + timedelta(days=3)
        ok, reason = WATCH.ran(self.WORKFLOW, self.run_at(last), last + timedelta(hours=49))
        self.assertFalse(ok)
        self.assertIn("48 hours", reason)

    def test_before_the_first_run_the_window_counts_from_the_registration(self) -> None:
        self.assertTrue(WATCH.ran(self.WORKFLOW, None, self.REGISTERED + timedelta(hours=47))[0])
        ok, reason = WATCH.ran(self.WORKFLOW, None, self.REGISTERED + timedelta(hours=49))
        self.assertFalse(ok)
        self.assertIn("no scheduled run", reason)

    def test_a_disabled_watch_has_stopped_whatever_ran_last(self) -> None:
        # GitHub turns a public repository's schedules off after 60 quiet days.
        workflow = {**self.WORKFLOW, "state": "disabled_inactivity"}
        ok, reason = WATCH.ran(workflow, self.run_at(self.REGISTERED), self.REGISTERED)
        self.assertFalse(ok)
        self.assertIn("disabled_inactivity", reason)

    def test_the_window_allows_one_dropped_night_and_no_more(self) -> None:
        # The window is two of the schedule's intervals: a daily cron.
        watch = yaml.safe_load((BASE / ".github" / "workflows" / "upstream-watch.yml").read_text())
        (schedule,) = watch[True]["schedule"]
        minute, hour, *rest = schedule["cron"].split()
        self.assertTrue(minute.isdigit() and hour.isdigit())
        self.assertEqual(rest, ["*", "*", "*"])
        self.assertEqual(WATCH.SCHEDULE_WINDOW, timedelta(days=2))

    def test_ci_asks_about_the_workflow_the_tool_names(self) -> None:
        workflows = BASE / ".github" / "workflows"
        self.assertTrue((workflows / WATCH.WORKFLOW).is_file())
        ci = yaml.safe_load((workflows / "ci.yml").read_text())
        steps = [
            s
            for s in ci["jobs"]["upstream-watch-ran"]["steps"]
            if "upstream-watch ran" in s.get("run", "")
        ]
        self.assertEqual(len(steps), 3)
        for step in steps:
            self.assertIn("--repository", step["run"])
            named = (
                step["run"].split("--workflow ")[1].split()[0]
                if "--workflow" in step["run"]
                else WATCH.WORKFLOW
            )
            self.assertTrue((workflows / named).is_file(), named)


class ThePinsInTheTree(unittest.TestCase):
    def test_the_tree_is_pinned_the_way_the_watch_reads_it(self) -> None:
        # A hand edit that left the form the watch rewrites fails here, not in
        # the scheduled job.
        pins = WATCH.read_pins(BASE)
        self.assertRegex(pins.coraza_commit, r"^[0-9a-f]{40}$")
        text = (BASE / "tools" / "build-coraza-package.py").read_text()
        for name in (
            "GO_VERSION",
            "GOVULNCHECK_VERSION",
            "CORAZA_REVISION",
            "VPATCH_REVISION",
            "CRS_REVISION",
        ):
            self.assertRegex(text, rf'(?m)^{name} = "[^"]+"$')
        for name in ("CORAZA", "CRS"):
            self.assertRegex(text, rf"(?ms)^{name} = Source\(\n.*?^\)$")
        engine = WATCH.load(BASE / WATCH.ENGINE_TOOL, "pins_engine")
        self.assertEqual(set(pins.plugins), set(engine.PLUGINS))
        for name in engine.PLUGINS:
            self.assertRegex(text, rf"(?ms)^{name.upper()}_PLUGIN = Source\(\n.*?^\)$")
            self.assertIs(engine.PLUGINS[name], getattr(engine, f"{name.upper()}_PLUGIN"))

    def test_a_plugin_carried_is_not_also_waiting_for_tests(self) -> None:
        engine = WATCH.load(BASE / WATCH.ENGINE_TOOL, "waiting_engine")
        self.assertFalse(set(engine.PLUGINS) & set(WATCH.WAITING_FOR_TESTS))
        release = (BASE / "tools" / "build-release-packages").read_text()
        self.assertRegex(release, r"(?ms)^GO_ARCHIVES = \{\n.*?^\}$")

    def test_a_proposal_passes_the_package_tests(self) -> None:
        # A test that pins the tree's revision fails every proposal that moves
        # it, and the merge waits forever (PR #3, 2026-10-20).
        with tempfile.TemporaryDirectory(prefix="proposal-") as work:
            tree = Path(work)
            (tree / "tests").mkdir()
            shutil.copytree(BASE / "tools", tree / "tools")
            for name in ("test_coraza_package.py", "test_vpatch_package.py"):
                shutil.copy(BASE / "tests" / name, tree / "tests")
            shutil.copytree(BASE / "src", tree / "src")
            engine = tree / "tools" / "build-coraza-package.py"
            WATCH.next_revision(engine, "CORAZA_REVISION")
            WATCH.next_revision(engine, "CRS_REVISION")
            WATCH.next_revision(engine, "VPATCH_REVISION")
            done = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "unittest",
                    "tests.test_coraza_package",
                    "tests.test_vpatch_package",
                ],
                cwd=tree,
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(done.returncode, 0, done.stderr[-2000:])

    def test_the_rule_set_key_is_the_one_the_comment_names(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gnupg-") as home:
            listing = subprocess.run(
                [
                    "/usr/bin/gpg",
                    "--homedir",
                    home,
                    "--show-keys",
                    "--with-colons",
                    str(BASE / WATCH.CRS_KEY),
                ],
                check=True,
                capture_output=True,
                text=True,
            ).stdout
        fingerprints = [
            line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr:")
        ]
        self.assertEqual(fingerprints[0], "36006F0E0BA167832158821138EEACA1AB8A6E72")


class TheScratchDirectory(unittest.TestCase):
    def test_a_read_only_module_cache_is_removed_before_and_after(self) -> None:
        # Go leaves its module cache read-only; ignored, it outlived the run and
        # the next one stopped on "File exists" (26-10-21).
        with tempfile.TemporaryDirectory() as temporary:
            cache = Path(temporary)

            def go_was_here(work: Path) -> None:
                module = work / "gomodcache" / "example.com" / "m@v1.0.0"
                module.mkdir(parents=True)
                (module / "go.mod").write_text("module example.com/m\n")
                (module / "go.mod").chmod(0o444)
                for directory in (module, module.parent, work / "gomodcache"):
                    directory.chmod(0o555)

            go_was_here(cache / "upstream-watch")
            with WATCH.scratch(cache) as work:
                self.assertEqual(list(work.iterdir()), [])
                go_was_here(work)
            self.assertFalse((cache / "upstream-watch").exists())


class TheWorkflow(unittest.TestCase):
    def test_every_check_the_merge_waits_for_is_a_job_that_exists(self) -> None:
        # A renamed job would leave the merge waiting for a check that never
        # comes - every proposal held, and nothing saying why.
        workflows = BASE / ".github" / "workflows"
        watch = yaml.safe_load((workflows / "upstream-merge.yml").read_text())
        (step,) = [s for s in watch["jobs"]["merge"]["steps"] if "REQUIRED" in s.get("env", {})]
        required = [line for line in step["env"]["REQUIRED"].splitlines() if line.strip()]
        self.assertIn("Source, quality, and security gates", required)
        names = {
            job.get("name")
            for path in workflows.glob("*.yml")
            for job in yaml.safe_load(path.read_text())["jobs"].values()
        }
        for name in required:
            self.assertIn(name, names)

    def test_a_finding_is_reported_rather_than_ending_the_scan(self) -> None:
        """The scan step as GitHub runs a `shell: bash` step: `bash -eo pipefail` (26-10-21).

        Under `-e` the step ended on the scanner's 3 before it wrote
        `vulnerable=true`: the night's finding failed the run, no issue was
        opened, and the proposal job never ran.
        """

        watch = yaml.safe_load((BASE / ".github/workflows/upstream-watch.yml").read_text())
        (step,) = [s for s in watch["jobs"]["vulnerabilities"]["steps"] if s.get("id") == "scan"]
        self.assertEqual(step["shell"], "bash")
        for code, outcome, output in (
            (0, 0, "vulnerable=false"),
            (3, 0, "vulnerable=true"),
            (2, 2, ""),
        ):
            with self.subTest(scanner=code), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root / "bin").mkdir()
                stub = root / "bin" / "python3"
                stub.write_text(f"#!/bin/sh\necho report\nexit {code}\n")
                stub.chmod(0o755)
                (root / "step.sh").write_text(step["run"])
                (root / "output").write_text("")
                result = subprocess.run(
                    [
                        "/bin/bash",
                        "--noprofile",
                        "--norc",
                        "-eo",
                        "pipefail",
                        str(root / "step.sh"),
                    ],
                    env={
                        "PATH": f"{root / 'bin'}:/usr/bin:/bin",
                        "RUNNER_TEMP": str(root),
                        "GITHUB_OUTPUT": str(root / "output"),
                    },
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, outcome, result.stderr)
                self.assertEqual((root / "output").read_text().strip(), output)
                self.assertEqual((root / "vulnerabilities.txt").read_text(), "report\n")

    def test_an_unchanged_proposal_s_failed_checks_run_again(self) -> None:
        """A failure from outside no longer holds the proposal for good (26-10-21)."""

        watch = yaml.safe_load((BASE / ".github/workflows/upstream-watch.yml").read_text())
        job = watch["jobs"]["propose"]
        self.assertEqual(job["permissions"], {"contents": "read", "actions": "write"})
        (keep,) = [s for s in job["steps"] if s.get("id") == "proposal"]
        self.assertIn('echo "unchanged=true" >> "${GITHUB_OUTPUT}"', keep["run"])
        (step,) = [
            s for s in job["steps"] if s.get("name") == "Run the proposal's failed checks again"
        ]
        self.assertEqual(step["if"], "steps.proposal.outputs.unchanged == 'true'")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "bin").mkdir()
            stub = root / "bin" / "gh"
            stub.write_text(
                "#!/bin/sh\n"
                f'echo "$*" >> {root / "calls"}\n'
                'case "$*" in\n'
                "  *branches/upstream-watch*) echo 0123abcd ;;\n"
                '  *"head_sha=0123abcd&status=failure"*) printf "11\\n12\\n" ;;\n'
                "esac\n"
            )
            stub.chmod(0o755)
            (root / "step.sh").write_text(step["run"])
            result = subprocess.run(
                ["/bin/bash", "--noprofile", "--norc", "-eo", "pipefail", str(root / "step.sh")],
                env={
                    "PATH": f"{root / 'bin'}:/usr/bin:/bin",
                    "REPOSITORY": "example/repo",
                    "BRANCH": "upstream-watch",
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            posts = [line for line in (root / "calls").read_text().splitlines() if "POST" in line]
        self.assertEqual(
            posts,
            [
                "api --method POST repos/example/repo/actions/runs/11/rerun-failed-jobs",
                "api --method POST repos/example/repo/actions/runs/12/rerun-failed-jobs",
            ],
        )

    def test_the_merges_run_every_hour_and_the_proposals_at_night(self) -> None:
        """B354: a green proposal waited for the next night; the merges now run hourly."""

        workflows = BASE / ".github" / "workflows"
        watch = yaml.safe_load((workflows / "upstream-watch.yml").read_text())
        merge = yaml.safe_load((workflows / "upstream-merge.yml").read_text())
        self.assertEqual([entry["cron"] for entry in watch[True]["schedule"]], ["17 3 * * *"])
        self.assertEqual([entry["cron"] for entry in merge[True]["schedule"]], ["41 * * * *"])
        self.assertEqual(set(merge["jobs"]), {"merge", "merge-locks", "merge-dependabot"})
        self.assertFalse({"merge", "merge-locks", "merge-dependabot"} & set(watch["jobs"]))
        for key in ("BRANCH", "LOCKS_BRANCH", "VULNERABLE_TITLE"):
            with self.subTest(key=key):
                self.assertEqual(merge["env"][key], watch["env"][key])

    def test_ci_watches_both_schedules(self) -> None:
        ci = yaml.safe_load((BASE / ".github/workflows/ci.yml").read_text())
        runs = [step.get("run", "") for step in ci["jobs"]["upstream-watch-ran"]["steps"]]
        self.assertIn('python3 tools/upstream-watch ran --repository "${REPOSITORY}"', runs)
        self.assertTrue(any("--workflow upstream-merge.yml --hours 24" in run for run in runs))
        self.assertTrue(any("--workflow auto-release.yml --hours 24" in run for run in runs))
        workflow = {"state": "active", "created_at": "2026-10-23T00:00:00Z"}
        newest = {"created_at": "2026-10-23T10:41:00Z"}
        at = datetime(2026, 10, 23, 22, 42, tzinfo=UTC)
        self.assertFalse(WATCH.ran(workflow, newest, at, timedelta(hours=12))[0])
        self.assertTrue(WATCH.ran(workflow, newest, at)[0])

    def test_only_the_watch_merges_and_only_it_may_write_workflows(self) -> None:
        """PR #5 (26-10-23): CI's own token may never write a workflow file."""

        ci = yaml.safe_load((BASE / ".github/workflows/ci.yml").read_text())
        merging = [
            name
            for name, job in ci["jobs"].items()
            for step in job.get("steps", [])
            if "gh pr merge" in step.get("run", "")
        ]
        self.assertEqual(merging, [])
        watch = yaml.safe_load((BASE / ".github/workflows/upstream-merge.yml").read_text())
        writes = {
            name
            for name, job in watch["jobs"].items()
            for step in job.get("steps", [])
            if step.get("with", {}).get("permission-workflows") == "write"
        }
        self.assertEqual(writes, {"merge-dependabot"})
        (step,) = [
            s for s in watch["jobs"]["merge-dependabot"]["steps"] if "REQUIRED" in s.get("env", {})
        ]
        self.assertIn("Source, quality, and security gates", step["env"]["REQUIRED"])

    def test_no_step_reads_a_status_the_shell_never_reaches(self) -> None:
        """A status read on its own line runs only after success under GitHub's `bash -e`."""

        alone = re.compile(r"^\s*\w+=(\$\?|\$\{PIPESTATUS)", re.MULTILINE)
        for path in sorted((BASE / ".github" / "workflows").glob("*.yml")):
            for name, job in yaml.safe_load(path.read_text())["jobs"].items():
                for step in job.get("steps", []):
                    script = step.get("run", "")
                    with self.subTest(workflow=path.name, job=name, step=step.get("name")):
                        if "set +e" not in script:
                            self.assertIsNone(alone.search(script))


def audit_answer(*found: tuple[str, str, str, list[str]]) -> str:
    """`uv audit --output-format json` as uv 0.12.5 writes it (measured 26-10-23)."""

    return json.dumps(
        {
            "schema": {"version": "preview"},
            "summary": {
                "audited_packages": 10,
                "vulnerabilities": len(found),
                "adverse_statuses": 0,
            },
            "vulnerabilities": [
                {
                    "dependency": {"name": name, "version": version},
                    "id": advisory,
                    "fix_versions": fixed,
                }
                for name, version, advisory, fixed in found
            ],
            "adverse_statuses": [],
        }
    )


class FakeUv:
    """Audits answer from a script per project; `uv lock` writes the upgraded version."""

    def __init__(self, tree: Path, audits: dict[str, list[str]], upgrade: dict[str, str]) -> None:
        self.tree = tree
        self.audits = {project: list(answers) for project, answers in audits.items()}
        self.upgrade = upgrade
        self.locked: list[tuple[str, list[str]]] = []

    def __call__(self, argv: list[str], *, cwd: Path, **_: Any) -> subprocess.CompletedProcess[str]:
        project = str(Path(cwd).relative_to(self.tree)) or "."
        if argv[:2] == ["uv", "audit"]:
            answer = self.audits[project].pop(0)
            return subprocess.CompletedProcess(argv, 1 if '"id"' in answer else 0, answer, "")
        self.locked.append((project, argv[2:]))
        lock = Path(cwd) / "uv.lock"
        for package, version in self.upgrade.items():
            lock.write_text(
                lock.read_text().replace(
                    f'name = "{package}"\nversion = "1.0"',
                    f'name = "{package}"\nversion = "{version}"',
                )
            )
        return subprocess.CompletedProcess(argv, 0, "", "")


class TheLocks(unittest.TestCase):
    """B353: an advisory in a Python lock is fixed by the watch, not by whoever notices."""

    def tree(self) -> Path:
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root)
        for project in WATCH.LOCKED_PROJECTS:
            (root / project).mkdir(exist_ok=True)
            (root / project / "uv.lock").write_text(
                'version = 1\n\n[[package]]\nname = "otel-api"\nversion = "1.0"\n'
            )
        return root

    def test_a_fixed_advisory_is_upgraded_and_said(self) -> None:
        root = self.tree()
        clean = audit_answer()
        found = audit_answer(("otel-api", "1.0", "GHSA-xxxx", ["1.1"]))
        uv = FakeUv(
            root,
            {".": [clean, clean], "ui": [clean, clean], "certbot": [found, clean]},
            {"otel-api": "1.1"},
        )

        result = WATCH.locks(root, apply=True, run=uv)

        self.assertEqual(uv.locked, [("certbot", ["--upgrade-package", "otel-api"])])
        self.assertEqual(result["held"], [])
        (updated,) = result["updated"]
        self.assertEqual(
            (updated["project"], updated["package"], updated["version"], updated["locked"]),
            ("certbot", "otel-api", "1.0", ["1.1"]),
        )

    def test_one_with_no_fix_or_one_the_upgrade_does_not_clear_is_held(self) -> None:
        root = self.tree()
        clean = audit_answer()
        unfixed = audit_answer(("otel-api", "1.0", "GHSA-none", []))
        kept = audit_answer(("otel-api", "1.0", "GHSA-kept", ["2.0"]))
        uv = FakeUv(
            root, {".": [unfixed, unfixed], "ui": [kept, kept], "certbot": [clean, clean]}, {}
        )

        result = WATCH.locks(root, apply=True, run=uv)

        self.assertEqual(uv.locked, [("ui", ["--upgrade-package", "otel-api"])])
        self.assertEqual(result["updated"], [])
        self.assertEqual(
            [entry["advisory"] for entry in result["held"]], ["GHSA-none", "GHSA-kept"]
        )

    def test_without_apply_nothing_is_written(self) -> None:
        root = self.tree()
        found = audit_answer(("otel-api", "1.0", "GHSA-xxxx", ["1.1"]))
        uv = FakeUv(root, {".": [found], "ui": [audit_answer()], "certbot": [audit_answer()]}, {})

        result = WATCH.locks(root, apply=False, run=uv)

        self.assertEqual(uv.locked, [])
        self.assertEqual([entry["advisory"] for entry in result["held"]], ["GHSA-xxxx"])

    def test_an_audit_that_failed_is_not_a_clean_lock(self) -> None:
        root = self.tree()
        for code, answer in ((2, "error: no network"), (1, "not json")):
            with self.subTest(code=code):

                def run(
                    argv: list[str], *, code: int = code, answer: str = answer, **_: Any
                ) -> subprocess.CompletedProcess[str]:
                    return subprocess.CompletedProcess(argv, code, answer, "boom")

                with self.assertRaises(WATCH.WatchError):
                    WATCH.locks(root, apply=True, run=run)

    def test_the_watch_audits_every_lock_the_gate_audits(self) -> None:
        gate = (BASE / "run-tests").read_text()
        audited = {"."} | set(re.findall(r'cd "\$base/(\w+)" && uv audit --locked', gate))
        self.assertEqual(audited, set(WATCH.LOCKED_PROJECTS))
        for project in WATCH.LOCKED_PROJECTS:
            self.assertTrue((BASE / project / "uv.lock").is_file(), project)

    def test_the_locks_proposal_waits_for_jobs_that_run_on_its_branch(self) -> None:
        workflows = BASE / ".github" / "workflows"
        watch = yaml.safe_load((workflows / "upstream-merge.yml").read_text())
        branch = watch["env"]["LOCKS_BRANCH"]
        (step,) = [
            s for s in watch["jobs"]["merge-locks"]["steps"] if "REQUIRED" in s.get("env", {})
        ]
        required = [line for line in step["env"]["REQUIRED"].splitlines() if line.strip()]
        ci = yaml.safe_load((workflows / "ci.yml").read_text())
        for job in ci["jobs"].values():
            if job.get("name") in required and "head_ref" in str(job.get("if", "")):
                with self.subTest(job=job["name"]):
                    self.assertIn(f"'{branch}'", job["if"])
        names = {job.get("name") for job in ci["jobs"].values()}
        for name in required:
            self.assertIn(name, names)
        uv = [
            step["with"]["version"]
            for path in sorted(workflows.glob("*.yml"))
            for job in yaml.safe_load(path.read_text())["jobs"].values()
            for step in job.get("steps", [])
            if str(step.get("uses", "")).startswith("astral-sh/setup-uv@")
        ]
        self.assertEqual(len(set(uv)), 1, uv)


def dependabot_commit(
    *kinds: str, author: str = "dependabot[bot]", verified: bool = True
) -> dict[str, Any]:
    """A commit as `gh api repos/<r>/pulls/<n>/commits` returns it, its message as Dependabot writes it (PR #5)."""

    entries = "".join(
        f"- dependency-name: actions/example-{index}\n"
        f"  dependency-version: 1.{index}.0\n"
        "  dependency-type: direct:production\n"
        f"  update-type: version-update:semver-{kind}\n"
        "  dependency-group: actions\n"
        for index, kind in enumerate(kinds)
    )
    message = (
        "Bump the actions group across 1 directory with 2 updates\n\n"
        f"---\nupdated-dependencies:\n{entries}...\n\nSigned-off-by: dependabot[bot] <support@github.com>"
    )
    return {
        "sha": "0123456789abcdef",
        "author": {"login": author},
        "commit": {"message": message, "verification": {"verified": verified, "reason": "valid"}},
    }


class DependabotUpdates(unittest.TestCase):
    """B354: the watch merges a patch or minor update Dependabot signed, and nothing else."""

    def test_a_signed_patch_and_minor_update_may_go_in(self) -> None:
        ready, reason = WATCH.dependabot_ready([dependabot_commit("patch", "minor")])
        self.assertTrue(ready, reason)
        self.assertEqual(reason, "2 patch or minor updates")

    def test_what_is_not_merged(self) -> None:
        for commits, why in (
            ([dependabot_commit("minor", "major")], "a major update waits for a person"),
            (
                [dependabot_commit("patch"), dependabot_commit("patch", author="somebody")],
                "is not Dependabot's",
            ),
            ([dependabot_commit("patch", verified=False)], "is not signed"),
            ([], "has no commits"),
        ):
            with self.subTest(why=why):
                ready, reason = WATCH.dependabot_ready(commits)
                self.assertFalse(ready)
                self.assertIn(why, reason)

    def test_the_hourly_step_merges_only_what_is_ready(self) -> None:
        watch = yaml.safe_load((BASE / ".github/workflows/upstream-merge.yml").read_text())
        (step,) = [
            s for s in watch["jobs"]["merge-dependabot"]["steps"] if "REQUIRED" in s.get("env", {})
        ]
        prs = [
            {"number": 7, "headRefOid": "a" * 40, "labels": []},
            {"number": 8, "headRefOid": "b" * 40, "labels": [{"name": "hold"}]},
            {"number": 9, "headRefOid": "c" * 40, "labels": []},
            {"number": 10, "headRefOid": "d" * 40, "labels": []},
        ]
        green = [{"name": "Source, quality, and security gates", "bucket": "pass"}]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "bin").mkdir()
            (root / "prs.json").write_text(json.dumps(prs))
            (root / "green.json").write_text(json.dumps(green))
            (root / "pending.json").write_text(json.dumps([{**green[0], "bucket": "pending"}]))
            (root / "minor.json").write_text(json.dumps([dependabot_commit("minor")]))
            (root / "major.json").write_text(json.dumps([dependabot_commit("major")]))
            stub = root / "bin" / "gh"
            stub.write_text(
                "#!/bin/sh\n"
                f'echo "$*" >> {root / "calls"}\n'
                'case "$*" in\n'
                f"  'pr list'*) jq -r '.[] | @base64' {root / 'prs.json'} ;;\n"
                f"  'pr checks 9 '*) cat {root / 'pending.json'} ;;\n"
                f"  'pr checks '*) cat {root / 'green.json'} ;;\n"
                f"  *pulls/7/commits*) cat {root / 'minor.json'} ;;\n"
                f"  *pulls/10/commits*) cat {root / 'major.json'} ;;\n"
                "esac\n"
            )
            stub.chmod(0o755)
            (root / "step.sh").write_text(step["run"])
            result = subprocess.run(
                ["/bin/bash", "--noprofile", "--norc", "-eo", "pipefail", str(root / "step.sh")],
                cwd=BASE,
                env={
                    "PATH": f"{root / 'bin'}:/usr/bin:/bin",
                    "REPOSITORY": "example/repo",
                    "RUNNER_TEMP": str(root),
                    "REQUIRED": step["env"]["REQUIRED"],
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            merges = [
                line
                for line in (root / "calls").read_text().splitlines()
                if line.startswith("pr merge")
            ]
        self.assertEqual(
            merges, [f"pr merge 7 --repo example/repo --merge --match-head-commit {'a' * 40}"]
        )
        self.assertIn("#8 is on hold", result.stdout)
        self.assertIn("#9: not every check has passed", result.stdout)
        self.assertIn("a major update waits for a person", result.stdout)


if __name__ == "__main__":
    unittest.main()


class TheScepClientsPins(unittest.TestCase):
    """B383: the pinned certmonger against OSV each night, as the package's build asks."""

    def osv(self, affected: str, *, recorded: bool = True) -> Any:
        # With `recorded`, every pin is affected by the CVEs the tree accepts,
        # so the clean case stays clean whatever the file holds.
        cves = [
            entry["cve"]
            for entry in json.loads((BASE / "tools/scep-advisories-accepted.json").read_text())[
                "accepted"
            ]
        ]

        def query(body: dict[str, Any]) -> dict[str, Any]:
            package = body["package"]
            if package["name"] == "openssl":
                ecosystem = package["ecosystem"]
                return {"vulns": [{"affected": [{"package": {"ecosystem": ecosystem}}]}]}
            records = [{"id": "EXAMPLE-" + cve, "upstream": [cve]} for cve in cves if recorded]
            if package["ecosystem"] == affected:
                records.append({"id": "EXAMPLE-2026-1"})
            return {"vulns": records}

        return query

    def test_a_pin_with_an_advisory_is_said_and_the_others_are_not(self) -> None:
        found = WATCH.scep_advisories(BASE, self.osv("Debian:13"))
        self.assertEqual(len(found), 1)
        self.assertIn("haprion-scep debian13", found[0])
        self.assertIn("EXAMPLE-2026-1", found[0])
        self.assertEqual(WATCH.scep_advisories(BASE, self.osv("Example:1")), [])

    def test_an_acceptance_no_pin_is_affected_by_is_said(self) -> None:
        found = WATCH.scep_advisories(BASE, self.osv("Example:1", recorded=False))
        recorded = WATCH.load(BASE / WATCH.SCEP_TOOL, "t").client.accepted_advisories()
        self.assertEqual(len(found), len(recorded))
        self.assertTrue(all("no pinned certmonger is affected" in line for line in found))

    def test_a_needless_acceptance_waits_for_an_answer_from_every_pin(self) -> None:
        found = WATCH.scep_advisories(BASE, self.osv("Debian:13", recorded=False))
        self.assertEqual(len(found), 1)
        self.assertIn("EXAMPLE-2026-1", found[0])
