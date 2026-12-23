"""The WAF packages: pinned inputs, bounded archives, contents and reproducible bytes."""

from __future__ import annotations

import gzip
import hashlib
import importlib.util
import io
import re
import socket
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from typing import Any

TOOLS = Path(__file__).resolve().parents[1] / "tools"


def tool() -> Any:
    spec = importlib.util.spec_from_file_location(
        "build_coraza_package", TOOLS / "build-coraza-package.py"
    )
    assert spec is not None and spec.loader is not None  # local test tool must exist
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses resolve their module by name
    spec.loader.exec_module(module)
    return module


def archive(path: Path, members: dict[str, bytes], *, mtime: int = 1_700_000_000) -> str:
    # The gzip header too: "w:gz" stamps the clock there, so the same archive made
    # on either side of a second had two digests (2026-12-23).
    with (
        gzip.GzipFile(path, "wb", mtime=mtime) as packed,
        tarfile.open(fileobj=packed, mode="w") as tar,
    ):
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = mtime
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
    return hashlib.sha256(path.read_bytes()).hexdigest()


def listing(deb: Path) -> dict[str, str]:
    """Path -> 'mode owner' for every member, as dpkg-deb sees it."""
    out = subprocess.run(  # fixed reader, test package
        ["/usr/bin/dpkg-deb", "--contents", str(deb)], check=True, capture_output=True, text=True
    ).stdout
    rows = {}
    for line in out.splitlines():
        fields = line.split()
        rows[fields[5].removeprefix(".")] = f"{fields[0]} {fields[1]}"
    return rows


def data_member(deb: Path) -> bytes:
    """The package's file tree, uncompressed, as dpkg-deb gives it."""
    return subprocess.run(  # fixed reader, test package
        ["/usr/bin/dpkg-deb", "--fsys-tarfile", str(deb)], check=True, capture_output=True
    ).stdout


def field(deb: Path, name: str) -> str:
    return subprocess.run(  # fixed reader, test package
        ["/usr/bin/dpkg-deb", "--field", str(deb), name], check=True, capture_output=True, text=True
    ).stdout.strip()


class Packages(unittest.TestCase):
    def setUp(self) -> None:
        self.tool = tool()
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.sources = self.root / "sources"
        self.sources.mkdir()
        self.binary = self.root / "coraza-spoa"
        self.binary.write_bytes(b"\x7fELF example engine")

    def coraza_source(self, members: dict[str, bytes] | None = None) -> Any:
        members = members or {
            "coraza-spoa-9.9.9/main.go": b"package main\n",
            "coraza-spoa-9.9.9/LICENSE": b"example license\n",
        }
        digest = archive(self.sources / "coraza.tar.gz", members)
        return self.tool.Source(
            "coraza.tar.gz", digest, "coraza-spoa-9.9.9", "9.9.9", "https://example.org/c"
        )

    def crs_source(self) -> Any:
        digest = archive(
            self.sources / "crs.tar.gz",
            {
                "coreruleset-9.9.9/LICENSE": b"example license\n",
                "coreruleset-9.9.9/crs-setup.conf.example": b"# setup\n",
                "coreruleset-9.9.9/rules/REQUEST-901-INITIALIZATION.conf": b"# rules\n",
                "coreruleset-9.9.9/rules/sql-errors.data": b"error\n",
                "coreruleset-9.9.9/docs/README.md": b"docs\n",
                "coreruleset-9.9.9/plugins/README.md": b"plugins\n",
            },
        )
        return self.tool.Source(
            "crs.tar.gz", digest, "coreruleset-9.9.9", "9.9.9", "https://example.org/r"
        )

    def plugin_source(self, name: str, members: dict[str, bytes] | None = None) -> Any:
        top = f"{name}-rule-exclusions-plugin-{'a' * 40}"
        members = (
            {
                f"{top}/LICENSE": f"{name} licence\n".encode(),
                f"{top}/plugins/{name}-rule-exclusions-config.conf": b"# config\n",
                f"{top}/plugins/{name}-rule-exclusions-before.conf": b"# before\n",
                f"{top}/tests/regression/{name}/1.yaml": b"tests: []\n",
            }
            if members is None
            else {f"{top}/{path}": data for path, data in members.items()}
        )
        digest = archive(self.sources / f"{top}.tar.gz", members)
        return self.tool.Source(
            f"{top}.tar.gz", digest, top, "1.0.0", f"https://example.org/{name}"
        )

    def build_rules(self, plugins: dict[str, Any] | None = None, output: str = "out") -> Path:
        out = self.root / output
        out.mkdir()
        return Path(
            self.tool.build_crs(
                self.sources,
                out,
                source=self.crs_source(),
                plugins={"alpha": self.plugin_source("alpha")} if plugins is None else plugins,
            )
        )

    def build_coraza(self, source: Any, output: str) -> Path:
        out = self.root / output
        out.mkdir()
        return Path(
            self.tool.build_coraza(self.sources, self.root, out, source=source, built=self.binary)
        )

    def test_the_engine_package_holds_the_binary_the_unit_and_the_licence(self) -> None:
        deb = self.build_coraza(self.coraza_source(), "out")
        self.assertEqual(
            deb.name, f"haprion-coraza-spoa_9.9.9-{self.tool.CORAZA_REVISION}_amd64.deb"
        )
        rows = listing(deb)
        self.assertEqual(rows["/usr/sbin/coraza-spoa"], "-rwxr-xr-x root/root")
        self.assertEqual(
            rows["/usr/lib/systemd/system/coraza-spoa.service"], "-rw-r--r-- root/root"
        )
        self.assertIn("/usr/share/doc/haprion-coraza-spoa/copyright", rows)
        self.assertEqual(
            rows["/usr/lib/haprion-coraza-spoa/wait-listening"], "-rwxr-xr-x root/root"
        )
        self.assertEqual(
            rows["/usr/lib/systemd/journald@haprion-waf.conf.d/haprion.conf"],
            "-rw-r--r-- root/root",
        )
        self.assertEqual(field(deb, "Version"), f"9.9.9-{self.tool.CORAZA_REVISION}")
        self.assertEqual(field(deb, "Architecture"), "amd64")

    def test_the_unit_waits_for_a_release_and_runs_without_privilege(self) -> None:
        unit = self.tool.UNIT_FILE
        for line in (
            "ConditionPathExists=/etc/haproxy/waf/coraza.yaml",
            "ExecStart=/usr/sbin/coraza-spoa -config /etc/haproxy/waf/coraza.yaml",
            "ExecReload=/bin/kill -HUP $MAINPID",
            "DynamicUser=yes",
            "NoNewPrivileges=yes",
            "CapabilityBoundingSet=",
            "ProtectSystem=strict",
            # HAProxy starts after the engine, and the engine counts as started
            # only once its port listens.
            "Before=haproxy.service",
            "ExecStartPost=/usr/lib/haprion-coraza-spoa/wait-listening "
            "/etc/haproxy/waf/coraza.yaml",
            "LogNamespace=haprion-waf",
            # A share of the node's memory, not a fixed size (B240).
            "MemoryHigh=30%",
            "MemoryMax=40%",
        ):
            self.assertIn(line + "\n", unit)
        self.assertIn("LineMax=256K\n", self.tool.JOURNAL_CONF)
        self.assertIn("MaxRetentionSec=14day\n", self.tool.JOURNAL_CONF)
        # The package never enables the engine; the node's deploy does (B230).
        for script in (self.tool.POSTINST, self.tool.PRERM, self.tool.POSTRM):
            self.assertNotIn("enable --now", script)

    def wait_listening(
        self, bind: str, *extra: str, tables: tuple[str, str] = ("/proc/net/tcp", "/proc/net/tcp6")
    ) -> subprocess.CompletedProcess[str]:
        script = self.root / "wait-listening"
        text = self.tool.WAIT_LISTENING
        self.assertIn("for table in /proc/net/tcp /proc/net/tcp6; do", text)
        script.write_text(text.replace("/proc/net/tcp /proc/net/tcp6", " ".join(tables)))
        script.chmod(0o755)
        config = self.root / "coraza.yaml"
        config.write_text(f"# example\n{bind}log_level: info\n")
        return subprocess.run(  # the script under test, fixed arguments
            ["/bin/sh", str(script), str(config), *extra],
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_the_start_waits_until_the_engine_listens(self) -> None:
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            port = listener.getsockname()[1]
            done = self.wait_listening(f"bind: 127.0.0.1:{port}\n", "5")
            self.assertEqual(done.returncode, 0, done.stderr)
        with socket.socket() as closed:
            closed.bind(("127.0.0.1", 0))  # bound, never listening
            port = closed.getsockname()[1]
            done = self.wait_listening(f"bind: 127.0.0.1:{port}\n", "1")
        self.assertEqual(done.returncode, 1)
        self.assertIn(f"did not listen on port {port} within 1 seconds", done.stderr)

    def test_the_start_sees_the_engine_on_a_node_without_ipv6(self) -> None:
        # A kernel booted with ipv6.disable=1 has no tcp6 (26-10-03).
        missing = str(self.root / "no-tcp6")
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            port = listener.getsockname()[1]
            done = self.wait_listening(
                f"bind: 127.0.0.1:{port}\n", "5", tables=("/proc/net/tcp", missing)
            )
            self.assertEqual(done.returncode, 0, done.stderr)
        done = self.wait_listening("bind: 127.0.0.1:9\n", "1", tables=(missing, missing))
        self.assertEqual(done.returncode, 1)
        self.assertIn("no socket table", done.stderr)

    def test_the_start_fails_without_a_bind_port(self) -> None:
        done = self.wait_listening("")
        self.assertEqual(done.returncode, 1)
        self.assertIn("no bind port", done.stderr)

    def test_the_rule_set_package_holds_rules_and_setup_but_not_docs(self) -> None:
        deb = self.build_rules()
        self.assertEqual(deb.name, f"haprion-crs_9.9.9-{self.tool.CRS_REVISION}_all.deb")
        rows = listing(deb)
        share = "/usr/share/haprion/crs"
        for path in (
            f"{share}/crs-setup.conf.example",
            f"{share}/rules/REQUEST-901-INITIALIZATION.conf",
            f"{share}/rules/sql-errors.data",
            f"{share}/VERSION",
        ):
            self.assertIn(path, rows)
        self.assertFalse(any("/docs/" in p or p.endswith("/README.md") for p in rows))

    def test_the_rule_set_package_holds_each_plugins_rule_files_and_licence(self) -> None:
        plugins = {
            "alpha": self.plugin_source("alpha"),
            "beta": self.plugin_source(
                "beta",
                {
                    "LICENSE": b"beta licence\n",
                    "plugins/beta-rule-exclusions-config.conf": b"# config\n",
                    "plugins/beta-rule-exclusions-before.conf": b"# before\n",
                    "plugins/beta-rule-exclusions-after.conf": b"# after\n",
                },
            ),
        }
        rows = listing(self.build_rules(plugins))
        share = "/usr/share/haprion/crs/plugins"
        self.assertEqual(
            sorted(p for p in rows if p.startswith(f"{share}/") and not p.endswith("/")),
            [
                f"{share}/alpha-rule-exclusions-before.conf",
                f"{share}/alpha-rule-exclusions-config.conf",
                f"{share}/beta-rule-exclusions-after.conf",
                f"{share}/beta-rule-exclusions-before.conf",
                f"{share}/beta-rule-exclusions-config.conf",
            ],
        )
        for name in plugins:
            self.assertIn(
                f"/usr/share/doc/haprion-crs/{name}-rule-exclusions-plugin/copyright", rows
            )
        # The plugin's tests stay out: they are for tools/crs-regression, not the nodes.
        self.assertFalse(any("/tests/" in p for p in rows))

    def test_a_plugin_file_of_another_kind_is_refused(self) -> None:
        for extra in ("plugins/README.md", "plugins/beta-rule-exclusions-before.conf"):
            with self.subTest(extra=extra):
                plugin = self.plugin_source(
                    "alpha",
                    {
                        "LICENSE": b"x\n",
                        "plugins/alpha-rule-exclusions-config.conf": b"#\n",
                        "plugins/alpha-rule-exclusions-before.conf": b"#\n",
                        extra: b"#\n",
                    },
                )
                with self.assertRaisesRegex(ValueError, "is not one of the plugin's files"):
                    self.build_rules({"alpha": plugin}, output=f"out-{len(extra)}")

    def test_a_plugin_without_its_configuration_or_its_rules_is_refused(self) -> None:
        for part in ("config", "before"):
            with self.subTest(missing=part):
                kept = "before" if part == "config" else "config"
                plugin = self.plugin_source(
                    "alpha",
                    {"LICENSE": b"x\n", f"plugins/alpha-rule-exclusions-{kept}.conf": b"#\n"},
                )
                with self.assertRaisesRegex(ValueError, f"no alpha-rule-exclusions-{part}.conf"):
                    self.build_rules({"alpha": plugin}, output=f"out-{part}")

    def test_a_plugin_archive_that_is_not_the_pinned_one_is_refused(self) -> None:
        plugin = self.plugin_source("alpha")
        (self.sources / plugin.file).write_bytes(b"something else")
        with self.assertRaisesRegex(ValueError, "pinned SHA-256"):
            self.build_rules({"alpha": plugin})

    def test_the_rule_set_package_is_the_same_bytes_twice(self) -> None:
        plugins = {"alpha": self.plugin_source("alpha")}
        first = self.build_rules(plugins, output="a")
        second = self.build_rules(plugins, output="b")
        self.assertEqual(first.read_bytes(), second.read_bytes())

    def test_a_newer_plugin_dates_the_package(self) -> None:
        top = f"alpha-rule-exclusions-plugin-{'a' * 40}"
        digest = archive(
            self.sources / "alpha.tar.gz",
            {
                f"{top}/LICENSE": b"x\n",
                f"{top}/plugins/alpha-rule-exclusions-config.conf": b"#\n",
                f"{top}/plugins/alpha-rule-exclusions-before.conf": b"#\n",
            },
            mtime=1_800_000_000,
        )
        plugin = self.tool.Source("alpha.tar.gz", digest, top, "1.0.0", "https://example.org/a")
        deb = self.build_rules({"alpha": plugin})
        with tarfile.open(fileobj=io.BytesIO(data_member(deb))) as tar:
            self.assertEqual(max(m.mtime for m in tar.getmembers()), 1_800_000_000)

    def test_no_package_claims_another_packages_files(self) -> None:
        out = self.root / "out"
        out.mkdir()
        engine = self.build_coraza(self.coraza_source(), "alone")
        rules = self.tool.build_crs(
            self.sources,
            out,
            source=self.crs_source(),
            plugins={"alpha": self.plugin_source("alpha")},
        )
        for deb in (engine, rules):
            with self.subTest(package=deb.name):
                self.assertEqual(field(deb, "Conflicts"), "")
                self.assertEqual(field(deb, "Replaces"), "")

    def test_the_same_inputs_give_the_same_bytes(self) -> None:
        source = self.coraza_source()
        first = self.build_coraza(source, "a")
        second = self.build_coraza(source, "b")
        self.assertEqual(first.read_bytes(), second.read_bytes())

    def test_a_source_that_is_not_the_pinned_one_is_refused(self) -> None:
        source = self.coraza_source()
        (self.sources / "coraza.tar.gz").write_bytes(b"something else")
        with self.assertRaisesRegex(ValueError, "pinned SHA-256"):
            self.build_coraza(source, "out")

    def test_an_archive_with_anything_outside_its_tree_is_refused(self) -> None:
        source = self.coraza_source(
            {"coraza-spoa-9.9.9/LICENSE": b"x", "elsewhere/main.go": b"package main\n"}
        )
        with self.assertRaisesRegex(ValueError, "exactly one"):
            self.build_coraza(source, "out")

    def test_an_existing_package_is_never_overwritten(self) -> None:
        source = self.coraza_source()
        deb = self.build_coraza(source, "out")
        with self.assertRaisesRegex(ValueError, "exists"):
            self.tool.build_coraza(
                self.sources, self.root, deb.parent, source=source, built=self.binary
            )

    def scanner(self, *, version: str | None = None, exit_code: int = 0) -> Path:
        """A govulncheck stand-in: answers -version, then the scan with a fixed exit."""
        version = version or self.tool.GOVULNCHECK_VERSION
        path = self.root / "govulncheck"
        path.write_text(
            "#!/bin/sh\n"
            'if [ "$1" = -version ]; then\n'
            f"    printf 'Scanner: govulncheck@{version}\\nDB updated: example\\n'\n"
            "    exit 0\n"
            "fi\n"
            'echo "scanned $(pwd) $*"\n'
            f"exit {exit_code}\n"
        )
        path.chmod(0o755)
        return path

    def check(self, scanner: Path) -> str:
        tree = self.root / "tree"
        tree.mkdir(exist_ok=True)
        return str(self.tool.vulnerability_check(tree, self.root, scanner, self.root))

    def test_a_clean_scan_passes_and_names_the_scanner(self) -> None:
        report = self.check(self.scanner())
        self.assertIn(f"Scanner: govulncheck@{self.tool.GOVULNCHECK_VERSION}", report)
        self.assertIn(f"scanned {self.root / 'tree'} ./...", report)

    def test_a_reachable_vulnerability_refuses_the_build(self) -> None:
        with self.assertRaisesRegex(ValueError, "reaches known vulnerabilities"):
            self.check(self.scanner(exit_code=3))

    def test_a_scan_that_fails_refuses_the_build(self) -> None:
        with self.assertRaisesRegex(ValueError, r"govulncheck failed \(exit 1\)"):
            self.check(self.scanner(exit_code=1))

    def test_a_scanner_other_than_the_pinned_one_is_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "is not"):
            self.check(self.scanner(version="v0.0.1"))

    def go(self, *, exit_code: int = 0) -> Path:
        """A `go` stand-in under the root's bin/: prints what it ran and where, then a fixed exit."""
        path = self.root / "bin" / "go"
        path.parent.mkdir(exist_ok=True)
        path.write_text(
            "#!/bin/sh\n"
            "echo 'go: downloading example.org/module v1.0.0'\n"
            'echo "ok $(pwd) $*"\n'
            f"exit {exit_code}\n"
        )
        path.chmod(0o755)
        return path

    def upstream(self) -> str:
        tree = self.root / "tree"
        tree.mkdir(exist_ok=True)
        return str(self.tool.upstream_tests(tree, self.root, self.root))

    def test_upstream_tests_run_uncached_for_the_engine_and_what_it_is_made_of(self) -> None:
        self.go()
        report = self.upstream()
        self.assertIn(
            f"ok {self.root / 'tree'} test -count=1 " + " ".join(self.tool.TESTED), report
        )
        self.assertIn("github.com/corazawaf/coraza/v3/...", self.tool.TESTED)
        self.assertNotIn("go: downloading", report)

    def test_a_failing_upstream_test_refuses_the_build(self) -> None:
        self.go(exit_code=1)
        with self.assertRaisesRegex(
            ValueError, r"upstream's tests failed with go1\.\S+ \(exit 1\)"
        ):
            self.upstream()

    def test_the_scanner_is_kept_per_scanner_and_go(self) -> None:
        # The one the old Go built read the new Go's library after the pin moved.
        name = self.tool.scanner_dir(self.root).name
        self.assertIn(self.tool.GOVULNCHECK_VERSION, name)
        self.assertIn(self.tool.GO_VERSION, name)
        tools = Path(__file__).resolve().parents[1] / "tools"
        for caller in ("build-release-packages", "upstream-watch"):
            with self.subTest(caller=caller):
                text = (tools / caller).read_text()
                self.assertIn(".scanner_dir(cache)", text)
                self.assertNotIn('f"govulncheck-', text)

    def test_building_the_engine_needs_the_scanner(self) -> None:
        out = self.root / "out"
        out.mkdir()
        with self.assertRaisesRegex(ValueError, "needs govulncheck"):
            self.tool.build_coraza(self.sources, self.root, out, source=self.coraza_source())

    def test_the_package_carries_a_plugin_for_every_application_an_object_may_name(self) -> None:
        """B569: the model's names and the package's plugins are one list, held here."""

        from haprion.proxy_model import WAF_APPLICATIONS

        self.assertEqual(sorted(self.tool.PLUGINS), sorted(WAF_APPLICATIONS))

    def test_the_pinned_sources_are_well_formed(self) -> None:
        for name, plugin in self.tool.PLUGINS.items():
            with self.subTest(plugin=name):
                # By the commit its tag names, as the engine: the releases are not signed.
                self.assertRegex(plugin.top, rf"^{name}-rule-exclusions-plugin-[0-9a-f]{{40}}$")
                self.assertEqual(plugin.file, f"{plugin.top}.tar.gz")
                self.assertEqual(
                    plugin.url,
                    f"https://github.com/coreruleset/{name}-rule-exclusions-plugin/archive/"
                    f"{plugin.top.rsplit('-', 1)[1]}.tar.gz",
                )
                self.assertRegex(plugin.version, r"^[0-9]+\.[0-9]+\.[0-9]+$")
        for source in (self.tool.CORAZA, self.tool.CRS, *self.tool.PLUGINS.values()):
            self.assertRegex(source.sha256, "^[0-9a-f]{64}$")
            # The release's version, or the full commit it was built from (S04).
            self.assertRegex(source.file, rf"{re.escape(source.version)}|[0-9a-f]{{40}}")
            self.assertTrue(source.url.startswith("https://"))


if __name__ == "__main__":
    unittest.main()
