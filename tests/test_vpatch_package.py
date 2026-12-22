"""The Hub engine runs beside the CRS engine and ships its own converter."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.test_coraza_package import TOOLS, archive, field, listing, tool


class Vpatch(unittest.TestCase):
    def setUp(self) -> None:
        self.tool = tool()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.built = self.root / "engine", self.root / "converter"
        for binary in self.built:
            binary.write_bytes(binary.name.encode())

    def build(self, output: str, *, corrupt: str = "") -> Path:
        sources = []
        for name in ("engine", "crowdsec"):
            path = self.root / f"{name}.tar.gz"
            digest = archive(path, {f"{name}/LICENSE": f"{name} licence".encode()})
            if name == corrupt:
                path.write_bytes(b"changed")
            sources.append(
                self.tool.Source(path.name, digest, name, "0.9.1", f"https://example.org/{name}")
            )
        out = self.root / output
        out.mkdir()
        return Path(
            self.tool.build_vpatch(
                self.root, self.root, out, source=sources[0], crowdsec=sources[1], built=self.built
            )
        )

    def test_both_archives_are_checked(self) -> None:
        for name in ("engine", "crowdsec"):
            with self.assertRaisesRegex(ValueError, "pinned SHA-256"):
                self.build("bad-" + name, corrupt=name)

    def test_every_file_of_the_converter_is_built(self) -> None:
        tree, hub = self.root / "tree", self.root / "hub"
        tree.mkdir()
        (hub / "pkg/appsec/appsec_rule").mkdir(parents=True)
        for name in ("appsec_rule.go", "modsecurity.go", "types.go"):
            (hub / "pkg/appsec/appsec_rule" / name).touch()
        self.tool.make_vpatch(tree, hub)
        self.assertEqual(
            sorted(path.name for path in (tree / "convert").glob("*.go")),
            sorted(path.name for path in (TOOLS / "vpatch-engine/convert").glob("*.go")),
        )
        self.assertIn("crowdsecurity/coraza", (tree / "go.mod").read_text())

    def test_the_fork_is_pinned(self) -> None:
        folder = TOOLS / "vpatch-engine"
        fork = "github.com/crowdsecurity/coraza/v3 v3.8.1-crowdsec.20261110"
        lines = (folder / "go.mod").read_text().splitlines()
        self.assertEqual(
            [line for line in lines if line.strip().startswith("replace")],
            ["replace github.com/corazawaf/coraza/v3 => " + fork],
        )
        self.assertIn(fork + " h1:", (folder / "go.sum").read_text())

    def test_the_package_is_reproducible_and_independent(self) -> None:
        deb = self.build("one")
        self.assertEqual(deb.read_bytes(), self.build("two").read_bytes())
        self.assertEqual(
            deb.name, f"haprion-vpatch-spoa_0.9.1-{self.tool.VPATCH_REVISION}_amd64.deb"
        )
        self.assertEqual(field(deb, "Depends"), self.tool.DEPENDS)
        dest = self.root / "contents"
        subprocess.run(["/usr/bin/dpkg-deb", "-R", str(deb), str(dest)], check=True)
        rows = listing(deb)
        lib = "usr/lib/haprion-vpatch-spoa"
        doc = "usr/share/doc/haprion-vpatch-spoa"
        unit = "usr/lib/systemd/system/vpatch-spoa.service"
        journal = "usr/lib/systemd/journald@haprion-vpatch.conf.d/haprion.conf"
        executables = ("usr/sbin/vpatch-spoa", f"{lib}/convert", f"{lib}/wait-listening")
        for path in executables:
            self.assertEqual(rows["/" + path], "-rwxr-xr-x root/root")
        for path in (unit, journal, f"{doc}/BUILD", f"{doc}/copyright"):
            self.assertEqual(rows["/" + path], "-rw-r--r-- root/root")
        for path, binary in zip(executables[:2], self.built, strict=True):
            self.assertEqual((dest / path).read_bytes(), binary.read_bytes())
        self.assertEqual((dest / executables[2]).read_text(), self.tool.WAIT_LISTENING)
        service = (dest / unit).read_text()
        for line in (
            "ConditionPathExists=/etc/haproxy/waf/vpatch.yaml",
            "ExecStart=/usr/sbin/vpatch-spoa -config /etc/haproxy/waf/vpatch.yaml",
            f"ExecStartPost=/{lib}/wait-listening /etc/haproxy/waf/vpatch.yaml",
            "LogNamespace=haprion-vpatch",
            "MemoryHigh=15%",
            "MemoryMax=20%",
            "DynamicUser=yes",
        ):
            self.assertIn(line + "\n", service)
        self.assertEqual(
            (dest / journal).read_text().split("[Journal]")[1],
            self.tool.JOURNAL_CONF.split("[Journal]")[1],
        )
        for name in ("postinst", "prerm", "postrm"):
            script = dest / "DEBIAN" / name
            self.assertEqual(script.stat().st_mode & 0o777, 0o755)
            self.assertEqual(
                script.read_text(),
                getattr(self.tool, name.upper()).replace(
                    "coraza-spoa.service", "vpatch-spoa.service"
                ),
            )
        build = (dest / doc / "BUILD").read_text()
        for path in sorted((TOOLS / "vpatch-engine/convert").glob("*.go")):
            self.assertIn(f"convert/{path.name}_sha256: ", build)
        for name in ("engine", "crowdsec"):
            self.assertIn(name + " licence", (dest / doc / "copyright").read_text())
            self.assertIn("https://example.org/" + name, (dest / doc / "BUILD").read_text())
