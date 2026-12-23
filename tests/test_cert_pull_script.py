"""The node's certificate activation, run for real in a temporary tree.

`haprion-cert-pull` is run by bash with its fixed paths rewritten to a scratch
directory and the commands that need a real node - rsync, haproxy, systemctl,
install as root - replaced by stubs that record what they were asked. openssl
is the real one, on a real certificate and key.

The case the review of 2026-09-26 found (F5): a run killed after the new files
were installed and before HAProxy was reloaded. The next run found the files
identical to what the manager offers and said "no reload needed", so the old
certificate stayed in service indefinitely.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

from haprion import file_state
from tests.node_fixture import SYSTEMCTL_STUB, NodeTree

BASE = Path(__file__).resolve().parents[1]
PULL = BASE / "install" / "node" / "haprion-cert-pull"

#
# rsync as the script calls it: `rsync -t -e <ssh> user@host:<id>.pem <dest>`.
# The last two arguments are all that matter here.
#
RSYNC_STUB = """#!/bin/sh
for last; do :; done
source=""
for argument; do
    [ "$argument" = "$last" ] && break
    source="$argument"
done
cp "$OFFERED/${source##*:}" "$last"
"""

#
# `haproxy -c` records the check and, when asked to, kills the script that
# called it - the moment between installing the files and reloading.
#
HAPROXY_STUB = """#!/bin/sh
echo check >> "$RECORD"
[ -e "$KILL_AT_CHECK" ] && kill -KILL "$PPID"
[ -e "$FAIL_CHECK" ] && exit 1
exit 0
"""

#
# `install -o root -g root -m 600 src dest` without root: the owner cannot be
# set here, and the mode and the copy are what the script depends on.
#
INSTALL_STUB = """#!/bin/sh
while [ $# -gt 2 ]; do shift; done
cp "$1" "$2" && chmod 600 "$2"
"""


def certificate(directory: Path, name: str) -> bytes:
    key = directory / f"{name}.key"
    cert = directory / f"{name}.crt"
    subprocess.run(
        [
            "/usr/bin/openssl",
            "ecparam",
            "-name",
            "prime256v1",
            "-genkey",
            "-noout",
            "-out",
            str(key),
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "/usr/bin/openssl", "req", "-new", "-x509", "-key", str(key), "-out", str(cert),
            "-days", "30", "-subj", f"/CN={name}.example.com",
        ],
        check=True,
        capture_output=True,
    )  # fmt: skip
    return cert.read_bytes() + key.read_bytes()


SERVER_STATE_STUB = """#!/bin/sh
# The node's server state helper as far as these scripts use it: every reload
# goes through it (Fas 20, B263), and it reloads with systemctl. `update-certs`
# (P5) answers what `$RUNTIME` says: 0 replaced, 3 not held, 70 refused.
[ "$1" = reload ] && exec systemctl reload haproxy
if [ "$1" = update-certs ]; then
    echo "$*" >> "$RECORD"
    exit "${RUNTIME:-3}"
fi
# `update-lists` (B500) answers what `$LISTS` says: 0 swapped, 70 refused.
if [ "$1" = update-lists ]; then
    echo "$*" >> "$RECORD"
    exit "${LISTS:-0}"
fi
exit 64
"""


class PullHarness(unittest.TestCase):
    """The script in a scratch tree with its node commands stubbed; no tests of its own."""

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        #
        # A node serving its first release, which names nothing yet.
        #
        self.tree = NodeTree.build(self.root)
        self.release = self.tree.install("20261004-080000", 7, "a" * 40)
        self.certs = self.tree.certs
        self.offered = self.root / "offered"
        self.offered.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.record = self.root / "record"
        self.pending = self.root / "run" / "cert.pending"
        self.pending.parent.mkdir()
        conf = self.root / "node.conf"
        conf.write_text(
            "MANAGER=mgr.example.com\nCERT_PULL_USER=svc-app\nCERT_PULL_KEY=/dev/null\n",
            encoding="utf-8",
        )
        for name, body in (
            ("rsync", RSYNC_STUB),
            ("haproxy", HAPROXY_STUB),
            ("systemctl", SYSTEMCTL_STUB),
            ("haprion-server-state", SERVER_STATE_STUB),
            ("install", INSTALL_STUB),
        ):
            path = self.bin / name
            path.write_text(body, encoding="utf-8")
            path.chmod(0o755)
        self.script = self.bin / "haprion-cert-pull"
        self.script.write_text(
            PULL.read_text(encoding="utf-8")
            .replace('NODE_CONF="/etc/haprion/node.conf"', f'NODE_CONF="{conf}"')
            .replace('CERTS_DIR="/etc/haproxy/certs"', f'CERTS_DIR="{self.certs}"')
            .replace('HAPROXY_DIR="/etc/haproxy"', f'HAPROXY_DIR="{self.tree.haproxy}"')
            .replace('PENDING="/run/haprion-cert-pull.pending"', f'PENDING="{self.pending}"')
            .replace("/run/haprion-cert-pull.lock", str(self.root / "cert.lock"))
            .replace(
                'SERVER_STATE="/usr/sbin/haprion-server-state"',
                f'SERVER_STATE="{self.bin}/haprion-server-state"',
            ),
            encoding="utf-8",
        )
        self.old = certificate(self.root, "old")
        self.new = certificate(self.root, "new")

    def offer(self, content: bytes) -> None:
        (self.offered / "cert-a.pem").write_bytes(content)

    def run_pull(
        self, runtime: int = 3, ids: tuple[str, ...] = ("cert-a",), **flags: bool
    ) -> tuple[int, str]:
        environment = {
            "RUNTIME": str(runtime),
            "PATH": f"{self.bin}:/usr/bin:/bin",
            "OFFERED": str(self.offered),
            "RECORD": str(self.record),
            "UNITS": str(self.tree.units),
            "KILL_AT_CHECK": str(self.root / "kill") if flags.get("kill") else "/nonexistent",
            "FAIL_CHECK": str(self.root / "fail") if flags.get("fail") else "/nonexistent",
            "TMPDIR": str(self.root),
        }
        for flag in ("kill", "fail"):
            marker = self.root / flag
            if flags.get(flag):
                marker.touch()
            else:
                marker.unlink(missing_ok=True)
        finished = subprocess.run(
            ["/bin/bash", str(self.script), *ids],
            capture_output=True,
            text=True,
            env=environment,
            check=False,
        )
        return finished.returncode, finished.stdout + finished.stderr

    def reloads(self) -> int:
        if not self.record.exists():
            return 0
        return self.record.read_text().splitlines().count("systemctl reload haproxy")


class CertPull(PullHarness):
    def test_a_new_certificate_is_installed_and_reloaded_once(self) -> None:
        self.offer(self.new)

        code, output = self.run_pull()

        self.assertEqual(code, 0, output)
        self.assertEqual((self.certs / "cert-a.pem").read_bytes(), self.new)
        self.assertEqual(self.reloads(), 1)
        self.assertFalse(self.pending.exists())

    def test_a_certificate_haproxy_holds_is_replaced_without_a_reload(self) -> None:
        """Fas 20 P5: `set ssl cert` and `commit` through the helper."""

        (self.certs / "cert-a.pem").write_bytes(self.old)
        self.offer(self.new)

        code, output = self.run_pull(runtime=0)

        self.assertEqual(code, 0, output)
        self.assertIn("without a reload", output)
        self.assertEqual((self.certs / "cert-a.pem").read_bytes(), self.new)
        self.assertIn("update-certs cert-a", self.record.read_text().splitlines())
        self.assertEqual(self.reloads(), 0)
        self.assertFalse(self.pending.exists())

    def test_a_certificate_haproxy_does_not_hold_or_refuses_is_reloaded(self) -> None:
        for answer in (3, 70, 69):
            with self.subTest(answer):
                self.record.unlink(missing_ok=True)
                (self.certs / "cert-a.pem").write_bytes(self.old)
                self.offer(self.new)

                code, output = self.run_pull(runtime=answer)

                self.assertEqual(code, 0, output)
                self.assertEqual(self.reloads(), 1)
                self.assertEqual((self.certs / "cert-a.pem").read_bytes(), self.new)
                self.assertFalse(self.pending.exists())

    def test_a_process_that_could_not_be_reloaded_back_is_not_called_the_old_one(self) -> None:
        """Review 26-12-23, R67: it may hold what was replaced before the update failed."""

        (self.certs / "cert-a.pem").write_bytes(self.old)
        self.offer(self.new)
        self.tree.set_unit("haproxy", active=False)

        code, output = self.run_pull(runtime=70)

        self.assertEqual(code, 1, output)
        self.assertEqual((self.certs / "cert-a.pem").read_bytes(), self.old)
        self.assertEqual(self.pending.read_text().split(), ["cert-a"])

    def test_a_refused_check_never_reaches_the_running_haproxy(self) -> None:
        (self.certs / "cert-a.pem").write_bytes(self.old)
        self.offer(self.new)

        code, _output = self.run_pull(runtime=0, fail=True)

        self.assertEqual(code, 1)
        self.assertNotIn("update-certs", self.record.read_text())

    def test_an_unchanged_certificate_is_not_reloaded(self) -> None:
        (self.certs / "cert-a.pem").write_bytes(self.new)
        self.offer(self.new)

        code, output = self.run_pull()

        self.assertEqual(code, 0, output)
        self.assertIn("No reload needed", output)
        self.assertEqual(self.reloads(), 0)

    def test_a_run_killed_before_the_reload_is_finished_by_the_next(self) -> None:
        (self.certs / "cert-a.pem").write_bytes(self.old)
        self.offer(self.new)

        code, _output = self.run_pull(kill=True)

        self.assertEqual(code, -9)
        self.assertEqual((self.certs / "cert-a.pem").read_bytes(), self.new)
        self.assertEqual(self.reloads(), 0)
        self.assertTrue(self.pending.exists())

        code, output = self.run_pull()

        self.assertEqual(code, 0, output)
        self.assertNotIn("No reload needed", output)
        self.assertIn("never reloaded", output)
        self.assertEqual(self.reloads(), 1)
        self.assertFalse(self.pending.exists())

        code, output = self.run_pull()
        self.assertIn("No reload needed", output)
        self.assertEqual(self.reloads(), 1)

    def test_a_run_killed_before_the_reload_is_not_forgotten_by_one_that_replaces_another(
        self,
    ) -> None:
        """Code review 26-10-22, 1A-3: the second run wrote its own IDs over the
        marker, replaced only its own certificate in the running HAProxy and
        removed the marker - and the first one's was never read."""

        (self.certs / "cert-a.pem").write_bytes(self.old)
        (self.certs / "cert-b.pem").write_bytes(self.old)
        self.offer(self.new)
        (self.offered / "cert-b.pem").write_bytes(self.old)

        code, _output = self.run_pull(ids=("cert-a", "cert-b"), kill=True)

        self.assertEqual(code, -9)
        self.assertEqual(self.pending.read_text().split(), ["cert-a"])

        (self.offered / "cert-b.pem").write_bytes(self.new)
        code, output = self.run_pull(runtime=0, ids=("cert-a", "cert-b"))

        self.assertEqual(code, 0, output)
        self.assertIn("update-certs cert-a cert-b", self.record.read_text().splitlines())
        self.assertFalse(self.pending.exists())

    def test_an_earlier_runs_certificate_is_reloaded_when_haproxy_does_not_hold_them(self) -> None:
        (self.certs / "cert-a.pem").write_bytes(self.old)
        (self.certs / "cert-b.pem").write_bytes(self.old)
        self.offer(self.new)
        (self.offered / "cert-b.pem").write_bytes(self.old)
        self.run_pull(ids=("cert-a", "cert-b"), kill=True)

        (self.offered / "cert-b.pem").write_bytes(self.new)
        code, output = self.run_pull(runtime=3, ids=("cert-a", "cert-b"))

        self.assertEqual(code, 0, output)
        self.assertEqual(self.reloads(), 1)
        self.assertFalse(self.pending.exists())

    def test_a_refused_check_keeps_what_an_earlier_run_left_unread(self) -> None:
        (self.certs / "cert-a.pem").write_bytes(self.old)
        (self.certs / "cert-b.pem").write_bytes(self.old)
        self.offer(self.new)
        (self.offered / "cert-b.pem").write_bytes(self.old)
        self.run_pull(ids=("cert-a", "cert-b"), kill=True)

        (self.offered / "cert-b.pem").write_bytes(self.new)
        code, output = self.run_pull(ids=("cert-a", "cert-b"), fail=True)

        self.assertEqual(code, 1, output)
        self.assertEqual((self.certs / "cert-b.pem").read_bytes(), self.old)
        self.assertEqual(self.pending.read_text().split(), ["cert-a"])

    def test_a_refused_check_restores_the_old_file_and_leaves_nothing_pending(self) -> None:
        (self.certs / "cert-a.pem").write_bytes(self.old)
        self.offer(self.new)

        code, output = self.run_pull(fail=True)

        self.assertEqual(code, 1, output)
        self.assertEqual((self.certs / "cert-a.pem").read_bytes(), self.old)
        self.assertEqual(self.reloads(), 0)
        self.assertFalse(self.pending.exists())

    def test_a_temporary_file_a_killed_run_left_is_swept(self) -> None:
        stray = self.certs / ".haprion-cert-pull.cert-a.pem"
        stray.write_bytes(self.old)
        self.offer(self.new)

        code, output = self.run_pull()

        self.assertEqual(code, 0, output)
        self.assertFalse(stray.exists())
        self.assertEqual(sorted(os.listdir(self.certs)), ["cert-a.pem"])


STATUS = BASE / "install" / "node" / "haprion-node-status"


def status_functions(certs: Path, pending: Path) -> dict[str, Any]:
    """`read_certificates` and what it calls, out of the status script as installed."""

    text = STATUS.read_text(encoding="utf-8")
    start = text.index("PEM = ")
    constants = text[start : text.index("\n\n\n", start)]
    functions = text[text.index("def leaf_fingerprint(") : text.index("def read_validation(")]
    namespace: dict[str, Any] = {
        "file_state": file_state,
        "base64": __import__("base64"),
        "hashlib": __import__("hashlib"),
        "re": __import__("re"),
        "Path": Path,
        "run": lambda *_a: subprocess.CompletedProcess(_a, 0),
    }
    exec(constants, namespace)  # noqa: S102 - the file under test, read from disk
    exec(functions, namespace)  # noqa: S102
    namespace["CERTS_DIR"] = certs
    namespace["CERT_PENDING"] = pending
    return namespace


class TheNodeDoesNotReportWhatItDoesNotServe(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        #
        # A node serving its first release, which names nothing yet.
        #
        self.tree = NodeTree.build(self.root)
        self.release = self.tree.install("20261004-080000", 7, "a" * 40)
        self.certs = self.tree.certs
        self.pending = self.root / "cert.pending"
        pem = certificate(self.root, "a")
        for name in ("cert-a", "cert-b"):
            (self.certs / f"{name}.pem").write_bytes(pem)
        self.read = status_functions(self.certs, self.pending)["read_certificates"]

    def ids(self) -> list[str]:
        return [entry["id"] for entry in self.read()]

    def test_without_a_marker_every_certificate_is_reported(self) -> None:
        self.assertEqual(self.ids(), ["cert-a", "cert-b"])

    def test_a_certificate_awaiting_its_reload_is_left_out(self) -> None:
        self.pending.write_text("cert-b\n", encoding="ascii")
        self.assertEqual(self.ids(), ["cert-a"])

    def test_a_marker_that_cannot_be_read_leaves_everything_out(self) -> None:
        self.pending.mkdir()
        self.assertEqual(self.ids(), [])


def authority(directory: Path, name: str) -> bytes:
    """A self-signed CA certificate and nothing else: what a CA file is (B276)."""

    key = directory / f"{name}-ca.key"
    cert = directory / f"{name}-ca.crt"
    subprocess.run(
        [
            "/usr/bin/openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
            "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", str(key), "-out", str(cert),
            "-days", "30", "-subj", f"/CN={name} Root", "-addext",
            "basicConstraints=critical,CA:TRUE",
        ],
        check=True,
        capture_output=True,
    )  # fmt: skip
    return cert.read_bytes()


class CaPull(PullHarness):
    """`--authority`: CA files under `ca/`, reloaded only when the configuration names one."""

    def setUp(self) -> None:
        super().setUp()
        self.ca_pending = self.root / "run" / "ca.pending"
        self.script.write_text(
            self.script.read_text(encoding="utf-8").replace(
                'CA_PENDING="/run/haprion-ca-pull.pending"', f'CA_PENDING="{self.ca_pending}"'
            ),
            encoding="utf-8",
        )
        (self.offered / "ca").mkdir()
        self.first = authority(self.root, "first")
        self.second = authority(self.root, "second")

    def offer_ca(self, content: bytes) -> None:
        (self.offered / "ca" / "corp-root.pem").write_bytes(content)

    def run_ca(self) -> tuple[int, str]:
        finished = subprocess.run(
            ["/bin/bash", str(self.script), "--authority", "corp-root"],
            capture_output=True,
            text=True,
            env={
                "PATH": f"{self.bin}:/usr/bin:/bin",
                "OFFERED": str(self.offered),
                "RECORD": str(self.record),
                "UNITS": str(self.tree.units),
                "KILL_AT_CHECK": "/nonexistent",
                "FAIL_CHECK": "/nonexistent",
                "TMPDIR": str(self.root),
            },
            check=False,
        )
        return finished.returncode, finished.stdout + finished.stderr

    def test_a_ca_nothing_names_is_installed_without_a_reload(self) -> None:
        self.offer_ca(self.first)

        code, output = self.run_ca()

        self.assertEqual(code, 0, output)
        self.assertEqual((self.certs / "ca" / "corp-root.pem").read_bytes(), self.first)
        self.assertFalse((self.certs / "corp-root.pem").exists())
        self.assertEqual(self.reloads(), 0)
        self.assertFalse(self.ca_pending.exists())

    def test_a_ca_a_pool_names_is_checked_and_reloaded(self) -> None:
        (self.certs / "ca").mkdir()
        (self.certs / "ca" / "corp-root.pem").write_bytes(self.first)
        (self.release / "conf.d" / "1001-app.cfg").write_text(
            f"server s1 a:443 ssl verify required ca-file {self.certs}/ca/corp-root.pem\n"
        )
        self.offer_ca(self.second)

        code, output = self.run_ca()

        self.assertEqual(code, 0, output)
        self.assertEqual((self.certs / "ca" / "corp-root.pem").read_bytes(), self.second)
        self.assertIn("check", self.record.read_text().splitlines())
        self.assertEqual(self.reloads(), 1)
        self.assertFalse(self.ca_pending.exists())

    def test_a_ca_an_earlier_run_left_unread_is_reloaded_with_one_nothing_names(self) -> None:
        """1A-3 for the CA files: a new CA nothing names used to leave without a
        reload, and the earlier run's file HAProxy has not read with it."""

        self.ca_pending.write_text("corp-old\n")
        self.offer_ca(self.first)

        code, output = self.run_ca()

        self.assertEqual(code, 0, output)
        self.assertEqual(self.reloads(), 1)
        self.assertFalse(self.ca_pending.exists())

    def test_an_unchanged_ca_is_left_alone(self) -> None:
        (self.certs / "ca").mkdir()
        (self.certs / "ca" / "corp-root.pem").write_bytes(self.first)
        self.offer_ca(self.first)

        code, output = self.run_ca()

        self.assertEqual(code, 0, output)
        self.assertIn("No reload needed", output)
        self.assertEqual(self.reloads(), 0)

    def test_a_file_with_a_key_is_refused(self) -> None:
        self.offer_ca(self.first + self.new)

        code, output = self.run_ca()

        self.assertEqual(code, 1)
        self.assertIn("private key", output)
        self.assertFalse((self.certs / "ca" / "corp-root.pem").exists())


class VirtualPatchPull(PullHarness):
    """`--vpatch` (B628): one checked file, handed to haprion-pull-deploy."""

    def setUp(self) -> None:
        super().setUp()
        self.taken = self.root / "taken.conf"
        deploy = self.bin / "haprion-pull-deploy"
        deploy.write_text(
            '#!/bin/sh\n[ "$1" = --vpatch-rules ] || exit 64\n'
            f'cp "$2" "{self.taken}"\nexit "${{TAKEN:-0}}"\n',
            encoding="utf-8",
        )
        deploy.chmod(0o755)
        self.script.write_text(
            self.script.read_text(encoding="utf-8").replace(
                'PULL_DEPLOY="/usr/sbin/haprion-pull-deploy"', f'PULL_DEPLOY="{deploy}"'
            ),
            encoding="utf-8",
        )
        (self.offered / "vpatch").mkdir()

    def pull(self, content: bytes | None, *names: str, taken: int = 0) -> tuple[int, str]:
        if content is not None:
            (self.offered / "vpatch" / "rules.conf").write_bytes(content)
        finished = subprocess.run(
            ["/bin/bash", str(self.script), "--vpatch", *(names or ("rules",))],
            capture_output=True,
            text=True,
            env={
                "TAKEN": str(taken),
                "PATH": f"{self.bin}:/usr/bin:/bin",
                "OFFERED": str(self.offered),
                "RECORD": str(self.record),
                "UNITS": str(self.tree.units),
                "TMPDIR": str(self.root),
            },
            check=False,
        )
        return finished.returncode, finished.stdout + finished.stderr

    # One of the source's own rules looks for a NUL, and grep takes the file for a binary one.
    RULES = b'SecRule ARGS "@contains \x00" "id:1,deny"\nSecRule ARGS "@rx b" "id:2,deny"\n'

    def test_the_file_reaches_the_deploy_helper_and_haproxy_is_left_alone(self) -> None:
        code, output = self.pull(self.RULES)

        self.assertEqual(code, 0, output)
        self.assertEqual(self.taken.read_bytes(), self.RULES)
        self.assertEqual(self.reloads(), 0)
        self.assertEqual(list(self.root.glob("haproxy-vpatch.*")), [])

    def test_what_is_not_the_converter_s_file_is_refused(self) -> None:
        for content, words in (
            (b"", "empty"),
            (self.RULES + b"Include /etc/shadow\n", "not a rule"),
            (self.RULES + b"\n", "not a rule"),
            (b"SecRule " + b"a" * 4194304, "larger"),
        ):
            with self.subTest(words=words):
                code, output = self.pull(content)
                self.assertEqual(code, 1, output)
                self.assertIn(words, output)
                self.assertFalse(self.taken.exists())

    def test_a_file_that_cannot_be_fetched_or_another_name_is_refused(self) -> None:
        self.assertEqual(self.pull(None)[0], 1)
        self.assertEqual(self.pull(self.RULES, "other")[0], 1)
        self.assertFalse(self.taken.exists())

    def test_a_file_the_engine_refuses_is_a_failed_pull(self) -> None:
        code, output = self.pull(self.RULES, taken=1)

        self.assertEqual(code, 1, output)
        self.assertNotIn("deployed", output)


class BlocklistPull(PullHarness):
    """`--blocklist` (B500): lists under `blocklists/`, swapped in without a reload."""

    def setUp(self) -> None:
        super().setUp()
        self.list_pending = self.root / "run" / "list.pending"
        self.script.write_text(
            self.script.read_text(encoding="utf-8").replace(
                'BLOCKLIST_PENDING="/run/haprion-blocklist-pull.pending"',
                f'BLOCKLIST_PENDING="{self.list_pending}"',
            ),
            encoding="utf-8",
        )
        (self.offered / "blocklists").mkdir()
        self.lists = self.tree.haproxy / "blocklists"

    def offer_list(self, content: bytes, name: str = "crowdsec") -> None:
        (self.offered / "blocklists" / f"{name}.lst").write_bytes(content)

    def run_lists(self, *names: str, lists: int = 0, fail: bool = False) -> tuple[int, str]:
        marker = self.root / "fail"
        if fail:
            marker.touch()
        else:
            marker.unlink(missing_ok=True)
        finished = subprocess.run(
            ["/bin/bash", str(self.script), "--blocklist", *(names or ("crowdsec",))],
            capture_output=True,
            text=True,
            env={
                "LISTS": str(lists),
                "PATH": f"{self.bin}:/usr/bin:/bin",
                "OFFERED": str(self.offered),
                "RECORD": str(self.record),
                "UNITS": str(self.tree.units),
                "KILL_AT_CHECK": "/nonexistent",
                "FAIL_CHECK": str(marker),
                "TMPDIR": str(self.root),
            },
            check=False,
        )
        return finished.returncode, finished.stdout + finished.stderr

    def recorded(self) -> list[str]:
        return self.record.read_text().splitlines() if self.record.exists() else []

    def test_a_new_list_is_installed_and_swapped_without_a_reload(self) -> None:
        self.offer_list(b"192.0.2.0/24\n2001:db8::1\n")

        code, output = self.run_lists()

        self.assertEqual(code, 0, output)
        self.assertEqual((self.lists / "crowdsec.lst").read_bytes(), b"192.0.2.0/24\n2001:db8::1\n")
        self.assertEqual(self.recorded(), ["update-lists crowdsec"])
        self.assertEqual(self.reloads(), 0)
        self.assertFalse(self.list_pending.exists())

    def test_an_unchanged_list_is_left_alone(self) -> None:
        self.offer_list(b"192.0.2.0/24\n")
        self.run_lists()

        code, output = self.run_lists()

        self.assertEqual(code, 0, output)
        self.assertIn("unchanged", output)
        self.assertEqual(self.recorded(), ["update-lists crowdsec"])

    def test_a_swap_haproxy_refuses_is_checked_and_reloaded(self) -> None:
        self.offer_list(b"192.0.2.0/24\n")

        code, output = self.run_lists(lists=70)

        self.assertEqual(code, 0, output)
        self.assertIn("check", self.recorded())
        self.assertEqual(self.reloads(), 1)
        self.assertFalse(self.list_pending.exists())

    def test_a_refused_check_restores_the_old_list(self) -> None:
        self.lists.mkdir()
        (self.lists / "crowdsec.lst").write_bytes(b"192.0.2.0/24\n")
        self.offer_list(b"198.51.100.0/24\n")

        code, output = self.run_lists(lists=70, fail=True)

        self.assertEqual(code, 1, output)
        self.assertEqual((self.lists / "crowdsec.lst").read_bytes(), b"192.0.2.0/24\n")
        self.assertEqual(self.reloads(), 0)
        self.assertFalse(self.list_pending.exists())

    def test_a_line_that_is_not_an_address_is_refused_before_anything_is_installed(self) -> None:
        for body in (b"192.0.2.1\nadd acl x y\n", b"192.0.2.1;clear acl\n", b"\n"):
            with self.subTest(body=body):
                self.offer_list(body)
                code, output = self.run_lists()
                self.assertEqual(code, 1, output)
                self.assertIn("not an address", output)
                self.assertFalse((self.lists / "crowdsec.lst").exists())
                self.assertEqual(self.recorded(), [])

    def test_an_empty_list_is_a_list(self) -> None:
        """Every address excepted leaves an empty file, which is still what the manager wrote."""

        self.offer_list(b"")

        code, output = self.run_lists()

        self.assertEqual(code, 0, output)
        self.assertEqual((self.lists / "crowdsec.lst").read_bytes(), b"")

    def test_a_list_an_earlier_run_left_unswapped_is_swapped_by_the_next(self) -> None:
        self.offer_list(b"192.0.2.0/24\n")
        self.lists.mkdir()
        (self.lists / "crowdsec.lst").write_bytes(b"192.0.2.0/24\n")
        self.list_pending.write_text("crowdsec\n")

        code, output = self.run_lists()

        self.assertEqual(code, 0, output)
        self.assertEqual(self.recorded(), ["update-lists crowdsec"])
        self.assertFalse(self.list_pending.exists())

    def test_a_name_that_is_not_a_blocklist_is_refused(self) -> None:
        for name in ("Crowdsec", "a.b", "a_b"):
            with self.subTest(name=name):
                code, output = self.run_lists(name)
                self.assertEqual(code, 1, output)
                self.assertRegex(output, "invalid (blocklist name|certificate ID)")


if __name__ == "__main__":
    unittest.main()
