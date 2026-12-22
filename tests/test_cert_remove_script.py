"""The node's half of a certificate deletion, run for real in a temporary tree.

`haprion-cert-remove` and the verb `haprion-cert-trigger` dispatches to it.
The scripts are run by bash with their fixed paths rewritten to a scratch
directory, so what is held is the behaviour and not a reading of the text: an
ID the installed configuration still names is refused before anything is
removed, an absent file is not an error, and the wrapper hands the verb to the
right helper through `sudo` and refuses everything else.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.node_fixture import NodeTree

BASE = Path(__file__).resolve().parents[1]
REMOVE = BASE / "install" / "node" / "haprion-cert-remove"
TRIGGER = BASE / "install" / "node" / "haprion-cert-trigger"

#
# A `sudo` that records what it was asked to run and runs it. The scripts
# call `sudo -n <helper> <ids...>`; the record is what the tests read.
#
SUDO_STUB = """#!/bin/sh
shift
printf '%s\\n' "$*" >> "$RECORD"
exec "$@"
"""


class ScriptFixture(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        #
        # The node as 04-node-prepare leaves it (code review 26-10-22, 1A-1):
        # `conf.d` a link into the release, `crt-lists` only inside it.
        #
        tree = NodeTree.build(self.root)
        self.haproxy = tree.haproxy
        self.certs = tree.certs
        self.tree = tree
        self.release = tree.install("20261004-080000", 7, "a" * 40)
        (self.release / "crt-lists").mkdir()
        self.deploy_pending = self.root / "deploy.pending"
        (self.root / "bin").mkdir()
        (self.root / "lock").mkdir()
        sudo = self.root / "bin" / "sudo"
        sudo.write_text(SUDO_STUB)
        sudo.chmod(0o755)
        self.record = self.root / "record"
        #
        # The scripts as installed, with the fixed paths pointed here.
        #
        self.remove = self.root / "bin" / "haprion-cert-remove"
        self.remove.write_text(
            REMOVE.read_text()
            .replace('CERTS_DIR="/etc/haproxy/certs"', f'CERTS_DIR="{self.certs}"')
            .replace('HAPROXY_DIR="/etc/haproxy"', f'HAPROXY_DIR="{self.haproxy}"')
            .replace(
                'DEPLOY_PENDING="/run/haprion-pull-deploy.pending"',
                f'DEPLOY_PENDING="{self.deploy_pending}"',
            )
            .replace("/run/haprion-cert-pull.lock", str(self.root / "lock" / "cert.lock"))
        )
        self.remove.chmod(0o755)
        self.pull = self.root / "bin" / "haprion-cert-pull"
        self.pull.write_text('#!/bin/sh\necho pull "$@"\n')
        self.pull.chmod(0o755)
        self.trigger = self.root / "bin" / "haprion-cert-trigger"
        self.trigger.write_text(
            TRIGGER.read_text()
            .replace('PULL_HELPER="/usr/sbin/haprion-cert-pull"', f'PULL_HELPER="{self.pull}"')
            .replace(
                'REMOVE_HELPER="/usr/sbin/haprion-cert-remove"',
                f'REMOVE_HELPER="{self.remove}"',
            )
        )
        self.trigger.chmod(0o755)

    def run_remove(self, *ids: str) -> tuple[int, str]:
        finished = subprocess.run(
            ["/bin/bash", str(self.remove), *ids],
            capture_output=True,
            text=True,
            env={"PATH": "/usr/bin:/bin"},
            check=False,
            timeout=30,
        )
        return finished.returncode, finished.stdout + finished.stderr

    def run_trigger(self, request: str) -> tuple[int, str]:
        finished = subprocess.run(
            ["/bin/bash", str(self.trigger)],
            capture_output=True,
            text=True,
            env={
                "PATH": f"{self.root / 'bin'}:/usr/bin:/bin",
                "RECORD": str(self.record),
                "SSH_ORIGINAL_COMMAND": request,
            },
            check=False,
        )
        return finished.returncode, finished.stdout + finished.stderr

    def carried(self, *ids: str) -> None:
        for identifier in ids:
            (self.certs / f"{identifier}.pem").write_text("key and chain\n", encoding="utf-8")


class RemovingOnTheNode(ScriptFixture):
    def test_an_unlisted_certificate_is_removed_and_no_reload_is_asked_for(self) -> None:
        self.carried("old.example.com", "keep.example.com")
        code, output = self.run_remove("old.example.com")
        self.assertEqual(code, 0, output)
        self.assertFalse((self.certs / "old.example.com.pem").exists())
        self.assertTrue((self.certs / "keep.example.com.pem").exists())
        self.assertIn("No reload needed", output)

    def test_a_certificate_a_crt_list_names_is_refused_and_nothing_is_removed(self) -> None:
        self.carried("old.example.com", "other.example.com")
        (self.release / "crt-lists" / "main.list").write_text(
            f"{self.certs}/old.example.com.pem alpn h2\n", encoding="utf-8"
        )
        code, output = self.run_remove("other.example.com", "old.example.com")
        self.assertEqual(code, 1)
        self.assertIn("still named by the installed configuration", output)
        self.assertTrue((self.certs / "old.example.com.pem").exists())
        self.assertTrue((self.certs / "other.example.com.pem").exists())

    def test_a_conf_d_fragment_counts_as_installed_configuration_too(self) -> None:
        self.carried("old.example.com")
        (self.haproxy / "conf.d" / "10-site.cfg").write_text(
            f"bind :443 ssl crt {self.certs}/old.example.com.pem\n", encoding="utf-8"
        )
        code, _ = self.run_remove("old.example.com")
        self.assertEqual(code, 1)
        self.assertTrue((self.certs / "old.example.com.pem").exists())

    def test_the_release_haproxy_still_runs_counts_until_it_reloads(self) -> None:
        """A deploy switched `current` and has not reloaded yet: HAProxy serves
        the release the deploy's marker names, and that one is checked too."""

        self.carried("old.example.com")
        (self.release / "crt-lists" / "main.list").write_text(
            f"{self.certs}/old.example.com.pem alpn h2\n", encoding="utf-8"
        )
        self.tree.install("20261004-090000", 8, "b" * 40)
        self.deploy_pending.write_text(f"{self.release}\n{self.tree.current.resolve()}\n")

        code, output = self.run_remove("old.example.com")

        self.assertEqual(code, 1, output)
        self.assertTrue((self.certs / "old.example.com.pem").exists())

        self.deploy_pending.unlink()
        code, output = self.run_remove("old.example.com")

        self.assertEqual(code, 0, output)

    def test_a_node_without_a_release_names_nothing(self) -> None:
        self.carried("old.example.com")
        self.tree.current.unlink()

        code, output = self.run_remove("old.example.com")

        self.assertEqual(code, 0, output)
        self.assertFalse((self.certs / "old.example.com.pem").exists())

    def test_a_marker_naming_a_release_that_is_gone_removes_nothing(self) -> None:
        self.carried("old.example.com")
        self.deploy_pending.write_text(f"{self.root / 'gone'}\n{self.release}\n")

        code, output = self.run_remove("old.example.com")

        self.assertEqual(code, 1, output)
        self.assertTrue((self.certs / "old.example.com.pem").exists())

    def test_an_absent_certificate_is_not_an_error(self) -> None:
        code, output = self.run_remove("never.example.com")
        self.assertEqual(code, 0, output)
        self.assertIn("was not present", output)

    def test_an_invalid_id_and_no_id_are_refused(self) -> None:
        self.assertEqual(self.run_remove("../haproxy.cfg")[0], 1)
        self.assertEqual(self.run_remove()[0], 64)


class TheTriggerDispatchesTheVerb(ScriptFixture):
    def test_cert_remove_reaches_the_remove_helper_through_sudo(self) -> None:
        self.carried("old.example.com")
        code, output = self.run_trigger("cert-remove old.example.com")
        self.assertEqual(code, 0, output)
        self.assertEqual(self.record.read_text().strip(), f"{self.remove} old.example.com")
        self.assertFalse((self.certs / "old.example.com.pem").exists())

    def test_cert_pull_still_reaches_the_pull_helper(self) -> None:
        code, output = self.run_trigger("cert-pull a.example b.example")
        self.assertEqual(code, 0, output)
        self.assertEqual(self.record.read_text().strip(), f"{self.pull} a.example b.example")

    def test_an_unknown_verb_and_a_bad_id_are_refused_before_sudo(self) -> None:
        for request in ("cert-delete a.example", "cert-remove ../x", "cert-remove"):
            with self.subTest(request=request):
                code, output = self.run_trigger(request)
                self.assertEqual(code, 64, output)
        self.assertFalse(self.record.exists())


class CaFilesOnTheNode(ScriptFixture):
    """B276: `ca-remove` and `ca-pull` reach the same helpers with `--authority`."""

    def test_a_ca_no_pool_names_is_removed_from_its_own_directory(self) -> None:
        (self.certs / "ca").mkdir()
        (self.certs / "ca" / "corp-root.pem").write_text("ca\n", encoding="utf-8")
        self.carried("corp-root")

        code, output = self.run_trigger("ca-remove corp-root")

        self.assertEqual(code, 0, output)
        self.assertIn("Removed corp-root.", output)
        self.assertFalse((self.certs / "ca" / "corp-root.pem").exists())
        self.assertTrue((self.certs / "corp-root.pem").exists())

    def test_a_ca_a_pool_names_is_refused(self) -> None:
        (self.certs / "ca").mkdir()
        (self.certs / "ca" / "corp-root.pem").write_text("ca\n", encoding="utf-8")
        (self.haproxy / "conf.d" / "1001-app.cfg").write_text(
            f"server s1 a:443 ssl verify required ca-file {self.certs}/ca/corp-root.pem\n",
            encoding="utf-8",
        )

        code, output = self.run_trigger("ca-remove corp-root")

        self.assertEqual(code, 1)
        self.assertIn("still named", output)
        self.assertTrue((self.certs / "ca" / "corp-root.pem").exists())

    def test_ca_pull_reaches_the_pull_helper_with_the_flag(self) -> None:
        code, output = self.run_trigger("ca-pull corp-root")

        self.assertEqual(code, 0, output)
        self.assertEqual(self.record.read_text().strip(), f"{self.pull} --authority corp-root")

    def test_blocklist_pull_reaches_the_pull_helper_with_its_flag(self) -> None:
        """B500: the blocklists go to the nodes the way the CA files do."""

        code, output = self.run_trigger("blocklist-pull crowdsec spamhaus-drop")

        self.assertEqual(code, 0, output)
        self.assertEqual(
            self.record.read_text().strip(), f"{self.pull} --blocklist crowdsec spamhaus-drop"
        )

    def test_vpatch_pull_reaches_the_pull_helper_with_its_flag(self) -> None:
        """B628: and so do the virtual patches."""

        code, output = self.run_trigger("vpatch-pull rules")

        self.assertEqual(code, 0, output)
        self.assertEqual(self.record.read_text().strip(), f"{self.pull} --vpatch rules")


if __name__ == "__main__":
    unittest.main()
