"""haprion-node-join: the manager's one join of a new node (B317).

Held here: the document is the manager's only input, and every value in it
passes the pattern its use needs before it becomes an answer step 4 sources;
the manager is reached at the address it connected from, IPv4 only; the
one-time key is removed when step 4 has finished and kept when it stopped,
so the same block may be tried again.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from types import ModuleType
from typing import Any
from unittest import mock

BASE = Path(__file__).resolve().parents[1]
SCRIPT = BASE / "install" / "node" / "haprion-node-join"
KEY = "ssh-ed25519 " + "A" * 68
OTHER = "ssh-ed25519 " + "B" * 68


def load() -> ModuleType:
    loader = importlib.machinery.SourceFileLoader("haprion_node_join", str(SCRIPT))
    spec = importlib.util.spec_from_loader("haprion_node_join", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


JOIN = load()


def document(**changes: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "version": 1,
        "cluster": "edge-a",
        "node_path": "edge_a",
        "vip": "192.0.2.10",
        "manager_host_key": KEY,
        "keys": {"deploy": KEY, "status": OTHER, "server_state": KEY},
    }
    base.update(changes)
    return base


class TheOneTimeKeyOutlivesAnUpgrade(unittest.TestCase):
    """Review 26-10-24, 10-03: every configure made a new one-time key, so an
    upgrade ended a block the operator had copied, and nothing said so."""

    KEY_SCRIPT = BASE / "install" / "node" / "haprion-node-key"

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        self.key = self.root / "join_key"
        self.keys = self.root / "authorized_keys"
        subprocess.run(
            ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.key)],
            check=True,
        )
        text = self.KEY_SCRIPT.read_text()
        start = text.index("join_key_expiry() {")
        end = text.index("\n}\n", text.index("join_key_current() {")) + 3
        self.functions = text[start:end]

    def current(self, expires: str | None) -> bool:
        public = " ".join(self.key.with_suffix(".pub").read_text().split()[:2])
        self.keys.write_text(
            ""
            if expires is None
            else f'restrict,expiry-time="{expires}Z",command="sudo -n /usr/sbin/haprion-node-join" '
            f"{public}\n"
        )
        done = subprocess.run(
            ["/bin/bash", "-c", f"set -Eeuo pipefail\n{self.functions}join_key_current"],
            env={**os.environ, "JOIN_KEY": str(self.key), "JOIN_KEYS": str(self.keys)},
            check=False,
        )
        return done.returncode == 0

    def test_an_unused_key_that_has_not_expired_is_kept(self) -> None:
        self.assertTrue(self.current("209901010000"))

    def test_a_used_or_expired_key_is_not(self) -> None:
        self.assertFalse(self.current(None))
        self.assertFalse(self.current("202001010000"))

    def test_a_new_key_is_made_only_when_there_is_none_to_keep(self) -> None:
        text = self.KEY_SCRIPT.read_text()
        keep = text.index('if [[ -z "$MODE" ]] && join_key_current; then')
        self.assertLess(keep, text.index('rm -f "$JOIN_KEY" "${JOIN_KEY}.pub"'))
        self.assertLess(keep, text.index("ssh-keygen -t ed25519"))


class TheDocument(unittest.TestCase):
    def test_a_good_document_is_step_four_s_answers(self) -> None:
        text, cluster = JOIN.answers(document(), "198.51.100.5")
        self.assertEqual(cluster, "edge-a")
        self.assertEqual(
            text.splitlines(),
            [
                "MANAGER_HOST='198.51.100.5'",
                f"MANAGER_HOST_KEY='{KEY}'",
                "NODE_CONFIG_PULL_KEY=/root/.ssh/id_ed25519_config_pull",
                "NODE_CERT_PULL_KEY=/root/.ssh/id_ed25519_cert_pull",
                "NODE_PATH_edge_a='edge_a'",
                "VIP_edge_a='192.0.2.10'",
                "JOINED_BY_MANAGER=yes",
                f"DEPLOY_PUBKEY='{KEY}'",
                f"SERVER_STATE_PUBKEY='{KEY}'",
                f"STATUS_PUBKEY='{OTHER}'",
            ],
        )

    def test_the_address_the_manager_came_in_on_is_an_answer(self) -> None:
        text, _ = JOIN.answers(document(), "198.51.100.5", "192.0.2.21")
        self.assertIn("NODE_LISTEN_ADDRESS='192.0.2.21'", text.splitlines())
        text, _ = JOIN.answers(document(), "198.51.100.5")
        self.assertNotIn("NODE_LISTEN_ADDRESS", text)

    def test_the_collector_s_key_is_an_answer_like_the_others(self) -> None:
        keys = {"deploy": KEY, "status": OTHER, "traffic_log": OTHER}
        text, _ = JOIN.answers(document(keys=keys), "198.51.100.5")
        self.assertIn(f"TRAFFIC_LOG_PUBKEY='{OTHER}'", text.splitlines())

    def test_the_answers_source_back_as_they_were_sent(self) -> None:
        text, _ = JOIN.answers(document(), "198.51.100.5")
        with tempfile.TemporaryDirectory() as raw:
            answers = Path(raw) / "join.env"
            answers.write_text(text)
            done = subprocess.run(  # sourcing the file under test
                [
                    "/bin/bash",
                    "-c",
                    'source "$1"; printf %s "$VIP_edge_a|$STATUS_PUBKEY"',
                    "-",
                    answers,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(done.stdout, f"192.0.2.10|{OTHER}")

    def test_anything_else_is_refused(self) -> None:
        refused: tuple[object, ...] = (
            [],
            document(version=2),
            document(extra=1),
            document(cluster="Edge"),
            document(cluster="a'; rm -rf /; '"),
            document(node_path="../x"),
            document(vip="2001:db8::1"),
            document(vip="192.0.2.10'"),
            document(manager_host_key=KEY + " comment"),
            document(keys={"deploy": KEY}),
            document(keys={"deploy": KEY, "status": KEY, "shell": KEY}),
            document(keys={"deploy": KEY, "status": "ssh-rsa " + "A" * 68}),
            document(keys={"deploy": KEY, "status": KEY + "'"}),
        )
        for bad in refused:
            with self.subTest(document=bad), self.assertRaises(JOIN.Refused):
                JOIN.answers(bad, "198.51.100.5")

    def test_the_manager_is_where_the_connection_came_from(self) -> None:
        with mock.patch.dict(os.environ, {"SSH_CONNECTION": "198.51.100.5 50022 192.0.2.21 22"}):
            self.assertEqual(JOIN.manager_address(), "198.51.100.5")
        for value in (
            "",
            "198.51.100.5 50022 192.0.2.21",
            "2001:db8::5 1 2001:db8::21 22",
            "x 1 y 2",
        ):
            with (
                self.subTest(value=value),
                mock.patch.dict(os.environ, {"SSH_CONNECTION": value}),
                self.assertRaises(JOIN.Refused),
            ):
                JOIN.manager_address()


class TheKeyScriptSaysWhatIsTrue(unittest.TestCase):
    """Review 26-10-30, E7 and E8: joined means joined; a bad host name is said at once."""

    KEY_SCRIPT = BASE / "install" / "node" / "haprion-node-key"

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        text = self.KEY_SCRIPT.read_text()
        start = text.index("join_key_expiry() {")
        end = text.index("\n}\n", text.index("join_key_current() {")) + 3
        names = text.index("NODE_NAME_PATTERN=")
        names_end = text.index("\n}\n", text.index("node_names() {")) + 3
        self.functions = (
            text[start:end]
            + text[
                text.index("node_state() {") : text.index("\n}\n", text.index("node_state() {")) + 3
            ]
            + text[names:names_end]
        )
        self.conf = self.root / "node.conf"
        self.key = self.root / "join_key"
        self.mark = self.root / "joined"
        self.keys = self.root / "authorized_keys"
        self.bin = self.root / "bin"
        self.bin.mkdir()

    def run_function(self, call: str, **env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # functions from the script under test
            ["/bin/bash", "-c", f"set -Eeuo pipefail\n{self.functions}{call}"],
            env={
                **os.environ,
                "PATH": f"{self.bin}:{os.environ['PATH']}",
                "NODE_CONF": str(self.conf),
                "JOIN_KEY": str(self.key),
                "JOIN_KEYS": str(self.keys),
                "JOIN_MARK": str(self.mark),
                "MODE": "",
                **env,
            },
            capture_output=True,
            text=True,
            check=False,
        )

    def hostnames(self, short: str, full: str | None) -> None:
        fake = self.bin / "hostname"
        fake.write_text(
            "#!/bin/sh\n"
            + (f'[ "$1" = -f ] && echo {full} && exit 0\n' if full else '[ "$1" = -f ] && exit 1\n')
            + f"echo {short}\n"
        )
        fake.chmod(0o755)

    def test_a_node_with_a_conf_and_the_joined_mark_is_joined(self) -> None:
        self.conf.write_text('CLUSTER="alpha"\n')
        self.mark.touch()
        self.assertEqual(self.run_function("node_state").stdout.strip(), "joined")

    def test_the_mark_outlives_a_one_time_key_that_has_gone_stale(self) -> None:
        """Review 26-10-30, R2: a node prepared by hand keeps the key its package made."""

        self.conf.write_text('CLUSTER="alpha"\n')
        self.mark.touch()
        self.key.write_text("private")
        self.key.with_suffix(".pub").write_text("ssh-ed25519 AAAA x")
        self.keys.write_text("")
        self.assertEqual(self.run_function("node_state").stdout.strip(), "joined")

    def test_a_node_with_a_conf_and_no_mark_is_unfinished(self) -> None:
        self.conf.write_text('CLUSTER="alpha"\n')
        self.assertEqual(self.run_function("node_state").stdout.strip(), "unfinished")
        self.key.write_text("private")
        self.key.with_suffix(".pub").write_text("ssh-ed25519 AAAA x")
        self.keys.write_text("")
        self.assertEqual(self.run_function("node_state").stdout.strip(), "unfinished")

    def test_a_node_without_a_conf_or_asked_again_gets_a_block(self) -> None:
        self.assertEqual(self.run_function("node_state").stdout.strip(), "fresh")
        self.conf.write_text('CLUSTER="alpha"\n')
        self.assertEqual(self.run_function("node_state", MODE="--again").stdout.strip(), "fresh")

    def test_the_text_for_an_unfinished_node_does_not_say_joined(self) -> None:
        text = self.KEY_SCRIPT.read_text()
        unfinished = text[
            text.index("    unfinished)") : text.index("esac", text.index("    unfinished)"))
        ]
        self.assertNotIn("is joined", unfinished)
        self.assertIn("no manager has completed a", unfinished)

    def test_a_hostname_that_fails_falls_back_to_the_short_name(self) -> None:
        self.hostnames("node-a", None)
        done = self.run_function('node_names; echo "$NODE_NAME $NODE_HOST"')
        self.assertEqual((done.returncode, done.stdout.strip()), (0, "node-a node-a"))

    def test_a_host_name_that_is_not_a_node_name_is_refused(self) -> None:
        for short in ("Node-A", "1node", "node_a", "node--a", "node-a-"):
            with self.subTest(short=short):
                self.hostnames(short, f"{short}.example.com")
                self.assertNotEqual(self.run_function("node_names").returncode, 0)

    def test_the_refusal_says_what_to_do(self) -> None:
        text = self.KEY_SCRIPT.read_text()
        self.assertIn("hostnamectl set-hostname", text)
        self.assertIn("lowercase letters, digits and hyphens", text)
        self.assertIn("with no '--' and no '-' at the end", text)

    def test_both_scripts_fall_back_when_hostname_f_fails(self) -> None:
        prepare = (BASE / "install" / "04-node-prepare").read_text()
        self.assertIn("hostname -f 2>/dev/null || hostname", prepare)
        self.assertNotIn("$(hostname -f)", prepare)
        self.assertNotIn("$(hostname -f)", self.KEY_SCRIPT.read_text())


class ThePackagePrintsNoBlock(unittest.TestCase):
    """Sec-review 26-12-12, R3: apt keeps dpkg's output in its logs, and the block is a key.

    The whole script, as the postinst runs it, against a node-lib.sh whose
    root check and answers are stubs: --package says which command prints
    the block, makes nothing, and says nothing on a joined node.
    """

    KEY_SCRIPT = BASE / "install" / "node" / "haprion-node-key"

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        self.lib = self.root / "lib"
        self.lib.mkdir()
        (self.lib / "node-lib.sh").write_text(
            'need_root() { :; }\nload_answers() { :; }\ndie() { echo "ERROR: $*" >&2; exit 1; }\n'
        )
        self.join_dir = self.root / "join"
        self.conf = self.root / "node.conf"

    def run_key(self, mode: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # the script under test, its paths in a scratch directory
            ["/bin/bash", str(self.KEY_SCRIPT), mode],
            env={
                **os.environ,
                "HAPRION_NODE_INSTALL": str(self.lib),
                "NODE_CONF": str(self.conf),
                "JOIN_DIR": str(self.join_dir),
                "JOIN_KEYS": str(self.root / "authorized_keys"),
                "SETUP_LOG": str(self.root / "log" / "node-key.log"),
            },
            capture_output=True,
            text=True,
            check=False,
        )

    def test_a_new_node_is_told_the_command_and_given_no_block(self) -> None:
        done = self.run_key("--package")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("run  sudo haprion-node-key  and paste the block it prints", done.stdout)
        self.assertNotIn("node-v2:", done.stdout + done.stderr)
        self.assertFalse(self.join_dir.exists())
        self.assertFalse((self.root / "log").exists())

    def test_a_joined_node_is_told_nothing(self) -> None:
        self.conf.write_text('CLUSTER="alpha"\n')
        self.join_dir.mkdir()
        (self.join_dir / "joined").touch()
        done = self.run_key("--package")
        self.assertEqual((done.returncode, done.stdout, done.stderr), (0, "", ""))

    def test_the_package_asks_for_nothing_else(self) -> None:
        from haprion import node_package

        self.assertIn("haprion-node-key --package", node_package.POSTINST)
        self.assertNotIn("node-v2", node_package.POSTINST)


class TheFetchKeysAreMadeNewOnlyWhenAsked(unittest.TestCase):
    """B591, GE-01: `--new-keys` makes both fetch keys new; `--again` leaves them.

    The whole script, against the real node-lib.sh with the root check, the
    answers and the accounts stubbed, ssh-keygen and install on a PATH of its
    own, and the fetch keys in a scratch directory instead of /root/.ssh.
    """

    USAGE = "usage: haprion-node-key [--again | --new-keys | --package]"

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        self.ssh = self.root / "ssh"
        self.lib = self.root / "lib"
        self.lib.mkdir()
        (self.lib / "node-lib.sh").write_text(
            f'source "{BASE / "install" / "node-lib.sh"}"\n'
            "need_root() { :; }\nload_answers() { :; }\napply_sysusers() { :; }\n"
            'ensure_dir() { case "$1" in /home/*) ;; *) mkdir -p "$1" ;; esac; }\n'
        )
        script = (BASE / "install" / "node" / "haprion-node-key").read_text()
        self.script = self.root / "haprion-node-key"
        self.script.write_text(script.replace("/root/.ssh", str(self.ssh)))
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        self.real_keygen = shutil.which("ssh-keygen")
        self.shim(
            "install",
            'args=()\nwhile [ $# -gt 0 ]; do case "$1" in -o|-g) shift 2;; *) args+=("$1"); shift;; esac; done\n'
            'exec /usr/bin/install "${args[@]}"\n',
        )
        self.shim("chown", "exit 0\n")
        self.shim("visudo", "exit 0\n")
        self.shim(
            "mv",
            'case "$*" in *"$FAIL_MV_ON"*) [ -n "$FAIL_MV_ON" ] && exit 1;; esac\nexec /bin/mv "$@"\n',
        )
        self.shim("hostname", '[ "$1" = -f ] && echo node-a.example.com && exit 0\necho node-a\n')
        self.shim(
            "ssh-keygen",
            f'case "$*" in *"$FAIL_KEYGEN_ON"*) [ -n "$FAIL_KEYGEN_ON" ] && exit 1;; esac\n'
            f'exec "{self.real_keygen}" "$@"\n',
        )
        self.host_key = self.root / "host_key"
        subprocess.run(  # a scratch host key
            [str(self.real_keygen), "-q", "-t", "ed25519", "-N", "", "-f", str(self.host_key)],
            check=True,
        )
        self.bin = bin_dir
        self.config_key = self.ssh / "id_ed25519_config_pull"
        self.cert_key = self.ssh / "id_ed25519_cert_pull"

    def shim(self, name: str, body: str) -> None:
        path = self.root / "bin" / name
        path.write_text("#!/bin/bash\n" + body)
        path.chmod(0o755)

    def run_key(
        self, *args: str, fail_keygen_on: str = "", fail_mv_on: str = ""
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # the script under test, its paths in a scratch directory
            ["/bin/bash", str(self.script), *args],
            env={
                **os.environ,
                "PATH": f"{self.bin}:{os.environ['PATH']}",
                "HAPRION_NODE_INSTALL": str(self.lib),
                "NODE_CONF": str(self.root / "node.conf"),
                "JOIN_DIR": str(self.root / "join"),
                "JOIN_KEYS": str(self.root / "authorized_keys"),
                "JOIN_SUDOERS": str(self.root / "sudoers"),
                "HOST_KEY_FILE": f"{self.host_key}.pub",
                "SETUP_LOG": str(self.root / "log" / "node-key.log"),
                "FAIL_KEYGEN_ON": fail_keygen_on,
                "FAIL_MV_ON": fail_mv_on,
            },
            capture_output=True,
            text=True,
            check=False,
        )

    def keys(self) -> dict[str, bytes]:
        found: dict[str, bytes] = {}
        for path in (self.config_key, self.cert_key):
            for file in (path, path.with_name(path.name + ".pub")):
                found[file.name] = file.read_bytes()
        found["join_key"] = (self.root / "join" / "join_key").read_bytes()
        return found

    def block(self, done: subprocess.CompletedProcess[str]) -> dict[str, str]:
        import base64

        line = next(row for row in done.stdout.splitlines() if row.startswith("haprion-node-v2:"))
        document: dict[str, str] = json.loads(base64.urlsafe_b64decode(line.split(":", 1)[1]))
        return document

    def made(self) -> dict[str, bytes]:
        done = self.run_key()
        self.assertEqual(done.returncode, 0, done.stderr)
        return self.keys()

    def test_new_keys_makes_both_pairs_and_a_one_time_key_new(self) -> None:
        before = self.made()

        done = self.run_key("--new-keys")

        self.assertEqual(done.returncode, 0, done.stderr)
        after = self.keys()
        for name in before:
            with self.subTest(name=name):
                self.assertNotEqual(after[name], before[name])
        for path in (self.config_key, self.cert_key):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            shown = subprocess.run(  # the private half names the public half
                [str(self.real_keygen), "-y", "-f", str(path)],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.split()[:2]
            self.assertEqual(path.with_name(path.name + ".pub").read_text().split()[:2], shown)
        self.assertEqual(sorted(path.name for path in self.ssh.glob("*.new*")), [])

    def test_the_block_carries_the_new_keys_and_a_line_says_the_fetch_waits(self) -> None:
        self.made()

        done = self.run_key("--new-keys")

        block = self.block(done)
        for field, path in (("config_pull_key", self.config_key), ("cert_pull_key", self.cert_key)):
            public = path.with_name(path.name + ".pub").read_text().split()[:2]
            self.assertEqual(block[field], " ".join(public))
        lines = done.stdout.splitlines()
        waiting = [
            i for i, row in enumerate(lines) if "fetches no configuration or certificates" in row
        ]
        self.assertEqual(len(waiting), 1)
        self.assertLess(
            waiting[0], next(i for i, row in enumerate(lines) if row.startswith("haprion-node-v2:"))
        )

    def test_a_joined_node_gets_its_new_keys_too(self) -> None:
        before = self.made()
        (self.root / "node.conf").write_text('CLUSTER="alpha"\n')
        (self.root / "join" / "joined").touch()

        done = self.run_key("--new-keys")

        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn("is joined to cluster", done.stdout)
        self.assertNotEqual(self.keys()["id_ed25519_config_pull"], before["id_ed25519_config_pull"])

    def test_a_key_that_cannot_be_made_leaves_the_old_ones_and_no_new_files(self) -> None:
        for failing in ("config_pull.new", "cert_pull.new"):
            with self.subTest(failing=failing):
                before = self.made() if not self.config_key.exists() else self.keys()

                done = self.run_key("--new-keys", fail_keygen_on=failing)

                self.assertNotEqual(done.returncode, 0)
                self.assertIn("the node's keys could not be made", done.stderr)
                log = (self.root / "log" / "node-key.log").read_text()
                self.assertIn("the new fetch keys could not be made", log)
                self.assertEqual(self.keys(), before)
                self.assertEqual(sorted(path.name for path in self.ssh.glob("*.new*")), [])
                self.assertNotIn("haprion-node-v2:", done.stdout)

    def test_a_run_that_stops_between_the_two_key_files_leaves_the_mark(self) -> None:
        """B594, C-1: the mark comes before the keys change; a key made new always has it."""

        before = self.made()
        mark = self.root / "join" / "fetch_waits"
        self.assertFalse(mark.exists())

        done = self.run_key("--new-keys", fail_mv_on="id_ed25519_cert_pull.new")

        self.assertNotEqual(done.returncode, 0)
        self.assertTrue(list(self.ssh.glob("*.new*")))  # what the stopped run left
        self.assertNotEqual(self.config_key.read_bytes(), before["id_ed25519_config_pull"])
        self.assertTrue(mark.exists())
        again = self.run_key()
        self.assertIn("fetches no configuration or certificates", again.stdout)
        self.assertEqual(sorted(path.name for path in self.ssh.glob("*.new*")), [])

    def test_a_run_that_changes_no_key_leaves_the_mark_as_it_was(self) -> None:
        self.made()
        mark = self.root / "join" / "fetch_waits"

        self.run_key("--new-keys", fail_keygen_on="config_pull.new")
        self.assertFalse(mark.exists())

        self.run_key("--new-keys")
        self.assertTrue(mark.exists())
        self.run_key("--new-keys", fail_keygen_on="config_pull.new")
        self.assertTrue(mark.exists())

    def test_again_leaves_the_fetch_keys_and_makes_a_new_one_time_key(self) -> None:
        """Before and after the flag: the routine way in the error messages stops no fetch."""

        before = self.made()

        done = self.run_key("--again")

        self.assertEqual(done.returncode, 0, done.stderr)
        after = self.keys()
        for name in (
            "id_ed25519_config_pull",
            "id_ed25519_config_pull.pub",
            "id_ed25519_cert_pull",
            "id_ed25519_cert_pull.pub",
        ):
            with self.subTest(name=name):
                self.assertEqual(after[name], before[name])
        self.assertNotEqual(after["join_key"], before["join_key"])
        self.assertNotIn("fetches no configuration", done.stdout)

    def public_of(self, path: Path) -> str:
        shown = subprocess.run(  # the private half names the public half
            [str(self.real_keygen), "-y", "-f", str(path)],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.split()[:2]
        return " ".join(shown)

    def test_a_pub_left_behind_by_a_stopped_renewal_is_not_carried_into_the_block(self) -> None:
        """N-08: the private move done, the public move not; every run reads the private key."""

        self.made()
        old_pub = {
            path: path.with_name(path.name + ".pub").read_bytes()
            for path in (self.config_key, self.cert_key)
        }
        self.run_key("--new-keys")
        for path, old in old_pub.items():  # the interruption: new private keys, old .pub files
            path.with_name(path.name + ".pub").write_bytes(old)

        for args in (("--again",), ()):
            with self.subTest(args=args):
                done = self.run_key(*args)

                self.assertEqual(done.returncode, 0, done.stderr)
                block = self.block(done)
                self.assertEqual(block["config_pull_key"], self.public_of(self.config_key))
                self.assertEqual(block["cert_pull_key"], self.public_of(self.cert_key))
                for path in (self.config_key, self.cert_key):
                    pub = path.with_name(path.name + ".pub")
                    self.assertEqual(" ".join(pub.read_text().split()[:2]), self.public_of(path))
                    self.assertEqual(pub.stat().st_mode & 0o777, 0o644)
                for (
                    path,
                    old,
                ) in old_pub.items():  # the next round starts from the stopped state again
                    path.with_name(path.name + ".pub").write_bytes(old)

    def test_a_run_without_the_flag_still_says_the_fetch_waits_until_the_join(self) -> None:
        """K-2: the node knows by a file the flag makes and the join removes."""

        self.made()
        self.run_key("--new-keys")

        done = self.run_key()

        self.assertIn("fetches no configuration or certificates", done.stdout)
        text = (BASE / "install" / "node" / "haprion-node-join").read_text()
        self.assertIn('(JOIN_DIR / "fetch_waits").unlink(missing_ok=True)', text)
        self.assertNotIn("fetches no configuration", self.run_after_join().stdout)

    def run_after_join(self) -> subprocess.CompletedProcess[str]:
        (self.root / "join" / "fetch_waits").unlink()  # what the join does
        return self.run_key("--again")

    def test_a_fetch_key_gets_its_form_in_one_place(self) -> None:
        """N-12: `generate_pull_key` and `new_pull_key` do not each carry the ssh-keygen call."""

        text = (BASE / "install" / "node-lib.sh").read_text()
        self.assertEqual(text.count("ssh-keygen -t ed25519"), 1)
        path = self.ssh / "made_by_generate"
        done = subprocess.run(  # the first-time path, as 04-node-prepare calls it
            [
                "/bin/bash",
                "-c",
                f'source "{BASE / "install" / "node-lib.sh"}"; generate_pull_key "{path}" "haprion x"',
            ],
            env={**os.environ, "PATH": f"{self.bin}:{os.environ['PATH']}"},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(path.with_name(path.name + ".pub").stat().st_mode & 0o777, 0o644)
        self.assertEqual(sorted(p.name for p in self.ssh.glob("*.new*")), [])
        self.assertIn("haprion x", path.with_name(path.name + ".pub").read_text())

    def test_the_flag_goes_with_nothing_else(self) -> None:
        for args in (
            ("--new-keys", "--again"),
            ("--again", "--new-keys"),
            ("--new-keys", "--package"),
            ("--package", "--new-keys"),
            ("--new-keys", "extra"),
            ("--new-key",),
            ("--bogus",),
        ):
            with self.subTest(args=args):
                done = self.run_key(*args)
                self.assertNotEqual(done.returncode, 0)
                self.assertIn(self.USAGE, done.stderr)
                self.assertFalse(self.ssh.exists())

    def test_the_help_names_the_flag(self) -> None:
        text = (BASE / "install" / "node" / "haprion-node-key").read_text()
        header = text[: text.index("set -Eeuo pipefail")]
        self.assertIn("sudo haprion-node-key --new-keys", header)
        self.assertIn(self.USAGE, text)


class TheArrivalAddress(unittest.TestCase):
    def test_it_is_the_connection_s_third_field(self) -> None:
        with mock.patch.dict(os.environ, {"SSH_CONNECTION": "198.51.100.5 50022 192.0.2.21 22"}):
            self.assertEqual(JOIN.arrival_address(), "192.0.2.21")
        for value in (
            "",
            "198.51.100.5 50022 192.0.2.21",
            "198.51.100.5 1 2001:db8::21 22",
            "a 1 b 2",
        ):
            with (
                self.subTest(value=value),
                mock.patch.dict(os.environ, {"SSH_CONNECTION": value}),
                self.assertRaises(JOIN.Refused),
            ):
                JOIN.arrival_address()


class EveryBlockCarriesTheKeyTheNodeSignsWith(unittest.TestCase):
    """Review 26-12-15, F-8: the public half is taken from the private key, never from a `.pub` beside it.

    `haprion-node-key` makes a v2 block and `04-node-prepare` a v1 block; both take the halves
    through `pull_public_half`, which also refuses a key that asks for a passphrase instead
    of asking on the terminal.
    """

    LIB = BASE / "install" / "node-lib.sh"
    STEP = BASE / "install" / "04-node-prepare"

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        self.keygen = shutil.which("ssh-keygen") or "ssh-keygen"
        self.host_key = self.root / "host_key"
        self.make(self.host_key)
        self.config_key = self.root / "id_config"
        self.cert_key = self.root / "id_cert"

    def make(self, path: Path, passphrase: str = "") -> None:
        subprocess.run(  # a scratch key
            [self.keygen, "-q", "-t", "ed25519", "-N", passphrase, "-f", str(path)], check=True
        )

    def public_of(self, path: Path) -> str:
        return " ".join(path.with_name(path.name + ".pub").read_text().split()[:2])

    def step_block(self) -> subprocess.CompletedProcess[str]:
        """The enrollment block section of 04-node-prepare, run against scratch keys."""

        text = self.STEP.read_text()
        section = text[text.index('step "Enrollment block"') : text.index("\nmark_joined() {")]
        script = (
            f'source "{self.LIB}"\n'
            f'CLUSTER=alpha\nNODE_CONFIG_PULL_KEY="{self.config_key}"\n'
            f'NODE_CERT_PULL_KEY="{self.cert_key}"\nHOST_KEY_FILE="{self.host_key}.pub"\n'
            f'{section}\necho "$ENROLLMENT_BLOCK"\n'
        )
        return subprocess.run(  # the section under test, its keys in a scratch directory
            ["/bin/bash", "-c", f"set -Eeuo pipefail\n{script}"],
            env=os.environ,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )

    def block_of(self, done: subprocess.CompletedProcess[str]) -> dict[str, str]:
        import base64

        line = next(row for row in done.stdout.splitlines() if row.startswith("haproxy-node-v1:"))
        document: dict[str, str] = json.loads(base64.urlsafe_b64decode(line.split(":", 1)[1]))
        return document

    def test_a_v1_block_carries_the_private_keys_public_half_when_the_pub_file_differs(
        self,
    ) -> None:
        self.make(self.config_key)
        self.make(self.cert_key)
        other = self.root / "other"
        self.make(other)
        self.config_key.with_name("id_config.pub").write_text(
            other.with_name("other.pub").read_text()
        )
        self.cert_key.with_name("id_cert.pub").write_text(other.with_name("other.pub").read_text())

        done = self.step_block()

        self.assertEqual(done.returncode, 0, done.stderr)
        block = self.block_of(done)
        self.assertEqual(block["config_pull_key"], self.public_of(self.config_key))
        self.assertEqual(block["cert_pull_key"], self.public_of(self.cert_key))
        self.assertNotEqual(
            block["config_pull_key"], " ".join(other.with_name("other.pub").read_text().split()[:2])
        )

    def test_a_v1_block_without_a_certificate_key_carries_none(self) -> None:
        self.make(self.config_key)
        text = self.STEP.read_text()
        section = text[text.index('step "Enrollment block"') : text.index("\nmark_joined() {")]
        script = (
            f'source "{self.LIB}"\nCLUSTER=alpha\nNODE_CONFIG_PULL_KEY="{self.config_key}"\n'
            f'NODE_CERT_PULL_KEY=""\nHOST_KEY_FILE="{self.host_key}.pub"\n{section}\n'
            'echo "$ENROLLMENT_BLOCK"\n'
        )
        done = subprocess.run(  # the same section, no certificate key
            ["/bin/bash", "-c", f"set -Eeuo pipefail\n{script}"],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn("cert_pull_key", self.block_of(done))

    def test_no_script_takes_a_fetch_key_from_a_pub_file_for_a_block(self) -> None:
        for path in (self.STEP, BASE / "install" / "node" / "haprion-node-key"):
            with self.subTest(path=path.name):
                text = path.read_text()
                self.assertIn("pull_public_half", text)
                self.assertNotIn('PULL_KEY}.pub"', text.replace("${NODE_CONFIG_PULL_KEY}.new", ""))

    def ask_on_a_terminal(self, call: str) -> tuple[int, str, bool]:
        """Run bash with the library on a pseudo-terminal; (exit code, output, whether it waited)."""

        import pty
        import select
        import signal

        pid, master = pty.fork()
        if pid == 0:
            os.execv("/bin/bash", ["/bin/bash", "-c", f'source "{self.LIB}"; {call}'])  # noqa: S606
        output = b""
        waited = False
        deadline = time.monotonic() + 15
        status: int | None = None
        while status is None:
            if time.monotonic() > deadline:
                waited = True
                os.kill(pid, signal.SIGKILL)
            ready, _, _ = select.select([master], [], [], 0.2)
            if ready:
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    chunk = b""
                output += chunk
            done, state = os.waitpid(pid, os.WNOHANG)
            if done:
                status = state
        os.close(master)
        return os.waitstatus_to_exitcode(status), output.decode(errors="replace"), waited

    def test_a_key_with_a_passphrase_is_refused_and_nothing_is_asked_on_the_terminal(self) -> None:
        self.make(self.config_key, "a passphrase")

        code, output, waited = self.ask_on_a_terminal(f'pull_public_half "{self.config_key}"')

        self.assertFalse(waited, output)
        self.assertNotEqual(code, 0)
        self.assertNotIn("Enter passphrase", output)
        self.assertIn("has a passphrase", output)

    def test_a_key_that_is_not_there_is_refused_and_says_so(self) -> None:
        code, output, waited = self.ask_on_a_terminal(f'pull_public_half "{self.root}/missing"')

        self.assertFalse(waited, output)
        self.assertNotEqual(code, 0)
        self.assertIn("does not exist", output)
        self.assertNotIn("passphrase", output)

    def test_a_key_that_is_not_a_key_or_is_open_to_others_says_which(self) -> None:
        """Review 26-12-15, K-2: each failure has its own message; only a passphrase says passphrase."""

        junk = Path(self.root) / "junk"
        junk.write_text("not a key\n")
        junk.chmod(0o600)
        code, output, waited = self.ask_on_a_terminal(f'pull_public_half "{junk}"')
        self.assertNotEqual(code, 0)
        self.assertIn("is not a private key ssh can read", output)
        self.assertNotIn("passphrase", output)

        self.make(self.config_key, "")
        self.config_key.chmod(0o666)
        code, output, waited = self.ask_on_a_terminal(f'pull_public_half "{self.config_key}"')
        self.assertNotEqual(code, 0)
        self.assertIn("readable by others", output)
        self.assertNotIn("passphrase", output)

    def test_a_directory_is_refused_as_not_a_file(self) -> None:
        code, output, waited = self.ask_on_a_terminal(f'pull_public_half "{self.root}"')

        self.assertNotEqual(code, 0)
        self.assertIn("not a file this node can read", output)


class TheHandPreparedNodeIsMarkedJoined(unittest.TestCase):
    """Review 26-10-30, R2: step 4 by hand leaves the mark the join leaves."""

    STEP = BASE / "install" / "04-node-prepare"

    def test_the_mark_is_a_private_file_in_the_join_directory(self) -> None:
        import re

        text = self.STEP.read_text()
        found = re.search(r"^mark_joined\(\) \{\n.*?^\}\n", text, re.MULTILINE | re.DOTALL)
        assert found is not None, "04-node-prepare has no mark_joined"
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw) / "lib"
            done = subprocess.run(  # the function from the script under test
                ["/bin/bash", "-c", f"set -Eeuo pipefail\n{found.group(0)}mark_joined"],
                env={**os.environ, "JOIN_DIR": str(directory)},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(oct((directory / "joined").stat().st_mode & 0o777), "0o600")
            self.assertEqual(oct(directory.stat().st_mode & 0o777), "0o700")

    def test_only_the_hand_branch_runs_it(self) -> None:
        text = self.STEP.read_text()
        call = text.index("\nmark_joined\n")
        self.assertGreater(call, text.index('PREPARED_AGAIN:-}" == yes ]]; then\n    echo'))
        self.assertGreater(call, text.index('step "Enrollment block"'))
        self.assertLess(call, text.index('log "This node is prepared."'))


class TheJoin(unittest.TestCase):
    """main() with a step 4 and a status that are stand-ins, as root."""

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="join-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        install = self.root / "install"
        install.mkdir()
        self.step = install / "04-node-prepare"
        self.join_dir = self.root / "lib"
        self.join_dir.mkdir()
        (self.join_dir / "join_key").write_text("private")
        (self.join_dir / "join_key.pub").write_text(KEY)
        self.keys = self.root / "authorized_keys"
        self.keys.write_text(f'restrict,command="sudo -n /usr/sbin/haprion-node-join" {KEY}\n')
        status = self.root / "status"
        status.write_text('#!/bin/sh\necho \'{"node": "node-a"}\'\n')
        status.chmod(0o755)
        patches: list[Any] = [
            mock.patch.object(JOIN, "INSTALL", install),
            mock.patch.object(JOIN, "JOIN_DIR", self.join_dir),
            mock.patch.object(JOIN, "JOIN_KEYS", self.keys),
            mock.patch.object(JOIN, "LOG", self.root / "log" / "join.log"),
            mock.patch.object(JOIN, "STATUS", str(status)),
            mock.patch.object(JOIN.os, "geteuid", return_value=0),
            mock.patch.dict(os.environ, {"SSH_CONNECTION": "198.51.100.5 50022 192.0.2.21 22"}),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def run_join(self, exit_code: int) -> tuple[int, str, str]:
        self.step.write_text(f'#!/bin/sh\necho "step 4 $1 $2"\nexit {exit_code}\n')
        self.step.chmod(0o755)
        stdin = io.TextIOWrapper(io.BytesIO(json.dumps(document()).encode()))
        raw_out = io.BytesIO()
        stdout, stderr = io.TextIOWrapper(raw_out), io.StringIO()
        with (
            mock.patch.object(JOIN.sys, "stdin", stdin),
            mock.patch.object(JOIN.sys, "stdout", stdout),
            mock.patch.object(JOIN.sys, "stderr", stderr),
        ):
            code = JOIN.main()
            stdout.flush()
            out = raw_out.getvalue().decode()
        return code, out, stderr.getvalue()

    def test_a_finished_step_uses_up_the_key_and_answers_with_the_status(self) -> None:
        code, out, _ = self.run_join(0)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out), {"node": "node-a"})
        self.assertEqual(self.keys.read_text(), "")
        self.assertFalse((self.join_dir / "join_key").exists())
        self.assertTrue((self.join_dir / "joined").is_file())
        # Review 26-10-30, R5: the address the manager came in on reaches step 4's answers.
        self.assertIn("NODE_LISTEN_ADDRESS='192.0.2.21'", (self.join_dir / "join.env").read_text())
        self.assertEqual(oct((self.join_dir / "join.env").stat().st_mode & 0o777), "0o600")
        log = (self.root / "log" / "join.log").read_text()
        self.assertIn(f"step 4 {self.join_dir / 'join.env'} edge-a", log)

    def test_a_stopped_step_keeps_the_key_and_says_why(self) -> None:
        code, out, err = self.run_join(3)
        self.assertEqual(code, 75)
        self.assertEqual(out, "")
        self.assertIn("preparing this node stopped (exit 3)", err)
        self.assertIn("haprion-node-join", self.keys.read_text())
        self.assertTrue((self.join_dir / "join_key").exists())
        self.assertFalse((self.join_dir / "joined").exists())

    def test_a_step_that_outlives_the_limit_is_ended_with_everything_it_started(self) -> None:
        # B447 N04: killing only bash left an apt-get running beside the retry.
        pids = self.root / "child.pid"
        self.step.write_text(f"#!/bin/sh\nsleep 60 &\necho $! > {pids}\nwait\n")
        self.step.chmod(0o755)
        stdin = io.TextIOWrapper(io.BytesIO(json.dumps(document()).encode()))
        with (
            mock.patch.object(JOIN, "TIMEOUT", 1),
            mock.patch.object(JOIN.sys, "stdin", stdin),
            mock.patch.object(JOIN.sys, "stdout", io.TextIOWrapper(io.BytesIO())),
            mock.patch.object(JOIN.sys, "stderr", io.StringIO()),
        ):
            code = JOIN.main()
        self.assertEqual(code, 75)
        child = int(pids.read_text())
        for _ in range(50):
            if not Path(f"/proc/{child}").exists():
                break
            time.sleep(0.1)
        self.assertFalse(Path(f"/proc/{child}").exists(), "the step's child is still running")
        self.assertTrue((self.join_dir / "join_key").exists())

    def test_a_package_run_in_the_step_is_waited_out_not_killed(self) -> None:
        # B452 NN03: a dpkg killed in the middle leaves packages half-configured.
        done = self.root / "dpkg.done"
        pids = self.root / "child.pid"
        tool = self.root / "dpkg"
        tool.write_text(f"#!/bin/sh\nsleep 2\ntouch {done}\n")
        tool.chmod(0o755)
        self.step.write_text(f"#!/bin/sh\nsleep 60 &\necho $! > {pids}\n{tool} &\nwait\n")
        self.step.chmod(0o755)
        stdin = io.TextIOWrapper(io.BytesIO(json.dumps(document()).encode()))
        with (
            mock.patch.object(JOIN, "TIMEOUT", 1),
            mock.patch.object(JOIN, "GRACE", 1),
            mock.patch.object(JOIN.sys, "stdin", stdin),
            mock.patch.object(JOIN.sys, "stdout", io.TextIOWrapper(io.BytesIO())),
            mock.patch.object(JOIN.sys, "stderr", io.StringIO()),
        ):
            code = JOIN.main()
        self.assertEqual(code, 75)
        self.assertTrue(done.exists(), "the package tool was ended before it finished")
        child = int(pids.read_text())
        self.assertFalse(Path(f"/proc/{child}").exists(), "the step's other child is still running")


if __name__ == "__main__":
    unittest.main()
