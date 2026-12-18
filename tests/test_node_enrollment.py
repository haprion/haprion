"""Adding and removing a node changes six files as one, or none of them (B211)."""

from __future__ import annotations

import base64
import dataclasses
import io
import json
import os
import pwd
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

from haprion import accounts, change_journal, cluster_lock
from haprion import node_enrollment as enrollment
from haprion.cli import node as node_command
from haprion.cli import node_helper
from haprion.config import (
    Cluster,
    Node,
    RuntimeConfig,
    load_policy,
    load_runtime_config,
    same_host,
)
from haprion.deploy_plan import ReleaseTarget
from haprion.node_enrollment import AskNode, Enrollment, EnrollmentError, Locations, Outcome
from haprion.status_collect import NodeResponse
from tests.contract_schema import assert_contract, published
from tests.test_status_addresses import addresses
from tests.test_status_addresses import node_status as reported_status

BASE = Path(__file__).resolve().parents[1]
REQUEST_ID = "77777777-7777-4777-8777-777777777777"
SSH_KEYGEN = shutil.which("ssh-keygen")


def key(seed: int) -> str:
    blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes([seed]) * 32
    return f"ssh-ed25519 {base64.b64encode(blob).decode()}"


HOST_KEY, CONFIG_KEY, CERT_KEY = key(1), key(2), key(3)
EXISTING_LINE = (
    f'restrict,command="/usr/bin/rrsync -ro /srv/haprion/published" {key(9)} node-a config pull\n'
)


def block(**overrides: object) -> Enrollment:
    values: dict[str, object] = {
        "cluster": "alpha",
        "name": "node-c",
        "host": "node-c.example.com",
        "host_key": HOST_KEY,
        "config_pull_key": CONFIG_KEY,
        "cert_pull_key": CERT_KEY,
    }
    values.update(overrides)
    return Enrollment(**values)  # type: ignore[arg-type]


def resolving(name: str) -> tuple[str, ...]:
    """A resolver that answers every name but `unresolved.example.com`, one documentation address each."""

    if name == "unresolved.example.com":
        return ()
    return (f"192.0.2.{sum(name.encode()) % 200 + 1}",)


def answering(node: str = "node-c", cluster: str = "alpha", *, owner: bool = False) -> AskNode:
    def ask(_node: Node) -> NodeResponse:
        return NodeResponse(
            exit_code=0,
            stdout=json.dumps({"node": node, "cluster": cluster, "vip": {"owner": owner}}),
        )

    return ask


def silent(_node: Node) -> NodeResponse:
    return NodeResponse(exit_code=255, stdout="")


class Installation:
    """A policy, a cluster file and the five other files, in a directory."""

    def __init__(self, root: Path, *, collector: bool = True, certificates: bool = True):
        self.root = root
        clusters = yaml.safe_load((BASE / "examples" / "clusters.yaml").read_text())
        self.cluster_file = root / "clusters.yaml"
        self.cluster_file.write_text(yaml.safe_dump(clusters, sort_keys=False))
        policy = yaml.safe_load((BASE / "examples" / "runtime-policy.yaml").read_text())
        policy["cluster_file"] = str(self.cluster_file)
        self.backup_root = root / "backups"
        self.backup_root.mkdir()
        policy["backup_root"] = str(self.backup_root)
        if certificates:
            policy["certificate_root"] = "/srv/certdist"
        policy_file = root / "runtime-policy.yaml"
        policy_file.write_text(yaml.safe_dump(policy, sort_keys=False))
        self.policy = load_policy(policy_file, require_secure=False)

        for account in ("_haprion-pull", "_haprion-cert-pull"):
            (root / account / ".ssh").mkdir(parents=True)
            (root / account / ".ssh" / "authorized_keys").write_text(EXISTING_LINE)
        self.known_hosts = root / "known_hosts"
        self.known_hosts.write_text(
            enrollment.hashed_host_line("node-a.example.com", key(8)) + "\n"
        )
        self.collector = root / "collector.json"
        self.collector_known = root / "collector_known_hosts"
        if collector:
            self.collector.write_text(
                json.dumps({"nodes": [{"cluster": "alpha", "node": "node-a", "host": "a"}]})
            )
            self.collector_known.write_text("")
        self.locations = Locations(
            root_known_hosts=self.known_hosts,
            collector_config=self.collector,
            collector_known_hosts=self.collector_known,
            journal=root / ".journal" / "change-journal.json",
            home=lambda account: root / account,
            forward=resolving,
        )
        (root / ".journal").mkdir()

    def runtime(self) -> RuntimeConfig:
        return load_runtime_config(self.policy, require_secure=False)

    def snapshot(self) -> dict[str, bytes]:
        return {
            str(path.relative_to(self.root)): path.read_bytes()
            for path in sorted(self.root.rglob("*"))
            if path.is_file()
        }

    def remove_node(self, name: str) -> None:
        enrollment.remove(
            self.policy,
            self.runtime(),
            cluster="alpha",
            name=name,
            ask=silent,
            locations=self.locations,
            require_secure=False,
        )

    def add(
        self,
        entry: Enrollment | None = None,
        *,
        host: str = "node-c.example.com",
        ask: AskNode | None = None,
        join_node: enrollment.JoinNode | None = None,
    ) -> Outcome:
        return enrollment.add(
            self.policy,
            self.runtime(),
            entry or block(),
            cluster="alpha",
            host=host,
            ask=ask or answering(),
            join_node=join_node,
            locations=self.locations,
            require_secure=False,
        )


class TheBlock(unittest.TestCase):
    def test_a_rendered_block_reads_back_even_when_a_terminal_folds_it(self) -> None:
        text = enrollment.render(block())
        folded = "\n".join(text[i : i + 60] for i in range(0, len(text), 60))

        self.assertEqual(enrollment.parse(folded), block())

    def test_the_fingerprint_is_the_one_ssh_keygen_prints(self) -> None:
        if SSH_KEYGEN is None:
            self.skipTest("ssh-keygen is not installed")
        with tempfile.NamedTemporaryFile("w", suffix=".pub") as handle:
            handle.write(HOST_KEY + "\n")
            handle.flush()
            printed = subprocess.run(
                [SSH_KEYGEN, "-lf", handle.name], capture_output=True, text=True, check=True
            ).stdout.split()[1]

        self.assertEqual(enrollment.fingerprint(HOST_KEY), printed)

    def test_anything_but_a_block_is_refused_by_name(self) -> None:
        for text in ("", "ssh-ed25519 AAAA", enrollment.BLOCK_PREFIX + "!!!"):
            with self.subTest(text=text), self.assertRaises(EnrollmentError):
                enrollment.parse(text)

    def test_a_name_with_the_file_separator_is_refused_with_why(self) -> None:
        """Review 2026-10-30-igen, R5: at the block, not when clusters.yaml is loaded."""

        def printed(**fields: str) -> str:
            document = {
                "cluster": "alpha",
                "name": "node-c",
                "host": "node-c.example.com",
                "host_key": HOST_KEY,
                "config_pull_key": CONFIG_KEY,
                **fields,
            }
            raw = base64.urlsafe_b64encode(json.dumps(document).encode()).decode()
            return enrollment.BLOCK_PREFIX + raw

        self.assertEqual(enrollment.parse(printed()).name, "node-c")
        for fields, said in (
            ({"name": "node--a"}, "node name cannot contain '--' or end in '-'"),
            ({"name": "node-a-"}, "node name cannot contain '--' or end in '-'"),
            (dict(cluster="alpha--b"), "cluster ID cannot contain '--' or end in '-'"),
        ):
            with self.subTest(fields=fields):
                with self.assertRaises(EnrollmentError) as caught:
                    enrollment.parse(printed(**fields))
                self.assertEqual(caught.exception.code, "enrollment_invalid")
                self.assertIn(said, str(caught.exception))

    def test_a_key_that_is_not_ed25519_is_refused(self) -> None:
        with self.assertRaisesRegex(EnrollmentError, "not an ssh-ed25519 key"):
            enrollment.public_key("ssh-rsa AAAAB3NzaC1yc2E=", "the host key")


class KnownHosts(unittest.TestCase):
    def test_a_hashed_line_is_found_by_ssh_keygen(self) -> None:
        if SSH_KEYGEN is None:
            self.skipTest("ssh-keygen is not installed")
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "known_hosts"
            path.write_text(enrollment.hashed_host_line("node-c.example.com", HOST_KEY) + "\n")
            found = subprocess.run(
                [SSH_KEYGEN, "-F", "node-c.example.com", "-f", str(path)],
                capture_output=True,
                text=True,
                check=False,
            )

        self.assertEqual(found.returncode, 0)

    def test_removal_takes_hashed_and_plain_lines_and_leaves_comments(self) -> None:
        text = (
            "# kept\n"
            + enrollment.hashed_host_line("node-c.example.com", HOST_KEY)
            + "\n"
            + f"node-c.example.com,192.0.2.3 {HOST_KEY}\n"
            + enrollment.hashed_host_line("node-a.example.com", key(8))
            + "\n"
        ).encode()

        left = enrollment.known_hosts_without(text, "node-c.example.com").decode()

        self.assertEqual(left.count("\n"), 3)
        self.assertIn("# kept", left)
        self.assertIn(key(8), left)
        self.assertIn(f"192.0.2.3 {HOST_KEY}\n", left)

    def test_a_line_keeps_the_names_that_are_not_the_one_removed(self) -> None:
        a, c = "node-a.example.com", "node-c.example.com"
        text = (
            f"{a},{c} {HOST_KEY}\n"
            f"{c},192.0.2.9 {key(8)}\n"
            f"{c} {key(9)}\n"
            f"{c.upper()},{a} {key(10)}\n"
            f"@revoked {c} {key(11)}\n"
        ).encode()

        left = enrollment.known_hosts_without(text, c).decode()

        self.assertEqual(
            left,
            f"{a} {HOST_KEY}\n192.0.2.9 {key(8)}\n{a} {key(10)}\n@revoked {c} {key(11)}\n",
        )
        self.assertEqual(enrollment.host_keys(left.encode(), a), [HOST_KEY, key(10)])


class AHostIsTheSameHostEverywhere(unittest.TestCase):
    """Review 26-12-15, F-6, F-7: `same_host` is the one rule, and `known_hosts` is read by it."""

    NAMES = (
        "node-c.example.com",
        "NODE-C.example.com",
        "Node-C.Example.Com",
        "node-c.example.com.",
        "node-c.example.net",
        "node-c",
        "192.0.2.3",
        "2001:db8::A",
        "2001:DB8::a",
    )

    def lines(self, name: str) -> dict[str, bytes]:
        return {
            "plain": f"{name} {HOST_KEY}\n".encode(),
            "list": f"other.example.com,{name},192.0.2.9 {HOST_KEY}\n".encode(),
            "hashed": (enrollment.hashed_host_line(name, HOST_KEY) + "\n").encode(),
        }

    def test_hosts_that_are_the_same_host_find_each_other_in_known_hosts(self) -> None:
        for written in self.NAMES:
            for asked in self.NAMES:
                same = same_host(written, asked)
                for form, text in self.lines(written).items():
                    with self.subTest(written=written, asked=asked, form=form):
                        self.assertEqual(bool(enrollment.host_keys(text, asked)), same)
                        self.assertEqual(enrollment.known_hosts_without(text, asked) != text, same)

    def test_a_key_is_stored_under_the_name_it_is_found_by(self) -> None:
        for written in self.NAMES:
            stored = enrollment.known_hosts_with(b"", written, HOST_KEY)
            for asked in self.NAMES:
                with self.subTest(written=written, asked=asked):
                    self.assertEqual(
                        bool(enrollment.host_keys(stored, asked)), same_host(written, asked)
                    )

    def test_a_final_dot_is_another_name_to_openssh_as_it_is_here(self) -> None:
        """Measured 26-12-15 (OpenSSH 10.2): `ssh-keygen -F host.` does not find `host`, nor the reverse."""

        if SSH_KEYGEN is None:
            self.skipTest("ssh-keygen is not installed")
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "known_hosts"
            path.write_text(f"node-c.example.com {HOST_KEY}\n")
            for asked in ("node-c.example.com.", "node-c.example.net"):
                found = subprocess.run(
                    [SSH_KEYGEN, "-F", asked, "-f", str(path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(found.returncode, 0, asked)
                self.assertFalse(enrollment.host_keys(path.read_bytes(), asked), asked)


class AddingANode(unittest.TestCase):
    def test_all_six_files_gain_the_node(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw))

            outcome = site.add()

            self.assertEqual(len(outcome.files), 6)
            nodes = site.runtime().cluster("alpha").nodes
            self.assertEqual(nodes[-1], Node(name="node-c", mgmt_host="node-c.example.com"))
            pull = (site.root / "_haprion-pull/.ssh/authorized_keys").read_text()
            self.assertIn(EXISTING_LINE, pull)
            #
            # Its own cluster's tree, from its own address (B358); without a
            # certificate registry the certificate directory is the one shared root.
            #
            source = f'from="node-c.example.com,{resolving("node-c.example.com")[0]}"'
            self.assertIn(
                f'{source},restrict,command="/usr/bin/rrsync -ro /srv/haprion/published/alpha" '
                f"{CONFIG_KEY} node-c config pull\n",
                pull,
            )
            self.assertIn(
                f'{source},restrict,command="/usr/bin/rrsync -ro /srv/certdist" '
                f"{CERT_KEY} node-c certificate pull",
                (site.root / "_haprion-cert-pull/.ssh/authorized_keys").read_text(),
            )
            self.assertEqual(
                enrollment.known_hosts_without(site.known_hosts.read_bytes(), "node-c.example.com")
                .decode()
                .count("\n"),
                1,
            )
            self.assertIn(
                {"cluster": "alpha", "node": "node-c", "host": "node-c.example.com"},
                json.loads(site.collector.read_text())["nodes"],
            )
            self.assertEqual(outcome.fingerprint, enrollment.fingerprint(HOST_KEY))

    def pinned(self, site: Installation) -> list[str]:
        return enrollment.host_keys(site.known_hosts.read_bytes(), "node-c.example.com")

    def lines_of(self, site: Installation, account: str, purpose: str) -> list[str]:
        text = (site.root / account / ".ssh/authorized_keys").read_text()
        return [row for row in text.splitlines() if row.endswith(f" node-c {purpose}")]

    def test_a_node_added_with_new_keys_leaves_only_the_new_ones(self) -> None:
        """B591, GE-01: `haprion-node-key --new-keys` is of use only if the old lines go."""

        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw))
            site.add(block(config_pull_key=key(4), cert_pull_key=key(5), host_key=key(6)))
            other = (site.root / "_haprion-pull/.ssh/authorized_keys").read_text()
            self.assertEqual(self.pinned(site), [key(6)])

            site.remove_node("node-c")
            site.add(block(config_pull_key=CONFIG_KEY, cert_pull_key=CERT_KEY, host_key=HOST_KEY))

            for account, purpose, new, old in (
                ("_haprion-pull", "config pull", CONFIG_KEY, key(4)),
                ("_haprion-cert-pull", "certificate pull", CERT_KEY, key(5)),
            ):
                [row] = self.lines_of(site, account, purpose)
                self.assertIn(new, row)
                self.assertNotIn(old, (site.root / account / ".ssh/authorized_keys").read_text())
            self.assertEqual(self.pinned(site), [HOST_KEY])
            self.assertIn(
                EXISTING_LINE, (site.root / "_haprion-pull/.ssh/authorized_keys").read_text()
            )
            self.assertIn(
                other.splitlines()[0],
                (site.root / "_haprion-pull/.ssh/authorized_keys").read_text(),
            )

    def test_stale_lines_of_the_same_node_are_replaced_not_added_to(self) -> None:
        """A node whose lines were left behind (a removal cut short) is added with one line a purpose."""

        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw))
            for account, purpose in (
                ("_haprion-pull", "config"),
                ("_haprion-cert-pull", "certificate"),
            ):
                path = site.root / account / ".ssh/authorized_keys"
                path.write_text(path.read_text() + f"restrict {key(7)} node-c {purpose} pull\n")
            site.known_hosts.write_bytes(
                enrollment.known_hosts_with(
                    site.known_hosts.read_bytes(), "node-c.example.com", key(7)
                )
            )

            site.add()

            self.assertEqual(len(self.lines_of(site, "_haprion-pull", "config pull")), 1)
            self.assertEqual(len(self.lines_of(site, "_haprion-cert-pull", "certificate pull")), 1)
            self.assertNotIn(key(7), (site.root / "_haprion-pull/.ssh/authorized_keys").read_text())
            self.assertEqual(self.pinned(site), [HOST_KEY])

    def test_a_host_key_another_node_already_has_is_said_and_the_addition_stands(self) -> None:
        """Fynd 43 (B335): two nodes cloned from one machine carry one host key."""

        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw))
            first = site.runtime().cluster("alpha").nodes[0]
            site.known_hosts.write_bytes(
                enrollment.known_hosts_with(
                    site.known_hosts.read_bytes(), first.mgmt_host, HOST_KEY + " root@clone"
                )
            )

            outcome = site.add()

            self.assertEqual(outcome.shares_host_key_with, (first.name,))
            self.assertEqual(outcome.as_dict()["shares_host_key_with"], [first.name])
            self.assertEqual(site.runtime().cluster("alpha").nodes[-1].name, "node-c")

    def test_a_node_with_its_own_host_key_says_nothing_about_it(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            self.assertNotIn("shares_host_key_with", Installation(Path(raw)).add().as_dict())

    def test_a_node_that_does_not_answer_leaves_every_file_as_it_was(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw))
            before = site.snapshot()

            with self.assertRaises(EnrollmentError) as caught:
                site.add(ask=silent)

            self.assertEqual(caught.exception.code, "node_unverified")
            self.assertEqual(site.snapshot(), before)
            self.assertFalse((site.backup_root / "node-c").exists())

    def test_the_node_gets_an_empty_backup_directory(self) -> None:
        """Fas 18 (26-10-16): a new node's backups read as none yet, not as unreadable."""

        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw))

            site.add()

            directory = site.backup_root / "node-c"
            self.assertTrue(directory.is_dir())
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)

    def test_archives_kept_from_before_stay_where_they_are(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw))
            kept = site.backup_root / "node-c"
            kept.mkdir(mode=0o700)
            (kept / "2026-10-01_04-00-00.tar.gz").write_bytes(b"archive")

            with self.assertRaises(EnrollmentError):
                site.add(ask=silent)

            self.assertEqual((kept / "2026-10-01_04-00-00.tar.gz").read_bytes(), b"archive")

    def test_a_node_answering_as_another_node_is_undone(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw))
            before = site.snapshot()

            with self.assertRaisesRegex(EnrollmentError, "answered as 'node-x'"):
                site.add(ask=answering(node="node-x"))

            self.assertEqual(site.snapshot(), before)

    def test_a_write_failing_part_way_puts_back_what_was_written(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw))
            before = site.snapshot()
            real = change_journal.write_like
            calls = {"n": 0}

            def failing(path: Path, content: bytes) -> None:
                calls["n"] += 1
                if calls["n"] == 3:
                    raise OSError("disk full")
                real(path, content)

            change_journal.write_like = failing
            try:
                with self.assertRaises(OSError):
                    site.add()
            finally:
                change_journal.write_like = real

            self.assertEqual(site.snapshot(), before)

    def test_a_block_for_another_cluster_is_refused_before_anything_is_written(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw))
            before = site.snapshot()

            with self.assertRaisesRegex(EnrollmentError, "made for cluster 'beta'"):
                site.add(block(cluster="beta"))

            self.assertEqual(site.snapshot(), before)

    def test_a_name_or_host_already_in_use_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw))
            existing = site.runtime().cluster("alpha").nodes[0]
            with self.assertRaisesRegex(EnrollmentError, "change its host first"):
                site.add(block(name=existing.name))
            with self.assertRaisesRegex(EnrollmentError, "already"):
                site.add(host=existing.mgmt_host)

    def test_the_name_of_a_test_restores_temporary_line_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw))
            with self.assertRaisesRegex(EnrollmentError, "temporary name"):
                site.add(block(name="restore-r261030-0a1b2c3d"))

    def test_a_ninth_node_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw))
            clusters = yaml.safe_load(site.cluster_file.read_text())
            clusters["clusters"]["alpha"]["nodes"] = [
                {"name": f"node-{index}", "mgmt_host": f"node-{index}.example.com"}
                for index in range(8)
            ]
            site.cluster_file.write_text(yaml.safe_dump(clusters, sort_keys=False))

            with self.assertRaisesRegex(EnrollmentError, "at most 8"):
                site.add()

    def test_an_installation_without_a_collector_changes_four_files(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw), collector=False)

            self.assertEqual(len(site.add().files), 4)

    def test_each_file_keeps_its_mode(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw))
            keys = site.root / "_haprion-pull/.ssh/authorized_keys"
            os.chmod(keys, 0o600)
            #
            # Not the 0600 a new temporary file is created with, so keeping the
            # mode is something the rename had to do rather than a coincidence.
            #
            os.chmod(site.cluster_file, 0o400)

            site.add()

            self.assertEqual(keys.stat().st_mode & 0o777, 0o600)
            self.assertEqual(site.cluster_file.stat().st_mode & 0o777, 0o400)


class ReplacingTheKeysOfAKnownNode(unittest.TestCase):
    """B592, N-04, B599: a block from a node the cluster has updates its keys in place."""

    OLD = (key(4), key(5), key(6))
    NEW = (key(14), key(15), key(16))

    def old_block(self) -> Enrollment:
        return block(config_pull_key=self.OLD[0], cert_pull_key=self.OLD[1], host_key=self.OLD[2])

    def new_block(self, **overrides: object) -> Enrollment:
        values: dict[str, object] = {
            "config_pull_key": self.NEW[0],
            "cert_pull_key": self.NEW[1],
            "host_key": self.NEW[2],
        }
        values.update(overrides)
        return block(**values)

    def site_with_two_added(self, root: Path) -> Installation:
        site = Installation(root)
        site.add(self.old_block())
        site.add(
            block(
                name="node-d",
                host="node-d.example.com",
                config_pull_key=key(21),
                cert_pull_key=key(22),
                host_key=key(23),
            ),
            host="node-d.example.com",
            ask=answering("node-d"),
        )
        #
        # What an operator's file can also hold: the node under its plain name
        # and address, which `ssh-keygen -R` removes as well.
        #
        for path in (site.known_hosts, site.collector_known):
            path.write_bytes(
                path.read_bytes() + f"node-c.example.com,192.0.2.9 {self.OLD[2]}\n".encode()
            )
        return site

    def keys_of(self, path: Path) -> list[str]:
        return enrollment.host_keys(path.read_bytes(), "node-c.example.com")

    def rekey(
        self,
        site: Installation,
        entry: Enrollment,
        *,
        exit_code: int = 0,
        host: str = "node-c.example.com",
        ask: AskNode | None = None,
    ) -> Outcome:
        """A block with its one-time key, the node's connection answering `exit_code`."""

        def join(_node: Node, _key: str, _document: dict[str, object]) -> NodeResponse:
            return NodeResponse(exit_code=exit_code, stdout=json.dumps({"ok": True}))

        with mock.patch.object(enrollment, "join_document", return_value={"cluster": "alpha"}):
            return site.add(
                dataclasses.replace(entry, join_key="x" * 8), host=host, ask=ask, join_node=join
            )

    def test_the_node_s_keys_are_replaced_in_every_file_and_nothing_else_moves(self) -> None:
        """The invariant (B560): the listed files hold only the new keys; the node list is untouched."""

        with tempfile.TemporaryDirectory() as raw:
            site = self.site_with_two_added(Path(raw))
            before = site.snapshot()
            pull, certs = (
                "_haprion-pull/.ssh/authorized_keys",
                "_haprion-cert-pull/.ssh/authorized_keys",
            )
            other_rows = [
                row
                for row in (site.root / pull).read_text().splitlines()
                if not row.endswith(" node-c config pull")
            ] + [
                row
                for row in (site.root / certs).read_text().splitlines()
                if not row.endswith(" node-c certificate pull")
            ]
            other_hosts = {
                host: enrollment.host_keys(path.read_bytes(), host)
                for host, path in (
                    ("node-a.example.com", site.known_hosts),
                    ("node-d.example.com", site.known_hosts),
                    ("node-d.example.com", site.collector_known),
                )
            }

            outcome = self.rekey(site, self.new_block())

            self.assertTrue(outcome.keys_updated)
            self.assertEqual(outcome.fingerprint, enrollment.fingerprint(self.NEW[2]))
            self.assertEqual(
                sorted(outcome.files),
                sorted(
                    [
                        "root's known_hosts",
                        "_haprion-pull's authorized_keys",
                        "_haprion-cert-pull's authorized_keys",
                        "the traffic collector's known_hosts",
                    ]
                ),
            )
            after = site.snapshot()
            changed = {name for name in after if after[name] != before.get(name)}
            self.assertEqual(
                changed,
                {"known_hosts", pull, certs, "collector_known_hosts"},
            )
            #
            # No node list moves: the cluster file and the collector's list are the bytes they were.
            #
            for name in ("clusters.yaml", "collector.json"):
                self.assertEqual(after[name], before[name])
            for path in (site.known_hosts, site.collector_known):
                self.assertEqual(self.keys_of(path), [self.NEW[2]])
            for account, purpose, new in (
                ("_haprion-pull", "config pull", self.NEW[0]),
                ("_haprion-cert-pull", "certificate pull", self.NEW[1]),
            ):
                [row] = site_rows(site, account, purpose)
                self.assertIn(new, row)
            for name, data in after.items():
                if name.startswith(".journal"):
                    continue
                for old in self.OLD:
                    #
                    # The address that shared the node's line is not the node's name: it keeps
                    # what it was pinned with (S-1), and nothing else holds an old key.
                    #
                    held = data.count(old.split()[1].encode())
                    aliased = (
                        name in ("known_hosts", "collector_known_hosts") and old == self.OLD[2]
                    )
                    self.assertEqual(held, 1 if aliased else 0, name)
            for path in (site.known_hosts, site.collector_known):
                self.assertEqual(
                    enrollment.host_keys(path.read_bytes(), "192.0.2.9"), [self.OLD[2]]
                )
            #
            # The other nodes' lines are the ones they were.
            #
            kept = (site.root / pull).read_text().splitlines() + (
                site.root / certs
            ).read_text().splitlines()
            for row in other_rows:
                self.assertIn(row, kept)
            for host, path in (
                ("node-a.example.com", site.known_hosts),
                ("node-d.example.com", site.known_hosts),
                ("node-d.example.com", site.collector_known),
            ):
                self.assertEqual(enrollment.host_keys(path.read_bytes(), host), other_hosts[host])

    def test_the_same_block_again_changes_nothing_a_reader_can_see(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = self.site_with_two_added(Path(raw))
            self.rekey(site, self.new_block())
            first = site.snapshot()

            outcome = self.rekey(site, self.new_block(), exit_code=255)

            self.assertTrue(outcome.keys_updated)
            self.assertEqual(outcome.shares_host_key_with, ())
            self.assertEqual(self.keys_of(site.known_hosts), [self.NEW[2]])
            self.assertEqual(len(site_rows(site, "_haprion-pull", "config pull")), 1)
            after = site.snapshot()
            for name in ("clusters.yaml", "collector.json", "_haprion-pull/.ssh/authorized_keys"):
                self.assertEqual(after[name], first[name])

    def test_a_used_block_of_a_known_node_with_other_keys_is_refused_and_nothing_moves(
        self,
    ) -> None:
        """B594, A-1: the node keyed again; an older block of it must not put its old keys back."""

        with tempfile.TemporaryDirectory() as raw:
            site = self.site_with_two_added(Path(raw))
            self.rekey(site, self.new_block())
            before = site.snapshot()

            with self.assertRaises(EnrollmentError) as caught:
                self.rekey(site, self.old_block(), exit_code=255)

            self.assertEqual(caught.exception.code, "node_block_used")
            self.assertIn("sudo haprion-node-key --again", str(caught.exception))
            self.assertIn("has expired", str(caught.exception))
            self.assertNotIn("no one-time key", str(caught.exception))
            self.assertEqual(site.snapshot(), before)
            self.assertEqual(self.keys_of(site.known_hosts), [self.NEW[2]])

    def test_a_block_whose_keys_differ_in_one_fetch_key_is_refused_too(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = self.site_with_two_added(Path(raw))
            self.rekey(site, self.new_block())
            before = site.snapshot()

            for override in ({"config_pull_key": key(30)}, {"cert_pull_key": key(31)}):
                with self.subTest(override=override), self.assertRaises(EnrollmentError) as caught:
                    self.rekey(site, self.new_block(**override), exit_code=255)
                self.assertEqual(caught.exception.code, "node_block_used")
                self.assertEqual(site.snapshot(), before)

    def test_the_outcome_follows_what_the_block_repeats_not_whether_it_joined(self) -> None:
        """B599: every (one-time key) x (same keys, new keys, new pinning): `keys_updated` or a refusal."""

        def dotted(site: Installation) -> None:
            # The N-6 way: the node is pinned under another spelling than the file's.
            name = "node-c.example.com."
            pinned = enrollment.known_hosts_without(
                site.known_hosts.read_bytes(), "node-c.example.com"
            )
            site.known_hosts.write_bytes(
                pinned + (enrollment.hashed_host_line(name, self.OLD[2]) + "\n").encode()
            )

        def nothing(site: Installation) -> None:
            return None

        cases = (
            # (one-time key, block, setup, outcome)
            (True, self.old_block, nothing, "keys_updated"),
            (True, self.new_block, nothing, "keys_updated"),
            (True, self.old_block, dotted, "keys_updated"),
            (True, self.new_block, dotted, "keys_updated"),
            (False, self.old_block, nothing, "keys_updated"),
            (False, self.new_block, nothing, "node_block_used"),
            (False, self.old_block, dotted, "node_block_used"),
            (False, self.new_block, dotted, "node_block_used"),
        )
        self.assertEqual(len({(c[0], c[1].__name__, c[2].__name__) for c in cases}), len(cases))
        for one_time, made, setup, expected in cases:
            with (
                self.subTest(one_time=one_time, block=made.__name__, setup=setup.__name__),
                tempfile.TemporaryDirectory() as raw,
            ):
                site = self.site_with_two_added(Path(raw))
                setup(site)
                before = site.snapshot()
                if expected == "node_block_used":
                    with self.assertRaises(EnrollmentError) as caught:
                        site.add(made())
                    self.assertEqual(caught.exception.code, expected)
                    self.assertEqual(site.snapshot(), before)
                    continue
                outcome = self.rekey(site, made()) if one_time else site.add(made())
                self.assertTrue(outcome.keys_updated)
                #
                # The files that are said to have changed are the ones whose content did:
                # none when the keys were only held, the four of an update with new
                # keys, and only the pinning when the same keys were pinned under another spelling.
                #
                after = site.snapshot()
                if made.__name__ == "old_block" and setup.__name__ == "dotted":
                    self.assertEqual(outcome.files, ("root's known_hosts",))
                elif made.__name__ == "old_block":
                    self.assertEqual(outcome.files, ())
                    for name in ("_haprion-pull", "_haprion-cert-pull"):
                        path = f"{name}/.ssh/authorized_keys"
                        # The same lines; a rewritten file may carry them in another order.
                        self.assertEqual(
                            sorted(after[path].splitlines()), sorted(before[path].splitlines())
                        )
                else:
                    self.assertEqual(len(outcome.files), 4)

    def test_files_are_the_ones_whose_content_changed_whatever_the_keys_did(self) -> None:
        """B598, B599: `files` lists what changed in substance, whatever the block's keys were."""

        def stale_key(site: Installation) -> None:
            site.known_hosts.write_bytes(
                site.known_hosts.read_bytes() + f"node-c.example.com {self.NEW[2]}\n".encode()
            )

        def collector_lost_it(site: Installation) -> None:
            site.collector_known.write_text("")

        def moved_address(site: Installation) -> None:
            site.locations = dataclasses.replace(site.locations, forward=lambda _n: ("192.0.2.77",))

        cases = (
            ("a second key pinned", stale_key, ["root's known_hosts"]),
            ("the collector forgot it", collector_lost_it, ["the traffic collector's known_hosts"]),
            (
                "a new address",
                moved_address,
                ["_haprion-pull's authorized_keys", "_haprion-cert-pull's authorized_keys"],
            ),
        )
        for label, setup, expected in cases:
            with self.subTest(label), tempfile.TemporaryDirectory() as raw:
                site = Installation(Path(raw))
                site.add(self.old_block())
                setup(site)
                before = site.snapshot()
                outcome = site.add(self.old_block())
                after = site.snapshot()
                self.assertTrue(outcome.keys_updated)
                self.assertEqual(sorted(outcome.files), sorted(expected))
                #
                # And only those: every other file is the bytes it was or only re-salted.
                #
                moved = {name for name in after if after[name] != before.get(name)}
                self.assertGreaterEqual(len(moved), len(expected))
        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw))
            site.add(self.old_block())
            self.assertEqual(site.add(self.old_block()).files, ())
        with tempfile.TemporaryDirectory() as raw:
            site = self.site_with_two_added(Path(raw))
            outcome = self.rekey(site, self.new_block())
            self.assertTrue(outcome.keys_updated)
            self.assertEqual(len(outcome.files), 4)

    def test_a_file_is_known_by_its_path_not_by_what_it_is_called(self) -> None:
        """Review 26-12-18, Y-3: the label is text for people; the path says which file."""

        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw))
            path = site.locations.authorized_keys("_haprion-pull")
            one, two = f"{key(1)} one\n".encode(), f"{key(2)} two\n".encode()
            reordered = change_journal.FileChange(path, one + two, two + one, "a label of any kind")
            other = change_journal.FileChange(
                site.root / "other", one + two, two + one, "x's authorized_keys"
            )

            self.assertFalse(
                enrollment.changed_in_substance(reordered, "node-c", site.policy, site.locations)
            )
            self.assertTrue(
                enrollment.changed_in_substance(other, "node-c", site.policy, site.locations)
            )

    def test_pinning_a_node_again_touches_only_that_nodes_name(self) -> None:
        """Review 26-12-18, S-1: a line that names another node or an alias keeps them."""

        a, c = "node-a.example.com", "node-c.example.com"
        old = self.OLD[2]
        shared = f"{a},{c} {old}\n"
        aliased = f"{c},192.0.2.9 {old}\n"
        for label, text, other in (("another node", shared, a), ("an alias", aliased, "192.0.2.9")):
            for repeated in (True, False):
                with self.subTest(label, repeated=repeated), tempfile.TemporaryDirectory() as raw:
                    site = Installation(Path(raw))
                    site.add(self.old_block())
                    site.known_hosts.write_text(text)
                    outcome = (
                        site.add(self.old_block())
                        if repeated
                        else self.rekey(site, self.new_block())
                    )
                    held = site.known_hosts.read_bytes()
                    self.assertEqual(enrollment.host_keys(held, other), [old])
                    self.assertEqual(
                        enrollment.host_keys(held, c), [old] if repeated else [self.NEW[2]]
                    )
                    self.assertTrue(outcome.keys_updated)
                    self.assertEqual("root's known_hosts" in outcome.files, not repeated)

    def test_a_block_without_a_one_time_key_replaces_nothing_unless_it_repeats_what_is_held(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = self.site_with_two_added(Path(raw))
            before = site.snapshot()

            with self.assertRaises(EnrollmentError) as caught:
                site.add(self.new_block())

            self.assertEqual(caught.exception.code, "node_block_used")
            #
            # A block with no one-time key has no key that could have been used or have expired
            # (review 26-12-15, F-3): the refusal says what it is and where new keys come from.
            #
            self.assertIn(enrollment.BLOCK_WITHOUT_KEY, str(caught.exception))
            self.assertIn("sudo haprion-node-key --new-keys", str(caught.exception))
            self.assertNotIn("has expired", str(caught.exception))
            self.assertEqual(site.snapshot(), before)
            repeated = site.add(self.old_block())
            self.assertTrue(repeated.keys_updated)
            self.assertEqual(self.keys_of(site.known_hosts), [self.OLD[2]])
            for name in ("clusters.yaml", "collector.json"):
                self.assertEqual(site.snapshot()[name], before[name])
            for account, purpose in (
                ("_haprion-pull", "config pull"),
                ("_haprion-cert-pull", "certificate pull"),
            ):
                self.assertEqual(len(site_rows(site, account, purpose)), 1)

    def test_a_new_block_replaces_the_keys_when_its_connection_is_made(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = self.site_with_two_added(Path(raw))

            outcome = self.rekey(site, self.new_block())

            self.assertTrue(outcome.keys_updated)
            self.assertEqual(self.keys_of(site.known_hosts), [self.NEW[2]])

    def written_with_capitals(self, site: Installation) -> None:
        """What a hand-written clusters.yaml can hold: the host as its writer capitalised it."""

        clusters = yaml.safe_load(site.cluster_file.read_text())
        for node in clusters["clusters"]["alpha"]["nodes"]:
            if node["name"] == "node-c":
                node["mgmt_host"] = "Node-C.Example.com"
        site.cluster_file.write_text(yaml.safe_dump(clusters, sort_keys=False))

    def test_a_host_written_without_its_final_dot_is_pinned_again_by_add_alone(self) -> None:
        """Review 26-12-15, N-6: the advice of a refused final dot works with no `remove`.

        The node's key is pinned under the name with the dot; the file now names it without.
        The block from `haprion-node-key --again` is a known node's, and `add` pins it under
        the name the file holds, the node staying in the cluster throughout.
        """

        with tempfile.TemporaryDirectory() as raw:
            site = self.site_with_two_added(Path(raw))
            dotted = "node-c.example.com."
            pinned = enrollment.known_hosts_without(
                site.known_hosts.read_bytes(), "node-c.example.com"
            )
            site.known_hosts.write_bytes(
                pinned + (enrollment.hashed_host_line(dotted, self.OLD[2]) + "\n").encode()
            )
            self.assertEqual(self.keys_of(site.known_hosts), [])
            self.assertEqual(
                enrollment.host_keys(site.known_hosts.read_bytes(), dotted), [self.OLD[2]]
            )
            nodes_before = [node.name for node in site.runtime().cluster("alpha").nodes]
            clusters_before = site.cluster_file.read_bytes()

            outcome = self.rekey(site, self.new_block())

            self.assertTrue(outcome.keys_updated)
            self.assertEqual(self.keys_of(site.known_hosts), [self.NEW[2]])
            self.assertEqual(
                [node.name for node in site.runtime().cluster("alpha").nodes], nodes_before
            )
            self.assertEqual(site.cluster_file.read_bytes(), clusters_before)

    def test_a_host_written_with_capitals_is_still_the_known_node(self) -> None:
        """B594, A-4: the block's host is lower case; the file's is as written."""

        with tempfile.TemporaryDirectory() as raw:
            site = self.site_with_two_added(Path(raw))
            self.written_with_capitals(site)

            outcome = self.rekey(site, self.new_block())

            self.assertTrue(outcome.keys_updated)
            self.assertEqual(self.keys_of(site.known_hosts), [self.NEW[2]])
            self.assertEqual(
                enrollment.host_keys(site.known_hosts.read_bytes(), "Node-C.Example.com"),
                [self.NEW[2]],
            )

    def test_a_host_taken_or_unchanged_is_found_whatever_its_capitals(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = self.site_with_two_added(Path(raw))
            self.written_with_capitals(site)

            with self.assertRaisesRegex(EnrollmentError, "is already node-c"):
                site.add(self.new_block(name="node-e"))
            with self.assertRaises(EnrollmentError) as caught:
                enrollment.plan_change_host(
                    site.policy,
                    site.runtime(),
                    cluster="alpha",
                    name="node-c",
                    host="node-c.example.com",
                    locations=site.locations,
                    require_secure=False,
                )
            self.assertEqual(caught.exception.code, "host_unchanged")
            with self.assertRaises(EnrollmentError) as caught:
                enrollment.plan_change_host(
                    site.policy,
                    site.runtime(),
                    cluster="alpha",
                    name="node-d",
                    host="NODE-c.example.com",
                    locations=site.locations,
                    require_secure=False,
                )
            self.assertEqual(caught.exception.code, "node_exists")

    def test_a_taken_host_under_another_name_says_what_to_do(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = self.site_with_two_added(Path(raw))

            with self.assertRaises(EnrollmentError) as caught:
                site.add(self.new_block(name="node-z"), host="node-c.example.com")

            self.assertEqual(caught.exception.code, "node_exists")
            self.assertIn("remove that node first", str(caught.exception))

    def test_a_known_name_on_another_host_is_refused_and_says_the_way(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = self.site_with_two_added(Path(raw))
            before = site.snapshot()

            with self.assertRaises(EnrollmentError) as caught:
                site.add(self.new_block(), host="elsewhere.example.com")

            self.assertEqual(caught.exception.code, "node_exists")
            self.assertEqual(
                str(caught.exception),
                "node-c is node-c.example.com in alpha; change its host first, then add the block",
            )
            self.assertEqual(site.snapshot(), before)

    def test_a_known_host_under_another_name_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = self.site_with_two_added(Path(raw))
            before = site.snapshot()

            with self.assertRaisesRegex(EnrollmentError, "node-c.example.com is already node-c"):
                site.add(self.new_block(name="node-e"))

            self.assertEqual(site.snapshot(), before)

    def test_a_name_known_in_another_cluster_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw))
            clusters = yaml.safe_load(site.cluster_file.read_text())
            beta = dict(clusters["clusters"]["alpha"])
            beta["nodes"] = [{"name": "node-x", "mgmt_host": "node-x.example.com"}]
            beta["publish_path"] = str(site.policy.publish_root / "beta")
            clusters["clusters"]["beta"] = beta
            site.cluster_file.write_text(yaml.safe_dump(clusters, sort_keys=False))
            before = site.snapshot()

            with self.assertRaises(EnrollmentError) as caught:
                enrollment.plan_add(
                    site.policy,
                    site.runtime(),
                    block(cluster="alpha", name="node-x", host="node-x.example.com"),
                    cluster="alpha",
                    host="node-x.example.com",
                    locations=site.locations,
                    require_secure=False,
                )

            self.assertEqual(
                str(caught.exception),
                "node-x is already a node of beta; remove it there first, "
                "or give this node another name",
            )
            self.assertEqual(site.snapshot(), before)

    def full_cluster(self, site: Installation) -> None:
        clusters = yaml.safe_load(site.cluster_file.read_text())
        clusters["clusters"]["alpha"]["nodes"] = [
            {"name": f"node-{index}", "mgmt_host": f"node-{index}.example.com"}
            for index in range(8)
        ]
        site.cluster_file.write_text(yaml.safe_dump(clusters, sort_keys=False))

    def test_a_known_node_of_a_full_cluster_is_not_a_ninth(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw))
            self.full_cluster(site)
            entry = block(name="node-3", host="node-3.example.com")

            changes = enrollment.plan_add(
                site.policy,
                site.runtime(),
                entry,
                cluster="alpha",
                host="node-3.example.com",
                locations=site.locations,
                require_secure=False,
            )

            self.assertNotIn("clusters.yaml", [change.what for change in changes])
            with self.assertRaisesRegex(EnrollmentError, "at most 8"):
                site.add(block(name="node-9", host="node-9.example.com"), host="node-9.example.com")

    def test_the_connection_and_the_check_run_as_for_any_addition(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = self.site_with_two_added(Path(raw))
            asked: list[str] = []
            joined: list[str] = []

            def join(node: Node, key_: str, _document: dict[str, object]) -> NodeResponse:
                joined.append(node.name)
                return NodeResponse(exit_code=0, stdout=json.dumps({"ok": True}))

            def ask(node: Node) -> NodeResponse:
                asked.append(node.name)
                return answering()(node)

            entry = dataclasses.replace(self.new_block(), join_key="x" * 8)
            with (
                mock.patch.object(enrollment, "join", return_value=True) as connect,
                mock.patch.object(enrollment, "join_document", return_value={}),
            ):
                outcome = enrollment.add(
                    site.policy,
                    site.runtime(),
                    entry,
                    cluster="alpha",
                    host="node-c.example.com",
                    ask=ask,
                    join_node=join,
                    locations=site.locations,
                    require_secure=False,
                )

            self.assertTrue(outcome.keys_updated)
            connect.assert_called_once()
            self.assertEqual(asked, ["node-c"])

    def test_a_node_that_does_not_answer_leaves_every_file_as_it_was(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = self.site_with_two_added(Path(raw))
            before = site.snapshot()

            with self.assertRaises(EnrollmentError) as caught:
                self.rekey(site, self.new_block(), ask=silent)

            self.assertEqual(caught.exception.code, "node_unverified")
            self.assertEqual(site.snapshot(), before)

    def test_a_failing_connection_puts_the_manager_s_files_back(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = self.site_with_two_added(Path(raw))
            before = site.snapshot()
            entry = dataclasses.replace(self.new_block(), join_key="x" * 8)

            with (
                mock.patch.object(enrollment, "join_document", return_value={}),
                mock.patch.object(
                    enrollment,
                    "join",
                    side_effect=EnrollmentError("node_join_failed", "the join stopped"),
                ),
                self.assertRaises(EnrollmentError) as caught,
            ):
                site.add(entry)

            self.assertEqual(caught.exception.code, "node_join_failed")
            self.assertEqual(site.snapshot(), before)

    def test_a_block_without_the_certificate_key_is_refused_untouched(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = self.site_with_two_added(Path(raw))
            before = site.snapshot()

            with self.assertRaises(EnrollmentError) as caught:
                site.add(self.new_block(cert_pull_key=None))

            self.assertEqual(caught.exception.code, "enrollment_invalid")
            self.assertEqual(site.snapshot(), before)

    def test_a_host_key_another_node_has_is_still_said(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = self.site_with_two_added(Path(raw))

            outcome = self.rekey(site, self.new_block(host_key=key(23)))

            self.assertEqual(outcome.shares_host_key_with, ("node-d",))

    def test_an_interrupted_rekeying_is_put_back_and_the_notice_says_node_keys(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = self.site_with_two_added(Path(raw))
            before = site.snapshot()
            changes = enrollment.plan_add(
                site.policy,
                site.runtime(),
                self.new_block(),
                cluster="alpha",
                host="node-c.example.com",
                locations=site.locations,
                require_secure=False,
            )
            record = change_journal.Record("node key update", "alpha", tuple(changes))
            change_journal._write_record(site.locations.journal, record)
            change_journal.apply(changes)
            self.assertNotEqual(site.snapshot(), before)

            recovered = change_journal.recover(site.locations.journal)

            assert recovered is not None
            self.assertEqual(recovered.operation, "node key update")
            self.assertEqual(site.snapshot(), before)


def site_rows(site: Installation, account: str, purpose: str) -> list[str]:
    text = (site.root / account / ".ssh/authorized_keys").read_text()
    return [row for row in text.splitlines() if row.endswith(f" node-c {purpose}")]


class AFailedCheckAdvisesOnlyWhatWorksAndSaysItOnce(unittest.TestCase):
    """K6-4, K6-k1: a node that joined and then did not answer; no advice the helper refuses, no `..`."""

    OLD = (key(4), key(5), key(6))
    NEW = (key(14), key(15), key(16))

    def joined(self, _node: Node, _key: str, _document: dict[str, object]) -> NodeResponse:
        return NodeResponse(exit_code=0, stdout=json.dumps({"ok": True}))

    def added(self, site: Installation, entry: Enrollment, ask: AskNode, host: str) -> None:
        with mock.patch.object(enrollment, "join_document", return_value={"cluster": "alpha"}):
            site.add(
                dataclasses.replace(entry, join_key="x" * 8),
                host=host,
                ask=ask,
                join_node=self.joined,
            )

    def answers(self) -> dict[str, AskNode]:
        def reply(**fields: object) -> AskNode:
            def ask(_node: Node) -> NodeResponse:
                return NodeResponse(**fields)  # type: ignore[arg-type]

            return ask

        return {
            "no answer": silent,
            "not json": reply(exit_code=0, stdout="x"),
            "not a document": reply(exit_code=0, stdout="[]"),
            "another node": answering("node-z"),
            "another cluster": answering("node-c", "beta"),
        }

    def test_a_known_node_that_joined_is_told_only_to_make_a_new_block(self) -> None:
        for label, ask in self.answers().items():
            with self.subTest(label), tempfile.TemporaryDirectory() as raw:
                site = Installation(Path(raw))
                site.add(
                    block(
                        host_key=self.OLD[2], config_pull_key=self.OLD[0], cert_pull_key=self.OLD[1]
                    )
                )
                before = site.snapshot()
                new = block(
                    host_key=self.NEW[2], config_pull_key=self.NEW[0], cert_pull_key=self.NEW[1]
                )

                with self.assertRaises(EnrollmentError) as caught:
                    self.added(site, new, ask, "node-c.example.com")

                said = str(caught.exception)
                self.assertEqual(caught.exception.code, "node_unverified")
                self.assertIn("sudo haprion-node-key --again", said)
                self.assertNotIn("same block", said)
                self.assertNotIn("..", said)
                self.assertEqual(site.snapshot(), before)

    def test_a_new_node_that_joined_may_be_added_again_with_the_same_block(self) -> None:
        for label, ask in self.answers().items():
            with self.subTest(label), tempfile.TemporaryDirectory() as raw:
                site = Installation(Path(raw))

                with self.assertRaises(EnrollmentError) as caught:
                    self.added(site, block(), ask, "node-c.example.com")

                said = str(caught.exception)
                self.assertIn("Add it again with the same block", said)
                self.assertIn("sudo haprion-node-key --again", said)
                self.assertNotIn("..", said)

    def test_a_host_change_that_is_not_answered_says_it_once(self) -> None:
        for label, ask in self.answers().items():
            with self.subTest(label), tempfile.TemporaryDirectory() as raw:
                site = Installation(Path(raw))
                site.add()

                with self.assertRaises(EnrollmentError) as caught:
                    enrollment.change_host(
                        site.policy,
                        site.runtime(),
                        cluster="alpha",
                        name="node-c",
                        host="lb-03.example.com",
                        ask=ask,
                        locations=site.locations,
                        require_secure=False,
                    )

                self.assertEqual(caught.exception.code, "node_unverified")
                self.assertNotIn("..", str(caught.exception))


class RemovingANode(unittest.TestCase):
    def added(self, raw: str) -> Installation:
        site = Installation(Path(raw))
        site.add()
        return site

    def remove(self, site: Installation, name: str = "node-c", ask: AskNode = silent) -> Outcome:
        return enrollment.remove(
            site.policy,
            site.runtime(),
            cluster="alpha",
            name=name,
            ask=ask,
            locations=site.locations,
            require_secure=False,
        )

    def test_removal_takes_the_node_out_of_every_file(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = self.added(raw)

            self.remove(site)

            self.assertNotIn(
                "node-c", [node.name for node in site.runtime().cluster("alpha").nodes]
            )
            for account in ("_haprion-pull", "_haprion-cert-pull"):
                keys = (site.root / account / ".ssh/authorized_keys").read_text()
                self.assertNotIn("node-c", keys)
                self.assertIn("node-a config pull", keys)
            self.assertEqual(site.known_hosts.read_text().count("\n"), 1)
            self.assertNotIn("node-c", site.collector.read_text())

    def test_removing_a_node_leaves_the_names_another_node_shares_its_line_with(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = self.added(raw)
            site.known_hosts.write_text(f"node-a.example.com,node-c.example.com {key(8)}\n")

            outcome = self.remove(site)

            kept = site.known_hosts.read_bytes()
            self.assertEqual(enrollment.host_keys(kept, "node-a.example.com"), [key(8)])
            self.assertEqual(enrollment.host_keys(kept, "node-c.example.com"), [])
            self.assertIn("root's known_hosts", outcome.files)

    def test_the_node_holding_the_vip_is_not_removed(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = self.added(raw)
            before = site.snapshot()

            with self.assertRaises(EnrollmentError) as caught:
                self.remove(site, ask=answering(owner=True))

            self.assertEqual(caught.exception.code, "node_owns_vip")
            self.assertEqual(site.snapshot(), before)

    def test_a_cluster_keeps_its_last_node(self) -> None:
        """B302: one node is a cluster; none is a cluster to remove instead."""

        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw))
            first, last = (node.name for node in site.runtime().cluster("alpha").nodes)
            self.remove(site, name=first)

            with self.assertRaisesRegex(EnrollmentError, "keeps its last node"):
                self.remove(site, name=last)


def node_status(*, serving: bool, owner: bool = False) -> AskNode:
    def ask(_node: Node) -> NodeResponse:
        return NodeResponse(
            exit_code=0,
            stdout=json.dumps(
                {
                    "node": "node-c",
                    "cluster": "alpha",
                    "vip": {"owner": owner},
                    "keepalived": {"active": serving},
                    "haproxy": {"active": serving},
                }
            ),
        )

    return ask


class FilesAreTheOnesWhoseContentChangedWhateverTheAction(unittest.TestCase):
    """K6-3 (B598): `files` lists what changed in substance for a removal and a move as for an addition."""

    LABELS = {
        "clusters.yaml": "clusters.yaml",
        "known_hosts": "root's known_hosts",
        "_haprion-pull/.ssh/authorized_keys": "_haprion-pull's authorized_keys",
        "_haprion-cert-pull/.ssh/authorized_keys": "_haprion-cert-pull's authorized_keys",
        "collector.json": "the traffic collector's node list",
        "collector_known_hosts": "the traffic collector's known_hosts",
    }

    def run_action(self, site: Installation, action: str) -> Outcome:
        if action == "remove":
            return enrollment.remove(
                site.policy,
                site.runtime(),
                cluster="alpha",
                name="node-c",
                ask=silent,
                locations=site.locations,
                require_secure=False,
            )
        return enrollment.change_host(
            site.policy,
            site.runtime(),
            cluster="alpha",
            name="node-c",
            host="lb-03.example.com",
            ask=answering(),
            locations=site.locations,
            require_secure=False,
        )

    def test_a_removal_and_a_move_list_the_files_whose_bytes_changed_and_no_other(self) -> None:
        def collector_never_pinned_it(site: Installation) -> None:
            site.collector_known.write_text("")

        def nothing(site: Installation) -> None:
            return None

        seen = 0
        for action in ("remove", "move"):
            for certificates in (True, False):
                for collector in (True, False):
                    for setup in (nothing, collector_never_pinned_it):
                        with (
                            self.subTest(
                                action=action,
                                certificates=certificates,
                                collector=collector,
                                setup=setup.__name__,
                            ),
                            tempfile.TemporaryDirectory() as raw,
                        ):
                            site = Installation(
                                Path(raw), collector=collector, certificates=certificates
                            )
                            site.add()
                            setup(site)
                            before = site.snapshot()

                            outcome = self.run_action(site, action)

                            after = site.snapshot()
                            changed = {
                                self.LABELS[name]
                                for name in after
                                if name in self.LABELS and after[name] != before.get(name)
                            }
                            self.assertEqual(set(outcome.files), changed)
                            self.assertEqual(len(outcome.files), len(set(outcome.files)))
                            seen += 1
        self.assertEqual(seen, 16)

    def test_a_removal_without_certificate_distribution_does_not_list_the_cert_account(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw), certificates=False)
            site.add()

            outcome = self.run_action(site, "remove")

            self.assertNotIn("_haprion-cert-pull's authorized_keys", outcome.files)
            self.assertIn("_haprion-pull's authorized_keys", outcome.files)


class ARemovedNodeStepsDown(unittest.TestCase):
    """B319, Fas 18 finding 73: removed and left running, the node took the VIP."""

    def setUp(self) -> None:
        self.events: list[str] = []
        self.serving = True

    def added(self, raw: str) -> Installation:
        site = Installation(Path(raw))
        site.add()
        return site

    def keys_held(self, site: Installation) -> bool:
        return "node-c" in (site.root / "_haprion-pull/.ssh/authorized_keys").read_text()

    def remove(
        self, site: Installation, *, publication: dict[str, object] | None = None
    ) -> Outcome:
        def publish(remaining: Cluster) -> dict[str, object]:
            self.events.append(
                f"publish {','.join(node.name for node in remaining.nodes)} "
                f"keys={self.keys_held(site)}"
            )
            return publication or {"version": 4, "hash": "d" * 40, "changed": True}

        def leave(node: Node) -> NodeResponse:
            self.events.append(f"leave {node.name} keys={self.keys_held(site)}")
            self.serving = False
            return NodeResponse(exit_code=0, stdout="stopped")

        def ask(node: Node) -> NodeResponse:
            return node_status(serving=self.serving)(node)

        return enrollment.remove(
            site.policy,
            site.runtime(),
            cluster="alpha",
            name="node-c",
            ask=ask,
            publish=publish,
            leave=leave,
            locations=site.locations,
            require_secure=False,
        )

    def test_the_cluster_without_it_is_published_and_it_leaves_before_its_keys_go(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = self.added(raw)

            outcome = self.remove(site)

            self.assertEqual(
                self.events,
                ["publish node-a,node-b keys=True", "leave node-c keys=True"],
            )
            self.assertFalse(self.keys_held(site))
            self.assertEqual(outcome.as_dict()["step_down"], {"stopped": True})
            self.assertEqual(outcome.as_dict()["publication"]["version"], 4)

    def test_a_node_that_does_not_stop_is_removed_and_named(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = self.added(raw)

            def stubborn(node: Node) -> NodeResponse:
                return NodeResponse(exit_code=255, stdout="")

            outcome = enrollment.remove(
                site.policy,
                site.runtime(),
                cluster="alpha",
                name="node-c",
                ask=node_status(serving=True),
                publish=lambda _cluster: {"version": 4, "hash": "d" * 40, "changed": True},
                leave=stubborn,
                locations=site.locations,
                require_secure=False,
            )

            self.assertFalse(self.keys_held(site))
            step = outcome.as_dict()["step_down"]
            self.assertFalse(step["stopped"])
            self.assertIn("node-c still runs keepalived or HAProxy (exit 255)", step["message"])
            self.assertIn("takes the cluster's addresses", step["message"])

            unreachable = enrollment.step_down(
                Node(name="node-c", mgmt_host="node-c.example.com"),
                {"version": 4},
                stubborn,
                silent,
            )
            self.assertIn("did not answer (exit 255)", str(unreachable))

    def test_without_a_publication_the_node_is_not_asked_and_it_is_said(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = self.added(raw)

            outcome = self.remove(
                site, publication={"error": {"code": "publish_incomplete", "message": "busy"}}
            )

            self.assertEqual(self.events, ["publish node-a,node-b keys=True"])
            self.assertFalse(self.keys_held(site))
            self.assertIn("was not asked to stop", outcome.as_dict()["step_down"]["message"])


class ChangingAHost(unittest.TestCase):
    """The same node at another name (B295): the pinned key moves, or nothing does."""

    def added(self, raw: str) -> Installation:
        site = Installation(Path(raw))
        site.add()
        return site

    def move(
        self, site: Installation, host: str = "lb-03.example.com", ask: AskNode | None = None
    ) -> Outcome:
        return enrollment.change_host(
            site.policy,
            site.runtime(),
            cluster="alpha",
            name="node-c",
            host=host,
            ask=ask or answering(),
            locations=site.locations,
            require_secure=False,
        )

    def test_the_host_and_its_pinned_key_move_together(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = self.added(raw)
            asked: list[Node] = []

            def ask(node: Node) -> NodeResponse:
                asked.append(node)
                return answering()(node)

            outcome = self.move(site, ask=ask)

            self.assertEqual(asked, [Node(name="node-c", mgmt_host="lb-03.example.com")])
            self.assertIn(
                Node(name="node-c", mgmt_host="lb-03.example.com"),
                site.runtime().cluster("alpha").nodes,
            )
            known = site.known_hosts.read_bytes()
            self.assertEqual(enrollment.host_keys(known, "lb-03.example.com"), [HOST_KEY])
            self.assertEqual(enrollment.host_keys(known, "node-c.example.com"), [])
            self.assertEqual(enrollment.host_keys(known, "node-a.example.com"), [key(8)])
            self.assertEqual(
                enrollment.host_keys(site.collector_known.read_bytes(), "lb-03.example.com"),
                [HOST_KEY],
            )
            self.assertIn(
                {"cluster": "alpha", "node": "node-c", "host": "lb-03.example.com"},
                json.loads(site.collector.read_text())["nodes"],
            )
            self.assertEqual(
                (outcome.previous_host, outcome.fingerprint),
                ("node-c.example.com", enrollment.fingerprint(HOST_KEY)),
            )
            #
            # And its fetch keys, the same keys, now from the new host's address.
            #
            self.assertEqual(len(outcome.files), 6)
            moved = f'from="lb-03.example.com,{resolving("lb-03.example.com")[0]}",restrict,'
            for account, fetch_key, purpose in (
                ("_haprion-pull", CONFIG_KEY, "config pull"),
                ("_haprion-cert-pull", CERT_KEY, "certificate pull"),
            ):
                lines = (site.root / account / ".ssh/authorized_keys").read_text().splitlines()
                line = next(line for line in lines if line.endswith(f" node-c {purpose}"))
                self.assertTrue(line.startswith(moved), line)
                self.assertIn(f" {fetch_key} node-c {purpose}", line)

    def test_a_host_that_does_not_resolve_is_refused_before_anything_is_written(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw))
            before = site.snapshot()

            with self.assertRaises(EnrollmentError) as caught:
                site.add(host="unresolved.example.com")

            self.assertEqual(caught.exception.code, "host_unresolvable")
            self.assertEqual(site.snapshot(), before)

    def test_a_node_that_does_not_answer_there_keeps_its_old_host(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = self.added(raw)
            before = site.snapshot()

            with self.assertRaises(EnrollmentError) as caught:
                self.move(site, ask=silent)

            self.assertEqual(caught.exception.code, "node_unverified")
            self.assertIn("still reached at node-c.example.com", str(caught.exception))
            self.assertEqual(site.snapshot(), before)

    def test_another_node_answering_there_changes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = self.added(raw)
            before = site.snapshot()

            with self.assertRaises(EnrollmentError):
                self.move(site, ask=answering(node="node-a"))

            self.assertEqual(site.snapshot(), before)

    def test_what_is_refused_before_anything_is_written(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = self.added(raw)
            before = site.snapshot()
            for host, code in (
                ("node-c.example.com", "host_unchanged"),
                ("node-a.example.com", "node_exists"),
            ):
                with self.subTest(host), self.assertRaises(EnrollmentError) as caught:
                    self.move(site, host=host)
                self.assertEqual(caught.exception.code, code)
            site.known_hosts.write_text("")
            with self.assertRaises(EnrollmentError) as caught:
                self.move(site)
            self.assertEqual(caught.exception.code, "host_key_unknown")
            site.known_hosts.write_bytes(before["known_hosts"])
            self.assertEqual(site.snapshot(), before)


class WhetherTheChangeIsAllADeployWouldRollOut(unittest.TestCase):
    """B321: a node change is deployed in its own job only when the cluster was converged."""

    HASH = "a" * 40

    def converged(self, raw: str, *, hashes: dict[str, str | None], published: bool = True) -> bool:
        site = Installation(Path(raw))
        runtime = site.runtime()
        root = Path(raw) / "published"
        cluster = dataclasses.replace(runtime.cluster("alpha"), publish_path=root)
        if published:
            stamp = root / "current" / cluster.node_path / "RELEASE"
            stamp.parent.mkdir(parents=True)
            stamp.write_text(f"version=3\nhash={self.HASH}\n")

        def ask(node: Node) -> NodeResponse:
            status = reported_status(addresses())
            status["node"] = node.name
            release = hashes.get(node.name)
            status["release"] = None if release is None else {"version": 3, "hash": release}
            return NodeResponse(exit_code=0, stdout=json.dumps(status))

        return node_helper._converged(
            dataclasses.replace(runtime, clusters={"alpha": cluster}), "alpha", ask
        )

    def test_every_node_on_the_published_version_is_converged(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            self.assertIs(
                self.converged(raw, hashes={"node-a": self.HASH, "node-b": self.HASH}), True
            )

    def test_a_node_behind_is_not(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            self.assertIs(
                self.converged(raw, hashes={"node-a": self.HASH, "node-b": "b" * 40}), False
            )

    def test_a_node_that_does_not_say_is_not(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            self.assertIs(self.converged(raw, hashes={"node-a": self.HASH}), False)

    def test_nothing_published_is_not(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            self.assertIs(
                self.converged(
                    raw, hashes={"node-a": self.HASH, "node-b": self.HASH}, published=False
                ),
                False,
            )


class TheHelper(unittest.TestCase):
    """The request the worker and the terminal send, answered in an envelope."""

    def publishing(self, request: object, cluster: Cluster, **options: object) -> dict[str, object]:
        """The publication that follows a node change (B318), recorded rather than run."""

        self.published = getattr(self, "published", [])
        self.published.append((cluster.nodes, options))
        return published(request, cluster, **options)

    def run_helper(
        self,
        site: Installation,
        request: str,
        *,
        ask: AskNode | None = None,
        join_node: enrollment.JoinNode | None = None,
    ) -> tuple[int, dict[str, object] | None, str]:
        out, err = io.StringIO(), io.StringIO()
        policy = site.root / "runtime-policy.yaml"
        code = node_helper.main(
            [],
            policy_path=policy,
            input_stream=io.BytesIO(request.encode()),
            output_stream=out,
            error_stream=err,
            require_secure=False,
            require_root=False,
            lock_root=site.root / "locks",
            locations=site.locations,
            ask=ask or answering(),
            join_node=join_node,
            publish=self.publishing,
        )
        printed = out.getvalue()
        return code, json.loads(printed) if printed else None, err.getvalue()

    def test_the_version_is_recorded_for_who_asked_in_the_interface(self) -> None:
        """B335: a node change's version named `root`; the worker now says who asked."""

        with tempfile.TemporaryDirectory() as raw:
            request = node_helper.build_request(
                "alpha",
                REQUEST_ID,
                action="add",
                block=enrollment.render(block()),
                host="node-c.example.com",
                requested_by="alice",
            )
            for caller, recorded in (
                (accounts.WORKER, ("alice", accounts.WORKER)),
                ("mallory", ("mallory", "mallory")),
            ):
                with (
                    self.subTest(caller=caller),
                    mock.patch.dict(os.environ, {"SUDO_USER": caller}),
                ):
                    (Path(raw) / caller).mkdir()
                    site = Installation(Path(raw) / caller)
                    code, _document, err = self.run_helper(site, request)
                    self.assertEqual(code, 0, err)
                    self.assertEqual(self.published[-1][1]["names"], recorded)

    def test_over_the_socket_the_kernel_says_who_connected(self) -> None:
        here, there = socket.socketpair()
        self.addCleanup(here.close)
        self.addCleanup(there.close)
        with mock.patch.dict(os.environ, {"SUDO_USER": ""}):
            caller = node_helper._caller(there)
        self.assertEqual(caller["SUDO_USER"], pwd.getpwuid(os.getuid()).pw_name)
        with mock.patch.dict(os.environ, {"SUDO_USER": ""}):
            self.assertEqual(node_helper._caller(io.BytesIO()).get("SUDO_USER"), "")

    def test_an_addition_answers_with_what_changed(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw))
            request = node_helper.build_request(
                "alpha",
                REQUEST_ID,
                action="add",
                block=enrollment.render(block()),
                host="node-c.example.com",
            )

            code, document, err = self.run_helper(site, request)

            self.assertEqual((code, err), (0, ""))
            assert document is not None
            self.assertEqual(document["outcome"], "done")
            result = document["result"]
            assert isinstance(result, dict)
            self.assertEqual(result["action"], "added")
            self.assertEqual(result["node"], "node-c")
            self.assertEqual(result["host_key_fingerprint"], enrollment.fingerprint(HOST_KEY))
            assert_contract("haprion-cluster-node", json.dumps(document))
            #
            # B318: the node list with the new node is published, as a version
            # saying what it did, and the result says which.
            #
            self.assertEqual(
                result["publication"], {"version": 2, "hash": "c" * 40, "changed": True}
            )
            [(nodes, options)] = self.published
            self.assertEqual(nodes[-1].name, "node-c")
            self.assertEqual(options["comment"], "node-c added")
            # B321: nothing is published in the fixture, so not converged; the
            # version is owed a deploy, and the job page offers it.
            self.assertIs(result["converged_before"], False)
            self.assertIs(result["deployment_required"], True)
            self.assertEqual(result["next_command"], "haprion-deploy -c alpha")

    def test_a_held_lock_refuses_every_node_action_and_changes_nothing(self) -> None:
        """B594, A-2: one lock path serves add, new keys for a known node, remove and host."""

        requests = {
            "add": node_helper.build_request(
                "alpha",
                REQUEST_ID,
                action="add",
                block=enrollment.render(block(name="node-e", host="node-e.example.com")),
                host="node-e.example.com",
            ),
            "keys_updated": node_helper.build_request(
                "alpha",
                REQUEST_ID,
                action="add",
                block=enrollment.render(block()),
                host="node-c.example.com",
            ),
            "remove": node_helper.build_request(
                "alpha", REQUEST_ID, action="remove", node="node-c"
            ),
            "host": node_helper.build_request(
                "alpha", REQUEST_ID, action="host", node="node-c", host="node-f.example.com"
            ),
        }
        self.assertEqual(
            {"add", "remove", "host"},
            node_helper.NODE_ACTIONS,
            "a new action needs its request here",
        )
        for name, request in requests.items():
            with self.subTest(action=name), tempfile.TemporaryDirectory() as raw:
                site = Installation(Path(raw))
                site.add()
                self.published = []
                with cluster_lock.hold("alpha", root=site.root / "locks"):
                    before = site.snapshot()

                    code, document, err = self.run_helper(site, request)

                    self.assertEqual(site.snapshot(), before)
                self.assertNotEqual(code, 0, err)
                assert document is not None
                self.assertEqual(document["outcome"], "blocked")
                self.assertEqual(document["error"]["code"], "operation_locked")  # type: ignore[index]
                self.assertEqual(self.published, [])

    def test_a_known_node_answers_keys_updated_and_publishes_nothing(self) -> None:
        """B592: the node list is unchanged, so no version; a node behind is told a deploy is owed."""

        from tests.test_node_join_manager import PRIVATE

        target = ReleaseTarget(version=3, hash="a" * 40)

        def join(_node: Node, _key: str, _document: dict[str, object]) -> NodeResponse:
            return NodeResponse(exit_code=0, stdout=json.dumps({"ok": True}))

        for hash_, behind in (("b" * 40, True), ("a" * 40, False), (None, False)):
            with (
                self.subTest(hash=hash_),
                tempfile.TemporaryDirectory() as raw,
                mock.patch.object(node_helper, "read_target", return_value=target),
                mock.patch.object(enrollment, "join_document", return_value={"cluster": "alpha"}),
            ):
                site = Installation(Path(raw))
                site.add(block(host_key=key(16)))
                self.published = []
                request = node_helper.build_request(
                    "alpha",
                    REQUEST_ID,
                    action="add",
                    block=enrollment.render(
                        dataclasses.replace(block(host_key=key(17)), cluster=None, join_key=PRIVATE)
                    ),
                    host="node-c.example.com",
                )

                def ask(node: Node, hash_: str | None = hash_) -> NodeResponse:
                    status = reported_status(addresses())
                    status["node"] = node.name
                    status["cluster"] = "alpha"
                    status["release"] = None if hash_ is None else {"version": 3, "hash": hash_}
                    return NodeResponse(exit_code=0, stdout=json.dumps(status))

                code, document, err = self.run_helper(site, request, ask=ask, join_node=join)

                self.assertEqual((code, err), (0, ""))
                assert document is not None
                result = document["result"]
                assert isinstance(result, dict)
                self.assertEqual(result["action"], "keys_updated")
                self.assertEqual(result["host_key_fingerprint"], enrollment.fingerprint(key(17)))
                assert_contract("haprion-cluster-node", json.dumps(document))
                self.assertEqual(self.published, [])
                self.assertNotIn("publication", result)
                self.assertNotIn("clusters.yaml", result["files"])
                self.assertIs(result.get("deployment_required", False), behind)
                self.assertEqual(
                    result.get("next_command"), "haprion-deploy -c alpha" if behind else None
                )

    def test_a_known_node_has_the_one_outcome_whatever_the_block_carried(self) -> None:
        """B599: `keys_replaced` and `keys_held` are gone; the schema lists `keys_updated` alone."""

        schema = json.loads(
            (
                Path(__file__).resolve().parents[1] / "schemas/v1/haprion-cluster-node.schema.json"
            ).read_text()
        )
        node = schema["$defs"]["node_result"]
        self.assertEqual(
            node["properties"]["action"]["enum"],
            ["added", "removed", "host_changed", "keys_updated"],
        )
        self.assertEqual(
            {field.name for field in dataclasses.fields(Outcome) if field.name.startswith("keys")},
            {"keys_updated"},
        )

    def test_a_block_that_only_repeats_what_is_held_answers_keys_updated_with_no_file(self) -> None:
        """B599: no one-time key, the keys the manager holds: the one outcome, no file listed."""

        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw))
            site.add(block(host_key=key(16)))
            self.published = []
            request = node_helper.build_request(
                "alpha",
                REQUEST_ID,
                action="add",
                block=enrollment.render(block(host_key=key(16))),
                host="node-c.example.com",
            )

            code, document, err = self.run_helper(site, request)

            self.assertEqual((code, err), (0, ""))
            assert document is not None
            result = document["result"]
            assert isinstance(result, dict)
            self.assertEqual(result["action"], "keys_updated")
            assert_contract("haprion-cluster-node", json.dumps(document))
            self.assertEqual(self.published, [])
            self.assertNotIn("deployment_required", result)
            self.assertEqual(result["files"], [])

    def test_keys_updated_owes_a_deploy_to_a_node_that_is_behind(self) -> None:
        """Review 26-12-18, M-3: the tip is about the node's version, not about its keys."""

        from tests.test_node_join_manager import PRIVATE

        target = ReleaseTarget(version=3, hash="a" * 40)

        def join(_node: Node, _key: str, _document: dict[str, object]) -> NodeResponse:
            return NodeResponse(exit_code=0, stdout=json.dumps({"ok": True}))

        # (the block's keys, a one-time key in it, the answer)
        for new_keys, one_time, action in (
            (False, False, "keys_updated"),
            (False, True, "keys_updated"),
            (True, True, "keys_updated"),
        ):
            for hash_, behind in (("b" * 40, True), ("a" * 40, False), (None, False)):
                with (
                    self.subTest(new_keys=new_keys, one_time=one_time, hash=hash_),
                    tempfile.TemporaryDirectory() as raw,
                    mock.patch.object(node_helper, "read_target", return_value=target),
                    mock.patch.object(
                        enrollment, "join_document", return_value={"cluster": "alpha"}
                    ),
                ):
                    site = Installation(Path(raw))
                    site.add(block(host_key=key(16)))
                    self.published = []
                    sent = block(host_key=key(17 if new_keys else 16))
                    if one_time:
                        sent = dataclasses.replace(sent, cluster=None, join_key=PRIVATE)
                    request = node_helper.build_request(
                        "alpha",
                        REQUEST_ID,
                        action="add",
                        block=enrollment.render(sent),
                        host="node-c.example.com",
                    )

                    def ask(node: Node, hash_: str | None = hash_) -> NodeResponse:
                        status = reported_status(addresses())
                        status["node"] = node.name
                        status["cluster"] = "alpha"
                        status["release"] = None if hash_ is None else {"version": 3, "hash": hash_}
                        return NodeResponse(exit_code=0, stdout=json.dumps(status))

                    code, document, err = self.run_helper(site, request, ask=ask, join_node=join)

                    self.assertEqual((code, err), (0, ""))
                    assert document is not None
                    result = document["result"]
                    assert isinstance(result, dict)
                    self.assertEqual(result["action"], action)
                    assert_contract("haprion-cluster-node", json.dumps(document))
                    self.assertEqual(self.published, [])
                    self.assertIs(result.get("deployment_required", False), behind)
                    self.assertEqual(
                        result.get("next_command"), "haprion-deploy -c alpha" if behind else None
                    )

    def interrupted_addition(self, site: Installation) -> None:
        """An addition killed after its files were written, before the node answered."""
        changes = enrollment.plan_add(
            site.policy,
            site.runtime(),
            block(),
            cluster="alpha",
            host="node-c.example.com",
            locations=site.locations,
            require_secure=False,
        )
        change_journal._write_record(
            site.locations.journal, change_journal.Record("node add", "alpha", tuple(changes))
        )
        change_journal.apply(changes)

    def test_the_next_request_puts_back_an_interrupted_change_first(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw))
            before = site.snapshot()
            self.interrupted_addition(site)
            self.assertNotEqual(site.snapshot(), before)
            request = node_helper.build_request(
                "alpha",
                REQUEST_ID,
                action="add",
                block=enrollment.render(block()),
                host="node-c.example.com",
            )

            # Without the recovery the node would already be there.
            code, document, err = self.run_helper(site, request)

            self.assertEqual(code, 0, document)
            self.assertIn("NOTICE: a node add of cluster 'alpha' did not finish", err)
            self.assertFalse(site.locations.journal.exists())
            nodes = [node.name for node in site.runtime().cluster("alpha").nodes]
            self.assertEqual(nodes.count("node-c"), 1)

    def test_an_interrupted_change_edited_since_refuses_the_next_request(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw))
            self.interrupted_addition(site)
            site.known_hosts.write_text("edited by hand\n")
            during = site.snapshot()
            request = node_helper.build_request("alpha", REQUEST_ID, action="remove", node="node-a")

            code, document, _err = self.run_helper(site, request)

            self.assertEqual(code, 75)
            assert document is not None
            error = document["error"]
            assert isinstance(error, dict)
            self.assertEqual(error["code"], "change_interrupted")
            after = {name: data for name, data in site.snapshot().items() if "locks/" not in name}
            self.assertEqual(after, during)

    def test_a_damaged_block_is_refused_before_anything_is_read(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw))
            before = site.snapshot()
            request = node_helper.build_request(
                "alpha", REQUEST_ID, action="add", block="not a block", host="node-c.example.com"
            )

            code, document, _err = self.run_helper(site, request)

            self.assertEqual(code, 65)
            assert document is not None
            error = document["error"]
            assert isinstance(error, dict)
            self.assertEqual(error["code"], "enrollment_invalid")
            self.assertEqual(site.snapshot(), before)

    def test_a_removal_publishes_once_and_says_the_node_stepped_down(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw))
            site.add()
            request = node_helper.build_request("alpha", REQUEST_ID, action="remove", node="node-c")
            left: list[str] = []
            serving = [True]

            def leave(node: Node) -> NodeResponse:
                left.append(node.name)
                serving[0] = False
                return NodeResponse(exit_code=0, stdout="")

            out, err = io.StringIO(), io.StringIO()
            code = node_helper.main(
                [],
                policy_path=site.root / "runtime-policy.yaml",
                input_stream=io.BytesIO(request.encode()),
                output_stream=out,
                error_stream=err,
                require_secure=False,
                require_root=False,
                lock_root=site.root / "locks",
                locations=site.locations,
                ask=lambda node: node_status(serving=serving[0])(node),
                publish=self.publishing,
                leave=leave,
            )

            self.assertEqual((code, err.getvalue()), (0, ""))
            answer = assert_contract("haprion-cluster-node", out.getvalue())
            self.assertEqual(answer["result"]["step_down"], {"stopped": True})
            self.assertEqual(left, ["node-c"])
            self.assertEqual(len(self.published), 1)
            self.assertEqual([node.name for node in self.published[0][0]], ["node-a", "node-b"])
            self.assertEqual(self.published[0][1]["comment"], "node-c removed")

    def test_a_removal_names_its_node_and_nothing_else(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw))
            request = node_helper.build_request(
                "alpha", REQUEST_ID, action="remove", node="node-a", host="x.example.com"
            )

            code, document, _err = self.run_helper(site, request)

            self.assertEqual(code, 65)
            assert document is not None
            self.assertIn("takes no host", str(document["error"]))

    def test_a_host_change_answers_with_the_old_and_the_new_host(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            site = Installation(Path(raw))
            site.add()
            request = node_helper.build_request(
                "alpha", REQUEST_ID, action="host", node="node-c", host="lb-03.example.com"
            )

            code, document, err = self.run_helper(site, request)

            self.assertEqual((code, err), (0, ""))
            answer = assert_contract("haprion-cluster-node", json.dumps(document))
            self.assertEqual(
                (
                    answer["result"]["action"],
                    answer["result"]["host"],
                    answer["result"]["previous_host"],
                ),
                ("host_changed", "lb-03.example.com", "node-c.example.com"),
            )


class TheCommand(unittest.TestCase):
    def test_add_sends_the_block_and_the_host_and_says_what_is_next(self) -> None:
        sent: list[str] = []

        def run(request: str) -> subprocess.CompletedProcess[str]:
            sent.append(request)
            answer = {
                "operation": "cluster_node",
                "result": {
                    "action": "added",
                    "node": "node-c",
                    "host": "node-c.example.com",
                    "files": ["clusters.yaml"],
                    "host_key_fingerprint": "SHA256:x",
                    "publication": {"version": 5, "hash": "c" * 40, "changed": True},
                },
            }
            return subprocess.CompletedProcess([], 0, json.dumps(answer), "")

        out = io.StringIO()
        code = node_command.main(
            ["add", "-c", "alpha", "--host", "node-c.example.com"],
            stdin=io.StringIO(enrollment.render(block())),
            stdout=out,
            run=run,
        )

        self.assertEqual(code, 0)
        parameters = json.loads(sent[0])["parameters"]
        self.assertEqual(parameters["host"], "node-c.example.com")
        self.assertEqual(enrollment.parse(parameters["block"]), block())
        self.assertIn("no certificates yet: haprion-cert-deploy -c alpha", out.getvalue())
        self.assertIn("Published as version 5; haprion-deploy -c alpha", out.getvalue())
        self.assertNotIn("WARNING", out.getvalue())

    def test_keys_updated_says_so_lists_what_changed_and_never_deploys(self) -> None:
        """B599: one outcome; `Changed:` follows `files`, or `No file changed.`; the tip follows the node."""

        files_cases: tuple[list[str], ...] = (
            [],
            ["root's known_hosts", "_haprion-pull's authorized_keys"],
        )
        for files in files_cases:
            for behind in (False, True):
                with self.subTest(files=files, behind=behind):

                    def run(
                        _request: str, behind: bool = behind, files: list[str] = files
                    ) -> subprocess.CompletedProcess[str]:
                        result: dict[str, object] = {
                            "action": "keys_updated",
                            "node": "node-c",
                            "host": "node-c.example.com",
                            "files": files,
                            "host_key_fingerprint": "SHA256:x",
                        }
                        if behind:
                            result["deployment_required"] = True
                            result["next_command"] = "haprion-deploy -c alpha"
                        answer = {"operation": "cluster_node", "result": result}
                        return subprocess.CompletedProcess([], 0, json.dumps(answer), "")

                    out = io.StringIO()
                    deployed: list[object] = []

                    def then_deploy(*args: object, sink: list[object] = deployed) -> int:
                        sink.append(args)
                        return 0

                    code = node_command.main(
                        ["add", "-c", "alpha", "--host", "node-c.example.com", "--deploy"],
                        stdin=io.StringIO(enrollment.render(block())),
                        stdout=out,
                        run=run,
                        then_deploy=then_deploy,
                    )

                    text = out.getvalue()
                    self.assertEqual((code, deployed), (0, []))
                    self.assertIn("Updated the keys of node-c (node-c.example.com) in alpha.", text)
                    self.assertNotIn("Replaced", text)
                    self.assertNotIn("in place", text)
                    self.assertIn("Host key: SHA256:x", text)
                    if files:
                        self.assertIn(
                            "Changed: root's known_hosts, _haprion-pull's authorized_keys\n", text
                        )
                        self.assertNotIn("No file changed.", text)
                    else:
                        self.assertIn("No file changed.\n", text)
                        self.assertNotIn("Changed:", text)
                    self.assertIn("no version was published", text)
                    self.assertNotIn("certificates yet", text)
                    self.assertEqual("; deploy it: haprion-deploy -c alpha" in text, behind)
                    self.assertEqual("haprion-deploy -c alpha" in text, behind)

    def test_add_says_a_cloned_host_key_after_the_host_key(self) -> None:
        """Fynd 43 (B335), in the same words as the job page."""

        def run(_request: str) -> subprocess.CompletedProcess[str]:
            answer = {
                "operation": "cluster_node",
                "result": {
                    "action": "added",
                    "node": "node-c",
                    "host": "node-c.example.com",
                    "files": ["clusters.yaml"],
                    "host_key_fingerprint": "SHA256:x",
                    "shares_host_key_with": ["node-a"],
                    "publication": {"version": 5, "hash": "c" * 40, "changed": True},
                },
            }
            return subprocess.CompletedProcess([], 0, json.dumps(answer), "")

        out = io.StringIO()
        node_command.main(
            ["add", "-c", "alpha", "--host", "node-c.example.com"],
            stdin=io.StringIO(enrollment.render(block())),
            stdout=out,
            run=run,
        )

        self.assertIn(
            "Host key: SHA256:x\nWARNING: " + enrollment.shared_key_warning("node-c", ["node-a"]),
            out.getvalue(),
        )

    def removal(self, *, converged: bool, deploying: bool = True) -> tuple[int, str, list[object]]:
        def run(_request: str) -> subprocess.CompletedProcess[str]:
            answer = {
                "operation": "cluster_node",
                "result": {
                    "action": "removed",
                    "node": "node-b",
                    "files": ["clusters.yaml"],
                    "publication": {"version": 6, "hash": "d" * 40, "changed": True},
                    "converged_before": converged,
                },
            }
            return subprocess.CompletedProcess([], 0, json.dumps(answer), "")

        deployed: list[object] = []

        def then_deploy(cluster: str, version: int, action: str) -> int:
            deployed.append((cluster, version, action))
            return 3

        out = io.StringIO()
        arguments = ["remove", "-c", "alpha", "node-b", *(["--deploy"] if deploying else [])]
        code = node_command.main(arguments, stdout=out, run=run, then_deploy=then_deploy)
        return code, out.getvalue(), deployed

    def test_deploy_follows_a_change_that_is_all_it_would_roll_out(self) -> None:
        """B321, as the interface does: bound to the version the change published."""

        code, printed, deployed = self.removal(converged=True)

        self.assertEqual(deployed, [("alpha", 6, "remove")])
        self.assertEqual(code, 3)
        self.assertIn("Published as version 6; deploying it now.", printed)
        self.assertNotIn("haprion-deploy -c alpha", printed)

    def test_deploy_is_left_to_the_operator_otherwise(self) -> None:
        code, printed, deployed = self.removal(converged=False)

        self.assertEqual((code, deployed), (0, []))
        self.assertIn("Not deployed: not every node ran the published version", printed)
        self.assertEqual(self.removal(converged=True, deploying=False)[2], [])

    def test_deploy_is_not_for_json_or_a_host_change(self) -> None:
        for arguments in (
            ["remove", "-c", "alpha", "node-b", "--deploy", "--json"],
            ["host", "-c", "alpha", "node-b", "--host", "lb-02", "--deploy"],
        ):
            with self.subTest(arguments), self.assertRaises(SystemExit):
                node_command.main(arguments, stdout=io.StringIO(), stderr=io.StringIO())

    def test_a_refusal_is_printed_as_its_sentence(self) -> None:
        def run(_request: str) -> subprocess.CompletedProcess[str]:
            answer = {
                "operation": "cluster_node",
                "error": {"code": "node_owns_vip", "message": "node-a holds the VIP right now."},
            }
            return subprocess.CompletedProcess([], 75, json.dumps(answer), "")

        err = io.StringIO()
        code = node_command.main(
            ["remove", "-c", "alpha", "node-a"], stdout=io.StringIO(), stderr=err, run=run
        )

        self.assertEqual(code, 1)
        self.assertIn("holds the VIP", err.getvalue())


class TheNodeSideBlock(unittest.TestCase):
    """`04-node-prepare` renders the block the manager parses; one format, held here."""

    def renderer(self) -> str:
        script = (BASE / "install" / "04-node-prepare").read_text()
        start = script.index("<<'PY'\n", script.index('step "Enrollment block"')) + len("<<'PY'\n")
        return script[start : script.index("\nPY\n", start)]

    def test_the_node_s_block_is_the_manager_s_block(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            host_key = Path(raw) / "host.pub"
            host_key.write_text(f"{HOST_KEY} root@node-c\n")
            printed = subprocess.run(
                # The fetch keys are given as the public halves `pull_public_half` printed.
                [
                    sys.executable,
                    "-",
                    "alpha",
                    "node-c",
                    "node-c.example.com",
                    str(host_key),
                    CONFIG_KEY,
                    CERT_KEY,
                ],
                input=self.renderer(),
                capture_output=True,
                text=True,
                check=True,
            ).stdout

        self.assertEqual(enrollment.parse(printed), block())
        self.assertEqual(printed.strip(), enrollment.render(block()))

    def test_without_a_certificate_key_the_block_has_none(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            host = Path(raw) / "h.pub"
            host.write_text(HOST_KEY + "\n")
            printed = subprocess.run(
                [
                    sys.executable,
                    "-",
                    "alpha",
                    "node-c",
                    "node-c.example.com",
                    str(host),
                    CONFIG_KEY,
                    "",
                ],
                input=self.renderer(),
                capture_output=True,
                text=True,
                check=True,
            ).stdout

        self.assertIsNone(enrollment.parse(printed).cert_pull_key)


class TheInstallersKeepTheRecord(unittest.TestCase):
    """Once written, `clusters.yaml` is the record; a second install run keeps it (B211)."""

    def test_step_two_keeps_an_existing_cluster_file(self) -> None:
        step = (BASE / "install" / "02-manager-config").read_text()

        self.assertIn(
            'if [[ -f "$CLUSTER_FILE" && "${REWRITE_CLUSTER_FILE:-}" != yes ]]; then', step
        )

    def test_step_two_keeps_an_existing_runtime_policy(self) -> None:
        """The policy holds blocks no answer renders - the certificate registry,
        acme, ndes - so rendering it again from the answers would drop them."""

        step = (BASE / "install" / "02-manager-config").read_text()

        self.assertIn('if [[ -f "$POLICY_FILE" && "${REWRITE_POLICY:-}" != yes ]]; then', step)


class ARefusedJoinSaysWhatWasWrong(unittest.TestCase):
    """Review 26-12-04, P3-4: the three last lines lost the ERROR line and all but one problem."""

    def test_every_problem_line_and_the_joins_own(self) -> None:
        stderr = "\n".join(
            (
                "[10:00:01] == Package sources",
                "ERROR: https://ppa.example/ubuntu did not answer with HAProxy 3.4.8 or newer",
                "WHY: Could not resolve 'ppa.example'",
                "TODO: check that this machine reaches https://ppa.example/ubuntu",
                "ERROR: https://repo.example/ did not answer with dnsdist 2.1",
                "WHY: Could not resolve 'repo.example'",
                "TODO: check that this machine reaches https://repo.example/",
                "haprion-node-join: preparing this node stopped (exit 1)",
            )
        )

        said = enrollment._join_failure(stderr)

        self.assertIn("ERROR: https://ppa.example/ubuntu did not answer", said)
        self.assertIn("ERROR: https://repo.example/ did not answer", said)
        self.assertTrue(said.endswith("haprion-node-join: preparing this node stopped (exit 1)"))
        self.assertNotIn("== Package sources", said)

    def test_a_last_line_that_is_not_the_joins_is_left_out(self) -> None:
        said = enrollment._join_failure(
            "ERROR: one\nWHY: two\nTODO: three\n[10:00:02] cleaning up\n"
        )

        self.assertEqual(said, "ERROR: one WHY: two TODO: three")

    def test_without_problem_lines_the_last_three(self) -> None:
        said = enrollment._join_failure("one\ntwo\nthree\nfour\n")

        self.assertEqual(said, "two three four")
