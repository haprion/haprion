from __future__ import annotations

import ast
import fcntl
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any, ClassVar
from unittest import mock

from haprion import restore_agent
from haprion.restore_agent import PACKAGE_FILE, Failed, Host

RUN = "run-0123456789"
PACKAGE = b"the release's node package"
PACKAGE_VERSION = "0.1.0+git20261009120000.0123456789ab"


class FakeHost(Host):
    """A directory standing in for the target, and a record of every command."""

    def __init__(self, root: Path) -> None:
        super().__init__(str(root))
        self.commands: list[list[str]] = []
        self.owners: dict[str, tuple[int, int]] = {}
        self.active: dict[str, str] = {}
        self.fail: set[str] = set()
        self.preinstalled: set[str] = set()
        # What 04-node-prepare prints, and node.conf as it renders it.
        self.prepare_stderr = ""
        # Whether starting keepalived writes its state file, as the notify script does.
        self.notifies = True
        self.rendered_node_conf: str | None = None
        # What 04-node-prepare writes besides: the fetch keys it makes.
        self.made_files: dict[str, str] = {}
        # Whether sshd fails to bind what its configuration names.
        self.sshd_deaf = False
        # An sshd_config without the distribution's Include of sshd_config.d.
        self.sshd_reads_no_drop_ins = False
        for name, text in {
            "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n"
            "syslog:x:104:110::/nonexistent:/usr/sbin/nologin\n"
            "operator:x:1000:1000:Operator:/home/operator:/bin/bash\n",
            "/etc/group": "root:x:0:\nsudo:x:27:\nsyslog:x:110:\noperator:x:1000:\n",
            "/etc/shadow": "root:*:1::::::\noperator:$y$existing:1::::::\n",
            "/etc/os-release": 'ID=ubuntu\nVERSION_ID="26.04"\n',
            "/etc/hostname": "temp\n",
            # Ubuntu's rsyslog drops to `syslog`, as the node's does.
            "/etc/rsyslog.conf": "$PrivDropToUser syslog\n$PrivDropToGroup syslog\n",
        }.items():
            path = self.path(name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        for directory in (
            "/etc/netplan",
            "/etc/sudoers.d",
            "/etc/apt/sources.list.d",
            "/root/.ssh",
        ):
            self.path(directory).mkdir(parents=True, exist_ok=True)
        self.path("/etc/netplan/50-cloud-init.yaml").write_text("dhcp\n")
        self.path("/etc/sudoers.d/90-cloud-init-users").write_text(
            "ubuntu ALL=(ALL) NOPASSWD:ALL\n"
        )
        self.path("/etc/apt/sources.list.d/ubuntu.sources").write_text("image\n")
        self.path("/root/.ssh/authorized_keys").write_text("one-time key\n")
        self.path("/usr/sbin").mkdir(parents=True)
        self.path("/etc/ssh").mkdir(parents=True)
        self.path("/etc/ssh/ssh_host_ed25519_key.pub").write_text("ssh-ed25519 AAAA temp\n")
        self.path("/etc/haproxy").mkdir(parents=True)
        self.path("/etc/haproxy/haproxy.cfg").write_text("package default\n")

    def chown(self, path: Path, uid: int, gid: int) -> None:
        self.owners["/" + str(path.relative_to(self.root))] = (uid, gid)

    def sshd_listens(self) -> list[str]:
        """sshd's listen addresses from its drop-ins, as `sshd -T` reads them: every one adds up."""

        drop_ins = self.path("/etc/ssh/sshd_config.d")
        if self.sshd_reads_no_drop_ins:
            return ["[::]"]
        found = [
            line.split()[1]
            for conf in (sorted(drop_ins.glob("*.conf")) if drop_ins.is_dir() else [])
            for line in conf.read_text().splitlines()
            if line.lower().startswith("listenaddress ")
        ]
        # Without any, sshd listens on every address; one of the two stands for both.
        return found or ["[::]"]

    def _free(self, name: str, *, system: bool) -> str:
        """As useradd/groupadd choose: system IDs from 999 down, others from 1000 up."""

        taken = {int(line.split(":")[2]) for line in self.path(name).read_text().splitlines()}
        candidates = range(999, 99, -1) if system else range(1000, 60000)
        return str(next(number for number in candidates if number not in taken))

    def _append(self, name: str, line: str) -> None:
        with self.path(name).open("a") as stream:
            stream.write(line + "\n")

    def run(
        self, argv: list[str], *, stdin: str | None = None, check: bool = True
    ) -> subprocess.CompletedProcess[str]:
        self.commands.append(argv)
        out, code = "", 0
        if argv[0] in self.fail or " ".join(argv) in self.fail:
            code = 1
        elif argv[:2] == ["ip", "-j"]:
            if argv[2:4] == ["route", "show"]:
                out = json.dumps([{"dst": "default", "dev": "eth0"}])
            elif argv[2] == "link":
                out = json.dumps([{"ifname": "eth0", "address": "02:00:00:00:00:99"}])
            else:
                out = json.dumps([{"addr_info": [{"local": "192.0.2.120", "prefixlen": 24}]}])
        elif argv[0] == "dpkg-query" and "${db:Status-Status}" in argv[3]:
            out = "".join(f"{name}\tinstalled\n" for name in argv[4:] if name in self.preinstalled)
            out += "".join(
                f"{name}\tnot-installed\n" for name in argv[4:] if name not in self.preinstalled
            )
        elif argv[0] == "ssh-keygen":
            out = "256 SHA256:fixturefingerprint root@temp (ED25519)\n"
        elif argv[0] == "groupadd":
            gid = argv[2] if argv[1] == "-g" else self._free("/etc/group", system="-r" in argv)
            self._append("/etc/group", f"{argv[-1]}:x:{gid}:")
        elif argv[0] == "useradd":
            flags = [a for a in argv[1:-1] if a in {"-r", "-M", "-m"}]
            rest = [a for a in argv[1:-1] if a not in flags]
            options = dict(zip(rest[::2], rest[1::2], strict=False))
            uid = options.get("-u") or self._free("/etc/passwd", system="-r" in flags)
            self._append(
                "/etc/passwd",
                f"{argv[-1]}:x:{uid}:{options['-g']}:{options['-c']}:"
                f"{options['-d']}:{options['-s']}",
            )
            self._append("/etc/shadow", f"{argv[-1]}:!:1::::::")
        elif argv[0] == "chpasswd":
            name, hashed = (stdin or "").strip().split(":", 1)
            lines = self.path("/etc/shadow").read_text().splitlines()
            lines = [
                f"{name}:{hashed}:1::::::" if ln.startswith(f"{name}:") else ln for ln in lines
            ]
            self.path("/etc/shadow").write_text("\n".join(lines) + "\n")
        elif argv[:2] == ["systemctl", "is-active"]:
            out = self.active.get(argv[2], "inactive") + "\n"
        elif argv == ["sshd", "-T"]:
            out = "port 22\n" + "".join(f"listenaddress {a}:22\n" for a in self.sshd_listens())
        elif argv == ["ss", "-Hltn"] and not self.sshd_deaf:
            out = "".join(f"LISTEN 0 128 {a}:22 0.0.0.0:*\n" for a in self.sshd_listens())
        elif argv == ["systemctl", "start", "keepalived"] and self.notifies:
            # keepalived's notify script, as it runs on the state it enters.
            state = self.path("/run/haproxy/keepalived.state")
            state.parent.mkdir(parents=True, exist_ok=True)
            state.write_text("BACKUP\n")
        elif argv[:2] == ["apt-get", "install"] and argv[-1].endswith(".deb") and code == 0:
            # dpkg puts the step where the package says.
            prepare = self.path(restore_agent.NODE_PREPARE)
            prepare.parent.mkdir(parents=True, exist_ok=True)
            prepare.write_text("#!/bin/bash\n")
        errors = ""
        if argv[0] == "bash" and argv[1].endswith("/install/04-node-prepare"):
            errors = self.prepare_stderr
            for name, text in self.made_files.items():
                self.path(name).write_text(text)
            if self.rendered_node_conf is not None:
                self.path("/etc/haprion/node.conf").write_text(self.rendered_node_conf)
        if check and code != 0:
            raise Failed(f"{argv[0]} failed")
        return subprocess.CompletedProcess(argv, code, out, errors)


# One archive member: path, kind, mode, uid, gid and its content.
type Member = tuple[str, str, int, int, int, bytes | str]


def payload(items: list[Member]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:") as archive:
        for path, kind, mode, uid, gid, data in items:
            info = tarfile.TarInfo(path.lstrip("/"))
            info.mode, info.uid, info.gid = mode, uid, gid
            if kind == "directory":
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            elif kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = str(data)
                archive.addfile(info)
            else:
                raw = data if isinstance(data, bytes) else data.encode()
                info.size = len(raw)
                archive.addfile(info, io.BytesIO(raw))
    return buffer.getvalue()


def request(header: dict[str, Any], body: bytes = b"") -> io.BytesIO:
    return io.BytesIO(json.dumps(header).encode() + b"\n" + body)


APPLY_FILES: list[Member] = [
    ("/etc/apt/sources.list.d", "directory", 0o755, 0, 0, b""),
    ("/etc/apt/sources.list.d/ubuntu.sources", "file", 0o644, 0, 0, "archive\n"),
    ("/etc/apt/sources.list.d/haproxy.sources", "file", 0o644, 0, 0, "haproxy\n"),
    ("/etc/sudoers.d", "directory", 0o750, 0, 0, b""),
    ("/etc/sudoers.d/haprion-node", "file", 0o440, 0, 0, "# rules\n"),
    ("/etc/haprion/node.conf", "file", 0o600, 0, 0, "CLUSTER=alpha\n"),
    ("/root/.ssh", "directory", 0o700, 0, 0, b""),
    ("/root/.ssh/known_hosts", "file", 0o644, 0, 0, "mgr key\n"),
    ("/var/lib/svc-backup/.ssh/authorized_keys", "file", 0o644, 0, 0, "restrict\n"),
    ("/etc/systemd/system/ipvsadm.service", "symlink", 0o777, 0, 0, "/dev/null"),
    ("/etc/default/grub.d/99-local.cfg", "file", 0o644, 0, 0, "local\n"),
    (f"/var/lib/haprion-restore/{RUN}/haprion-node.deb", "file", 0o600, 0, 0, PACKAGE),
]

APPLY_HEADER: dict[str, Any] = {
    "op": "apply",
    "run": RUN,
    "hostname": "node-test",
    "keepalived": "mask",
    "packages": ["haproxy", "keepalived"],
    "equal_directories": ["/etc/apt/sources.list.d", "/etc/sudoers.d", "/root/.ssh"],
    "cluster": "alpha",
    "node_package": {"version": PACKAGE_VERSION, "sha256": hashlib.sha256(PACKAGE).hexdigest()},
    "answers": 'TRIGGER_USER="svc-trigger"\n',
    "traffic_log": False,
    "groups": [
        {"name": "operator", "gid": 1000},
        {"name": "svc-backup", "gid": 990},
        {"name": "svc-logread-group", "gid": 985},
    ],
    "accounts": [
        {
            "name": "svc-backup",
            "uid": 990,
            "gid": 990,
            "gecos": "",
            "home": "/var/lib/svc-backup",
            "shell": "/bin/bash",
            "groups": ["svc-backup", "svc-logread-group"],
            "service": True,
            "password_hash": "!",
        },
        {
            "name": "operator",
            "uid": 1000,
            "gid": 1000,
            "gecos": "Operator",
            "home": "/home/operator",
            "shell": "/bin/bash",
            "groups": ["operator", "sudo", "adm"],
            "service": False,
            "password_hash": "$y$archived",
        },
    ],
}


class AgentTest(unittest.TestCase):
    def setUp(self) -> None:
        work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, work)
        self.host = FakeHost(work)

    def serve(self, header: dict[str, Any], body: bytes = b"") -> dict[str, Any]:
        return restore_agent.serve(self.host, request(header, body))

    def commands(self, program: str) -> list[list[str]]:
        return [argv for argv in self.host.commands if argv[0] == program]


class Inspect(AgentTest):
    def test_reads_without_writing(self) -> None:
        before = sorted(p for p in self.host.root.rglob("*"))
        result = self.serve({"op": "inspect", "names": ["operator"], "ids": [990]})
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["interface"]["mac"], "02:00:00:00:00:99")
        self.assertEqual(result["host_keys"], {"ed25519": "SHA256:fixturefingerprint"})
        self.assertEqual(result["accounts"], {"operator": [1000, 1000]})
        self.assertEqual(result["os_release"]["VERSION_ID"], "26.04")
        self.assertEqual(sorted(p for p in self.host.root.rglob("*")), before)
        self.assertEqual(result["installed"], [])
        self.assertAlmostEqual(result["clock"], time.time(), delta=60)

    def test_says_what_configures_the_network(self) -> None:
        result = self.serve({"op": "inspect", "names": [], "ids": []})
        self.assertEqual(result["network"], {"netplan": ["50-cloud-init.yaml"], "ifupdown": []})
        self.host.path("/etc/network/interfaces.d").mkdir(parents=True)
        self.host.path("/etc/network/interfaces").write_text(
            "auto lo\niface lo inet loopback\n# iface eth9 inet dhcp\nsource interfaces.d/*\n"
        )
        self.host.path("/etc/network/interfaces.d/eth0").write_text("iface eth0 inet dhcp\n")
        result = self.serve({"op": "inspect", "names": [], "ids": []})
        self.assertEqual(result["network"]["ifupdown"], ["eth0"])

    def test_names_the_product_packages_already_installed(self) -> None:
        self.host.preinstalled = {"haproxy", "rsyslog"}
        result = self.serve({"op": "inspect", "names": [], "ids": []})
        self.assertEqual(result["installed"], ["haproxy"])


class Apply(AgentTest):
    def apply(self, header: dict[str, Any] | None = None) -> dict[str, Any]:
        return self.serve(header or APPLY_HEADER, payload(APPLY_FILES))

    def test_files_land_with_their_metadata_and_parents_are_created_plain(self) -> None:
        result = self.apply()
        self.assertTrue(result["ok"], result)
        self.assertEqual(self.host.path("/etc/sudoers.d/haprion-node").read_text(), "# rules\n")
        self.assertEqual(
            self.host.path("/etc/sudoers.d/haprion-node").stat().st_mode & 0o7777, 0o440
        )
        self.assertEqual(self.host.path("/etc/sudoers.d").stat().st_mode & 0o7777, 0o750)
        # A parent the export only created with mkdir -p is plain 0755 root here.
        self.assertEqual(self.host.path("/etc/default/grub.d").stat().st_mode & 0o7777, 0o755)
        self.assertEqual(self.host.owners["/etc/default/grub.d"], (0, 0))
        self.assertTrue(self.host.path("/etc/systemd/system/ipvsadm.service").is_symlink())

    def test_a_test_run_reports_the_public_halves_of_the_fetch_keys_the_node_made(self) -> None:
        self.host.made_files = {
            "/root/.ssh/id_config.pub": "ssh-ed25519 AAAAconfig root@node-test\n",
            "/root/.ssh/id_cert.pub": "ssh-ed25519 AAAAcert root@node-test\n",
        }
        header = {
            **APPLY_HEADER,
            "report_keys": {"config": "/root/.ssh/id_config", "cert": "/root/.ssh/id_cert"},
        }

        result = self.apply(header)

        self.assertTrue(result["ok"], result)
        self.assertEqual(
            result["fetch_keys"],
            {"config": "ssh-ed25519 AAAAconfig", "cert": "ssh-ed25519 AAAAcert"},
        )

    def test_a_key_outside_roots_ssh_is_not_read_and_a_plain_apply_reports_none(self) -> None:
        refused = self.apply({**APPLY_HEADER, "report_keys": {"config": "/etc/shadow"}})
        self.assertFalse(refused["ok"])
        self.assertIn("not under /root/.ssh", refused["error"])
        self.assertNotIn("fetch_keys", self.apply())

    def test_what_the_image_had_in_a_carried_directory_goes_to_quarantine(self) -> None:
        self.apply()
        self.assertFalse(self.host.path("/etc/sudoers.d/90-cloud-init-users").exists())
        moved = self.host.path(
            f"/var/lib/haprion-restore/{RUN}/quarantine/etc/sudoers.d/90-cloud-init-users"
        )
        self.assertTrue(moved.exists())
        self.assertEqual(
            self.host.path("/etc/apt/sources.list.d/ubuntu.sources").read_text(), "archive\n"
        )

    def test_runs_older_than_thirty_days_are_removed_when_a_run_begins_writing(self) -> None:
        state = self.host.path("/var/lib/haprion-restore")
        today = time.strftime("%y%m%d")
        old = time.strftime("%y%m%d", time.localtime(time.time() - 40 * 86400))
        recent = time.strftime("%y%m%d", time.localtime(time.time() - 20 * 86400))
        for name in (f"r{old}-0000aaaa", f"r{recent}-0000bbbb", f"r{today}-0000cccc",
                     "undated-old-run", "undated-new-run", "not a run"):  # fmt: skip
            (state / name / "before").mkdir(parents=True)
        month_ago = time.time() - 40 * 86400
        os.utime(state / "undated-old-run", (month_ago, month_ago))
        result = self.apply()
        self.assertTrue(result["ok"], result)
        self.assertEqual(
            sorted(p.name for p in state.iterdir()),
            sorted([f"r{recent}-0000bbbb", f"r{today}-0000cccc", "undated-new-run",
                    "not a run", RUN]),
        )  # fmt: skip
        step = next(s for s in result["steps"] if s["step"] == "old-runs")
        self.assertEqual(sorted(step["removed"]), [f"r{old}-0000aaaa", "undated-old-run"])

    def test_the_one_time_key_survives_apply(self) -> None:
        self.apply()
        self.assertEqual(self.host.path("/root/.ssh/authorized_keys").read_text(), "one-time key\n")
        self.assertTrue(self.host.path("/root/.ssh/known_hosts").exists())

    def test_a_test_restore_leaves_the_mark_the_deploy_reads_and_no_left_cluster(self) -> None:
        """Lab 2026-10-30: the deploy took a test copy for a node removed from its cluster."""

        left = self.host.path(restore_agent.LEFT_MARKER)
        left.parent.mkdir(parents=True, exist_ok=True)
        left.write_text("")

        result = self.apply()

        self.assertTrue(result["ok"], result)
        marker = self.host.path(restore_agent.TEST_RESTORE_MARKER)
        self.assertEqual(marker.read_text(), restore_agent.TEST_RESTORE_TEXT)
        self.assertEqual(marker.stat().st_mode & 0o777, 0o644)
        self.assertFalse(left.exists())

    def test_a_restore_for_real_takes_a_test_s_mark_away(self) -> None:
        marker = self.host.path(restore_agent.TEST_RESTORE_MARKER)
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("from a test this VM served\n")

        result = self.apply({**APPLY_HEADER, "keepalived": "start"})

        self.assertTrue(result["ok"], result)
        self.assertFalse(marker.exists())

    def test_nothing_starts_during_package_installation(self) -> None:
        seen: list[bool] = []
        original = self.host.run

        def run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            if argv[:2] == ["apt-get", "install"]:
                seen.append(self.host.path("/usr/sbin/policy-rc.d").exists())
            return original(argv, **kwargs)

        self.host.run = run  # type: ignore[method-assign]
        self.apply()
        # The product's packages, then the node package with what it depends on.
        self.assertEqual(seen, [True, True])
        self.assertFalse(self.host.path("/usr/sbin/policy-rc.d").exists())

    def test_apt_sources_are_in_place_before_apt_runs(self) -> None:
        order: list[str] = []
        original = self.host.run

        def run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            if argv[0] == "apt-get" and argv[-1] == "update":
                order.append(self.host.path("/etc/apt/sources.list.d/haproxy.sources").read_text())
            return original(argv, **kwargs)

        self.host.run = run  # type: ignore[method-assign]
        self.apply()
        self.assertEqual(order, ["haproxy\n"])

    def test_the_archives_ids_are_taken_before_packages_can_take_them(self) -> None:
        self.apply()
        programs = [argv[0] for argv in self.host.commands]
        self.assertLess(programs.index("groupadd"), programs.index("apt-get"))
        self.assertLess(programs.index("useradd"), programs.index("apt-get"))

    def test_accounts_groups_and_passwords(self) -> None:
        self.apply()
        useradd = self.commands("useradd")
        self.assertEqual(len(useradd), 1)
        self.assertIn("-M", useradd[0])
        self.assertEqual(useradd[0][-1], "svc-backup")
        self.assertEqual(self.host.owners["/var/lib/svc-backup"], (0, 0))
        self.assertIn(["usermod", "-a", "-G", "sudo", "operator"], self.host.commands)
        self.assertIn(
            ["usermod", "-a", "-G", "svc-logread-group", "svc-backup"], self.host.commands
        )
        # The operator already has a password on the target (B173).
        self.assertEqual(self.commands("chpasswd"), [])

    def test_an_archived_hash_is_set_where_the_account_has_none(self) -> None:
        self.host.path("/etc/shadow").write_text("root:*:1::::::\noperator:!:1::::::\n")
        self.apply()
        self.assertEqual(self.commands("chpasswd"), [["chpasswd", "-e"]])
        self.assertIn("operator:$y$archived:", self.host.path("/etc/shadow").read_text())

    def test_a_number_the_target_uses_gives_the_account_another_and_files_follow(
        self,
    ) -> None:
        """B181: Debian's systemd-timesync holds 997, which the archived node's account had."""

        self.host._append("/etc/passwd", "systemd-timesync:x:990:990::/:/usr/sbin/nologin")
        self.host._append("/etc/group", "tcpdump:x:985:")
        result = self.apply()
        self.assertTrue(result["ok"], result)
        useradd = self.commands("useradd")[0]
        self.assertNotIn("-u", useradd)
        self.assertIn("-r", useradd)
        groupadd = next(
            argv for argv in self.commands("groupadd") if argv[-1] == "svc-logread-group"
        )
        self.assertEqual(groupadd, ["groupadd", "-r", "svc-logread-group"])
        renumbered = next(step for step in result["steps"] if step["step"] == "accounts")[
            "renumbered"
        ]
        self.assertIn("group svc-logread-group 985 -> 999", renumbered)
        self.assertIn("account svc-backup 990 -> 999", renumbered)

    def test_an_archived_owner_is_translated_by_name(self) -> None:
        self.host._append("/etc/passwd", "systemd-timesync:x:990:990::/:/usr/sbin/nologin")
        owned: Member = ("/var/lib/svc-backup/.ssh/known_hosts", "file", 0o600, 990, 990, "k\n")
        result = self.serve(APPLY_HEADER, payload([*APPLY_FILES, owned]))
        self.assertTrue(result["ok"], result)
        # Staged beside its name and renamed onto it; the owner is set on the staged file.
        staged = [
            owner
            for path, owner in self.host.owners.items()
            if path.startswith("/var/lib/svc-backup/.ssh/.restore-")
        ]
        self.assertIn((999, 990), staged)

    def test_an_account_whose_group_the_archive_lacks_stops_before_anything_is_written(
        self,
    ) -> None:
        header = json.loads(json.dumps(APPLY_HEADER))
        header["accounts"][1]["gid"] = 1234
        result = self.apply(header)
        self.assertFalse(result["ok"])
        self.assertTrue(result["refused"])
        self.assertIn("operator", result["error"])
        self.assertEqual(self.host.commands, [])
        self.assertTrue(self.host.path("/etc/sudoers.d/90-cloud-init-users").exists())

    def test_the_haproxy_layout_boots_on_a_listener_nothing_can_reach(self) -> None:
        self.apply()
        current = self.host.path("/etc/haproxy/current")
        self.assertTrue(current.is_symlink())
        config = self.host.path("/etc/haproxy/releases/00000000-000000/haproxy.cfg").read_text()
        self.assertIn("bind unix@/run/haprion-restore-bootstrap.sock mode 600", config)
        self.assertEqual(
            str(self.host.path("/etc/haproxy/haproxy.cfg").readlink()), "current/haproxy.cfg"
        )
        moved = self.host.path(f"/var/lib/haprion-restore/{RUN}/quarantine/etc/haproxy/haproxy.cfg")
        self.assertEqual(moved.read_text(), "package default\n")

    def test_keepalived_is_masked_in_test_mode(self) -> None:
        self.apply()
        self.assertIn(["systemctl", "mask", "keepalived"], self.host.commands)
        self.assertNotIn(["systemctl", "enable", "keepalived"], self.host.commands)

    def test_sysctl_hostname_and_sshd(self) -> None:
        self.apply()
        self.assertIn(["sysctl", "--system"], self.host.commands)
        self.assertIn(["hostnamectl", "set-hostname", "node-test"], self.host.commands)
        sshd = self.host.commands.index(["sshd", "-t"])
        self.assertEqual(
            self.host.commands[sshd + 1 : sshd + 4],
            [
                ["systemctl", "daemon-reload"],
                ["systemctl", "is-active", "ssh.socket"],
                ["systemctl", "restart", "ssh.service"],
            ],
        )
        self.assertFalse(self.host.path(restore_agent.SSHD_TEMPORARY).exists())

    def test_on_ubuntu_sshd_s_socket_is_restarted(self) -> None:
        """Socket activated, the socket holds the listen addresses, as in 04-node-prepare."""

        self.host.active["ssh.socket"] = "active"
        self.assertTrue(self.apply()["ok"])
        self.assertIn(["systemctl", "restart", "ssh.socket"], self.host.commands)
        self.assertNotIn(["systemctl", "restart", "ssh.service"], self.host.commands)

    def test_sshd_keeps_answering_on_the_temporary_address(self) -> None:
        """R2 26-10-27 (F22): the archive's drop-in alone left sshd on the node's address only.

        The network session then met a closed port on the temporary address and the restore
        stopped with the VM half written.
        """

        listen = (
            "/etc/ssh/sshd_config.d/05-haprion-listen.conf",
            "file",
            0o644,
            0,
            0,
            "ListenAddress 192.0.2.21\n",
        )
        header = {**APPLY_HEADER, "temporary_address": "192.0.2.120", "address": "192.0.2.21"}
        result = self.serve(header, payload([*APPLY_FILES, listen]))
        self.assertTrue(result["ok"], result)
        temporary = self.host.path(restore_agent.SSHD_TEMPORARY)
        self.assertIn("ListenAddress 192.0.2.120\n", temporary.read_text())
        self.assertEqual(temporary.stat().st_mode & 0o777, 0o644)
        self.assertEqual(set(self.host.sshd_listens()), {"192.0.2.120", "192.0.2.21"})
        self.assertIn(
            {"step": "sshd", "reloaded": True, "temporary_address": "192.0.2.120"},
            result["steps"],
        )
        # The archive had the product's drop-in: it is not written again.
        self.assertNotIn("sshd-listen", [step["step"] for step in result["steps"]])

    def test_sshd_answers_on_the_final_address_without_the_archive_s_drop_in(self) -> None:
        """26-11-03: a node's ListenAddress was in an operator's drop-in, which is not carried.

        The new VM's sshd then listened on the temporary address alone, the manager never
        reached the final one, and the network change was rolled back. The product's own
        drop-in puts sshd on the node's address, as 04-node-prepare does on a new node.
        """

        header = {**APPLY_HEADER, "temporary_address": "192.0.2.120", "address": "192.0.2.21"}
        result = self.serve(header, payload(APPLY_FILES))
        self.assertTrue(result["ok"], result)
        self.assertIn("192.0.2.21", self.host.sshd_listens())
        listen = self.host.path(restore_agent.SSHD_LISTEN)
        self.assertIn("ListenAddress 192.0.2.21\n", listen.read_text())
        self.assertEqual(listen.stat().st_mode & 0o777, 0o644)
        self.assertEqual(self.host.owners[restore_agent.SSHD_LISTEN], (0, 0))
        self.assertIn({"step": "sshd-listen", "address": "192.0.2.21"}, result["steps"])

    def test_a_target_s_own_listen_address_gets_no_product_drop_in(self) -> None:
        """B310: an sshd already on chosen addresses is left as it is; the listen file still names the final one."""

        own = self.host.path("/etc/ssh/sshd_config.d/10-own.conf")
        own.parent.mkdir(parents=True, exist_ok=True)
        own.write_text("ListenAddress 192.0.2.50\n")
        header = {**APPLY_HEADER, "temporary_address": "192.0.2.120", "address": "192.0.2.21"}
        result = self.serve(header, payload(APPLY_FILES))
        self.assertTrue(result["ok"], result)
        self.assertFalse(self.host.path(restore_agent.SSHD_LISTEN).exists())
        self.assertIn("192.0.2.21", self.host.sshd_listens())

    def test_an_sshd_that_reads_no_drop_ins_stops_the_restore_before_the_network(self) -> None:
        """Not every target is a cloud image: an sshd_config of its own may include nothing."""

        self.host.sshd_reads_no_drop_ins = True
        header = {**APPLY_HEADER, "temporary_address": "192.0.2.120", "address": "192.0.2.21"}
        result = self.serve(header, payload(APPLY_FILES))
        self.assertFalse(result["ok"])
        self.assertIn("does not include that directory", result["error"])

    def test_a_temporary_address_without_a_usable_own_address_is_refused(self) -> None:
        for extra in ({}, {"address": "eth0"}, {"address": "192.0.2.21\nListenAddress 0.0.0.0"}):
            with self.subTest(extra=extra):
                header = {**APPLY_HEADER, "temporary_address": "192.0.2.120", **extra}
                result = self.serve(header, payload(APPLY_FILES))
                self.assertFalse(result["ok"])
                self.assertIn("own address", result["error"])

    def test_an_unusable_temporary_address_is_refused(self) -> None:
        for value in ("192.0.2.300", "eth0", 5, "192.0.2.1\nListenAddress 0.0.0.0"):
            with self.subTest(value=value):
                result = self.serve(
                    {**APPLY_HEADER, "temporary_address": value, "address": "192.0.2.21"},
                    payload(APPLY_FILES),
                )
                self.assertFalse(result["ok"])
                self.assertIn("temporary address", result["error"])

    def test_sshd_that_does_not_listen_fails_the_step(self) -> None:
        self.host.sshd_deaf = True
        header = {**APPLY_HEADER, "temporary_address": "192.0.2.120", "address": "192.0.2.21"}
        with mock.patch.object(restore_agent, "SSHD_LISTEN_WAIT", 0.0):
            result = self.serve(header, payload(APPLY_FILES))
        self.assertFalse(result["ok"])
        self.assertIn("sshd does not listen on 192.0.2.120:22", result["error"])

    def prepared(self) -> list[str]:
        return next(argv for argv in self.host.commands if argv[0] == "bash")

    def test_the_release_s_node_package_prepares_the_node_last(self) -> None:
        """B180: 04-node-prepare with answers from the archive, after files and services."""

        result = self.apply()
        self.assertTrue(result["ok"], result)
        argv = self.prepared()
        work = self.host.path(f"/var/lib/haprion-restore/{RUN}/node-package")
        install = [
            "apt-get",
            "install",
            "-y",
            "--no-install-recommends",
            *restore_agent.APT_WAIT,
            str(work / PACKAGE_FILE),
        ]
        self.assertEqual((work / PACKAGE_FILE).read_bytes(), PACKAGE)
        self.assertLess(self.host.commands.index(install), self.host.commands.index(argv))
        self.assertEqual(
            argv,
            [
                "bash",
                str(self.host.path(restore_agent.NODE_PREPARE)),
                str(work / "answers.env"),
                "alpha",
            ],
        )
        self.assertEqual((work / "answers.env").read_text(), APPLY_HEADER["answers"])
        self.assertEqual((work / "answers.env").stat().st_mode & 0o777, 0o600)
        self.assertLess(
            self.host.commands.index(["systemctl", "enable", "haproxy"]),
            self.host.commands.index(argv),
        )
        # The package is installed from beside the run, never placed as a node file.
        self.assertFalse(self.host.path("/etc/haprion-node.deb").exists())
        self.assertNotIn(["/usr/sbin/haprion-traffic-log-enable"], self.host.commands)

    def test_the_traffic_log_is_turned_on_by_the_package_when_it_was_on(self) -> None:
        header = dict(APPLY_HEADER, traffic_log=True)
        result = self.apply(header)
        self.assertTrue(result["ok"], result)
        enable = self.host.commands.index(["/usr/sbin/haprion-traffic-log-enable"])
        self.assertLess(self.host.commands.index(self.prepared()), enable)

    def test_the_node_preparation_s_warnings_are_reported_but_the_state_file_s(self) -> None:
        """The state file is asked about in `finish`, once keepalived runs.

        In `apply` keepalived has not been started yet, so the preparation's
        warning that its state file is missing was true on every new VM and
        said nothing (2026-09-25).
        """

        self.host.prepare_stderr = (
            "WARNING: /run/haproxy/keepalived.state does not exist yet. A config reload\n"
            "WARNING:   does not always produce a state transition - force one by\n"
            "noise\n"
            "WARNING:   restarting keepalived on this node once.\n"
            "WARNING: nopreempt is not set.\n"
        )
        result = self.apply()
        self.assertEqual(
            [w for w in result["warnings"] if w.startswith("node preparation")],
            ["node preparation: nopreempt is not set."],
        )

    def test_a_node_conf_rendered_differently_is_reported(self) -> None:
        self.host.rendered_node_conf = "CLUSTER=alpha\n"
        self.assertFalse(any("node.conf" in w for w in self.apply()["warnings"]))
        self.setUp()
        self.host.rendered_node_conf = "CLUSTER=beta\n"
        self.assertTrue(any("rendered differently" in w for w in self.apply()["warnings"]))

    def test_a_package_that_does_not_match_its_digest_stops_before_anything_is_written(
        self,
    ) -> None:
        header = dict(APPLY_HEADER, node_package={"version": PACKAGE_VERSION, "sha256": "0" * 64})
        result = self.apply(header)
        self.assertFalse(result["ok"])
        self.assertTrue(result["refused"])
        self.assertIn("does not match", result["error"])
        self.assertEqual(self.host.commands, [])

    def test_apply_without_a_package_is_refused(self) -> None:
        files = [item for item in APPLY_FILES if not item[0].endswith("haprion-node.deb")]
        result = self.serve(APPLY_HEADER, payload(files))
        self.assertFalse(result["ok"])
        self.assertIn("no node package", result["error"])
        self.assertEqual(self.host.commands, [])

    def test_nothing_else_may_be_placed_in_the_restore_s_own_directory(self) -> None:
        stray: Member = (f"/var/lib/haprion-restore/{RUN}/answers.env", "file", 0o600, 0, 0, "x")
        result = self.serve(APPLY_HEADER, payload([*APPLY_FILES, stray]))
        self.assertFalse(result["ok"])
        self.assertIn("own directory", result["error"])

    def test_netplan_and_roots_keys_are_refused_in_apply(self) -> None:
        for path in ("/etc/netplan/50-x.yaml", "/root/.ssh/authorized_keys"):
            result = self.serve(APPLY_HEADER, payload([(path, "file", 0o600, 0, 0, "x")]))
            self.assertFalse(result["ok"])
            self.assertIn("later session", result["error"])

    def test_an_unsafe_payload_path_is_refused(self) -> None:
        result = self.serve(APPLY_HEADER, payload([("etc/../../x", "file", 0o600, 0, 0, "x")]))
        self.assertFalse(result["ok"])
        self.assertIn("unsafe", result["error"])


ENGINE = b"the release's WAF engine package"
ENGINE_HEADER = dict(
    APPLY_HEADER,
    waf_engine={"version": "0.9.0-7", "sha256": hashlib.sha256(ENGINE).hexdigest()},
)
ENGINE_FILE: Member = (
    f"/var/lib/haprion-restore/{RUN}/{restore_agent.WAF_ENGINE_FILE}",
    "file",
    0o600,
    0,
    0,
    ENGINE,
)


PATCHING = b"the release's virtual patching engine package"
PATCHING_HEADER = dict(
    APPLY_HEADER,
    vpatch_engine={"version": "0.9.1-1", "sha256": hashlib.sha256(PATCHING).hexdigest()},
)
PATCHING_FILE: Member = (
    f"/var/lib/haprion-restore/{RUN}/{restore_agent.VPATCH_ENGINE_FILE}",
    "file",
    0o600,
    0,
    0,
    PATCHING,
)


class VpatchEngine(AgentTest):
    """B628: the second engine, held to the same checks as the first."""

    def test_both_are_installed_before_the_node_is_prepared(self) -> None:
        header = {**ENGINE_HEADER, "vpatch_engine": PATCHING_HEADER["vpatch_engine"]}
        result = self.serve(header, payload([*APPLY_FILES, ENGINE_FILE, PATCHING_FILE]))
        self.assertTrue(result["ok"], result)
        installed = [
            Path(argv[-1]).name
            for argv in self.host.commands[
                : next(i for i, argv in enumerate(self.host.commands) if argv[0] == "bash")
            ]
            if argv[:2] == ["apt-get", "install"] and argv[-1].endswith(".deb")
        ]
        self.assertEqual(
            installed[:2], [restore_agent.WAF_ENGINE_FILE, restore_agent.VPATCH_ENGINE_FILE]
        )
        steps = [step["step"] for step in result["steps"]]
        self.assertLess(steps.index("waf-engine"), steps.index("vpatch-engine"))

    def test_a_wrong_digest_and_a_missing_description_stop_it(self) -> None:
        wrong = dict(PATCHING_HEADER, vpatch_engine={"version": "0.9.1-1", "sha256": "0" * 64})
        for header, files, said in (
            (wrong, [*APPLY_FILES, PATCHING_FILE], "does not match"),
            (APPLY_HEADER, [*APPLY_FILES, PATCHING_FILE], "do not come together"),
            (PATCHING_HEADER, APPLY_FILES, "do not come together"),
        ):
            with self.subTest(said):
                result = self.serve(header, payload(files))
                self.assertFalse(result["ok"])
                self.assertIn("the virtual patching engine package", result["error"])
                self.assertIn(said, result["error"])
                self.assertEqual(self.host.commands, [])

    def test_the_name_is_the_release_s(self) -> None:
        from haprion import vpatch_engine_package

        self.assertEqual(restore_agent.VPATCH_ENGINE_FILE, vpatch_engine_package.RELEASE_PACKAGE)


class WafEngine(AgentTest):
    """B298: the engine the node ran, installed before the node package prepares the node."""

    def test_it_is_installed_before_the_node_is_prepared(self) -> None:
        result = self.serve(ENGINE_HEADER, payload([*APPLY_FILES, ENGINE_FILE]))
        self.assertTrue(result["ok"], result)
        work = self.host.path(f"/var/lib/haprion-restore/{RUN}/waf-engine")
        install = [
            "apt-get",
            "install",
            "-y",
            "--no-install-recommends",
            *restore_agent.APT_WAIT,
            str(work / restore_agent.WAF_ENGINE_FILE),
        ]
        self.assertEqual((work / restore_agent.WAF_ENGINE_FILE).read_bytes(), ENGINE)
        prepare = next(argv for argv in self.host.commands if argv[0] == "bash")
        self.assertLess(self.host.commands.index(install), self.host.commands.index(prepare))
        self.assertIn("waf-engine", [step["step"] for step in result["steps"]])

    def test_a_node_that_did_not_run_it_gets_nothing(self) -> None:
        result = self.serve(APPLY_HEADER, payload(APPLY_FILES))
        self.assertTrue(result["ok"], result)
        self.assertFalse(any("waf-engine" in " ".join(argv) for argv in self.host.commands))

    def test_one_that_does_not_match_its_digest_stops_before_anything_is_written(self) -> None:
        header = dict(ENGINE_HEADER, waf_engine={"version": "0.9.0-7", "sha256": "0" * 64})
        result = self.serve(header, payload([*APPLY_FILES, ENGINE_FILE]))
        self.assertFalse(result["ok"])
        self.assertIn("WAF engine package does not match", result["error"])
        self.assertEqual(self.host.commands, [])

    def test_a_package_without_its_description_and_the_reverse_are_refused(self) -> None:
        for header, files in (
            (APPLY_HEADER, [*APPLY_FILES, ENGINE_FILE]),
            (ENGINE_HEADER, APPLY_FILES),
        ):
            result = self.serve(header, payload(files))
            self.assertFalse(result["ok"])
            self.assertIn("do not come together", result["error"])
            self.assertEqual(self.host.commands, [])

    def test_the_names_are_the_release_s(self) -> None:
        from haprion import waf_engine_package

        self.assertEqual(restore_agent.WAF_ENGINE_FILE, waf_engine_package.RELEASE_PACKAGE)
        self.assertEqual(
            restore_agent.WAF_ENGINE_VERSION.pattern, waf_engine_package.VERSION.pattern
        )


KEY_PACKAGE = b"the release's repository key package"
KEY_HEADER = dict(
    APPLY_HEADER,
    keyring={"version": "2026.10.17", "sha256": hashlib.sha256(KEY_PACKAGE).hexdigest()},
)
KEY_FILE: Member = (
    f"/var/lib/haprion-restore/{RUN}/{restore_agent.KEYRING_FILE}",
    "file",
    0o600,
    0,
    0,
    KEY_PACKAGE,
)


class Keyring(AgentTest):
    """B339: the node package depends on the repository key package."""

    def test_it_is_installed_before_the_node_package(self) -> None:
        result = self.serve(KEY_HEADER, payload([*APPLY_FILES, KEY_FILE]))
        self.assertTrue(result["ok"], result)
        work = self.host.path(f"/var/lib/haprion-restore/{RUN}/keyring")
        install = [
            "apt-get",
            "install",
            "-y",
            "--no-install-recommends",
            *restore_agent.APT_WAIT,
            str(work / restore_agent.KEYRING_FILE),
        ]
        node = next(
            argv
            for argv in self.host.commands
            if argv[:2] == ["apt-get", "install"] and argv[-1].endswith("haprion-node.deb")
        )
        self.assertLess(self.host.commands.index(install), self.host.commands.index(node))
        self.assertIn("keyring", [step["step"] for step in result["steps"]])

    def test_one_that_does_not_match_its_digest_stops_before_anything_is_written(self) -> None:
        header = dict(KEY_HEADER, keyring={"version": "2026.10.17", "sha256": "0" * 64})
        result = self.serve(header, payload([*APPLY_FILES, KEY_FILE]))
        self.assertFalse(result["ok"])
        self.assertIn("repository key package does not match", result["error"])
        self.assertEqual(self.host.commands, [])

    def test_a_package_without_its_description_is_refused(self) -> None:
        result = self.serve(APPLY_HEADER, payload([*APPLY_FILES, KEY_FILE]))
        self.assertFalse(result["ok"])
        self.assertIn("do not come together", result["error"])

    def test_the_repository_key_is_in_place_before_apt_reads_the_source(self) -> None:
        key = (restore_agent.REPOSITORY_KEYS[0], "file", 0o644, 0, 0, "the key\n")
        source = ("/etc/apt/sources.list.d/haprion.sources", "file", 0o644, 0, 0, "haprion\n")
        seen: list[bool] = []
        original = self.host.run

        def run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            if argv[0] == "apt-get" and argv[-1] == "update":
                seen.append(self.host.path(restore_agent.REPOSITORY_KEYS[0]).exists())
            return original(argv, **kwargs)

        self.host.run = run  # type: ignore[method-assign]
        result = self.serve(APPLY_HEADER, payload([*APPLY_FILES, key, source]))
        self.assertTrue(result["ok"], result)
        self.assertEqual(seen, [True])

    def test_the_names_are_the_release_s_and_the_repository_s(self) -> None:
        from haprion import haprion_repository, keyring_package

        self.assertEqual(restore_agent.KEYRING_FILE, keyring_package.RELEASE_PACKAGE)
        self.assertEqual(restore_agent.KEYRING_VERSION.pattern, keyring_package.VERSION.pattern)
        self.assertEqual(restore_agent.REPOSITORY_KEYS, (haprion_repository.KEY_PATH,))


class Network(AgentTest):
    NETPLAN: ClassVar[list[Member]] = [
        ("/etc/netplan/50-cloud-init.yaml", "file", 0o600, 0, 0, "network: {}\n")
    ]

    def header(self, seconds: int = 180) -> dict[str, Any]:
        return {"op": "network", "run": RUN, "rollback_seconds": seconds}

    def test_netplan_is_replaced_and_a_rollback_is_scheduled_before_it_applies(self) -> None:
        result = self.serve(self.header(), payload(self.NETPLAN))
        self.assertTrue(result["ok"], result)
        self.assertEqual(
            self.host.path("/etc/netplan/50-cloud-init.yaml").read_text(), "network: {}\n"
        )
        before = self.host.path(f"/var/lib/haprion-restore/{RUN}/netplan-before/50-cloud-init.yaml")
        self.assertEqual(before.read_text(), "dhcp\n")
        runs = self.commands("systemd-run")
        exactly = "--timer-property=AccuracySec=100ms"
        self.assertEqual(
            runs[0][1:4], [f"--unit=haprion-restore-rollback-{RUN}", "--on-active=180", exactly]
        )
        self.assertEqual(
            runs[1][1:4], [f"--unit=haprion-restore-apply-{RUN}", "--on-active=3", exactly]
        )
        self.assertEqual(result["rollback_unit"], f"haprion-restore-rollback-{RUN}")

    def test_a_rejected_netplan_is_put_back_at_once(self) -> None:
        self.host.fail.add("netplan")
        result = self.serve(self.header(), payload(self.NETPLAN))
        self.assertFalse(result["ok"])
        self.assertEqual(self.host.path("/etc/netplan/50-cloud-init.yaml").read_text(), "dhcp\n")
        self.assertEqual(self.commands("systemd-run"), [])

    def test_only_netplan_travels_and_the_delay_is_bounded(self) -> None:
        wrong = payload([("/etc/hosts", "file", 0o644, 0, 0, "x")])
        self.assertFalse(self.serve(self.header(), wrong)["ok"])
        self.assertFalse(self.serve(self.header(seconds=10), payload(self.NETPLAN))["ok"])

    def test_a_second_network_change_in_one_run_is_refused(self) -> None:
        self.assertTrue(self.serve(self.header(), payload(self.NETPLAN))["ok"])
        again = self.serve(self.header(), payload(self.NETPLAN))
        self.assertFalse(again["ok"])
        self.assertIn("already", again["error"])


class Finish(AgentTest):
    KEYS: ClassVar[list[Member]] = [
        ("/root/.ssh/authorized_keys", "file", 0o600, 0, 0, "operator key\n")
    ]

    def header(self, keepalived: str = "mask") -> dict[str, Any]:
        return {
            "op": "finish",
            "run": RUN,
            "certificates": ["cert-a", "cert-b"],
            "authorities": ["corp-root"],
            "blocklists": ["community"],
            "keepalived": keepalived,
        }

    def test_the_order_is_timer_haproxy_certificates_config_services_keys(self) -> None:
        self.host.active.update(
            {f"haprion-restore-rollback-{RUN}.timer": "active", "haproxy": "active"}
        )
        result = self.serve(self.header(), payload(self.KEYS))
        self.assertTrue(result["ok"], result)
        sequence = [argv for argv in self.host.commands if argv[:2] != ["systemctl", "is-active"]]
        self.assertEqual(
            sequence,
            [
                ["systemctl", "stop", f"haprion-restore-rollback-{RUN}.timer"],
                ["systemctl", "start", "haproxy"],
                ["/usr/sbin/haprion-cert-pull", "--authority", "corp-root"],
                ["/usr/sbin/haprion-cert-pull", "cert-a", "cert-b"],
                # The lists an object's *Denied* names, before the configuration
                # that loads them: without the file it does not validate (26-11-11).
                ["/usr/sbin/haprion-cert-pull", "--blocklist", "community"],
                ["/usr/sbin/haprion-pull-deploy"],
            ],
        )
        self.assertEqual(self.host.path("/root/.ssh/authorized_keys").read_text(), "operator key\n")

    def test_the_way_back_stays_until_the_network_has_been_changed(self) -> None:
        """Review 26-12-23, R24: on the same address, an answer says nothing about the change."""

        unit = f"haprion-restore-apply-{RUN}"
        self.host.active.update(
            {f"haprion-restore-rollback-{RUN}.timer": "active", "haproxy": "active"}
        )
        for state in ({f"{unit}.service": "failed"}, {f"{unit}.timer": "active"}):
            with (
                self.subTest(state=state),
                mock.patch.dict(self.host.active, state),
                mock.patch.object(restore_agent, "APPLY_WAIT", 0.0),
            ):
                result = self.serve(self.header(), payload(self.KEYS))
                self.assertFalse(result["ok"], result)
                self.assertNotIn(
                    ["systemctl", "stop", f"haprion-restore-rollback-{RUN}.timer"],
                    self.host.commands,
                )
        self.assertTrue(self.serve(self.header(), payload(self.KEYS))["ok"])

    def test_a_cluster_without_lists_pulls_none(self) -> None:
        self.host.active.update(
            {f"haprion-restore-rollback-{RUN}.timer": "active", "haproxy": "active"}
        )
        header = {key: value for key, value in self.header().items() if key != "blocklists"}
        result = self.serve(header, payload(self.KEYS))
        self.assertTrue(result["ok"], result)
        self.assertNotIn("--blocklist", [arg for argv in self.host.commands for arg in argv])

    def test_the_virtual_patches_come_before_the_configuration_that_uses_them(self) -> None:
        """B628, and only where the engine is: a node put back over itself keeps its packages,
        and one from before them has neither the engine nor the fetch."""

        for installed in (True, False):
            with self.subTest(installed=installed):
                self.setUp()
                self.host.active.update(
                    {f"haprion-restore-rollback-{RUN}.timer": "active", "haproxy": "active"}
                )
                if installed:
                    engine = self.host.path(restore_agent.VPATCH_ENGINE)
                    engine.parent.mkdir(parents=True, exist_ok=True)
                    engine.write_bytes(b"engine")
                result = self.serve({**self.header(), "vpatch": True}, payload(self.KEYS))
                self.assertTrue(result["ok"], result)
                pull = ["/usr/sbin/haprion-cert-pull", "--vpatch", "rules"]
                self.assertEqual(pull in self.host.commands, installed)
                if installed:
                    self.assertLess(
                        self.host.commands.index(pull),
                        self.host.commands.index(["/usr/sbin/haprion-pull-deploy"]),
                    )

    def test_a_list_name_is_read_as_the_engine_reads_it(self) -> None:
        """The agent imports nothing from the package; its pattern is held to the engine's."""

        from haprion import blocklists

        self.assertEqual(restore_agent.BLOCKLIST_NAME.pattern, blocklists.NAME.pattern)

    def listening(self, *drop_ins: tuple[str, str]) -> dict[str, Any]:
        for name, text in (
            (
                "04-haprion-restore-listen.conf",
                "ListenAddress 192.0.2.120\nListenAddress 192.0.2.21\n",
            ),
            *drop_ins,
        ):
            path = self.host.path(f"/etc/ssh/sshd_config.d/{name}")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        self.host.active.update(
            {f"haprion-restore-rollback-{RUN}.timer": "active", "haproxy": "active"}
        )
        return self.serve({**self.header(), "address": "192.0.2.21"}, payload(self.KEYS))

    def test_the_listen_file_goes_where_the_node_s_own_configuration_has_its_address(self) -> None:
        result = self.listening(("05-haprion-listen.conf", "ListenAddress 192.0.2.21\n"))
        self.assertTrue(result["ok"], result)
        self.assertFalse(self.host.path(restore_agent.SSHD_TEMPORARY).exists())
        self.assertEqual(self.host.sshd_listens(), ["192.0.2.21"])
        self.assertEqual(result["warnings"], [])

    def test_the_listen_file_stays_with_the_node_s_address_where_nothing_else_has_it(self) -> None:
        """A target whose own drop-in names another address would lose the manager."""

        result = self.listening(("10-own.conf", "ListenAddress 192.0.2.50\n"))
        self.assertTrue(result["ok"], result)
        temporary = self.host.path(restore_agent.SSHD_TEMPORARY).read_text()
        self.assertIn("ListenAddress 192.0.2.21\n", temporary)
        self.assertNotIn("192.0.2.120", temporary)
        self.assertIn({"step": "sshd", "temporary_address": "kept"}, result["steps"])
        self.assertIn("names 192.0.2.50, not 192.0.2.21", result["warnings"][0])

    def test_an_unusable_own_address_is_refused_in_finish(self) -> None:
        self.host.active.update({f"haprion-restore-rollback-{RUN}.timer": "active"})
        result = self.serve({**self.header(), "address": "eth0"}, payload(self.KEYS))
        self.assertFalse(result["ok"])
        self.assertIn("own address", result["error"])

    def test_the_temporary_listen_address_goes_once_the_network_is_final(self) -> None:
        temporary = self.host.path(restore_agent.SSHD_TEMPORARY)
        temporary.parent.mkdir(parents=True, exist_ok=True)
        temporary.write_text("ListenAddress 192.0.2.120\n")
        self.host.active.update(
            {f"haprion-restore-rollback-{RUN}.timer": "active", "haproxy": "active"}
        )
        result = self.serve(self.header(), payload(self.KEYS))
        self.assertTrue(result["ok"], result)
        self.assertFalse(temporary.exists())
        commands = self.host.commands
        stopped = commands.index(["systemctl", "stop", f"haprion-restore-rollback-{RUN}.timer"])
        restarted = commands.index(["systemctl", "restart", "ssh.service"])
        self.assertLess(stopped, restarted)
        self.assertLess(restarted, commands.index(["systemctl", "start", "haproxy"]))
        self.assertIn({"step": "sshd", "temporary_address": "removed"}, result["steps"])

    def test_an_unusable_id_is_refused_before_anything_runs(self) -> None:
        self.host.active.update({f"haprion-restore-rollback-{RUN}.timer": "active"})
        for key, value in (
            ("certificates", ["../x"]),
            ("authorities", ["../x"]),
            ("blocklists", ["../x"]),
            ("blocklists", "community"),
            ("vpatch", "rules"),
        ):
            with self.subTest(key=key):
                header = {**self.header(), key: value}
                result = self.serve(header, payload(self.KEYS))
                self.assertFalse(result["ok"])
                self.assertIn("not usable", result["error"])
        self.assertEqual(self.host.commands, [])

    def test_a_fired_rollback_timer_stops_finish(self) -> None:
        result = self.serve(self.header(), payload(self.KEYS))
        self.assertFalse(result["ok"])
        self.assertIn("rollback timer", result["error"])
        self.assertEqual(self.host.path("/root/.ssh/authorized_keys").read_text(), "one-time key\n")

    def test_a_deploy_that_found_the_node_removed_is_named_as_that(self) -> None:
        """Lab 2026-10-30: pull-deploy stopped HAProxy, ended 0, and finish said only
        that the services were not as expected."""

        self.host.active.update(
            {f"haprion-restore-rollback-{RUN}.timer": "active", "haproxy": "active"}
        )
        self.host.path("/etc/hostname").write_text("node-test\n")
        left = self.host.path(restore_agent.LEFT_MARKER)
        left.parent.mkdir(parents=True, exist_ok=True)
        left.write_text("")

        result = self.serve(self.header(), payload(self.KEYS))

        self.assertFalse(result["ok"])
        self.assertIn("found no node-test in the cluster's published release", result["error"])
        self.assertIn("removed from the cluster", result["error"])
        self.assertNotIn("services are not as expected", result["error"])
        self.assertEqual(self.host.path("/root/.ssh/authorized_keys").read_text(), "one-time key\n")

    def test_failing_services_keep_the_one_time_key(self) -> None:
        self.host.active.update({f"haprion-restore-rollback-{RUN}.timer": "active"})
        result = self.serve(self.header(), payload(self.KEYS))
        self.assertFalse(result["ok"])
        self.assertEqual(self.host.path("/root/.ssh/authorized_keys").read_text(), "one-time key\n")

    def test_keepalived_is_started_for_a_real_restore(self) -> None:
        self.host.active.update(
            {
                f"haprion-restore-rollback-{RUN}.timer": "active",
                "haproxy": "active",
                "keepalived": "active",
            }
        )
        result = self.serve(self.header("start"), payload(self.KEYS))
        self.assertTrue(result["ok"], result)
        self.assertIn(["systemctl", "start", "keepalived"], self.host.commands)

    def test_finish_carries_roots_keys_and_nothing_else(self) -> None:
        extra = payload([*self.KEYS, ("/etc/hosts", "file", 0o644, 0, 0, "x")])
        self.assertFalse(self.serve(self.header(), extra)["ok"])


OVERWRITE_FILES = [item for item in APPLY_FILES if not item[0].startswith("/etc/apt/")]
OVERWRITE_HEADER: dict[str, Any] = {
    **APPLY_HEADER,
    "keepalived": "start",
    "overwrite": True,
    "packages": ["rsync"],
    "equal_directories": ["/etc/haprion"],
    "keep": ["/etc/haprion/node-installation.json"],
}


class Overwrite(AgentTest):
    """B172/B183: the archive over a running node, with a copy to go back to."""

    def setUp(self) -> None:
        super().setUp()
        # A running node: its product files, its release, a stray file of its own.
        for name, text in {
            "/etc/sudoers.d/haprion-node": "# node's rules\n",
            "/etc/haprion/node.conf": "CLUSTER=drifted\n",
            "/etc/haprion/node-installation.json": '{"node_api": 1}\n',
            "/etc/haprion/stray": "left by hand\n",
            "/etc/haprion/node.conf.replaced-20260101-000000": "old\n",
            "/usr/sbin/haprion-pull-deploy": "#!/bin/sh\nold\n",
            restore_agent.NODE_PREPARE: "#!/bin/bash\n",
        }.items():
            path = self.host.path(name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        self.host.path("/etc/haproxy/haproxy.cfg").unlink()
        self.host.path("/etc/haproxy/releases/r1").mkdir(parents=True)
        self.host.path("/etc/haproxy/current").symlink_to("/etc/haproxy/releases/r1")
        self.host.path("/etc/haproxy/haproxy.cfg").symlink_to("current/haproxy.cfg")

    def apply(self, header: dict[str, Any] | None = None) -> dict[str, Any]:
        return self.serve(header or OVERWRITE_HEADER, payload(OVERWRITE_FILES))

    def test_inspect_says_what_the_node_holds(self) -> None:
        self.host.preinstalled = {"haproxy", "rsync"}
        result = self.serve(
            {
                "op": "inspect",
                "names": [],
                "ids": [],
                "hash": ["/etc/sudoers.d/haprion-node", "/etc/missing"],
                "list": ["/etc/haprion", "/etc/systemd/system/haproxy.service.d"],
                "packages": ["haproxy", "keepalived", "rsync"],
            }
        )
        self.assertTrue(result["ok"], result)
        self.assertIsNone(result["hashes"]["/etc/missing"])
        self.assertEqual(
            result["hashes"]["/etc/sudoers.d/haprion-node"],
            hashlib.sha256(b"# node's rules\n").hexdigest(),
        )
        self.assertIn("/etc/haprion/stray", result["hashes"])
        self.assertEqual(result["listing"]["/etc/systemd/system/haproxy.service.d"], [])
        self.assertIn("/etc/haprion/stray", result["listing"]["/etc/haprion"])
        self.assertEqual(result["product_installed"], ["haproxy", "rsync"])

    def test_root_s_keys_are_compared_without_this_run_s_one_time_key(self) -> None:
        """The paste appends the one-time key; the restore takes it away again.

        Counted as a difference, every overwrite said "1 of 34 files differ"
        on a node nobody had touched (2026-09-25). Only this run's key is left
        out - an older run's line, or any other, still counts.
        """

        archived = b"ssh-ed25519 AAAAoperator operator@desk\n"
        keys = self.host.path("/root/.ssh/authorized_keys")
        keys.parent.mkdir(parents=True, exist_ok=True)
        keys.write_bytes(
            archived
            + b'from="192.0.2.7",restrict ssh-ed25519 AAAAone haprion-restore-r260925-5cbabcd3\n'
        )
        header = {"op": "inspect", "names": [], "ids": [], "hash": ["/root/.ssh/authorized_keys"]}
        this_run = self.serve({**header, "run": "r260925-5cbabcd3"})
        other_run = self.serve({**header, "run": "r260925-00000000"})
        self.assertEqual(
            this_run["hashes"]["/root/.ssh/authorized_keys"], hashlib.sha256(archived).hexdigest()
        )
        self.assertNotEqual(
            other_run["hashes"]["/root/.ssh/authorized_keys"], hashlib.sha256(archived).hexdigest()
        )

    def test_the_copy_comes_first_and_keepalived_stops_before_any_write(self) -> None:
        result = self.apply()
        self.assertTrue(result["ok"], result)
        steps = [step["step"] for step in result["steps"]]
        self.assertEqual(steps[:2], ["copy", "keepalived"])
        self.assertEqual(self.host.commands[0], ["systemctl", "stop", "keepalived"])
        self.assertTrue(
            self.host.path(f"/var/lib/haprion-restore/{RUN}/before/files.tar").is_file()
        )

    def test_the_nodes_software_and_release_are_left_alone(self) -> None:
        self.apply()
        installs = [argv for argv in self.commands("apt-get") if "install" in argv]
        self.assertEqual(len(installs), 1)
        self.assertIn("--no-upgrade", installs[0])
        self.assertEqual(installs[0][-1], "rsync")
        self.assertFalse(self.host.path("/etc/apt/sources.list.d/haproxy.sources").exists())
        self.assertEqual(
            os.readlink(self.host.path("/etc/haproxy/current")), "/etc/haproxy/releases/r1"
        )
        self.assertFalse(self.host.path("/etc/haproxy/releases/00000000-000000").exists())

    def test_nothing_missing_means_no_apt_at_all(self) -> None:
        self.apply({**OVERWRITE_HEADER, "packages": []})
        self.assertEqual(self.commands("apt-get"), [])

    def test_the_node_s_own_package_prepares_it_and_none_is_installed(self) -> None:
        """B183: the running node's software is its own, the node package too."""

        result = self.apply()
        self.assertTrue(result["ok"], result)
        self.assertFalse(any(argv[-1].endswith(".deb") for argv in self.commands("apt-get")))
        prepared = next(argv for argv in self.host.commands if argv[0] == "bash")
        self.assertEqual(prepared[1], str(self.host.path(restore_agent.NODE_PREPARE)))

    def test_a_node_without_the_package_is_refused_before_anything_is_written(self) -> None:
        self.host.path(restore_agent.NODE_PREPARE).unlink()
        result = self.apply()
        self.assertFalse(result["ok"])
        self.assertTrue(result["refused"])
        self.assertIn("install its node package first", result["error"])
        self.assertEqual(self.host.commands, [])

    def test_the_products_directory_is_made_the_archives(self) -> None:
        self.apply()
        self.assertFalse(self.host.path("/etc/haprion/stray").exists())
        self.assertTrue(
            self.host.path(f"/var/lib/haprion-restore/{RUN}/quarantine/etc/haprion/stray").exists()
        )
        self.assertTrue(self.host.path("/etc/haprion/node-installation.json").exists())
        self.assertTrue(self.host.path("/etc/haprion/node.conf.replaced-20260101-000000").exists())
        self.assertEqual(self.host.path("/etc/haprion/node.conf").read_text(), "CLUSTER=alpha\n")
        # The directories the product shares with the image keep the image's files.
        self.assertTrue(self.host.path("/etc/sudoers.d/90-cloud-init-users").exists())

    def test_a_failure_puts_the_node_back_as_it_was(self) -> None:
        self.host.fail = {"bash"}  # the node's 04-node-prepare
        result = self.apply()
        self.assertFalse(result["ok"])
        self.assertTrue(result["rolled_back"], result)
        self.assertEqual(self.host.path("/etc/haprion/node.conf").read_text(), "CLUSTER=drifted\n")
        self.assertEqual(self.host.path("/etc/haprion/stray").read_text(), "left by hand\n")
        self.assertEqual(
            self.host.path("/etc/sudoers.d/haprion-node").read_text(), "# node's rules\n"
        )
        # What the overwrite added is set aside, not left behind.
        self.assertFalse(self.host.path("/etc/default/grub.d/99-local.cfg").exists())
        self.assertIn(["systemctl", "start", "keepalived"], self.host.commands)

    def test_a_service_that_does_not_come_back_is_said_and_the_others_are_tried(self) -> None:
        """Review 26-12-23, R26: the node was called put back with nothing serving."""

        self.host.fail = {"bash", "systemctl reload-or-restart haproxy"}
        result = self.apply()

        self.assertFalse(result["ok"])
        self.assertNotIn("rolled_back", result)
        self.assertIn("haproxy did not come up", result["error"])
        self.assertIn("go to the console", result["error"])
        self.assertIn(["systemctl", "start", "keepalived"], self.host.commands)

    def test_the_copy_holds_every_file_the_node_s_preparation_writes(self) -> None:
        """Review 26-12-23, R10: eleven were missing, and stayed as the overwrite left them."""

        install = Path(__file__).resolve().parents[1] / "install"
        prepare = (install / "04-node-prepare").read_text()
        values = dict(re.findall(r'^\s*(\w+)="([^"$]*(?:\$\{engine\}[^"]*)?)"$', prepare, re.M))
        written = {
            values[name]
            for name in re.findall(r'install_file "\$(\w+)"', prepare)
            if name not in {"file", "NODE_CONF"}
        }
        written |= {
            f"/etc/systemd/system/{values[name]}"
            for name in re.findall(r'^ *hold_log_socket "\$(\w+)"', prepare, re.M)
        }
        written |= set(re.findall(r"install -o root .* (/etc/\S+)$", prepare, re.M))
        enable = (install / "node" / "haprion-traffic-log-enable").read_text()
        written |= set(re.findall(r'^[A-Z_]+="(/etc/(?!haprion/)[^"$]+)"$', enable, re.M))
        expanded = {
            path.replace("${engine}", engine) for path in written for engine in ("coraza", "vpatch")
        }

        self.assertGreater(len(expanded), 15)
        self.assertEqual(sorted(expanded - set(restore_agent.SNAPSHOT_FILES)), [])

    def test_a_link_the_node_had_comes_back_as_a_link(self) -> None:
        link = self.host.path("/etc/systemd/system/ipvsadm.service")
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to("/dev/null")
        self.host.fail = {"bash"}
        result = self.apply()
        self.assertTrue(result["rolled_back"], result)
        self.assertEqual(os.readlink(link), "/dev/null")

    def test_a_copy_naming_a_path_outside_the_node_is_not_put_back(self) -> None:
        self.apply()
        copy = self.host.path(f"/var/lib/haprion-restore/{RUN}/before/files.tar")
        with tarfile.open(copy, "a") as archive:
            info = tarfile.TarInfo("../escaped")
            archive.addfile(info, io.BytesIO(b""))
        result = self.serve({"op": "rollback", "run": RUN})
        self.assertFalse(result["ok"])
        self.assertIn("unsafe path", result["error"])
        self.assertFalse((self.host.root.parent / "escaped").exists())

    def test_a_failed_rollback_says_go_to_the_console(self) -> None:
        self.host.fail = {"bash"}
        self.host.path("/var/lib/haprion-restore").mkdir(parents=True)
        original = restore_agent.rollback_files

        def broken(*_args: object) -> None:
            raise Failed("disk full")

        restore_agent.rollback_files = broken  # type: ignore[assignment]
        self.addCleanup(setattr, restore_agent, "rollback_files", original)
        result = self.apply()
        self.assertFalse(result["ok"])
        self.assertNotIn("rolled_back", result)
        self.assertIn("go to the console", result["error"])

    def test_a_second_copy_in_one_run_is_refused(self) -> None:
        self.apply()
        result = self.apply()
        self.assertFalse(result["ok"])
        self.assertIn("already taken", result["error"])

    def test_an_overwrite_writes_no_repository_file(self) -> None:
        result = self.serve(OVERWRITE_HEADER, payload(APPLY_FILES))
        self.assertTrue(result["refused"], result)

    def test_rollback_after_a_network_failure_puts_the_files_back(self) -> None:
        self.apply()
        result = self.serve({"op": "rollback", "run": RUN})
        self.assertTrue(result["ok"], result)
        self.assertEqual(self.host.path("/etc/haprion/node.conf").read_text(), "CLUSTER=drifted\n")

    def test_a_rollback_waits_for_an_agent_still_working_on_the_run(self) -> None:
        self.apply()
        node = self.host.path("/etc/haprion/node.conf")
        node.write_text("CLUSTER=written-by-the-first-agent\n")
        lock = self.host.path(f"/run/haprion-restore-{RUN}.lock")
        lock.parent.mkdir(parents=True, exist_ok=True)
        with open(lock, "w", encoding="utf-8") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            with mock.patch.object(restore_agent, "ROLLBACK_LOCK_WAIT", 0.3):
                result = self.serve({"op": "rollback", "run": RUN})
        self.assertFalse(result["ok"], result)
        self.assertIn("still being worked on", result["error"])
        self.assertEqual(node.read_text(), "CLUSTER=written-by-the-first-agent\n")
        again = self.serve({"op": "rollback", "run": RUN})
        self.assertTrue(again["ok"], again)

    def test_the_network_goes_back_with_the_files(self) -> None:
        """Review 26-12-23, R24: the timer that would have done it is stopped in `finish`."""

        self.apply()
        header = {"op": "network", "run": RUN, "rollback_seconds": 180}
        self.assertTrue(self.serve(header, payload(Network.NETPLAN))["ok"])

        result = self.serve({"op": "rollback", "run": RUN})

        self.assertTrue(result["ok"], result)
        self.assertEqual(self.host.path("/etc/netplan/50-cloud-init.yaml").read_text(), "dhcp\n")
        self.assertEqual(self.commands("systemd-run")[-1][-2:], ["netplan", "apply"])
        timer = f"haprion-restore-rollback-{RUN}.timer"
        self.assertIn(["systemctl", "stop", timer], self.host.commands)
        self.assertEqual([w for w in result["warnings"] if timer in w], [])

        self.host.active[timer] = "active"
        again = self.serve({"op": "rollback", "run": RUN})
        self.assertEqual(len([w for w in again["warnings"] if timer in w]), 1, again)

    def test_half_a_copy_of_the_network_is_not_put_back(self) -> None:
        """A disk that fills while the network is copied leaves the network as it is."""

        self.apply()
        netplan = self.host.path("/etc/netplan/50-cloud-init.yaml")
        netplan.write_text("dhcp\n")

        def full(_source: Path, destination: Path, **_: object) -> None:
            Path(destination).mkdir(parents=True)
            raise OSError(28, "No space left on device")

        header = {"op": "network", "run": RUN, "rollback_seconds": 180}
        with mock.patch("shutil.copytree", full):
            self.assertFalse(self.serve(header, payload(Network.NETPLAN))["ok"])
        self.serve({"op": "rollback", "run": RUN})

        self.assertEqual(netplan.read_text(), "dhcp\n")

    def test_an_sshd_that_does_not_answer_at_the_end_puts_the_node_back(self) -> None:
        """Review 26-12-23, R25: that part was outside the protection."""

        self.apply()
        listen = self.host.path(restore_agent.SSHD_TEMPORARY)
        listen.parent.mkdir(parents=True, exist_ok=True)
        listen.write_text("ListenAddress 192.0.2.120\n")
        self.host.fail = {"sshd -t"}

        result = self.finish()

        self.assertFalse(result["ok"])
        self.assertTrue(result["rolled_back"], result)

    def finish(self) -> dict[str, Any]:
        header = {
            "op": "finish",
            "run": RUN,
            "certificates": [],
            "keepalived": "start",
            "overwrite": True,
            "network": False,
        }
        return self.serve(header, payload(Finish.KEYS))

    def test_finish_without_a_network_change_has_no_timer_to_stop(self) -> None:
        self.apply()
        self.host.active.update({"haproxy": "active", "keepalived": "active"})
        result = self.finish()
        self.assertTrue(result["ok"], result)
        self.assertNotIn("rollback-cancelled", [step["step"] for step in result["steps"]])

    def test_a_keepalived_that_reports_its_state_is_not_warned_about(self) -> None:
        self.apply()
        self.host.active.update({"haproxy": "active", "keepalived": "active"})
        result = self.finish()
        self.assertTrue(result["ok"], result)
        self.assertFalse(any("keepalived.state" in w for w in result["warnings"]), result)

    def test_a_keepalived_that_reports_no_state_is_warned_about_after_it_starts(self) -> None:
        self.apply()
        self.host.active.update({"haproxy": "active", "keepalived": "active"})
        self.host.notifies = False
        with mock.patch.object(restore_agent, "KEEPALIVED_STATE_WAIT", 0.0):
            result = self.finish()
        self.assertTrue(result["ok"], result)
        self.assertTrue(
            any(
                w.startswith("/run/haproxy/keepalived.state does not exist yet.")
                for w in result["warnings"]
            ),
            result,
        )

    def test_a_node_that_does_not_come_up_is_put_back_and_keeps_the_one_time_key(self) -> None:
        self.apply()
        self.host.active.update({"haproxy": "active"})  # keepalived does not come up
        result = self.finish()
        self.assertFalse(result["ok"])
        self.assertTrue(result["rolled_back"], result)
        self.assertEqual(self.host.path("/etc/haprion/node.conf").read_text(), "CLUSTER=drifted\n")
        self.assertEqual(self.host.path("/root/.ssh/authorized_keys").read_text(), "one-time key\n")


class Protocol(AgentTest):
    def test_unknown_operations_and_run_ids_are_refused(self) -> None:
        self.assertFalse(self.serve({"op": "shell"})["ok"])
        self.assertFalse(self.serve({"op": "apply", "run": "../x"})["ok"])

    def test_a_missing_header_is_refused(self) -> None:
        self.assertFalse(restore_agent.serve(self.host, io.BytesIO(b"{}"))["ok"])

    def test_the_agent_imports_only_the_standard_library(self) -> None:
        tree = ast.parse(Path(restore_agent.__file__).read_text())
        imported = {
            name.split(".")[0]
            for node in ast.walk(tree)
            if isinstance(node, (ast.Import, ast.ImportFrom))
            for name in (
                [alias.name for alias in node.names]
                if isinstance(node, ast.Import)
                else [node.module or ""]
            )
        }
        self.assertLessEqual(imported, set(sys.stdlib_module_names))


if __name__ == "__main__":
    unittest.main()


class AptUpdate(unittest.TestCase):
    """A distribution mirror mid-sync does not stop a restore; the HAProxy repository does."""

    SOURCE = "https://ppa.launchpadcontent.net/example/haproxy-3.4/ubuntu"

    def attempt(self, *answers: tuple[int, str]) -> tuple[list[str], list[float]]:
        replies = iter(answers)
        calls: list[list[str]] = []

        class Host:
            def run(self, argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
                calls.append(argv)
                code, err = next(replies)
                return subprocess.CompletedProcess(argv, code, "", err)

        report = restore_agent.Report()
        slept: list[float] = []
        restore_agent._update(
            Host(),  # type: ignore[arg-type]
            (self.SOURCE,),
            report,
            sleep=slept.append,
        )
        self.assertTrue(all(argv[-1] == "update" for argv in calls))
        return report.warnings, slept

    MIRROR = (
        "E: Failed to fetch http://security.ubuntu.example/ubuntu/dists/x-security/universe/"
        "dep11/Components-amd64.yml.xz  Hash Sum mismatch\n"
        "E: Some index files failed to download."
    )

    def test_a_passing_try_after_a_failing_one_is_enough(self) -> None:
        warnings, slept = self.attempt((100, self.MIRROR), (0, ""))
        self.assertEqual((warnings, slept), ([], [restore_agent.APT_UPDATE_PAUSE]))

    def test_another_mirror_failing_every_try_is_a_warning(self) -> None:
        warnings, slept = self.attempt(*[(100, self.MIRROR)] * 3)
        self.assertEqual(len(slept), 2)
        self.assertIn("outside the HAProxy repository", warnings[0])
        self.assertIn("Components-amd64.yml.xz", warnings[0])

    def test_the_haproxy_repository_failing_stops_the_restore(self) -> None:
        failing = (
            f"Err:7 {self.SOURCE} x InRelease\nE: Failed to fetch {self.SOURCE}/dists/x/InRelease"
        )
        with self.assertRaisesRegex(restore_agent.Failed, "apt-get update exited 100"):
            self.attempt(*[(100, failing)] * 3)

    def test_the_haproxy_repository_unread_stops_the_restore_though_apt_exits_0(self) -> None:
        # What APT 3.2 printed for a 503 from Launchpad, and exited 0 (26-10-21).
        unread = (
            f"Err:27 {self.SOURCE} x InRelease\n  503  Service Unavailable\n"
            f"W: Failed to fetch {self.SOURCE}/dists/x/InRelease  503  Service Unavailable\n"
            "W: Some index files failed to download. They have been ignored, or old ones used instead."
        )
        with self.assertRaisesRegex(restore_agent.Failed, "could not read the HAProxy repository"):
            self.attempt(*[(0, unread)] * 3)
        warnings, slept = self.attempt((0, unread), (0, ""))
        self.assertEqual((warnings, slept), ([], [restore_agent.APT_UPDATE_PAUSE]))

    def test_a_failure_it_cannot_read_stops_the_restore(self) -> None:
        with self.assertRaises(restore_agent.Failed):
            self.attempt(*[(100, "E: something else entirely")] * 3)

    def test_the_required_uris_are_read_from_the_placed_sources(self) -> None:
        items = [
            restore_agent.Item(
                path="/etc/apt/sources.list.d/haproxy-3.4.sources",
                kind="file",
                mode=0o644,
                uid=0,
                gid=0,
                data=f"Types: deb\nURIs: {self.SOURCE}/\nSuites: x\n".encode(),
            ),
            restore_agent.Item(
                path="/etc/apt/keyrings/haproxy.asc", kind="file", mode=0o644, uid=0, gid=0
            ),
        ]
        self.assertEqual(restore_agent._required_uris(items), (self.SOURCE,))
