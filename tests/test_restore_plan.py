from __future__ import annotations

import ipaddress
import re
import shutil
import tempfile
import unittest
from pathlib import Path

import yaml

from haprion import keepalived_conf, restore_plan, restore_source
from haprion.restore_plan import PlanError, Target, TestProfile
from tests.restore_fixture import FILES, NETPLAN, NODE_CONF, build

BASE = Path(__file__).resolve().parents[1]
NODE_PREPARE = BASE / "install/04-node-prepare"

TARGET = Target(
    os_release={"ID": "ubuntu", "VERSION_ID": "26.04", "VERSION_CODENAME": "resolute"},
    interface="eth0",
    mac="02:00:00:00:00:99",
)
PROFILE = TestProfile(
    hostname="node-test",
    address=ipaddress.IPv4Interface("192.0.2.29/24"),
    vip=ipaddress.IPv4Interface("198.51.100.254/32"),
)


class Planning(unittest.TestCase):
    def source(
        self, files: dict[str, tuple[str, int]] | None = None
    ) -> restore_source.RestoreSource:
        work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, work)
        return restore_source.read(build(work, files=files))

    def data(self, plan: restore_plan.RestorePlan, path: str) -> str:
        for file in (*plan.files, *plan.network):
            if file.path == path:
                assert file.data is not None, f"{path} was not rewritten"
                return file.data.decode()
        raise AssertionError(f"{path} is not in the plan")

    def untouched(self, plan: restore_plan.RestorePlan, path: str) -> bool:
        return any(file.path == path and file.data is None for file in plan.files)


class ANewVm(Planning):
    def test_the_node_keeps_its_own_identity(self) -> None:
        plan = restore_plan.build(self.source(), "new_vm", TARGET)
        self.assertEqual(plan.hostname, "node-a")
        self.assertEqual(str(plan.address), "192.0.2.21/24")
        self.assertEqual(plan.keepalived, "start")
        for path in ("/etc/hostname", "/etc/hosts", "/etc/keepalived/keepalived.conf"):
            self.assertTrue(self.untouched(plan, path), path)
        self.assertTrue(self.untouched(plan, "/etc/ssh/ssh_host_ed25519_key"))

    def test_the_only_rewrite_binds_netplan_to_the_targets_mac(self) -> None:
        plan = restore_plan.build(self.source(), "new_vm", TARGET)
        self.assertEqual(
            [(r.field, r.old, r.new) for r in plan.rewrites],
            [("match.macaddress", "02:00:00:00:00:0a", "02:00:00:00:00:99")],
        )
        document = yaml.safe_load(self.data(plan, "/etc/netplan/50-cloud-init.yaml"))
        eth0 = document["network"]["ethernets"]["eth0"]
        self.assertEqual(eth0["match"]["macaddress"], "02:00:00:00:00:99")
        self.assertEqual(eth0["addresses"], ["192.0.2.21/24"])

    def test_netplan_and_roots_keys_are_held_back_for_their_own_moment(self) -> None:
        plan = restore_plan.build(self.source(), "new_vm", TARGET)
        paths = {file.path for file in plan.files}
        self.assertFalse(any(path.startswith("/etc/netplan") for path in paths))
        self.assertNotIn("/root/.ssh/authorized_keys", paths)
        self.assertIn("/root/.ssh", paths)
        assert plan.root_keys is not None
        self.assertEqual(plan.root_keys.path, "/root/.ssh/authorized_keys")
        self.assertEqual(plan.equal_directories, ())

    def test_a_node_whose_root_had_no_keys_gets_an_empty_file(self) -> None:
        """Review 26-12-23, R22: its backups were verified, and no restore took them."""

        keys = "/root/.ssh/authorized_keys"
        plan = restore_plan.build(
            self.source({path: held for path, held in FILES.items() if path != keys}),
            "new_vm",
            TARGET,
        )

        assert plan.root_keys is not None
        self.assertEqual((plan.root_keys.path, plan.root_keys.mode), (keys, 0o600))
        self.assertEqual(plan.root_keys.data, b"")

    def test_only_the_products_own_file_comes_back_to_a_directory_it_shares(self) -> None:
        """B178: the image's files there are the target's, not the archive's."""

        plan = restore_plan.build(self.source(), "new_vm", TARGET)
        paths = {file.path for file in plan.files}
        self.assertIn("/etc/sudoers.d/haprion-node", paths)
        self.assertIn("/etc/sysctl.d/60-haproxy.conf", paths)
        for path in (
            "/etc/sudoers.d/90-cloud-init-users",
            "/etc/sysctl.d/99-cloudimg-ipv6.conf",
            "/etc/ssh/sshd_config.d/60-cloudimg-settings.conf",
            "/etc/ssh/sshd_config",
        ):
            self.assertNotIn(path, paths)
            self.assertIn(path, plan.left_out)
        # The target's directories keep their own mode; only the file is written.
        for directory in ("/etc/sudoers.d", "/etc/sysctl.d", "/etc/ssh/sshd_config.d"):
            self.assertNotIn(directory, paths)
            self.assertNotIn(directory, plan.left_out)

    def test_the_archives_apt_files_are_left_out_and_shown(self) -> None:
        plan = restore_plan.build(self.source(), "new_vm", TARGET)
        self.assertIn("/etc/apt/sources.list.d/haproxy.sources", plan.left_out)
        self.assertIn("/etc/apt/sources.list.d/haproxy.sources", plan.summary()["left_out"])

    def test_an_operators_file_named_as_an_extra_path_comes_back(self) -> None:
        files = dict(FILES)
        files["/etc/sudoers.d/svc-app"] = ("svc-app ALL=(root) NOPASSWD: /bin/true\n", 0o440)
        work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, work)
        archive = build(work, files=files, extra_paths=("/etc/sudoers.d/svc-app",))
        plan = restore_plan.build(restore_source.read(archive), "new_vm", TARGET)
        self.assertIn("/etc/sudoers.d/svc-app", {file.path for file in plan.files})
        self.assertNotIn("/etc/sudoers.d/svc-app", plan.left_out)

    def test_the_kept_server_states_come_to_a_new_vm_but_never_over_the_node(self) -> None:
        """B298: a new node needs the archive's; the node itself has newer ones."""

        files = dict(FILES)
        files[restore_plan.SERVER_STATE] = ('{"servers": []}\n', 0o600)
        source = self.source(files)
        self.assertIn(
            restore_plan.SERVER_STATE,
            {file.path for file in restore_plan.build(source, "new_vm", TARGET).files},
        )
        over = restore_plan.build(source, "overwrite", TARGET)
        self.assertNotIn(restore_plan.SERVER_STATE, {file.path for file in over.files})
        self.assertNotIn(restore_plan.SERVER_STATE, over.summary()["changed"])

    def test_what_the_node_package_writes_is_not_taken_from_the_archive(self) -> None:
        """B178/B180: the running release's scripts, not the ones the node ran then."""

        plan = restore_plan.build(self.source(), "new_vm", TARGET)
        paths = {file.path for file in plan.files}
        self.assertFalse(any(path.startswith("/usr/sbin/") for path in paths))
        self.assertNotIn("/etc/haprion/node-installation.json", paths)
        self.assertIn("/usr/sbin/haprion-pull-deploy", plan.from_package)
        self.assertIn("/etc/haprion/node-installation.json", plan.from_package)
        # node.conf and the pull key are the node's own and do come back.
        self.assertIn("/etc/haprion/node.conf", paths)
        self.assertIn("/root/.ssh/id_ed25519_config_pull", paths)
        self.assertFalse(plan.traffic_log)

    def test_the_traffic_log_is_turned_on_again_rather_than_copied(self) -> None:
        files = dict(FILES)
        files[restore_plan.TRAFFIC_LOG_RULE] = ("# rule\n", 0o644)
        files["/etc/systemd/system/haprion-traffic-log-prune.timer"] = ("[Timer]\n", 0o644)
        plan = restore_plan.build(self.source(files), "new_vm", TARGET)
        self.assertTrue(plan.traffic_log)
        paths = {file.path for file in plan.files}
        self.assertNotIn(restore_plan.TRAFFIC_LOG_RULE, paths)
        self.assertIn("/etc/systemd/system/haprion-traffic-log-prune.timer", plan.from_package)

    def test_rollback_copies_of_the_old_node_stay_behind(self) -> None:
        files = dict(FILES)
        files["/etc/haprion/node.conf.replaced-20260101-120000"] = ("old\n", 0o600)
        plan = restore_plan.build(self.source(files), "new_vm", TARGET)
        self.assertIn("/etc/haprion/node.conf.replaced-20260101-120000", plan.left_out)

    def test_an_operators_own_script_is_not_taken_for_the_packages(self) -> None:
        files = dict(FILES)
        files["/usr/sbin/site-report"] = ("#!/bin/sh\n", 0o755)
        work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, work)
        archive = build(work, files=files, extra_paths=("/usr/sbin/site-report",))
        plan = restore_plan.build(restore_source.read(archive), "new_vm", TARGET)
        self.assertIn("/usr/sbin/site-report", {file.path for file in plan.files})
        self.assertNotIn("/usr/sbin/site-report", plan.from_package)

    def test_parents_are_never_planned_as_files(self) -> None:
        plan = restore_plan.build(self.source(), "new_vm", TARGET)
        paths = {file.path for file in plan.files}
        for parent in ("/etc", "/home", "/root", "/etc/default/grub.d"):
            self.assertNotIn(parent, paths)
            self.assertIn(parent, plan.parents)

    def test_a_different_interface_name_stops_the_plan(self) -> None:
        target = Target(os_release={}, interface="ens18", mac=TARGET.mac)
        with self.assertRaisesRegex(PlanError, "renaming a live interface"):
            restore_plan.build(self.source(), "new_vm", target)

    def test_an_unusable_mac_stops_the_plan(self) -> None:
        target = Target(os_release={}, interface="eth0", mac="02:00:00:00:00")
        with self.assertRaises(PlanError):
            restore_plan.build(self.source(), "new_vm", target)

    def test_a_profile_outside_test_mode_is_refused(self) -> None:
        with self.assertRaises(PlanError):
            restore_plan.build(self.source(), "new_vm", TARGET, PROFILE)
        with self.assertRaises(PlanError):
            restore_plan.build(self.source(), "test", TARGET)

    def test_the_summary_carries_no_contents(self) -> None:
        summary = restore_plan.build(self.source(), "new_vm", TARGET).summary()
        text = repr(summary)
        self.assertNotIn("$y$", text)
        self.assertNotIn("host private", text)
        operator = next(a for a in summary["accounts"] if a["name"] == "operator")
        self.assertTrue(operator["has_password"])


class TestMode(Planning):
    def plan(self) -> restore_plan.RestorePlan:
        return restore_plan.build(self.source(), "test", TARGET, PROFILE)

    def test_identity_is_rewritten_field_by_field(self) -> None:
        plan = self.plan()
        self.assertEqual(plan.hostname, "node-test")
        self.assertEqual(str(plan.address), "192.0.2.29/24")
        self.assertEqual(self.data(plan, "/etc/hostname"), "node-test\n")
        hosts = self.data(plan, "/etc/hosts")
        self.assertIn("node-test.example.com node-test", hosts)
        self.assertNotIn("node-a", hosts)
        document = yaml.safe_load(self.data(plan, "/etc/netplan/50-cloud-init.yaml"))
        self.assertEqual(document["network"]["ethernets"]["eth0"]["addresses"], ["192.0.2.29/24"])

    def test_keepalived_can_never_join_the_production_cluster(self) -> None:
        plan = self.plan()
        self.assertEqual(plan.keepalived, "mask")
        conf = self.data(plan, "/etc/keepalived/keepalived.conf")
        self.assertIn("unicast_src_ip 192.0.2.29", conf)
        self.assertIn("198.51.100.254/32", conf)
        self.assertNotIn("192.0.2.20/24", conf)
        self.assertNotIn("include /etc/keepalived/addresses.conf", conf)
        self.assertEqual(self.data(plan, "/etc/keepalived/addresses.conf"), "198.51.100.254/32\n")

    def test_the_products_file_checks_the_test_address_not_the_nodes(self) -> None:
        # B484: left on the node's address, the check would hold the instance
        # in FAULT once keepalived is unmasked.
        product = keepalived_conf.render(
            "alpha",
            router_id=51,
            nodes=(("node-a", "192.0.2.21"), ("node-b", "192.0.2.22")),
            node="node-a",
            interface="eth0",
        )
        files = {**FILES, "/etc/keepalived/keepalived.conf": (product, 0o644)}
        plan = restore_plan.build(self.source(files), "test", TARGET, PROFILE)
        conf = self.data(plan, "/etc/keepalived/keepalived.conf")

        self.assertIn(f'script "{keepalived_conf.source_command("192.0.2.29")}"', conf)
        self.assertNotIn("192.0.2.21", conf)
        self.assertIn(
            restore_plan.Rewrite(
                "/etc/keepalived/keepalived.conf", "vrrp_script", "192.0.2.21", "192.0.2.29"
            ),
            plan.rewrites,
        )

    def test_an_older_check_command_is_rewritten_too(self) -> None:
        # The address is found after `show to`, not by matching today's whole command.
        conf = (
            "vrrp_script own_address {\n"
            "    script \"/usr/bin/bash -c 'ip addr show to 192.0.2.21 | grep -c inet'\"\n"
            "    interval 1\n}\n"
            "vrrp_instance alpha {\n    unicast_src_ip 192.0.2.21\n}\n"
        )
        text, changes = restore_plan._keepalived_test(conf, "192.0.2.29", "198.51.100.254/32")
        self.assertIn("show to 192.0.2.29 | grep -c inet", text)
        self.assertNotIn("192.0.2.21", text)
        self.assertIn(("vrrp_script", "192.0.2.21"), changes)

    def test_the_syslog_objects_virtual_servers_are_emptied(self) -> None:
        """B256: the production receivers are never checked or fed from a test node."""

        ipvs = (
            "# Generated.\n# virtual_server in a comment\n"
            "virtual_server 192.0.2.20 514 {\n    real_server 192.0.2.71 514 {\n    }\n}\n"
            "virtual_server 192.0.2.20 5514 {\n}\n"
        )
        files = {**FILES, "/etc/keepalived/ipvs.conf": (ipvs, 0o644)}
        plan = restore_plan.build(self.source(files), "test", TARGET, PROFILE)

        self.assertEqual(self.data(plan, "/etc/keepalived/ipvs.conf"), "")
        rewrite = next(r for r in plan.rewrites if r.path == "/etc/keepalived/ipvs.conf")
        self.assertEqual(
            (rewrite.field, rewrite.old, rewrite.new),
            ("virtual_server", "2 virtual servers", "(none)"),
        )

    def test_a_new_vm_gets_the_file_as_it_was(self) -> None:
        files = {
            **FILES,
            "/etc/keepalived/ipvs.conf": ("virtual_server 192.0.2.20 514 {\n}\n", 0o644),
        }
        plan = restore_plan.build(self.source(files), "new_vm", TARGET)

        self.assertTrue(self.untouched(plan, "/etc/keepalived/ipvs.conf"))

    def test_an_include_inside_the_address_block_is_said_as_removed(self) -> None:
        conf = (
            "vrrp_instance VI_1 {\n"
            "    virtual_ipaddress {\n"
            "        include /etc/keepalived/addresses.conf\n"
            "    }\n"
            "}\n"
        )
        text, changes = restore_plan._keepalived_test(conf, "192.0.2.29", "198.51.100.254/32")
        self.assertEqual(
            changes,
            [("include", "/etc/keepalived/addresses.conf"), ("virtual_ipaddress", "(none)")],
        )
        self.assertNotIn("include", text)
        self.assertIn("198.51.100.254/32", text)

    def test_the_test_node_keeps_its_own_host_keys(self) -> None:
        plan = self.plan()
        paths = {file.path for file in plan.files}
        self.assertFalse(any(path.startswith("/etc/ssh/ssh_host_") for path in paths))
        # Held back as the key the preview compared, not as the target's own file.
        self.assertFalse(any(path.startswith("/etc/ssh/ssh_host_") for path in plan.left_out))

    def test_the_test_node_does_not_get_the_archived_node_s_own_keys(self) -> None:
        """Its fetch keys among them: they would let a test machine read the cluster's files."""

        files = {
            **FILES,
            "/root/.ssh/id_ed25519_example_pull": ("private\n", 0o600),
            "/root/.ssh/id_ed25519_example_pull.pub": ("ssh-ed25519 AAAA pull\n", 0o644),
        }
        test = restore_plan.build(self.source(files), "test", TARGET, PROFILE)
        new_vm = restore_plan.build(self.source(files), "new_vm", TARGET)

        self.assertFalse(
            any(file.path.startswith("/root/.ssh/id_") for file in test.files), test.files
        )
        self.assertTrue(self.untouched(new_vm, "/root/.ssh/id_ed25519_example_pull"))

    def test_the_test_node_gets_only_public_files_from_the_accounts_ssh(self) -> None:
        """Review 2026-11-05 R03: the VM can be any machine; no private key goes to it."""

        files = {
            **FILES,
            "/home/operator/.ssh/id_ed25519": ("private\n", 0o600),
            "/home/operator/.ssh/id_ed25519.pub": ("ssh-ed25519 AAAA operator\n", 0o644),
            "/home/operator/.ssh/jump_key": ("private\n", 0o600),
            "/home/operator/.ssh/known_hosts": ("host ssh-ed25519 AAAA\n", 0o644),
            "/root/.ssh/deploy_key": ("private\n", 0o600),
        }
        test = restore_plan.build(self.source(files), "test", TARGET, PROFILE)
        paths = {file.path for file in test.files}

        self.assertIn("/home/operator/.ssh/authorized_keys", paths)
        self.assertIn("/home/operator/.ssh/known_hosts", paths)
        for private in (
            "/home/operator/.ssh/id_ed25519",
            "/home/operator/.ssh/id_ed25519.pub",
            "/home/operator/.ssh/jump_key",
            "/root/.ssh/deploy_key",
        ):
            self.assertNotIn(private, paths)
        # What looks like a private key is named, so the preview shows it.
        self.assertIn("/home/operator/.ssh/id_ed25519", test.left_out)
        self.assertIn("/home/operator/.ssh/jump_key", test.left_out)
        self.assertIn("/root/.ssh/deploy_key", test.left_out)
        # A new VM gets all of it.
        new_vm = restore_plan.build(self.source(files), "new_vm", TARGET)
        self.assertTrue(self.untouched(new_vm, "/home/operator/.ssh/id_ed25519"))

    def test_the_test_node_does_not_get_the_fetch_keys_wherever_they_are(self) -> None:
        """The path is the archive's node.conf's, not a prefix: here /etc/haprion/keys/."""

        key = "/etc/haprion/keys/config-pull"
        files = {
            **FILES,
            "/etc/haprion/node.conf": (
                NODE_CONF.replace("/root/.ssh/id_ed25519_config_pull", key),
                0o600,
            ),
            key: ("private\n", 0o600),
        }
        test = restore_plan.build(self.source(files), "test", TARGET, PROFILE)
        self.assertNotIn(key, {file.path for file in test.files})
        self.assertIn(key, test.left_out)
        new_vm = restore_plan.build(self.source(files), "new_vm", TARGET)
        self.assertTrue(self.untouched(new_vm, key))

    def test_every_rewrite_is_listed(self) -> None:
        fields = {(r.path, r.field) for r in self.plan().rewrites}
        self.assertEqual(
            fields,
            {
                ("/etc/netplan/50-cloud-init.yaml", "match.macaddress"),
                ("/etc/netplan/50-cloud-init.yaml", "addresses"),
                ("/etc/hostname", "hostname"),
                ("/etc/hosts", "hostname"),
                ("/etc/keepalived/keepalived.conf", "unicast_src_ip"),
                ("/etc/keepalived/keepalived.conf", "virtual_ipaddress"),
                ("/etc/keepalived/keepalived.conf", "include"),
                ("/etc/keepalived/addresses.conf", "addresses"),
                ("/etc/ssh/sshd_config.d/05-haprion-listen.conf", "ListenAddress"),
            },
        )

    def test_sshd_listens_on_the_test_address_not_the_nodes(self) -> None:
        """R2 26-10-27 (F22): verbatim, the drop-in bound sshd to the production address."""

        plan = self.plan()
        listen = self.data(plan, "/etc/ssh/sshd_config.d/05-haprion-listen.conf")
        self.assertIn("ListenAddress 192.0.2.29\n", listen)
        self.assertNotIn("192.0.2.21", listen)
        rewrite = next(r for r in plan.rewrites if r.field == "ListenAddress")
        self.assertEqual((rewrite.old, rewrite.new), ("192.0.2.21", "192.0.2.29"))

    def test_a_listen_port_is_kept(self) -> None:
        files = {
            **FILES,
            "/etc/ssh/sshd_config.d/05-haprion-listen.conf": (
                "listenaddress 192.0.2.21:2222\n",
                0o644,
            ),
        }
        plan = restore_plan.build(self.source(files), "test", TARGET, PROFILE)
        listen = self.data(plan, "/etc/ssh/sshd_config.d/05-haprion-listen.conf")
        self.assertEqual(listen, "listenaddress 192.0.2.29:2222\n")

    def test_the_old_address_list_is_shown_without_its_comments(self) -> None:
        rewrite = next(r for r in self.plan().rewrites if r.path.endswith("addresses.conf"))
        self.assertEqual(rewrite.old, "192.0.2.30/24 dev eth0, 192.0.2.31/24 dev eth0")

    def test_a_test_address_outside_the_nodes_network_is_refused(self) -> None:
        profile = TestProfile(
            hostname="node-test",
            address=ipaddress.IPv4Interface("203.0.113.29/24"),
            vip=PROFILE.vip,
        )
        with self.assertRaisesRegex(PlanError, "not in the node's network"):
            restore_plan.build(self.source(), "test", TARGET, profile)


class Overwrite(Planning):
    """B183: the archive over the running node itself."""

    def live(self, **changes: object) -> Target:
        """The node as it reports itself: every archived file equal to the archive's."""

        source = self.source()
        same = Target(os_release=TARGET.os_release, interface="eth0", mac="02:00:00:00:00:0a")
        plan = restore_plan.build(source, "new_vm", same)
        hashes: dict[str, str | None] = {}
        for file in (*plan.files, *plan.network, *((plan.root_keys,) if plan.root_keys else ())):
            digest = restore_plan._digest(source, file)
            if digest is not None:
                hashes[file.path] = digest
        values: dict[str, object] = {
            "os_release": TARGET.os_release,
            "interface": TARGET.interface,
            "mac": "02:00:00:00:00:0a",
            "hashes": hashes,
            "listing": {
                "/etc/netplan": ("/etc/netplan/50-cloud-init.yaml",),
                "/etc/haprion": (
                    "/etc/haprion/node.conf",
                    "/etc/haprion/node-installation.json",
                ),
            },
            "installed": restore_plan.PRODUCT_PACKAGES,
        }
        values.update(changes)
        return Target(**values)  # type: ignore[arg-type]

    def test_a_node_equal_to_its_archive_changes_nothing(self) -> None:
        plan = restore_plan.build(self.source(), "overwrite", self.live())
        self.assertEqual(plan.changed, ())
        self.assertGreater(plan.unchanged, 0)
        self.assertEqual(plan.quarantined, ())
        self.assertTrue(plan.network_unchanged)
        self.assertEqual(plan.network, ())
        self.assertEqual(plan.packages, ())
        self.assertEqual(plan.keepalived, "start")
        self.assertEqual(plan.hostname, "node-a")

    def test_no_repository_file_is_written(self) -> None:
        plan = restore_plan.build(self.source(), "overwrite", self.live())
        self.assertFalse(any(f.path.startswith("/etc/apt/") for f in plan.files))

    def test_only_missing_product_packages_are_installed(self) -> None:
        live = self.live(installed=("haproxy", "keepalived", "openssh-server", "python3"))
        plan = restore_plan.build(self.source(), "overwrite", live)
        self.assertEqual(plan.packages, ("rsyslog", "rsync", "netplan.io"))

    def test_a_changed_file_is_named(self) -> None:
        live = self.live()
        live.hashes["/etc/keepalived/keepalived.conf"] = "0" * 64
        del live.hashes["/etc/default/haproxy"]
        plan = restore_plan.build(self.source(), "overwrite", live)
        self.assertEqual(plan.changed, ("/etc/default/haproxy", "/etc/keepalived/keepalived.conf"))

    def test_the_network_is_written_only_when_it_differs(self) -> None:
        live = self.live()
        live.hashes["/etc/netplan/50-cloud-init.yaml"] = "0" * 64
        plan = restore_plan.build(self.source(), "overwrite", live)
        self.assertFalse(plan.network_unchanged)
        self.assertEqual([f.path for f in plan.network], ["/etc/netplan/50-cloud-init.yaml"])
        self.assertIn("/etc/netplan/50-cloud-init.yaml", plan.changed)

    def test_an_extra_netplan_file_on_the_node_is_a_difference(self) -> None:
        live = self.live(
            listing={
                "/etc/netplan": (
                    "/etc/netplan/50-cloud-init.yaml",
                    "/etc/netplan/90-local.yaml",
                )
            }
        )
        live.hashes["/etc/netplan/90-local.yaml"] = "1" * 64
        plan = restore_plan.build(self.source(), "overwrite", live)
        self.assertFalse(plan.network_unchanged)
        self.assertIn("/etc/netplan/90-local.yaml", plan.changed)

    def test_the_netplan_is_compared_after_binding_to_the_nodes_mac(self) -> None:
        """The same node answers with the archive's MAC: no rewrite, nothing to write."""

        plan = restore_plan.build(self.source(), "overwrite", self.live())
        self.assertEqual(plan.rewrites, ())

    def test_what_the_archive_lacks_in_the_products_directories_goes_to_quarantine(self) -> None:
        listing = dict(self.live().listing)
        listing["/etc/haprion"] = (
            *listing["/etc/haprion"],
            "/etc/haprion/node.conf.replaced-20260101-000000",
            "/etc/haprion/stray",
            "/etc/haprion/stray/file",
        )
        listing["/etc/systemd/system/haproxy.service.d"] = (
            "/etc/systemd/system/haproxy.service.d/override.conf",
        )
        plan = restore_plan.build(self.source(), "overwrite", self.live(listing=listing))
        self.assertEqual(
            plan.quarantined,
            (
                "/etc/haprion/stray",
                "/etc/systemd/system/haproxy.service.d/override.conf",
            ),
        )
        # 04-node-prepare's rollback copies are the node's history and stay (B178).
        self.assertNotIn("/etc/haprion/node.conf.replaced-20260101-000000", plan.quarantined)
        # The bundle's own file is kept, not moved and written again.
        self.assertNotIn("/etc/haprion/node-installation.json", plan.quarantined)
        self.assertEqual(plan.equal_directories, restore_plan.PRODUCT_DIRECTORIES)

    def test_only_an_overwrite_summary_carries_the_comparison(self) -> None:
        overwrite = restore_plan.build(self.source(), "overwrite", self.live()).summary()
        self.assertEqual(overwrite["changed"], [])
        self.assertTrue(overwrite["network_unchanged"])
        new_vm = restore_plan.build(self.source(), "new_vm", TARGET).summary()
        self.assertNotIn("changed", new_vm)
        self.assertNotIn("quarantined", new_vm)

    def test_an_unknown_mode_is_refused(self) -> None:
        with self.assertRaises(PlanError):
            restore_plan.build(self.source(), "image", TARGET)  # type: ignore[arg-type]


class NetplanShapes(Planning):
    def test_two_addresses_are_refused(self) -> None:
        files = dict(FILES)
        files["/etc/netplan/50-cloud-init.yaml"] = (
            NETPLAN.replace("- 192.0.2.21/24", "- 192.0.2.21/24\n        - 192.0.2.23/24"),
            0o600,
        )
        with self.assertRaisesRegex(PlanError, "exactly one address"):
            restore_plan.build(self.source(files), "new_vm", TARGET)


if __name__ == "__main__":
    unittest.main()


class TheProductsFilesAreTheInstallersOwn(unittest.TestCase):
    def test_each_shared_directory_keeps_exactly_what_04_node_prepare_writes(self) -> None:
        text = NODE_PREPARE.read_text(encoding="utf-8")
        self.assertIn('install -o root -g root -m 440 "$tmp" /etc/sudoers.d/haprion-node', text)
        self.assertIn('sysctl_file="/etc/sysctl.d/60-haproxy.conf"', text)
        self.assertIn('SSHD_LISTEN="/etc/ssh/sshd_config.d/05-haprion-listen.conf"', text)
        #
        # sshd's own file stays the operator's; only the drop-in is the product's.
        #
        self.assertNotIn('/etc/ssh/sshd_config"', text)
        self.assertNotIn("/etc/ssh/sshd_config ", text)
        written = set(re.findall(r"/etc/(?:sudoers\.d|sysctl\.d|ssh/sshd_config\.d)/[\w.-]+", text))
        own = set().union(*restore_plan.SHARED_DIRECTORIES.values())
        self.assertEqual(written, own)
        # The agent writes the same drop-in where the restore's own listen file hid sshd.
        from haprion import restore_agent

        self.assertEqual(restore_agent.SSHD_LISTEN, restore_plan.SSHD_LISTEN)


class TheBundlesFilesAreTheEnableScriptsOwn(unittest.TestCase):
    def test_the_traffic_log_files_are_the_ones_haproxy_traffic_log_enable_writes(self) -> None:
        text = (BASE / "install/node/haprion-traffic-log-enable").read_text(encoding="utf-8")
        written = set(re.findall(r'^[A-Z_]+="(/etc/[^"]+)"$', text, re.MULTILINE))
        in_plan = {
            path for path in restore_plan.FROM_PACKAGE if not path.startswith("/etc/haprion/")
        }
        self.assertEqual(written, in_plan)


class TheAgentSparesWhatThePlanSpares(unittest.TestCase):
    def test_the_replaced_copy_pattern_is_the_same_on_both_sides(self) -> None:
        from haprion import restore_agent

        self.assertEqual(restore_agent.REPLACED.pattern, restore_plan.REPLACED.pattern)


class ANodesOwnNetplanFile(Planning):
    def test_a_key_netplan_accepts_twice_does_not_stop_the_restore(self) -> None:
        """Review 26-10-25, 1-02: netplan reads it, and the restore refused the archive."""

        repeated = NETPLAN.replace(
            "      set-name: eth0\n",
            "      set-name: eth0\n      dhcp4: false\n      dhcp4: false\n",
        )
        files = {**FILES, "/etc/netplan/50-cloud-init.yaml": (repeated, 0o600)}

        plan = restore_plan.build(self.source(files), "new_vm", TARGET)

        self.assertEqual(str(plan.address), "192.0.2.21/24")

    def test_a_file_that_is_not_yaml_says_why(self) -> None:
        files = {**FILES, "/etc/netplan/50-cloud-init.yaml": ("network: [\n", 0o600)}

        with self.assertRaisesRegex(PlanError, r"50-cloud-init.yaml: not valid YAML at line 2"):
            restore_plan.build(self.source(files), "new_vm", TARGET)
