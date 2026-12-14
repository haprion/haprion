"""The node refuses keepalived and rsyslog files that are not in a form the product writes (B592, N-01).

keepalived runs `script` and `notify_*` as root and rsyslog's `omprog` runs a
program as rsyslog's account, and both files come from whoever publishes to the
node. `install/node/haprion-node-guard` is the one rule, a whitelist of the
forms the generators write. Held here, in this order:

 * every form the generators can write passes, and the older ones too
 * every executable directive in the lists of the findings is refused, and so
   is a line that is not on the list at all
 * the deploy runs it before it writes anything and fails when a file is refused,
   when the guard is missing and when it breaks
 * the constants the guard keeps from the generators are the generators'
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType

from haprion import golden, ipvs_config, keepalived_conf, keepalived_fragment, rsyslog_forward
from haprion.cluster_settings import LogTarget
from haprion.config import Vip
from tests.test_ipvs_config import logs, produced
from tests.test_node_config_activation import DEPLOY, Node
from tests.test_node_keepalived_sync import Step

BASE = Path(__file__).resolve().parents[1]
SCRIPT = BASE / "install" / "node" / "haprion-node-guard"
REFUSAL = "not a form the product writes"


def load() -> ModuleType:
    loader = importlib.machinery.SourceFileLoader("haprion_node_guard", str(SCRIPT))
    spec = importlib.util.spec_from_loader("haprion_node_guard", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


GUARD = load()

PAIR = (("node-a", "192.0.2.11"), ("node-b", "192.0.2.12"))
TRIO = (*PAIR, ("node-c", "192.0.2.13"))
V6PAIR = (("node-a", "2001:db8::11"), ("node-b", "2001:db8::12"))


def node_file(
    nodes: tuple[tuple[str, str], ...] = PAIR, node: str = "node-a", interface: str | None = "eth0"
) -> str:
    return keepalived_conf.render("alpha", router_id=7, nodes=nodes, node=node, interface=interface)


def refused(kind: str, text: str) -> list[tuple[int, str]]:
    return [(finding.line, finding.directive) for finding in GUARD.check(kind, text)]


def insert(text: str, after: str, *lines: str) -> str:
    """`text` with `lines` put after the first line that is `after`."""

    old = text.split("\n")
    at = old.index(after) + 1
    return "\n".join([*old[:at], *lines, *old[at:]])


def replace_line(text: str, old: str, new: str) -> str:
    lines = text.split("\n")
    lines[lines.index(old)] = new
    return "\n".join(lines)


def keepalived_forms() -> dict[str, str]:
    """Every branch of `keepalived_conf.render`."""

    found = {}
    for label, nodes in (("alone", PAIR[:1]), ("pair", PAIR), ("trio", TRIO), ("v6", V6PAIR)):
        for node, _address in nodes:
            for interface in ("eth0", None):
                found[f"{label}/{node}/{interface}"] = node_file(nodes, node, interface)
    return found


def fragment_forms() -> dict[str, str]:
    vips = {
        "main": Vip("main", "192.0.2.10", source="192.0.2.20"),
        "second": Vip("second", "192.0.2.10"),
        "six": Vip("six", "2001:db8::10", source="2001:db8::20"),
    }
    sources = {"outbound": "192.0.2.35", "six-out": "2001:db8::35"}
    found = {"bare": keepalived_fragment.render(vips, sources)}
    for owner in ("192.0.2.10", "2001:db8::10"):
        for prefix in (None, 24, 32) if "." in owner else (None, 64, 128):
            for interface in (None, "eth0", "bond0.20"):
                found[f"{owner}/{prefix}/{interface}"] = keepalived_fragment.render(
                    vips,
                    sources,
                    prefix=prefix,
                    owner=owner if prefix else None,
                    interface=interface,
                )
    found["empty"] = keepalived_fragment.render({}, {})
    return found


def ipvs_forms() -> dict[str, str]:
    found = {"none": ipvs_config.render([]).file}
    health = (
        "{type: udp}",
        "{type: udp, fall: 4, interval: 1500ms}",
        "{type: tcp}",
        "{type: tcp, port: 601, interval: 3s}",
        "{type: disabled}",
    )
    for balance in ("roundrobin", "source", "firstAvailable"):
        for check in health:
            found[f"{balance}/{check}"] = produced(logs(balance=balance, health=check))
    found["two"] = produced(logs(), logs(port=515, name="audit", host="198.51.100.72"))
    found["v6"] = produced(logs(vip="v6", host="2001:db8::71"))
    return found


def rsyslog_forms() -> dict[str, str]:
    one = LogTarget("graylog", "192.0.2.20", 6514)
    found = {}
    for label, targets in (
        ("one", [one]),
        ("tls", [LogTarget("siem", "192.0.2.50", 6514, 512, True)]),
        ("v6", [LogTarget("six", "2001:db8::50", 514, 65536, True)]),
        (
            "three",
            [
                one,
                LogTarget("siem", "192.0.2.50", 6514, 64, True),
                LogTarget("a" * 24, "192.0.2.9", 1),
            ],
        ),
    ):
        for traffic in (True, False):
            found[f"{label}/{traffic}"] = rsyslog_forward.render(targets, traffic_logging=traffic)[
                rsyslog_forward.FILE
            ]
    return found


def golden_forms() -> dict[str, tuple[str, str]]:
    """The golden cases' own files, and the golden files under tests/golden/ as they are."""

    found: dict[str, tuple[str, str]] = {}
    for case in golden.cases():
        for name, text in golden.produced_ipvs(case).items():
            found[f"{case.name}/{name}"] = ("ipvs", text)
        for name, text in golden.produced_rsyslog(case).items():
            found[f"{case.name}/{name}"] = ("rsyslog", text)
    for path in sorted((BASE / "tests" / "golden").rglob("*.conf")):
        if path.name not in ("ipvs.conf", "forward.conf"):
            continue
        kind = "ipvs" if path.name == "ipvs.conf" else "rsyslog"
        found[str(path.relative_to(BASE))] = (kind, path.read_text(encoding="utf-8"))
    return found


class EveryFormTheGeneratorsWritePasses(unittest.TestCase):
    """B560: the generators' branches, counted, not one example."""

    def check_all(self, kind: str, forms: dict[str, str], at_least: int) -> None:
        self.assertGreaterEqual(len(forms), at_least)
        for label, text in forms.items():
            with self.subTest(label):
                self.assertEqual(refused(kind, text), [])

    def test_keepalived_conf(self) -> None:
        self.check_all("keepalived", keepalived_forms(), 16)

    def test_addresses(self) -> None:
        self.check_all("addresses", fragment_forms(), 20)

    def test_ipvs(self) -> None:
        self.check_all("ipvs", ipvs_forms(), 15)

    def test_rsyslog(self) -> None:
        self.check_all("rsyslog", rsyslog_forms(), 8)

    def test_the_golden_files(self) -> None:
        forms = golden_forms()
        self.assertTrue(any(label.endswith("ipvs.conf") for label in forms))
        self.assertTrue(any(label.endswith("forward.conf") for label in forms))
        for label, (kind, text) in forms.items():
            with self.subTest(label):
                self.assertEqual(refused(kind, text), [])

    def test_the_check_is_written_for_the_address_the_file_sends_from(self) -> None:
        text = node_file(PAIR, "node-b")
        self.assertIn("ip -o addr show to 192.0.2.12 |", text)
        other = text.replace("show to 192.0.2.12", "show to 192.0.2.11")
        self.assertEqual(
            refused("keepalived", other),
            [
                (
                    next(
                        number
                        for number, line in enumerate(other.split("\n"), 1)
                        if 'script "' in line
                    ),
                    "script",
                )
            ],
        )

    def test_a_v6_check_is_the_addresses_compressed_form(self) -> None:
        self.assertIn("show to 2001:db8::11 |", node_file(V6PAIR))


class TheOlderFormsPass(unittest.TestCase):
    """Measured with `git log -p` on the four generators (26-12-14): what a revert can install."""

    def test_keepalived_before_the_own_address_check_has_neither_script_nor_track(self) -> None:
        # B484 added `vrrp_script own_address` and `track_script`; before it the file was the rest.
        text = node_file()
        lines = text.split("\n")
        start = lines.index("vrrp_script own_address {")
        old = lines[:start] + lines[start + 7 :]
        old = [line for line in old if line not in ("    track_script {", "        own_address")]
        # the closing brace of track_script goes with it
        at = old.index("    virtual_ipaddress {")
        del old[at + 3]
        text = "\n".join(old)
        self.assertNotIn("script", text.replace("script_user", "").replace("script_security", ""))
        self.assertEqual(refused("keepalived", text), [])

    def test_the_first_mark_was_never_installed_and_is_refused(self) -> None:
        # "# Written by Haprion (B313)." was in no tag that a node installed from (3aba59939 moved it
        # ten minutes later, in the same release): a file with it is not the product's now.
        text = node_file().replace(keepalived_conf.MARK, "# Written by Haprion (B313).", 1)
        self.assertEqual(refused("keepalived", text), [(1, "#")])

    def test_ipvs_before_the_object_line_and_the_weights(self) -> None:
        text = produced(logs(balance="firstAvailable"))
        old = re.sub(r"^# object .*\n", "# logs\n", text, flags=re.MULTILINE)
        old = re.sub(r"^ +weight \d+\n", "", old, flags=re.MULTILINE)
        self.assertNotEqual(old, text)
        self.assertEqual(refused("ipvs", old), [])

    def test_the_address_list_before_prefix_and_device(self) -> None:
        # 26-09-01: `    192.0.2.10  # vip main` and nothing more.
        old = (
            keepalived_fragment.HEADER
            + "    192.0.2.10  # vip main\n    192.0.2.20  # default source for vip main\n"
        )
        self.assertEqual(refused("addresses", old), [])

    def test_rsyslog_before_the_origin_test_and_the_memory_room(self) -> None:
        text = rsyslog_forms()["one/True"]
        old = text.replace(' and $!haprion!origin == "haproxy"', "")
        old = re.sub(
            r"^ +queue\.(size|highWatermark|lowWatermark)=.*\n", "", old, flags=re.MULTILINE
        )
        self.assertNotEqual(old, text)
        self.assertEqual(refused("rsyslog", old), [])

    def test_restore_plan_leaves_the_files_of_a_test_restore_to_the_deploy_that_skips_them(
        self,
    ) -> None:
        # `restore_plan._keepalived_test` removes the address list's include and writes a bare
        # address; that file is read by no deploy (`test_restore` returns before the guard), see
        # TheDeployRunsIt.
        self.assertIn("test_restore && return 0", DEPLOY.read_text())


EXECUTABLE_KEEPALIVED = {
    "script": ['    script "/tmp/x"'],
    "notify": ['    notify "/tmp/x"'],
    "notify_master (other)": ['    notify_master "/tmp/x MASTER"'],
    "notify_master (chained)": [
        '    notify_master "/usr/sbin/haprion-keepalived-state MASTER; id"'
    ],
    "notify_up": ['    notify_up "/tmp/x"'],
    "notify_down": ['    notify_down "/tmp/x"'],
    "notify_stop": ['    notify_stop "/tmp/x"'],
    "notify_master_rx_lower_pri": ['    notify_master_rx_lower_pri "/tmp/x"'],
    "notify_deleted": ['    notify_deleted "/tmp/x"'],
    "quorum_up": ['    quorum_up "/tmp/x"'],
    "quorum_down": ['    quorum_down "/tmp/x"'],
    "notify_fifo_script": ['    notify_fifo_script "/tmp/x"'],
    "notify_fifo": ["    notify_fifo /tmp/x"],
    "notify_master_fifo_script": ['    notify_master_fifo_script "/tmp/x"'],
    "notify_group_fifo_script": ['    notify_group_fifo_script "/tmp/x"'],
    "track_process": ["    track_process {", "        x", "    }"],
    "misc_path": ['    misc_path "/tmp/x"'],
    "$ macro": ["$X = /tmp/x"],
    "@ condition": ['@main notify_master "/tmp/x"'],
    "@ condition indented": ["    @main state MASTER"],
    "foreign include": ["include /tmp/x.conf"],
    "include of a glob": ["include /etc/keepalived/*.conf"],
    "ipvs include inside the instance": [f"    include {keepalived_conf.IPVS}"],
}


class EveryExecutableKeepalivedDirectiveIsRefused(unittest.TestCase):
    def test_each_in_the_top_level_and_in_each_block(self) -> None:
        text = node_file()
        anchors = {
            "top": "global_defs {",
            "global": "global_defs {",
            "script": "vrrp_script own_address {",
            "instance": "    nopreempt",
        }
        for label, lines in EXECUTABLE_KEEPALIVED.items():
            for where, anchor in anchors.items():
                with self.subTest(label, where=where):
                    bad = insert(text, anchor, *lines)
                    found = refused("keepalived", bad)
                    self.assertTrue(found, bad)
                    # the first line of what was put in is named by its directive
                    self.assertIn(
                        GUARD.directive_of(lines[0]), [directive for _line, directive in found]
                    )

    def test_a_whole_misc_check(self) -> None:
        bad = insert(
            node_file(),
            "global_defs {",
            "    MISC_CHECK {",
            '        misc_path "/tmp/x"',
            "    }",
        )
        found = refused("keepalived", bad)
        self.assertEqual(
            {directive for _line, directive in found}, {"MISC_CHECK", "misc_path", "}"}
        )

    def test_the_product_s_own_script_is_not_an_open_door(self) -> None:
        text = node_file()
        for old, new in (
            ('    script "', '    script "/tmp/x; '),
            ("grep -q .'", "grep -q .; id'"),
            ("ip -o addr", "id; ip -o addr"),
        ):
            with self.subTest(new):
                changed = text.replace(old, new, 1)
                self.assertEqual([d for _l, d in refused("keepalived", changed)], ["script"])

    def test_two_scripts_even_when_both_are_the_product_s(self) -> None:
        text = node_file()
        lines = text.split("\n")
        start = lines.index("vrrp_script own_address {")
        doubled = "\n".join([*lines[: start + 6], *lines[start : start + 6], *lines[start + 6 :]])
        self.assertTrue(refused("keepalived", doubled))

    def test_the_script_for_another_address_than_the_file_sends_from(self) -> None:
        text = node_file(PAIR, "node-a")
        other = text.replace("show to 192.0.2.11", "show to 192.0.2.12")
        self.assertEqual([d for _l, d in refused("keepalived", other)], ["script"])

    def test_a_script_without_a_source_address_to_hold_it_to(self) -> None:
        text = node_file().replace("    unicast_src_ip 192.0.2.11\n", "")
        self.assertTrue(refused("keepalived", text))

    def test_a_file_that_is_not_the_products_mark_first(self) -> None:
        for text in ("\n" + node_file(), node_file().split("\n", 1)[1], "# mine\n" + node_file()):
            with self.subTest(text[:30]):
                self.assertTrue(refused("keepalived", text))

    def test_a_second_instance_and_a_missing_one(self) -> None:
        text = node_file()
        self.assertTrue(
            refused(
                "keepalived", text + text.split("vrrp_instance", 1)[1].join(["vrrp_instance", ""])
            )
        )
        self.assertTrue(refused("keepalived", keepalived_conf.MARK + "\n"))

    def test_a_block_left_open_or_closed_too_often(self) -> None:
        text = node_file()
        self.assertTrue(refused("keepalived", text + "}\n"))
        self.assertTrue(refused("keepalived", text.rstrip("\n").rsplit("}", 1)[0]))

    def test_indentation_and_trailing_space_are_part_of_the_form(self) -> None:
        text = node_file()
        for old, new in (
            ("    nopreempt", "  nopreempt"),
            ("    nopreempt", "\tnopreempt"),
            ("    nopreempt", "    nopreempt "),
            ("    nopreempt", "     nopreempt"),
        ):
            with self.subTest(repr(new)):
                self.assertTrue(refused("keepalived", text.replace(old, new, 1)))

    def test_what_is_a_keepalived_value_and_not_an_address_or_number(self) -> None:
        text = node_file()
        for old, new in (
            ("unicast_src_ip 192.0.2.11", "unicast_src_ip 192.0.2.11%eth0"),
            ("unicast_src_ip 192.0.2.11", "unicast_src_ip fe80::1%eth0"),
            ("unicast_src_ip 192.0.2.11", "unicast_src_ip $ADDR"),
            ("        192.0.2.12\n", "        192.0.2.12 192.0.2.13\n"),
            ("priority 100", "priority 1000"),
            ("virtual_router_id 7", "virtual_router_id 0"),
            ("interface eth0", "interface eth0;id"),
            ("interface eth0", "interface abcdefghijklmnop"),
            ("state BACKUP", "state MASTER"),
            ("advert_int 1", "advert_int 0"),
            ("script_user root", "script_user nobody"),
        ):
            with self.subTest(new):
                self.assertTrue(refused("keepalived", text.replace(old, new, 1)))

    def test_a_cluster_name_that_is_a_directive(self) -> None:
        text = node_file().replace("vrrp_instance alpha {", "vrrp_instance a;b {")
        self.assertTrue(refused("keepalived", text))


class TheAddressListAndTheIpvsFile(unittest.TestCase):
    def test_nothing_but_addresses_in_the_list(self) -> None:
        good = keepalived_fragment.render({"main": Vip("main", "192.0.2.10")}, {}, interface="eth0")
        for line in (
            "    192.0.2.50 label eth0:1  # x",
            "    192.0.2.50 scope global  # x",
            "    192.0.2.50",
            "    192.0.2.50  # $X",
            "    192.0.2.50  # a \\",
            '    notify_up "/tmp/x"',
            "    include /tmp/x",
            "    include /etc/keepalived/addresses.conf",
            "    $X = 1",
            "    @main 192.0.2.50  # x",
            "    192.0.2.50/33  # x",
            "    2001:db8::1/129  # x",
            "    192.0.2.50%eth0  # x",
            "    192.0.2.50 dev eth0 x  # x",
            "  192.0.2.50  # x",
            "global_defs {",
            "    }",
            "    MISC_CHECK {",
        ):
            with self.subTest(line):
                self.assertTrue(refused("addresses", good + line + "\n"))

    def test_the_ipvs_directives_that_run_something_or_are_not_the_products(self) -> None:
        text = produced(logs())
        for anchor, lines in (
            ("virtual_server 192.0.2.10 514 {", ["    notify_up /tmp/x"]),
            ("virtual_server 192.0.2.10 514 {", ["    quorum_up /tmp/x"]),
            ("virtual_server 192.0.2.10 514 {", ["    quorum_down /tmp/x"]),
            ("virtual_server 192.0.2.10 514 {", ["    sorry_server 192.0.2.99 514"]),
            ("virtual_server 192.0.2.10 514 {", ["    include /tmp/x"]),
            ("virtual_server 192.0.2.10 514 {", ["    persistence_timeout 30"]),
            ("    real_server 198.51.100.71 514 {", ["        notify_up /tmp/x"]),
            ("    real_server 198.51.100.71 514 {", ["        notify_down /tmp/x"]),
            (
                "    real_server 198.51.100.71 514 {",
                ["        MISC_CHECK {", '            misc_path "/tmp/x"', "        }"],
            ),
            ("    real_server 198.51.100.71 514 {", ["        SMTP_CHECK {", "        }"]),
            ("    real_server 198.51.100.71 514 {", ["        HTTP_GET {", "        }"]),
            ("        UDP_CHECK {", ["            script /tmp/x"]),
            ("        UDP_CHECK {", ["            misc_path /tmp/x"]),
        ):
            with self.subTest(lines[0]):
                bad = insert(text, anchor, *lines)
                self.assertTrue(refused("ipvs", bad), bad)
        self.assertTrue(refused("ipvs", "include /tmp/x\n"))
        self.assertTrue(refused("ipvs", "$X = 1\n"))
        self.assertTrue(refused("ipvs", "@main virtual_server 192.0.2.10 514 {\n}\n"))
        self.assertTrue(refused("ipvs", "vrrp_script x {\n    script /tmp/x\n}\n"))
        self.assertTrue(refused("ipvs", "global_defs {\n    script_user root\n}\n"))

    def test_a_virtual_server_with_a_zone_or_a_port_out_of_range(self) -> None:
        text = produced(logs())
        for old, new in (
            ("virtual_server 192.0.2.10 514", "virtual_server 192.0.2.10%eth0 514"),
            ("virtual_server 192.0.2.10 514", "virtual_server 192.0.2.10 70000"),
            ("real_server 198.51.100.71 514", "real_server 198.51.100.71 0"),
            ("lvs_sched rr", "lvs_sched wlc"),
            ("lvs_method NAT", "lvs_method DR"),
            ("protocol UDP", "protocol TCP"),
        ):
            with self.subTest(new):
                self.assertTrue(refused("ipvs", text.replace(old, new, 1)))
        self.assertEqual(refused("ipvs", text), [])


EXECUTABLE_RSYSLOG = {
    "module load": ['module(load="omprog")'],
    "module load (imuxsock)": ['module(load="imuxsock")'],
    "$ModLoad": ["$ModLoad omprog"],
    "$IncludeConfig": ["$IncludeConfig /tmp/x.conf"],
    "include()": ['include(file="/tmp/x.conf")'],
    "include() glob": ['include(file="/etc/rsyslog.d/*.conf")'],
    "omprog action": ['action(type="omprog" binary="/tmp/x")'],
    "omfile action": ['action(type="omfile" file="/tmp/x")'],
    "omfwd action by itself": ['action(type="omfwd" target="192.0.2.1" port="1")'],
    "legacy program": ["*.* ^/tmp/x"],
    "legacy program (selector)": [':msg, contains, "x" ^/tmp/x'],
    "pipe": ["*.* |/tmp/fifo"],
    "file action": ["*.* /tmp/x"],
    "file action (dash)": ["*.* -/tmp/x"],
    "forward legacy": ["*.* @192.0.2.1"],
    "$WorkDirectory": ["$WorkDirectory /tmp"],
    "$ActionQueueFileName": ["$ActionQueueFileName x"],
    "global()": ['global(workDirectory="/tmp")'],
    "ruleset": ['ruleset(name="x") {', "}"],
    "call": ["call x"],
    "set": ['set $!x = "y";'],
    "legacy continuation in a comment": ["# x \\"],
    "stop alone at the top": ["stop"],
    "$ macro": ['$template x,"y"'],
    "exec through omprog parameter": ['    binary="/tmp/x"'],
}


class EveryExecutableRsyslogDirectiveIsRefused(unittest.TestCase):
    def test_each_at_the_top_and_in_the_block(self) -> None:
        text = rsyslog_forms()["one/True"]
        head = next(line for line in text.split("\n") if line.startswith("if ("))
        for label, lines in EXECUTABLE_RSYSLOG.items():
            for where, anchor in (("top", head), ("block", head)):
                with self.subTest(label, where=where):
                    bad = (
                        insert(text, anchor, *lines) if where == "block" else lines[0] + "\n" + text
                    )
                    self.assertTrue(refused("rsyslog", bad), bad)

    def test_the_action_made_into_something_else(self) -> None:
        text = rsyslog_forms()["one/True"]
        for old, new in (
            ('type="omfwd"', 'type="omprog"'),
            ('type="omfwd"', 'type="omfile"'),
            ('type="omfwd"', 'type="omfwd" binary="/tmp/x"'),
            ('protocol="tcp"', 'protocol="udp"'),
            ('port="6514"', 'port="0"'),
            ('target="192.0.2.20"', 'target="example.com"'),
            ('target="192.0.2.20"', 'target="192.0.2.20%eth0"'),
            ('template="haprion-forward"', 'template="other"'),
            ('queue.filename="haprion-graylog"', 'queue.filename="../etc/x"'),
            ('queue.filename="haprion-graylog"', 'queue.filename="haprion-other"'),
            ('queue.filename="haprion-graylog"', 'queue.spoolDirectory="/tmp"'),
            ('queue.type="LinkedList"', 'queue.type="Direct"'),
            ('queue.maxDiskSpace="1024m"', 'queue.maxDiskSpace="1024m" queue.dequeueBatchSize="1"'),
            (
                'queue.saveOnShutdown="on"',
                'queue.saveOnShutdown="on"\n           action.execOnlyOnce="1"',
            ),
            ('name="haprion-graylog"', 'name="x"'),
        ):
            with self.subTest(new):
                bad = text.replace(old, new, 1)
                self.assertNotEqual(bad, text)
                self.assertTrue(refused("rsyslog", bad), bad)

    def test_an_action_that_is_cut_short_or_has_a_parameter_twice(self) -> None:
        text = rsyslog_forms()["one/True"]
        self.assertTrue(
            refused("rsyslog", text.replace('           queue.type="LinkedList"\n', ""))
        )
        self.assertTrue(
            refused(
                "rsyslog",
                text.replace(
                    '           protocol="tcp"\n',
                    '           protocol="tcp"\n           protocol="tcp"\n',
                ),
            )
        )
        self.assertTrue(refused("rsyslog", text.replace("\n}\n", "\n")))
        tls = rsyslog_forms()["tls/True"]
        self.assertTrue(refused("rsyslog", tls.replace('           StreamDriverMode="1"\n', "")))

    def test_the_template_and_the_condition_are_exact(self) -> None:
        text = rsyslog_forms()["one/True"]
        for old, new in (
            ('$programname == "haproxy-traffic"', '$programname == "other"'),
            ("%msg:2:$:drop-last-lf%", "%msg:2:$:drop-last-lf%%$!x%"),
            ('template(name="haprion-forward"', 'template(name="x"'),
            (' type="string"', ' type="plugin"'),
        ):
            with self.subTest(new):
                self.assertTrue(refused("rsyslog", text.replace(old, new, 1)))


class WhatIsNotATextFile(unittest.TestCase):
    def run_guard(self, kind: str, content: bytes | None) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "file"
            if content is not None:
                path.write_bytes(content)
            return subprocess.run(
                [sys.executable, str(SCRIPT), kind, str(path), "keepalived/addresses.conf"],
                capture_output=True,
                text=True,
                check=False,
            )

    def test_unreadable_binary_nul_cr_tab_and_no_final_newline_are_refused(self) -> None:
        for content in (
            None,
            b"\xff\xfe\n",
            b"    192.0.2.1  # a\x00\n",
            b"    192.0.2.1  # a\r\n",
            b"\t192.0.2.1  # a\n",
            b"    192.0.2.1  # a",
        ):
            with self.subTest(content):
                done = self.run_guard("addresses", content)
                self.assertEqual(done.returncode, 1)
                self.assertIn("keepalived/addresses.conf", done.stderr)

    def test_an_empty_file_is_refused_for_keepalived_and_fine_for_a_list(self) -> None:
        self.assertEqual(self.run_guard("addresses", b"").returncode, 1)  # no final newline
        self.assertEqual(self.run_guard("addresses", b"\n").returncode, 0)
        self.assertEqual(self.run_guard("keepalived", b"\n").returncode, 1)

    def test_usage(self) -> None:
        for argv in ([], ["addresses"], ["nope", "x"], ["addresses", "x", "y", "z"]):
            done = subprocess.run(
                [sys.executable, str(SCRIPT), *argv], capture_output=True, text=True, check=False
            )
            self.assertEqual(done.returncode, 2, argv)

    def test_the_refusal_names_file_line_and_directive_and_what_to_do(self) -> None:
        bad = insert(node_file(), "    nopreempt", '    notify_up "/tmp/x"')
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "x"
            path.write_text(bad)
            done = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "keepalived",
                    str(path),
                    "keepalived/node-node-a.conf",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(done.returncode, 1)
        line = bad.split("\n").index('    notify_up "/tmp/x"') + 1
        self.assertIn(
            f"ERROR: keepalived/node-node-a.conf:{line}: notify_up: {REFUSAL}.", done.stderr
        )
        self.assertIn("update the node package (haprion-node)", done.stderr)
        self.assertEqual(done.stdout, "")

    def test_a_directive_made_of_odd_characters_is_not_echoed_as_it_is(self) -> None:
        self.assertEqual(GUARD.directive_of("\x1b[31mred"), "??31mred")
        self.assertEqual(len(GUARD.directive_of("x" * 500)), 40)

    def test_many_findings_are_cut_in_the_report_not_in_the_check(self) -> None:
        text = "".join(f"    notify_{n} /tmp/x\n" for n in range(30))
        self.assertEqual(len(GUARD.check("addresses", text)), 30)
        done = self.run_guard("addresses", text.encode())
        self.assertEqual(done.stderr.count(REFUSAL), GUARD.MAX_REPORTED)
        self.assertIn("and 20 more", done.stderr)


class TheGuardKeepsTheGeneratorsConstants(unittest.TestCase):
    def test_each_one(self) -> None:
        self.assertEqual(GUARD.MARK, keepalived_conf.MARK)
        self.assertEqual(GUARD.INTERFACE_FROM_NODE, keepalived_conf.INTERFACE_FROM_NODE)
        self.assertEqual(GUARD.ADDRESSES, keepalived_conf.ADDRESSES)
        self.assertEqual(GUARD.IPVS, keepalived_conf.IPVS)
        self.assertEqual(GUARD.STATE_HELPER, keepalived_conf.STATE_HELPER)
        self.assertEqual(GUARD.SOURCE_CHECK, keepalived_conf.SOURCE_CHECK)
        self.assertEqual(GUARD.SOURCE_COMMAND, keepalived_conf.SOURCE_COMMAND)
        self.assertEqual(GUARD.FORWARD_TEMPLATE, rsyslog_forward.TEMPLATE)
        self.assertEqual(GUARD.SYSTEM_CA, rsyslog_forward.SYSTEM_CA)

    def test_the_interface_pattern_is_the_models(self) -> None:
        from haprion.config import INTERFACE

        self.assertEqual(GUARD.INTERFACE, INTERFACE.pattern.strip("^$"))

    def test_the_deploy_knows_the_marks_it_hands_the_guard(self) -> None:
        self.assertIn(f'KEEPALIVED_MARK="{keepalived_conf.MARK}"', DEPLOY.read_text())

    def test_the_guard_is_a_script_of_the_node_package(self) -> None:
        from haprion.node_package import CONTENTS

        self.assertEqual(
            CONTENTS["usr/sbin/haprion-node-guard"], ("install/node/haprion-node-guard", 0o755)
        )
        self.assertTrue(SCRIPT.stat().st_mode & 0o100)


class RealGuardStep(Step):
    """`sync_keepalived` and the files it stages, with the guard as it is."""

    def setUp(self) -> None:
        super().setUp()
        (self.root / "bin" / "guard").write_text(
            f'#!/bin/sh\nexec {sys.executable} {SCRIPT} "$@"\n'
        )
        self.node = self.root / "release" / "keepalived" / "node-node-a.conf"
        self.ipvs = self.root / "release" / "keepalived" / "ipvs.conf"

    def run_sync(self, **environment: str) -> tuple[int, str]:
        # `node_name` is the host name where node.conf names none.
        (self.root / "bin" / "hostname").write_text("#!/bin/sh\necho node-a\n")
        (self.root / "bin" / "hostname").chmod(0o755)
        return self.run_step("sync_keepalived", **environment)

    def put(self, **files: str) -> None:
        for path, text in (
            (self.node, files.get("conf")),
            (self.published, files.get("addresses")),
            (self.ipvs, files.get("ipvs")),
        ):
            if text is not None:
                path.write_text(text)


class TheKeepalivedStepRunsIt(RealGuardStep):
    PRODUCT_ADDRESSES = keepalived_fragment.render(
        {"main": Vip("main", "192.0.2.10")}, {}, interface="eth0"
    )

    def test_the_product_s_three_files_are_installed(self) -> None:
        self.put(
            conf=node_file(),
            addresses=self.PRODUCT_ADDRESSES,
            ipvs=ipvs_config.render([]).file,
        )
        code, output = self.run_sync()
        self.assertEqual(code, 0, output)
        self.assertEqual(self.conf.read_text().strip(), node_file().strip())
        self.assertEqual(self.installed.read_text(), self.PRODUCT_ADDRESSES)
        self.assertIn("keepalived --config-test", self.calls())

    def test_one_refused_file_installs_none_of_the_three(self) -> None:
        self.put(
            conf=node_file(),
            addresses=self.PRODUCT_ADDRESSES + '    notify_up "/tmp/x"\n',
            ipvs=produced(logs()),
        )
        code, output = self.run_sync()
        self.assertEqual(code, 1, output)
        self.assertIn("keepalived/addresses.conf:", output)
        self.assertIn(REFUSAL, output)
        self.assertFalse(self.conf.exists())
        self.assertFalse(self.installed.exists())
        self.assertFalse((self.root / "etc" / "ipvs.conf").exists())
        self.assertEqual(self.calls(), "")

    def test_all_the_refused_files_are_named_together(self) -> None:
        self.put(
            conf=insert(node_file(), "    nopreempt", '    notify_up "/tmp/x"'),
            addresses='    notify_up "/tmp/x"\n',
            ipvs="include /tmp/x\n",
        )
        code, output = self.run_sync()
        self.assertEqual(code, 1)
        for name in (
            "keepalived/node-node-a.conf",
            "keepalived/addresses.conf",
            "keepalived/ipvs.conf",
        ):
            self.assertIn(f"{name}:", output)
        self.assertEqual(self.calls(), "")

    def test_a_file_the_node_has_installed_already_is_refused_again(self) -> None:
        """The no-change run calls this step on the release that is current."""

        bad = self.PRODUCT_ADDRESSES + '    notify_up "/tmp/x"\n'
        self.put(addresses=bad)
        self.installed.write_text(bad)
        code, output = self.run_sync()
        self.assertEqual(code, 1, output)
        self.assertEqual(self.installed.read_text(), bad)  # not touched, and not reported as fine

    def test_a_person_s_keepalived_conf_is_not_held_to_the_product_s_form(self) -> None:
        self.conf.write_text("vrrp_instance mine {\n    notify_master /tmp/mine\n}\n")
        self.put(
            conf=insert(node_file(), "    nopreempt", '    notify_up "/tmp/x"'),
            addresses=self.PRODUCT_ADDRESSES,
        )
        code, output = self.run_sync()
        self.assertEqual(code, 0, output)
        self.assertIn("written by a person", output)
        self.assertIn("notify_master /tmp/mine", self.conf.read_text())

    def test_but_its_address_list_and_ipvs_file_are_(self) -> None:
        self.conf.write_text("vrrp_instance mine {\n}\n")
        self.put(conf=node_file(), addresses='    notify_up "/tmp/x"\n')
        code, output = self.run_sync()
        self.assertEqual(code, 1, output)
        self.assertFalse(self.installed.exists())
        self.assertEqual(self.calls(), "")

    def test_a_product_file_whose_mark_is_the_installed_one_is_replaced_only_when_it_passes(
        self,
    ) -> None:
        self.conf.write_text(keepalived_conf.MARK + "\nold\n")
        self.put(conf=insert(node_file(), "    nopreempt", '    notify_up "/tmp/x"'))
        code, output = self.run_sync()
        self.assertEqual(code, 1, output)
        self.assertEqual(self.conf.read_text(), keepalived_conf.MARK + "\nold\n")

    def test_a_test_restore_reads_none_of_them(self) -> None:
        marker = self.root / "test-restore"
        marker.write_text("x")
        self.put(conf=insert(node_file(), "    nopreempt", '    notify_up "/tmp/x"'))
        code, output = self.run_step(f'test_restore() {{ [[ -e "{marker}" ]]; }}\nsync_keepalived')
        self.assertEqual(code, 0, output)
        self.assertFalse(self.conf.exists())


class TheDeployRunsIt(Node):
    """`haprion-pull-deploy` itself, with the real guard in place of the stub the other cases use."""

    def setUp(self) -> None:
        super().setUp()
        (self.bin / "guard-stub").write_text(f'#!/bin/sh\nexec {sys.executable} {SCRIPT} "$@"\n')
        hostname = self.bin / "hostname"
        hostname.write_text("#!/bin/sh\necho node-a\n")
        hostname.chmod(0o755)
        for name in ("keepalived", "rsyslogd"):
            stub = self.bin / name
            stub.write_text('#!/bin/sh\necho "$(basename "$0") $*" >> "$RECORD"\nexit 0\n')
            stub.chmod(0o755)
        self.keepalived_dir = self.offered / "keepalived"
        self.keepalived_dir.mkdir()
        self.installed_conf = self.root / "keepalived.conf"
        self.installed_addresses = self.root / "addresses.conf"
        self.old_hash = self.read_release()["hash"]

    def calls(self) -> list[str]:
        return self.record.read_text().splitlines() if self.record.exists() else []

    def assert_nothing_changed(self, output: str) -> None:
        self.assertEqual(self.read_release()["hash"], self.old_hash, output)
        self.assertEqual(self.reloads(), 0, output)
        self.assertFalse([call for call in self.calls() if call.startswith("keepalived")], output)
        self.assertFalse([call for call in self.calls() if call.startswith("rsyslogd")], output)
        self.assertFalse(self.installed_addresses.exists())

    def test_a_hostile_keepalived_conf_fails_the_deploy_and_changes_nothing(self) -> None:
        (self.keepalived_dir / "node-node-a.conf").write_text(
            insert(node_file(), "    nopreempt", '    notify_master "/tmp/x"')
        )
        (self.keepalived_dir / "addresses.conf").write_text(
            keepalived_fragment.render({"main": Vip("main", "192.0.2.10")}, {})
        )
        self.installed_conf.write_text(keepalived_conf.MARK + "\nold\n")
        code, output = self.deploy()
        self.assertEqual(code, 1, output)
        self.assertIn("keepalived/node-node-a.conf:", output)
        self.assertIn("notify_master", output)
        self.assertIn(REFUSAL, output)
        self.assert_nothing_changed(output)
        self.assertEqual(self.installed_conf.read_text(), keepalived_conf.MARK + "\nold\n")

    def test_a_hostile_address_list_beside_a_person_s_keepalived_conf(self) -> None:
        self.installed_conf.write_text("vrrp_instance mine {\n}\n")
        (self.keepalived_dir / "addresses.conf").write_text(
            '    192.0.2.1  # x\n    notify_up "/tmp/x"\n'
        )
        code, output = self.deploy()
        self.assertEqual(code, 1, output)
        self.assertIn("keepalived/addresses.conf:2: notify_up", output)
        self.assert_nothing_changed(output)

    def test_a_hostile_ipvs_file(self) -> None:
        self.installed_conf.write_text("vrrp_instance mine {\n}\n")
        (self.keepalived_dir / "ipvs.conf").write_text(
            "virtual_server 192.0.2.1 514 {\n    notify_up /tmp/x\n}\n"
        )
        code, output = self.deploy()
        self.assertEqual(code, 1, output)
        self.assertIn("keepalived/ipvs.conf:2: notify_up", output)
        self.assert_nothing_changed(output)

    def test_a_hostile_rsyslog_file_is_refused_before_rsyslogd_is_asked(self) -> None:
        (self.offered / "rsyslog").mkdir()
        text = rsyslog_forms()["one/True"].replace(
            'type="omfwd"', 'type="omprog" binary="/tmp/x"', 1
        )
        (self.offered / "rsyslog" / "forward.conf").write_text(text)
        code, output = self.deploy()
        self.assertEqual(code, 1, output)
        self.assertIn("rsyslog/forward.conf:", output)
        self.assertIn(REFUSAL, output)
        self.assert_nothing_changed(output)

    def test_the_product_s_rsyslog_file_gets_past_the_guard(self) -> None:
        (self.offered / "rsyslog").mkdir()
        (self.offered / "rsyslog" / "forward.conf").write_text(rsyslog_forms()["tls/False"])
        code, output = self.deploy()
        self.assertEqual(code, 1, output)
        self.assertNotIn(REFUSAL, output)
        # The node here is not prepared for log forwarding: the step after the guard said so.
        self.assertIn("not prepared for it", output)

    def test_a_missing_guard_fails_the_deploy(self) -> None:
        (self.bin / "guard-stub").unlink()
        self.installed_conf.write_text("vrrp_instance mine {\n}\n")
        (self.keepalived_dir / "addresses.conf").write_text("    192.0.2.1  # x\n")
        code, output = self.deploy()
        self.assertEqual(code, 1, output)
        self.assert_nothing_changed(output)

    def test_a_guard_that_breaks_fails_the_deploy_whatever_it_prints(self) -> None:
        for body in ("exit 3", 'echo "Traceback" >&2; exit 1', "kill -KILL $$"):
            with self.subTest(body):
                (self.bin / "guard-stub").write_text(f"#!/bin/sh\n{body}\n")
                self.installed_conf.write_text("vrrp_instance mine {\n}\n")
                (self.keepalived_dir / "addresses.conf").write_text("    192.0.2.1  # x\n")
                code, output = self.deploy()
                self.assertEqual(code, 1, output)
                self.assert_nothing_changed(output)

    def test_a_missing_guard_does_not_pass_a_release_without_keepalived_or_rsyslog_files(
        self,
    ) -> None:
        (self.bin / "guard-stub").unlink()
        code, output = self.deploy()
        self.assertEqual(code, 0, output)

    def test_the_guard_runs_before_keepalived_s_own_test(self) -> None:
        text = DEPLOY.read_text()
        self.assertLess(
            text.index('guard_keepalived_release "$CURRENT" || return 1'),
            text.index("activate_keepalived\n}"),
        )
        validate = text[text.index("validate_rsyslog_candidate() {") :]
        self.assertLess(validate.index("guard_file rsyslog"), validate.index("-N1"))
        sync = text[text.index("sync_rsyslog_forward() {") :]
        self.assertLess(sync.index("guard_file rsyslog"), sync.index("install -m 644"))
        self.assertLess(sync.index("guard_file rsyslog"), sync.index('rm -f "$kept"'))
        candidate = text[text.index("validate_ipvs_candidate() {") :]
        self.assertLess(
            candidate.index("guard_keepalived_release"), candidate.index("ipvs_unreadable")
        )

    def test_the_candidate_is_guarded_before_the_release_is_made(self) -> None:
        text = DEPLOY.read_text()
        block = text[text.index('validate_waf_candidate "$VALIDATE"') :]
        self.assertLess(block.index("validate_ipvs_candidate"), block.index("new_release"))


if __name__ == "__main__":
    unittest.main()
