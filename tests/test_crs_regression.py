"""The rule set's regression rig, as tools/crs-regression adapts upstream's (B337)."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

import yaml

BASE = Path(__file__).resolve().parents[1]


def load(name: str, relative: str) -> Any:
    loader = importlib.machinery.SourceFileLoader(name, str(BASE / relative))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    loader.exec_module(module)
    return module


RIG = load("crs_regression", "tools/crs-regression")

# The parts of upstream's rig the tool rewrites, as upstream writes them.
ENGINE = """\
bind: 0.0.0.0:9000
applications:
  - name: ftw
    directives: |
      Include @coraza.conf-recommended
      SecDefaultAction "phase:1,log,auditlog,pass"
      SecDefaultAction "phase:2,log,auditlog,pass"
      SecDefaultAction "phase:3,log,auditlog,pass"
      SecDefaultAction "phase:4,log,auditlog,pass"
      SecDefaultAction "phase:5,log,auditlog,pass"
      Include @crs-setup.conf.example-nodefaultact
      Include @owasp_crs/*.conf
    log_file: /build/ftw.log
"""
HAPROXY = """\
global
    log stdout format raw local0
frontend default
    bind *:8080
    filter spoe engine coraza config /usr/local/etc/haproxy/coraza.cfg
    http-request send-spoe-group coraza coraza-req
backend test
    server test backend:8081 resolvers host_dns init-addr none
backend coraza-spoa
    server coraza_spoa coraza-spoa:9000 resolvers host_dns init-addr none
"""
FTW = """\
logfile: '/build/ftw.log'
testoverride:
  input:
    dest_addr: 'haproxy'
    port: 8080
  ignore:
    920100-4: 'upstream reason'
"""


class TheRig(unittest.TestCase):
    def setUp(self) -> None:
        self.crs = Path(tempfile.mkdtemp(prefix="crs-"))
        self.addCleanup(shutil.rmtree, self.crs)
        self.work = Path("/work")

    def setup_file(self, *phases: int) -> None:
        lines = [f'SecDefaultAction "phase:{p},log,auditlog,pass"' for p in phases]
        (self.crs / "crs-setup.conf.example").write_text("\n".join(lines) + "\n")

    def test_the_engine_runs_our_rules_with_xml_attributes_inspected(self) -> None:
        self.setup_file(1, 2, 3, 4, 5)
        text = RIG.engine_configuration(ENGINE, self.crs, self.work)
        self.assertIn(f"Include {self.crs}/crs-setup.conf.example", text)
        self.assertIn(f"Include {self.crs}/rules/*.conf", text)
        self.assertNotIn("@owasp_crs", text)
        # The rule set's own tests of GHSA-6jp8-c2w2-x7wr expect it on; its
        # LTS line ships it off (223 tests failed without it, 26-10-19).
        self.assertIn("setvar:tx.crs_xml_attr_inspect=1", text)
        self.assertIn("bind: 127.0.0.1:", text)
        self.assertIn("log_file: /work/ftw.log", text)

    def test_default_actions_are_dropped_only_where_our_setup_has_them(self) -> None:
        # The engine refuses a phase's default action defined twice.
        self.setup_file(1, 2, 3, 4, 5)
        self.assertNotIn("SecDefaultAction", RIG.engine_configuration(ENGINE, self.crs, self.work))
        self.setup_file(1, 2)
        text = RIG.engine_configuration(ENGINE, self.crs, self.work)
        self.assertEqual(text.count("SecDefaultAction"), 3)

    def test_a_changed_rig_stops_the_run(self) -> None:
        self.setup_file(1, 2)
        for changed in (
            ENGINE.replace("Include @owasp_crs/*.conf", "Include @owasp_crs/rules/*.conf"),
            ENGINE.replace("bind: 0.0.0.0:9000", "bind: 0.0.0.0:9001"),
            # The same beginning and more after it, as 0.9.2 changed this line.
            ENGINE.replace("-nodefaultact", "-nodefaultact-either"),
            ENGINE.replace("-nodefaultact", ""),
        ):
            with self.subTest(changed=changed), self.assertRaises(RIG.RegressionError):
                RIG.engine_configuration(changed, self.crs, self.work)
        with self.assertRaises(RIG.RegressionError):
            RIG.haproxy_configuration(HAPROXY.replace("coraza-spoa:9000", "spoa:9000"), self.work)

    def test_haproxy_speaks_to_the_loopback(self) -> None:
        text = RIG.haproxy_configuration(HAPROXY, self.work)
        self.assertIn(f"bind 127.0.0.1:{RIG.HAPROXY_PORT}", text)
        self.assertIn(f"server test 127.0.0.1:{RIG.BACKEND_PORT}\n", text)
        self.assertIn(f"server coraza_spoa 127.0.0.1:{RIG.ENGINE_PORT}\n", text)
        self.assertIn("config /work/coraza.cfg", text)

    def test_the_longest_payloads_reach_the_engine_whole(self) -> None:
        """4.25.3's go to 120 KB, and one that came after its headers was handed over empty."""
        lines = [
            line.strip() for line in RIG.haproxy_configuration(HAPROXY, self.work).splitlines()
        ]
        self.assertIn(f"tune.bufsize {RIG.BUFFER}", lines)
        self.assertEqual(
            lines[lines.index("http-request send-spoe-group coraza coraza-req") - 1],
            f"http-request wait-for-body time 1s at-least {RIG.BUFFER}",
        )
        self.assertEqual(
            RIG.connector_configuration("agent\n    timeout     processing      500ms\n"),
            "agent\n    timeout     processing      5s\n",
        )

    def test_our_expected_failures_join_upstreams_and_never_repeat_them(self) -> None:
        settings = yaml.safe_load(
            RIG.ftw_configuration(FTW, {"941100-99": "our reason"}, self.work)
        )
        self.assertEqual(settings["testoverride"]["input"]["dest_addr"], "127.0.0.1")
        self.assertEqual(settings["testoverride"]["input"]["port"], RIG.HAPROXY_PORT)
        self.assertEqual(
            settings["testoverride"]["ignore"],
            {"920100-4": "upstream reason", "941100-99": "our reason"},
        )
        self.assertEqual(settings["logfile"], "/work/ftw.log")
        with self.assertRaisesRegex(RIG.RegressionError, "upstream's already"):
            RIG.ftw_configuration(FTW, {"920100-4": "again"}, self.work)

    def test_the_tools_are_the_versions_the_rig_names(self) -> None:
        dockerfile = "FROM ghcr.io/coreruleset/go-ftw:2.1.0@sha256:" + "a" * 64
        self.assertEqual(RIG.rig_version(dockerfile, "go-ftw", where="x"), "2.1.0")
        with self.assertRaises(RIG.RegressionError):
            RIG.rig_version("FROM ghcr.io/coreruleset/go-ftw:latest", "go-ftw", where="x")

    def test_our_list_is_a_mapping_of_test_to_reason_per_suite(self) -> None:
        ours_crs, ours_plugins = RIG.expected_failures((BASE / RIG.OUR_IGNORES).read_text())
        engine = load("crs_regression_engine", RIG.ENGINE_TOOL)
        self.assertLessEqual(set(ours_plugins), set(engine.PLUGINS))
        for test, reason in [
            *ours_crs.items(),
            *(i for o in ours_plugins.values() for i in o.items()),
        ]:
            with self.subTest(test):
                self.assertRegex(test, r"^\d{6,7}-\d+$")
                self.assertTrue(reason.strip())

    def test_a_list_of_another_shape_is_refused(self) -> None:
        for text in (
            "941100-1: a reason\n",
            "crs: []\n",
            "plugins: {nextcloud: [9508118-1]}\n",
            "crs: {}\nother: {}\n",
        ):
            with self.subTest(text), self.assertRaises(RIG.RegressionError):
                RIG.expected_failures(text)
        self.assertEqual(RIG.expected_failures(""), ({}, {}))

    def test_a_plugin_runs_where_the_generator_includes_it(self) -> None:
        """B569, B573: after the setup and the XML attribute switch, the raw body, then the plugin."""

        self.setup_file(3, 4, 5)
        text = RIG.engine_configuration(
            ENGINE,
            self.crs,
            self.work,
            (
                ["plugins/a-rule-exclusions-config.conf", "plugins/a-rule-exclusions-before.conf"],
                ["plugins/a-rule-exclusions-after.conf"],
            ),
        )
        lines = [line.strip() for line in text.splitlines()]
        at = lines.index(f"Include {self.crs}/crs-setup.conf.example")
        self.assertIn("setvar:tx.crs_xml_attr_inspect=1", lines[at + 1])
        self.assertIn("setvar:tx.crs_xml_attr_inspect=0", lines[at + 2])
        self.assertEqual(
            lines[at + 3 : at + 7],
            [
                "SecRuleRemoveById 200010",
                RIG.RAW_BODY,
                f"Include {self.crs}/plugins/a-rule-exclusions-config.conf",
                f"Include {self.crs}/plugins/a-rule-exclusions-before.conf",
            ],
        )
        rules = lines.index(f"Include {self.crs}/rules/*.conf")
        self.assertEqual(
            lines[rules + 1], f"Include {self.crs}/plugins/a-rule-exclusions-after.conf"
        )
        self.assertNotIn("RAW", RIG.engine_configuration(ENGINE, self.crs, self.work))

    def test_the_raw_body_is_the_generators(self) -> None:
        from haprion.generate import WAF_RAW_BODY

        self.assertEqual(RIG.RAW_BODY, WAF_RAW_BODY)

    def test_the_tests_of_ours_that_passed_are_read_from_go_ftws_summary(self) -> None:
        output = (
            '{"level":"notice","message":"running"}\n'
            '{"run":2,"success":["9508111-1"],"failed":["9508118-1"],"skipped":[],"ignored":[]}\n'
        )
        self.assertEqual(RIG.passed_of_ours(output), ["9508111-1"])
        self.assertEqual(RIG.passed_of_ours('{"run":1,"success":null,"failed":["x-1"]}'), [])
        with self.assertRaises(RIG.RegressionError):
            RIG.passed_of_ours("nothing here\n")


if __name__ == "__main__":
    unittest.main()
