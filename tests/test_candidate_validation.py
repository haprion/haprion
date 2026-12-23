from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import ClassVar
from unittest import mock

from haprion import candidate_validation
from haprion.candidate_validation import (
    DERIVED_LIMITS,
    Limits,
    candidate_from_files,
    materialize_candidate,
    parse_candidate,
    sandbox_command,
)
from haprion.helper_protocol import HelperProtocolError, JsonValue


class CandidateValidationTests(unittest.TestCase):
    def test_manifest_is_deterministic_and_materialized_with_rewrites(self) -> None:
        files: dict[str, JsonValue] = {
            "maps/hosts.map": "example.com backend-a\n",
            "conf.d/0074-site.cfg": "bind :443 ssl crt /etc/haproxy/certs/example.com.pem\n",
            "haproxy.cfg": "map(/etc/haproxy/maps/hosts.map)\n",
        }
        first = parse_candidate({"files": files})
        second = parse_candidate({"files": dict(reversed(list(files.items())))})
        self.assertEqual(first.sha256, second.sha256)

        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw) / "candidate"
            materialize_candidate(
                first,
                root,
                certificate_ids=("example.com",),
                validation_certificate=b"dummy PEM\n",
            )
            self.assertIn(b"/candidate/maps/", (root / "haproxy.cfg").read_bytes())
            self.assertIn(b"/candidate/certs/", (root / "conf.d/0074-site.cfg").read_bytes())
            self.assertEqual((root / "certs/example.com.pem").read_bytes(), b"dummy PEM\n")
            self.assertEqual(os.stat(root / "haproxy.cfg").st_mode & 0o777, 0o600)

    def test_a_clusters_ca_stands_in_as_the_validation_certificate_alone(self) -> None:
        """B276: a pool's `ca-file` must exist for `haproxy -c`; the key never goes there."""

        delimiter = "-" * 5
        certificate = f"{delimiter}BEGIN CERTIFICATE{delimiter}\nQUJD\n{delimiter}END CERTIFICATE{delimiter}\n"
        key = f"{delimiter}BEGIN PRIVATE KEY{delimiter}\nREVG\n{delimiter}END PRIVATE KEY{delimiter}\n"
        candidate = parse_candidate(
            {
                "files": {
                    "haproxy.cfg": "global\n",
                    "conf.d/0074-site.cfg": "server s1 a:443 ssl verify required "
                    "ca-file /etc/haproxy/certs/ca/corp-root.pem\n",
                }
            }
        )
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw) / "candidate"
            materialize_candidate(
                candidate,
                root,
                certificate_ids=("example.com",),
                validation_certificate=(key + certificate).encode(),
                authority_ids=("corp-root",),
            )
            self.assertIn(
                b"/candidate/certs/ca/corp-root.pem", (root / "conf.d/0074-site.cfg").read_bytes()
            )
            self.assertEqual((root / "certs/ca/corp-root.pem").read_text(), certificate)

    def test_invalid_paths_content_and_shape_are_rejected(self) -> None:
        invalid: tuple[tuple[dict[str, JsonValue], str], ...] = (
            ({"files": {}}, "non-empty"),
            ({"files": {"conf.d/0074-site.cfg": "x"}}, "haproxy.cfg"),
            ({"files": {"haproxy.cfg": "x", "/etc/shadow": "x"}}, "relative path"),
            ({"files": {"haproxy.cfg": "x", "../escape": "x"}}, "relative path"),
            ({"files": {"haproxy.cfg": "x", "scripts/run": "x"}}, "allowlist"),
            # The keepalived directory is one shape and not a second free-form
            # tree: one level deep, and .conf only.
            ({"files": {"haproxy.cfg": "x", "keepalived/a/b.conf": "x"}}, "allowlist"),
            ({"files": {"haproxy.cfg": "x", "keepalived/run.sh": "x"}}, "allowlist"),
            ({"files": {"haproxy.cfg": "bad\x00value"}}, "NUL"),
            ({"files": {"haproxy.cfg": 4}}, "strings"),
        )
        for parameters, message in invalid:
            with (
                self.subTest(message=message),
                self.assertRaisesRegex(HelperProtocolError, message),
            ):
                parse_candidate(parameters)

    def test_the_keepalived_address_list_may_cross_the_boundary(self) -> None:
        #
        # It is not HAProxy configuration and takes no part in the validation
        # the helper runs; it rides along to the node, which checks it with
        # keepalived's own parser before using it. What it must not do is
        # arrive by a path of its own - a release and its address list have to
        # be one thing, or they can be published separately and disagree.
        #
        candidate = parse_candidate(
            {"files": {"haproxy.cfg": "x", "keepalived/addresses.conf": "    192.0.2.20\n"}}
        )

        self.assertIn("keepalived/addresses.conf", candidate.files)

    def test_sandbox_command_has_fixed_executable_and_denies_private_roots(self) -> None:
        command = sandbox_command(Path("/run/candidate"), "11111111-1111-4111-8111-111111111111")
        self.assertEqual(command[0], "/usr/bin/systemd-run")
        self.assertEqual(
            command[-7:],
            [
                "/usr/sbin/haproxy",
                "-c",
                "-dr",
                "-f",
                "/candidate/haproxy.cfg",
                "-f",
                "/candidate/conf.d",
            ],
        )
        joined = " ".join(command)
        self.assertIn("CapabilityBoundingSet=", command)
        #
        # An allowlist, not a denylist: the root is an empty tmpfs and only what
        # parsing needs is bound back. A denylist of top-level directories is
        # incomplete the moment a new one exists, and had to name the
        # deployment's own trees in a public repository.
        #
        self.assertIn("TemporaryFileSystem=/:ro", joined)
        self.assertIn("BindReadOnlyPaths=/usr", joined)
        self.assertNotIn("InaccessiblePaths", joined)
        #
        # Nothing in here may name a real deployment's directories.
        #
        for private_tree in ("/apps", "/configs"):
            self.assertNotIn(private_tree, joined)
        #
        # /etc is an empty tmpfs holding exactly what parsing needs. Measured
        # 2026-08-26: without these a real cluster configuration fails on
        # "user haproxy", "group haproxy" and every errorfile.
        #
        self.assertIn("TemporaryFileSystem=/etc", joined)
        #
        # No network means no name resolution. The nodes check that themselves,
        # with the resolver whose answer actually matters.
        #
        self.assertIn("-dr", command)
        for required in ("/etc/passwd", "/etc/group", "/etc/haproxy/errors"):
            self.assertIn(f"BindReadOnlyPaths={required}", joined)
        self.assertNotIn("/etc/haproxy/certs", joined)
        self.assertIn("BindReadOnlyPaths=/run/candidate:/candidate", joined)


class TheWafLayerIsValidatedByTheEngine(unittest.TestCase):
    """B230: the candidate's rules are compiled on the manager, in the same sandbox."""

    FILES: ClassVar[dict[str, JsonValue]] = {
        "haproxy.cfg": "global\n",
        "conf.d/1000-frontends.cfg": "filter spoe engine coraza config /etc/haproxy/waf/spoe.conf\n",
        "waf/coraza.yaml": "      Include /etc/haproxy/waf/crs/rules/*.conf\n",
        "waf/spoe.conf": "[coraza]\n",
        "waf/crs/crs-setup.conf": "# setup\n",
        "waf/crs/rules/REQUEST-901-INITIALIZATION.conf": "# rules\n",
        "waf/crs/plugins/alpha-rule-exclusions-before.conf": "# before\n",
        "tls/ffdhe2048.pem": "-----BEGIN DH PARAMETERS-----\n",
    }

    def test_the_waf_shapes_cross_and_nothing_else_under_waf(self) -> None:
        parsed = parse_candidate({"files": self.FILES}).files
        self.assertIn("waf/coraza.yaml", parsed)
        self.assertIn("waf/crs/plugins/alpha-rule-exclusions-before.conf", parsed)
        self.assertIn("tls/ffdhe2048.pem", parsed)
        for path in (
            "waf/run.sh",
            "waf/crs/rules/x.sh",
            "waf/crs/x/y.conf",
            "waf/../haproxy.cfg",
            "waf/crs/plugins/alpha.sh",
            "tls/dh.pem",
            "tls/sub/ffdhe2048.pem",
        ):
            with self.subTest(path), self.assertRaises(HelperProtocolError):
                parse_candidate({"files": {"haproxy.cfg": "x", path: "x"}})

    def test_the_engine_and_the_frontend_read_the_candidate_s_own_rules(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw) / "candidate"
            materialize_candidate(
                parse_candidate({"files": self.FILES}),
                root,
                certificate_ids=(),
                validation_certificate=b"",
            )
            self.assertIn(
                b"/candidate/waf/spoe.conf", (root / "conf.d/1000-frontends.cfg").read_bytes()
            )
            self.assertIn(b"/candidate/waf/crs/rules", (root / "waf/coraza.yaml").read_bytes())

    def test_the_engine_check_runs_in_the_same_sandbox_as_its_own_unit(self) -> None:
        command = sandbox_command(
            Path("/run/candidate"),
            "11111111-1111-4111-8111-111111111111",
            ("/usr/sbin/coraza-spoa", "-validate", "-config", "/candidate/waf/coraza.yaml"),
        )
        self.assertEqual(
            command[-4:],
            ["/usr/sbin/coraza-spoa", "-validate", "-config", "/candidate/waf/coraza.yaml"],
        )
        self.assertIn("--unit=haprion-validation-11111111111141118111111111111111-waf", command)
        self.assertIn("TemporaryFileSystem=/:ro", " ".join(command))
        self.assertNotIn("/usr/sbin/haproxy", command)

    def test_its_memory_follows_the_objects_it_compiles(self) -> None:
        """B357: a flat 256M refused every cluster past about fifty WAF objects."""

        def listing(applications: int) -> str:
            return "applications:\n" + "".join(
                f"  - name: site{index}\n    directives: |\n" for index in range(applications)
            )

        plenty = 64 * 1024**3
        #
        # Measured 26-10-23 (CRS 4.25.2, two Go threads): objects -> MB at peak.
        # Each limit leaves at least half as much again.
        #
        for applications, measured in ((1, 57), (10, 86), (100, 412), (200, 737)):
            with self.subTest(applications):
                limit = int(
                    candidate_validation.waf_memory_max(listing(applications), plenty).rstrip("M")
                )
                self.assertGreaterEqual(limit, measured * 3 // 2)
        self.assertEqual(candidate_validation.waf_memory_max(listing(1), plenty), "256M")
        self.assertEqual(candidate_validation.waf_memory_max(listing(1000), 2 * 1024**3), "1024M")
        self.assertEqual(candidate_validation.waf_memory_max(listing(1000), 256 * 1024**2), "256M")

    def test_the_haproxy_check_s_memory_follows_the_candidate_s_size(self) -> None:
        """B475: 10 000 objects were killed at 256M; memory is linear in the candidate's size."""

        plenty = 64 * 1024**3
        mib = 1024**2
        memory = candidate_validation.haproxy_memory_max
        #
        # Measured 26-11-05 (haproxy 3.4.7): candidate MiB -> MB at peak. Each
        # limit leaves at least a third as much again.
        #
        for size, measured in ((1.7, 76), (17.8, 512), (34.0, 969)):
            with self.subTest(size):
                limit = int(memory(int(size * mib), plenty).rstrip("M"))
                self.assertGreaterEqual(limit, measured * 4 // 3)
        self.assertEqual(memory(int(1.7 * mib), plenty), "256M")
        self.assertEqual(memory(0, plenty), "256M")
        self.assertEqual(memory(34 * mib, plenty), "1424M")
        self.assertEqual(memory(128 * mib, plenty), "5184M")
        self.assertEqual(memory(128 * mib, 2 * 1024**3), "1024M")
        self.assertEqual(memory(128 * mib, 256 * mib), "256M")

    def test_the_haproxy_check_is_given_that_memory(self) -> None:
        calls: list[list[str]] = []

        def ran(command: list[str], refusals: Sequence[str] = ()) -> tuple[int, str]:
            calls.append(command)
            return 0, ""

        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / "haproxy.cfg").write_bytes(b"#" * (10 * 1024**2))
            with (
                mock.patch.object(candidate_validation, "_run_unit", ran),
                mock.patch("haprion.candidate_validation.os.sysconf", lambda _name: 1024**2),
            ):
                candidate_validation.validate_in_sandbox(root, "1111", version=lambda: "3.4.8")
        [command] = calls
        self.assertIn("MemoryMax=464M", command)

    def test_the_engine_check_is_given_that_memory(self) -> None:
        calls: list[list[str]] = []

        def ran(command: list[str], refusals: Sequence[str] = ()) -> tuple[int, str]:
            calls.append(command)
            return 0, ""

        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / "waf").mkdir()
            (root / "waf" / "coraza.yaml").write_text("applications:\n" + "  - name: site\n" * 100)
            engine = root / "coraza-spoa"
            engine.write_text("")
            with (
                mock.patch.object(candidate_validation, "_run_unit", ran),
                mock.patch.object(candidate_validation, "WAF_ENGINE", str(engine)),
                mock.patch("haprion.candidate_validation.os.sysconf", lambda _name: 64 * 1024),
            ):
                candidate_validation._waf_engine(root, "1111")
        [command] = calls
        self.assertIn("MemoryMax=728M", command)

    def test_virtual_patching_is_checked_by_its_own_engine_and_needs_it(self) -> None:
        """B628: a unit of its own, over the candidate's file, whose rules are the node's."""

        calls: list[list[str]] = []

        def ran(command: list[str], refusals: Sequence[str] = ()) -> tuple[int, str]:
            calls.append(command)
            return 0, ""

        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / "waf").mkdir()
            (root / "waf" / "vpatch.yaml").write_text("x")
            engine = root / "vpatch-spoa"
            with (
                mock.patch.object(candidate_validation, "_run_unit", ran),
                mock.patch.object(candidate_validation, "VPATCH_ENGINE", str(engine)),
            ):
                refused = candidate_validation.validate_in_sandbox(root, "1111")
                engine.write_text("")
                passed = candidate_validation.validate_in_sandbox(root, "1111")
        self.assertFalse(refused.valid)
        self.assertIn("haprion-vpatch-spoa", refused.diagnostics)
        self.assertTrue(passed.valid)
        self.assertEqual(calls[-1][-3:], ["-validate", "-config", "/candidate/waf/vpatch.yaml"])
        self.assertIn("--unit=haprion-validation-1111-vpatch", calls[-1])

    def test_the_node_s_rules_are_not_looked_for_on_the_manager(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw) / "candidate"
            candidate_validation.materialize_candidate(
                parse_candidate(
                    {
                        "files": {
                            **self.FILES,
                            "waf/vpatch.yaml": "      Include /etc/haproxy/vpatch/*.conf\n",
                        }
                    }
                ),
                root,
                certificate_ids=(),
                validation_certificate=b"",
            )
            self.assertIn(
                b"Include /candidate/vpatch/*.conf", (root / "waf" / "vpatch.yaml").read_bytes()
            )

    def test_rules_without_the_engine_on_the_manager_are_refused(self) -> None:
        calls: list[list[str]] = []

        def ran(command: list[str], refusals: Sequence[str] = ()) -> tuple[int, str]:
            calls.append(command)
            return 0, ""

        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / "waf").mkdir()
            (root / "waf" / "coraza.yaml").write_text("x")
            with (
                mock.patch.object(candidate_validation, "_run_unit", ran),
                mock.patch.object(candidate_validation, "WAF_ENGINE", str(root / "absent")),
            ):
                result = candidate_validation.validate_in_sandbox(root, "1111")
        self.assertFalse(result.valid)
        self.assertIn("haprion-coraza-spoa", result.diagnostics)
        self.assertEqual(len(calls), 1)


class TheSandboxedCheckIsBounded(unittest.TestCase):
    """S07 (security review 26-10-13): the output was collected whole and cut
    afterwards, and a check past the caller's timeout was left running."""

    def test_a_flood_of_output_is_kept_to_its_limit_as_it_arrives(self) -> None:
        command = ["/bin/sh", "-c", "head -c 1000000 /dev/zero | tr '\\0' x", "--unit=test"]
        finished = candidate_validation._run_unit(command)
        assert finished is not None
        self.assertEqual(finished[0], 0)
        self.assertEqual(len(finished[1]), candidate_validation.DIAGNOSTICS_BYTES)

    def test_a_warning_past_the_limit_is_still_read(self) -> None:
        """Review 26-12-23, R39: dnsdist exits 0 on one, so only its output says it."""

        flood = "head -c 100000 /dev/zero | tr '\\0' x"
        for said in (
            'msg="late" prio="Warning"',
            "msg=\"late\" pri'; sleep 0.2; printf 'o=\"Er'; sleep 0.2; printf 'ror\"",
        ):
            with self.subTest(said=said):
                command = ["/bin/sh", "-c", f"{flood}; printf '\\n{said}\\nmore'", "--unit=test"]
                result = candidate_validation._sandboxed(
                    command, candidate_validation.DNSDIST_REFUSALS
                )
                self.assertRegex(
                    result.diagnostics, r'x\n\[...\]\nmsg="late" prio="(Warning|Error)"$'
                )

    def test_a_check_past_the_deadline_is_refused_and_its_unit_stopped(self) -> None:
        stopped: list[list[str]] = []
        with (
            mock.patch.object(candidate_validation, "CLIENT_SECONDS", 0.3),
            mock.patch.object(subprocess, "run", lambda argv, **_: stopped.append(argv)),
        ):
            result = candidate_validation._sandboxed(
                ["/bin/sh", "-c", "exec sleep 10", "--unit=haprion-validation-test"]
            )
        self.assertFalse(result.valid)
        self.assertIn("did not finish", result.diagnostics)
        self.assertEqual(
            stopped, [["/usr/bin/systemctl", "stop", "haprion-validation-test.service"]]
        )

    def test_the_unit_is_limited_in_time_inside_the_caller_s(self) -> None:
        command = " ".join(sandbox_command(Path("/run/candidate"), "1111"))
        self.assertIn(f"RuntimeMaxSec={candidate_validation.RUNTIME_SECONDS}", command)
        self.assertLess(candidate_validation.RUNTIME_SECONDS, candidate_validation.CLIENT_SECONDS)

    def test_the_time_limits_hold_ten_thousand_heavy_objects(self) -> None:
        """B475: 28.6 s measured for 34 MiB; the unit gets twice that, the client 15 s more."""

        self.assertEqual(candidate_validation.RUNTIME_SECONDS, 60)
        self.assertEqual(candidate_validation.CLIENT_SECONDS, 75)

    def test_every_check_is_limited_in_memory_and_tasks(self) -> None:
        """S07: measured 26-10-15; the largest check used 44 MB and four tasks."""

        engines = (
            None,
            (candidate_validation.WAF_ENGINE, "-validate", "-config", "/candidate/waf/coraza.yaml"),
            (candidate_validation.DNSDIST, "--check-config", "-C", "/candidate/dns/dnsdist.conf"),
        )
        for program in engines:
            with self.subTest(program):
                command = sandbox_command(Path("/run/candidate"), "1111", program)
                self.assertIn("MemoryMax=256M", command)
                self.assertIn("MemorySwapMax=0", command)
                self.assertIn("TasksMax=32", command)

    def test_only_the_waf_engine_is_held_to_two_go_threads(self) -> None:
        waf = sandbox_command(
            Path("/run/candidate"),
            "1111",
            (candidate_validation.WAF_ENGINE, "-validate", "-config", "/candidate/waf/coraza.yaml"),
        )
        self.assertIn("Environment=GOMAXPROCS=2", waf)
        self.assertNotIn(
            "Environment=GOMAXPROCS=2", sandbox_command(Path("/run/candidate"), "1111")
        )


class TheDnsListenerIsValidatedByDnsdist(unittest.TestCase):
    """B249: `dns/dnsdist.conf` crosses alone and is checked by dnsdist, warnings refusing."""

    FILES = TheWafLayerIsValidatedByTheEngine.FILES

    def test_dnsdist_checks_the_dns_listener_in_a_unit_of_its_own(self) -> None:
        command = sandbox_command(
            Path("/run/candidate"),
            "11111111-1111-4111-8111-111111111111",
            ("/usr/bin/dnsdist", "--check-config", "-C", "/candidate/dns/dnsdist.conf"),
        )
        self.assertEqual(
            command[-4:],
            ["/usr/bin/dnsdist", "--check-config", "-C", "/candidate/dns/dnsdist.conf"],
        )
        self.assertIn("--unit=haprion-validation-11111111111141118111111111111111-dns", command)

    def dns_validation(
        self, output: str, code: int = 0, *, installed: bool = True
    ) -> tuple[candidate_validation.ValidationResult, list[list[str]]]:
        calls: list[list[str]] = []

        def ran(command: list[str], refusals: Sequence[str] = ()) -> tuple[int, str]:
            calls.append(command)
            dns = "--check-config" in command
            return (code, output) if dns else (0, "")

        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / "dns").mkdir()
            (root / "dns" / "dnsdist.conf").write_text("x")
            binary = root / "dnsdist"
            if installed:
                binary.write_text("")
            with (
                mock.patch.object(candidate_validation, "_run_unit", ran),
                mock.patch.object(candidate_validation, "DNSDIST", str(binary)),
            ):
                return candidate_validation.validate_in_sandbox(root, "1111"), calls

    def test_a_clean_dnsdist_check_passes(self) -> None:
        result, calls = self.dns_validation('msg="Configuration OK" prio="Info"')
        self.assertTrue(result.valid, result.diagnostics)
        self.assertEqual(len(calls), 2)

    def test_a_dnsdist_warning_refuses_although_it_exits_0(self) -> None:
        # Measured on 2.1.2: an unknown key is ignored with a warning and exit 0.
        result, _ = self.dns_validation('msg="Unknown key, ignored" prio="Warning" key="x"')
        self.assertFalse(result.valid)
        self.assertIn("dnsdist warned", result.diagnostics)

    def test_a_failed_dnsdist_check_refuses(self) -> None:
        result, _ = self.dns_validation('msg="Fatal Lua error" prio="Error"', code=1)
        self.assertFalse(result.valid)

    def test_a_dns_listener_without_dnsdist_on_the_manager_is_refused(self) -> None:
        result, calls = self.dns_validation("", installed=False)
        self.assertFalse(result.valid)
        self.assertIn("dnsdist is not installed", result.diagnostics)
        self.assertEqual(len(calls), 1)

    def test_only_dnsdists_one_file_crosses_into_its_directory(self) -> None:
        self.assertEqual(
            parse_candidate({"files": {**self.FILES, "dns/dnsdist.conf": "x"}}).files[
                "dns/dnsdist.conf"
            ],
            b"x",
        )
        for name in ("dns/dnsdist.yml", "dns/sub/dnsdist.conf", "dns/other.conf"):
            with self.subTest(name), self.assertRaises(HelperProtocolError):
                parse_candidate({"files": {**self.FILES, name: "x"}})


if __name__ == "__main__":
    unittest.main()


class TheValidatorVersion(unittest.TestCase):
    """What `haproxy -v` names on this host, for the status reading (Fas 16 punkt 3b)."""

    def answer(
        self, stdout: str, code: int = 0
    ) -> Callable[[list[str]], subprocess.CompletedProcess[str]]:
        return lambda argv: subprocess.CompletedProcess(argv, code, stdout, "")

    def test_the_version_is_the_third_word_of_the_first_line(self) -> None:
        text = "HAProxy version 3.4.6-1ppa1~resolute 2026/09/28 - https://haproxy.org/\nStatus: long-term\n"
        self.assertEqual(
            candidate_validation.validator_version(self.answer(text)), "3.4.6-1ppa1~resolute"
        )

    def test_anything_else_is_none(self) -> None:
        for stdout, code in (("", 0), ("something else\n", 0), ("HAProxy version 3.4.6\n", 1)):
            with self.subTest(stdout=stdout, code=code):
                self.assertIsNone(candidate_validation.validator_version(self.answer(stdout, code)))

        def missing(_argv: list[str]) -> subprocess.CompletedProcess[str]:
            raise FileNotFoundError("/usr/sbin/haproxy")

        self.assertIsNone(candidate_validation.validator_version(missing))


class AValidatorOlderThanTheConfiguration(unittest.TestCase):
    """Fas 18, 26-10-15: Debian 13's own HAProxy 3.0 failed on `shm-stats-file`."""

    def test_older_than_the_floor_is_said_in_words(self) -> None:
        reason = candidate_validation.too_old("3.0.11-1+deb13u3")
        assert reason is not None
        self.assertIn("HAProxy 3.0.11 on the management host is older than 3.4.8", reason)
        self.assertIn("step 01", reason)

    def test_a_release_of_the_branch_below_the_floor_is_refused(self) -> None:
        # 3.4.0-3.4.7 cannot carry a backend's own counters (haproxy/haproxy#3527).
        for version in ("3.4.6-1ppa1~resolute", "3.4.7", "3.4.0"):
            with self.subTest(version=version):
                reason = candidate_validation.too_old(version)
                assert reason is not None
                self.assertIn("older than 3.4.8", reason)

    def test_the_floor_or_newer_and_an_unreadable_version_pass(self) -> None:
        for version in ("3.4.8-1ppa1~resolute", "3.4.9", "3.5.0", "4.0.1", None, "garbage"):
            with self.subTest(version=version):
                self.assertIsNone(candidate_validation.too_old(version))

    def test_nothing_runs_on_a_validator_too_old(self) -> None:
        calls: list[list[str]] = []

        def ran(command: list[str], refusals: Sequence[str] = ()) -> tuple[int, str]:
            calls.append(command)
            return 0, ""

        with (
            tempfile.TemporaryDirectory() as raw,
            mock.patch.object(candidate_validation, "_run_unit", ran),
        ):
            result = candidate_validation.validate_in_sandbox(
                Path(raw), "1111", version=lambda: "3.0.11"
            )
        self.assertFalse(result.valid)
        self.assertIn("older than 3.4.8", result.diagnostics)
        self.assertEqual(calls, [])


class ACountersFileWithoutRoom(unittest.TestCase):
    """Review 26-12-04, P3-10: an older core has HAProxy's 2000, and backends have GUIDs again."""

    def validate(self, stdout: str, code: int) -> candidate_validation.ValidationResult:
        def ran(_command: list[str], _refusals: Sequence[str] = ()) -> tuple[int, str]:
            return code, stdout

        with (
            tempfile.TemporaryDirectory() as raw,
            mock.patch.object(candidate_validation, "_run_unit", ran),
        ):
            return candidate_validation.validate_in_sandbox(
                Path(raw), "1111", version=lambda: "3.4.9"
            )

    def test_haproxys_refusal_comes_with_the_line_to_add(self) -> None:
        result = self.validate(
            "[ALERT] config : shm-stats-file: maximum number already reached (2000)\n", 1
        )
        self.assertFalse(result.valid)
        self.assertIn("maximum number already reached (2000)", result.diagnostics)
        self.assertIn("shm-stats-file-max-objects 1000000", result.diagnostics)

    def test_another_refusal_is_left_as_haproxy_said_it(self) -> None:
        result = self.validate("[ALERT] config : unknown keyword 'frob'\n", 1)
        self.assertNotIn("shm-stats-file-max-objects", result.diagnostics)


class CandidateLimitTests(unittest.TestCase):
    """A request is capped hard; a candidate the helper derived is capped for the product's scale."""

    FILES = {"haproxy.cfg": b"global\n", **{f"conf.d/{n:04d}-x.cfg": b"x\n" for n in range(600)}}

    def test_a_request_over_the_ingress_limit_is_refused(self) -> None:
        with self.assertRaises(HelperProtocolError) as raised:
            candidate_from_files(self.FILES)
        self.assertIn("too many files", str(raised.exception))

    def test_a_derived_candidate_holds_the_decided_scale(self) -> None:
        many = {f"conf.d/{n:05d}-x.cfg": b"x\n" for n in range(10_000)}
        candidate = candidate_from_files(
            {"haproxy.cfg": b"global\n", **many}, limits=DERIVED_LIMITS
        )
        self.assertEqual(len(candidate.files), 10_001)

    def test_a_derived_candidate_holds_a_frontends_file_of_ten_thousand_objects(self) -> None:
        """Measured 26-11-05: the one frontends file grows with the objects (about 1 KiB each)."""

        big = {"haproxy.cfg": b"global\n", "conf.d/1000-frontends.cfg": b"#" * (11 * 1024 * 1024)}
        with self.assertRaises(HelperProtocolError):
            candidate_from_files(big)
        self.assertEqual(len(candidate_from_files(big, limits=DERIVED_LIMITS).files), 2)

    def test_ten_thousand_generated_objects_pass_the_candidate_path(self) -> None:
        """The generator's own output at the decided scale (B222), not files made to fit."""

        from haprion.managed_publish import managed_files
        from haprion.release_layout import build_node_artifact
        from tests.test_managed_publish import NETWORK, cluster

        template = (
            "schema: 1\nname: s{i}\nhostnames: [s{i}.example.com, www-s{i}.example.com]\n"
            "listen:\n  protocol: http\nrate_limit:\n  window: 10s\n  max_requests: 100\n"
            "routes:\n- path: /\n  backend: web{i}\n- path: /api\n  backend: api{i}\n"
            "  strip_prefix: /api\n  add_prefix: /v2\n- path: /health\n  match: exact\n"
            "  backend: web{i}\nbackends:\n  web{i}:\n    balance: roundrobin\n"
            "    health:\n      type: disabled\n    servers:\n    - host: 198.51.100.10\n"
            "      port: 8080\n    - host: 198.51.100.11\n      port: 8080\n  api{i}:\n"
            "    balance: roundrobin\n    health:\n      type: tcp\n    servers:\n"
            "    - host: 198.51.100.20\n      port: 9000\n"
        )
        base = {
            "core/haproxy.cfg": b"global\n",
            "manual/reservations.yaml": b"{}\n",
            "managed/network.yaml": NETWORK,
        }
        objects = {f"s{i}": template.format(i=i).encode() for i in range(10_000)}
        managed = managed_files(base, network_document=NETWORK, cluster=cluster(), objects=objects)
        artifact = build_node_artifact({**base, **managed})

        candidate = candidate_from_files(artifact, limits=DERIVED_LIMITS)

        self.assertEqual(len(candidate.files), 10_004)

    def test_a_derived_candidate_has_a_limit_too(self) -> None:
        with self.assertRaises(HelperProtocolError):
            candidate_from_files(
                self.FILES, limits=Limits(files=100, total_bytes=DERIVED_LIMITS.total_bytes)
            )
