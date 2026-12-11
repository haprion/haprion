"""The cipher lists, and the two things that can quietly go wrong with them.

They can be *edited* by accident, and they can go *stale* while looking exactly
as they did the day somebody checked. Neither shows up in a diff of behaviour:
HAProxy accepts an old list as readily as a current one, and every test that
serves traffic goes on passing.

So one test pins what is there and the other pins when it was last looked at.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import unittest
from datetime import date, timedelta
from hashlib import sha256
from pathlib import Path

from haprion import tls_policy


def digest(value: str) -> str:
    return sha256(value.encode("utf-8")).hexdigest()


class TheListsAreTheOnesThatWereChecked(unittest.TestCase):
    """Pinned as a digest rather than as a second copy.

    A verbatim copy here would be the third place this list lives, and the
    reason this module exists at all is that it lived in two. A digest fails on
    an accidental edit without being something another reader could mistake for
    the list itself.
    """

    INTERMEDIATE = "f46e3787a2d4958b6591377caaa50f23959d648e310ee3fbde277719f35cdb33"
    CIPHERSUITES = "0298a462f55e65f8beea629c16d8192f310564c256b9303c23377e5e1a2b2386"

    def test_the_intermediate_ciphers_have_not_been_edited(self) -> None:
        self.assertEqual(
            digest(tls_policy.TLS_1_2_CIPHERS),
            self.INTERMEDIATE,
            "the TLS 1.2 cipher list changed - if that was deliberate, update this digest "
            "and tls_policy.REVIEWED in the same commit",
        )

    def test_the_tls_1_3_suites_have_not_been_edited(self) -> None:
        self.assertEqual(
            digest(tls_policy.TLS_1_3_CIPHERSUITES),
            self.CIPHERSUITES,
            "the TLS 1.3 ciphersuites changed - if that was deliberate, update this digest "
            "and tls_policy.REVIEWED in the same commit",
        )


class NothingHereCanReachBelowTls1_2(unittest.TestCase):
    """A property, not a copy, and the reason the lowest listener step is 1.2.

    TLS 1.1 has no AEAD suites: AES-GCM needs 1.2, so an old client can only be
    served with CBC and HMAC-SHA1. If one of those ever appears in these lists,
    the claim that a listener built from them cannot negotiate below TLS 1.2
    has stopped being true, whatever the `ssl-min-ver` beside it says.
    """

    def test_no_cbc_and_no_sha1_suite_is_offered(self) -> None:
        offered = f"{tls_policy.TLS_1_2_CIPHERS}:{tls_policy.TLS_1_3_CIPHERSUITES}".split(":")

        self.assertEqual([name for name in offered if "CBC" in name], [])
        self.assertEqual([name for name in offered if name.endswith("-SHA")], [])

    def test_every_policy_names_a_floor(self) -> None:
        """A policy without `ssl-min-ver` would inherit whatever core/ decided."""

        for name, line in tls_policy.TLS_POLICIES.items():
            with self.subTest(policy=name):
                self.assertIn("ssl-min-ver TLSv1.", line)


class SomebodyLooksAtThemNowAndThen(unittest.TestCase):
    """The trip-wire, and it is meant to go off.

    These lists change on the order of years, which is exactly what makes them
    easy to forget: nothing fails, nothing degrades visibly, and the day they
    matter is the day somebody reads them in an incident. There is no automatic
    update - a generator that reached the network to emit a configuration would
    be worse than a stale list - so the substitute is a test that expires.

    Confirming the list is unchanged *is* a review. Move `REVIEWED` when you
    look, whether or not you edit anything.
    """

    def test_the_review_has_not_expired(self) -> None:
        due = tls_policy.REVIEWED + timedelta(days=tls_policy.REVIEW_INTERVAL_DAYS)

        self.assertGreaterEqual(
            due,
            date.today(),
            f"the cipher lists were last checked against Mozilla's guidelines on "
            f"{tls_policy.REVIEWED} (v{tls_policy.MOZILLA_GUIDELINE}). Compare them with "
            f"{tls_policy.MOZILLA_GUIDELINE_URL}, then move tls_policy.REVIEWED - "
            f"confirming they are unchanged counts",
        )

    def test_the_recorded_date_is_not_in_the_future(self) -> None:
        """A typo in the year would otherwise silence the check for a century."""

        self.assertLessEqual(tls_policy.REVIEWED, date.today())


class WhatCoreIsHeldTo(unittest.TestCase):
    """The comparison itself: what it accepts, and what it says when it does not."""

    def problem(self, core: str) -> str | None:
        return tls_policy.core_defaults_problem(
            core.encode(), cluster="alpha", config_path="/configs/haproxy/alpha"
        )

    def correct(self) -> str:
        return (
            f"global\n  daemon\n  {tls_policy.DEFAULT_PATH_LINE}\n"
            + tls_policy.core_defaults_lines("  ")
        )

    def test_a_cluster_that_agrees_is_not_stopped(self) -> None:
        self.assertIsNone(self.problem(self.correct()))

    def test_a_cluster_that_sets_nothing_is_stopped(self) -> None:
        """The state `external` was in: no cipher policy on the internet-facing side."""

        message = self.problem(f"global\n  daemon\n  {tls_policy.DEFAULT_PATH_LINE}\n")

        self.assertIsNotNone(message)
        assert message is not None
        self.assertIn("does not set ssl-default-bind-ciphers at all", message)

    def test_a_core_that_sets_what_the_generated_global_sets_is_stopped(self) -> None:
        """B576: two values, and which counts depends on which file HAProxy read last."""

        for line in ("ssl-dh-param-file /etc/haproxy/dh.pem", "tune.ssl.capture-buffer-size 128"):
            with self.subTest(line):
                message = self.problem(self.correct() + f"  {line}\n")
                assert message is not None
                keyword = line.split()[0]
                self.assertIn(f"core/haproxy.cfg sets {keyword}", message)
                self.assertIn(f"remove the {keyword} line", message)
        # A comment that names it is no setting.
        self.assertIsNone(self.problem(self.correct() + "  # ssl-dh-param-file was here\n"))

    def test_a_cluster_without_the_path_rule_is_stopped_first(self) -> None:
        """Said before the ciphers, because it fails later and harder.

        A missing cipher is a listener with the wrong terms; a missing
        `default-path` is a node that refuses to start, after a publish and a
        validation that both passed.
        """

        message = self.problem("global\n  daemon\n" + tls_policy.core_defaults_lines("  "))

        assert message is not None
        self.assertIn(tls_policy.DEFAULT_PATH_LINE, message)
        self.assertIn("refuse to start", message)

    def test_a_missing_cipher_is_named(self) -> None:
        """The state `internal` was in: one short, and correct-looking either way."""

        short = self.correct().replace(":DHE-RSA-CHACHA20-POLY1305", "", 1)
        message = self.problem(short)

        assert message is not None
        self.assertIn("missing DHE-RSA-CHACHA20-POLY1305", message)

    def test_a_different_order_is_stopped_and_said_to_be_about_order(self) -> None:
        """Same ciphers, reversed preference. Nothing is missing, and it still matters."""

        reversed_list = ":".join(reversed(tls_policy.TLS_1_2_CIPHERS.split(":")))
        message = self.problem(self.correct().replace(tls_policy.TLS_1_2_CIPHERS, reversed_list))

        assert message is not None
        self.assertIn("in a different order", message)

    def test_the_message_says_how_to_fix_it(self) -> None:
        """Somebody meets this during a publish and it has to be enough on its own."""

        message = self.problem(f"global\n  daemon\n  {tls_policy.DEFAULT_PATH_LINE}\n")

        assert message is not None
        self.assertIn("sudoedit /configs/haproxy/alpha/core/haproxy.cfg", message)
        self.assertIn(tls_policy.TLS_1_2_CIPHERS, message)
        self.assertIn(tls_policy.MOZILLA_GUIDELINE_URL, message)
        self.assertIn("A revert is never stopped by this", message)

    def test_the_lines_it_offers_are_the_lines_it_accepts(self) -> None:
        """The guide, the fixtures and the refusal all render from one function."""

        self.assertIsNone(
            self.problem(
                f"global\n    {tls_policy.DEFAULT_PATH_LINE}\n" + tls_policy.core_defaults_lines()
            )
        )


class WhichPathsAskTheQuestion(unittest.TestCase):
    """A publish is refused; a revert is warned, and that is the whole point.

    Every path that builds a node artifact reads a tree that contains
    `core/haproxy.cfg`, so the check could have gone in one place and covered
    them all. It must not refuse there: `revert_helper` builds one too, and a
    revert is what somebody runs while something is on fire. Going back to a
    release that was good before cannot depend on a file being current. Since
    B443 the revert runs the same checks (`release_checks.all_problems`) and
    says each one as a warning, so it is neither refused nor silent.

    Held here because the difference is a decision, not something the code
    shows: a fourth publish path added later would be silently unchecked.
    """

    #
    # `managed_helper` is the one loop the network, settings and objects
    # helpers publish through (Fas 16 punkt 8); none of the three builds an
    # artifact of its own any more.
    #
    CHECKED = (
        "publish_helper",
        "managed_helper",
    )
    DELIBERATELY_NOT = ("revert_helper",)

    def source(self, module: str) -> str:
        here = Path(__file__).resolve().parents[1]
        return (here / "src" / "haprion" / "cli" / f"{module}.py").read_text(encoding="utf-8")

    def test_every_publish_path_refuses_on_the_checks(self) -> None:
        checks = (Path(__file__).resolve().parents[1] / "src/haprion/release_checks.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("core_defaults_problem", checks)
        for module in self.CHECKED:
            with self.subTest(module=module):
                source = self.source(module)
                self.assertIn("release_checks.before_the_sandbox(", source)
                self.assertIn("release_checks.after_the_sandbox(", source)

    def test_a_revert_warns_and_is_never_refused_on_them(self) -> None:
        for module in self.DELIBERATELY_NOT:
            with self.subTest(module=module):
                source = self.source(module)
                self.assertIn("release_checks.all_problems(", source)
                self.assertNotIn("release_checks.before_the_sandbox(", source)
                self.assertNotIn("release_checks.after_the_sandbox(", source)
                self.assertNotIn("release_checks.first(", source)

    def test_the_list_names_every_path_that_builds_an_artifact(self) -> None:
        """So a new one has to be classified rather than forgotten."""

        here = Path(__file__).resolve().parents[1] / "src" / "haprion" / "cli"
        builders = sorted(
            path.stem
            for path in here.glob("*.py")
            if "build_node_artifact" in path.read_text(encoding="utf-8")
        )

        self.assertEqual(builders, sorted((*self.CHECKED, *self.DELIBERATELY_NOT)))


class TheProbeIsHeldToTheSameFloorAsHaproxy(unittest.TestCase):
    """Every policy a pool may name is a floor the probe can ask for.

    This is the coupling B83 exists to keep. HAProxy reaches a pool under the
    policy the object names; the probe asks whether that reach would work. A
    probe holding a floor of its own refuses a backend HAProxy accepts and
    reports a healthy pool as down - and somebody acts on that during an
    incident, which is the worst possible time to be told a wrong thing
    confidently.

    Held as a matching of two mappings rather than as a comment, because the
    failure it prevents is silent: both sides go on working, they just answer
    differently.
    """

    def test_every_backend_policy_has_a_floor_the_probe_can_name(self) -> None:
        self.assertEqual(
            sorted(tls_policy.BACKEND_POLICIES), sorted(tls_policy.BACKEND_MIN_VERSION)
        )

    def test_the_floor_the_probe_asks_for_is_the_one_haproxy_is_told(self) -> None:
        for name, line in tls_policy.BACKEND_POLICIES.items():
            with self.subTest(policy=name):
                self.assertIn(
                    f"ssl-min-ver {tls_policy.BACKEND_MIN_VERSION[name]}",
                    line,
                    "the server line and the probe disagree about how old this may be",
                )

    def test_the_node_script_accepts_exactly_those_floors(self) -> None:
        """The third copy, and the one that is not Python this suite imports.

        The node script is executed, not imported - it runs under whatever
        Python the node has, with no dependency on this package. So the list it
        carries is read out of its source, which is the only way to notice a
        policy added here and not there.
        """

        script = (
            Path(__file__).resolve().parents[1] / "install" / "node" / "haprion-health-probe"
        ).read_text(encoding="utf-8")
        named = set(re.findall(r'"(TLSv1\.[123])":\s*ssl\.TLSVersion', script))

        self.assertEqual(named, set(tls_policy.BACKEND_MIN_VERSION.values()))

    def test_the_lowest_policy_also_lowers_the_security_level(self) -> None:
        """Measured, not assumed: without it the list reaches nothing.

        OpenSSL's security level is a second gate, independent of `ssl-min-ver`.
        On HAProxy 3.4.4 against a TLS 1.1 backend the cipher list alone
        answered 503 and the list with this answered 200, so a `legacy` policy
        missing it would be a setting that reads correctly and changes nothing.
        """

        self.assertIn(tls_policy.SECURITY_LEVEL_OFF, tls_policy.BACKEND_POLICIES["legacy"])
        for name in ("modern", "intermediate"):
            with self.subTest(policy=name):
                self.assertNotIn(tls_policy.SECURITY_LEVEL_OFF, tls_policy.BACKEND_POLICIES[name])

    def test_no_listener_policy_reaches_below_tls_1_2(self) -> None:
        """`legacy` is a backend answer only, and this is where that is enforced."""

        self.assertNotIn("legacy", tls_policy.TLS_POLICIES)
        for name, line in tls_policy.TLS_POLICIES.items():
            with self.subTest(policy=name):
                self.assertNotIn("TLSv1.1", line)
                self.assertNotIn(tls_policy.SECURITY_LEVEL_OFF, line)


class EnoughStickCountersForWhatIsGenerated(unittest.TestCase):
    """`stick_counters_problem`: the slots a release tracks against its core (B271)."""

    GENERATED = b"backend web\n    http-request track-sc4 src table mgd-shop-dynblock\n"

    def problem(self, core: str, generated: bytes = GENERATED, path: str = "") -> str | None:
        return tls_policy.stick_counters_problem(
            {
                "core/haproxy.cfg": core.encode(),
                path or f"{tls_policy.GENERATED_CONFIGURATION}1001-shop.cfg": generated,
            },
            cluster="alpha",
            config_path="/srv/alpha",
        )

    def test_the_default_three_do_not_reach_sc4_and_the_message_says_the_line(self) -> None:
        problem = self.problem("global\n    daemon\n")
        assert problem is not None
        self.assertIn("needs 5 stick counters, and core/haproxy.cfg allows 3", problem)
        self.assertIn("sudoedit /srv/alpha/core/haproxy.cfg", problem)
        self.assertIn("      tune.stick-counters 5\n", problem)

    SOCKET = "    stats socket /run/haproxy/manager.sock mode 600 level admin\n"

    def test_five_are_enough_and_four_are_not(self) -> None:
        self.assertIsNone(self.problem(f"global\n    tune.stick-counters 5\n{self.SOCKET}"))
        self.assertIsNotNone(self.problem(f"global\n    tune.stick-counters 4\n{self.SOCKET}"))

    def test_blocking_without_the_admin_socket_is_refused_with_its_line(self) -> None:
        """A block nobody could see or lift (review 26-10-10, F3)."""

        problem = self.problem("global\n    tune.stick-counters 5\n")
        assert problem is not None
        self.assertIn("no admin socket", problem)
        self.assertIn(
            "      stats socket /run/haproxy/manager.sock mode 600 level admin\n", problem
        )
        self.assertIsNotNone(
            self.problem(
                "global\n    tune.stick-counters 5\n"
                "    stats socket /run/haproxy/manager.sock mode 600 level operator\n"
            )
        )

    def test_a_rule_s_block_needs_the_same_slots_and_socket(self) -> None:
        """B525: a deny rule's block marks on sc4 in a table of its own, from the frontend."""

        rule = b"frontend fe\n    http-request track-sc4 src table mgd-shop-ruleblock-120m\n"
        problem = self.problem("global\n    tune.stick-counters 5\n", rule)
        assert problem is not None
        self.assertIn(
            "an object blocks addresses, and core/haproxy.cfg has no admin socket", problem
        )
        self.assertIsNone(self.problem(f"global\n    tune.stick-counters 5\n{self.SOCKET}", rule))
        short = self.problem(f"global\n{self.SOCKET}", rule)
        assert short is not None
        self.assertIn("an object uses blocking, which needs 5", short)

    def test_without_dynamic_blocking_the_default_is_enough(self) -> None:
        self.assertIsNone(self.problem("global\n", b"    http-request track-sc2 src\n"))

    def test_only_generated_configuration_is_read(self) -> None:
        """A handwritten file under core/ is the cluster's to make work with its own core."""

        self.assertIsNone(self.problem("global\n", path="core/conf.d/0010-core.cfg"))

    def test_the_template_a_new_cluster_starts_from_has_the_line(self) -> None:
        from haprion.cluster_definition import MANAGER_SOCKET, seed_files
        from haprion.managed_publish import GENERATED_PREFIX

        self.assertEqual(tls_policy.GENERATED_CONFIGURATION, GENERATED_PREFIX)
        self.assertEqual(tls_policy.MANAGER_SOCKET, MANAGER_SOCKET)
        core = seed_files("192.0.2.20")["core/haproxy.cfg"].decode()
        self.assertIsNone(self.problem(core))
        self.assertIsNone(self.problem(core, self.LIMITED + self.GENERATED))

    LIMITED = b"frontend fe\n    http-request track-sc5 src table mgd-shop-pathlimit-0\n"

    def test_path_limits_need_six_and_say_so(self) -> None:
        """B520: path limits count on the sixth slot."""

        problem = self.problem(f"global\n    tune.stick-counters 5\n{self.SOCKET}", self.LIMITED)
        assert problem is not None
        self.assertIn("an object uses path limits, which needs 6 stick counters", problem)
        self.assertIn("      tune.stick-counters 6\n", problem)
        both = self.problem("global\n", self.LIMITED + self.GENERATED)
        assert both is not None
        self.assertIn("uses blocking and path limits, which needs 6", both)

    def test_path_limits_alone_need_no_admin_socket(self) -> None:
        """Nothing lists or lifts a count, so the socket blocks need is not asked for."""

        self.assertIsNone(self.problem("global\n    tune.stick-counters 6\n", self.LIMITED))
        self.assertIsNotNone(
            self.problem("global\n    tune.stick-counters 6\n", self.LIMITED + self.GENERATED)
        )

    def test_the_path_limit_slot_is_the_generator_s(self) -> None:
        from haprion import advanced, generate

        self.assertEqual(tls_policy.PATH_LIMIT_SLOT, generate.PATH_LIMIT_COUNTER)
        self.assertEqual(advanced.PATH_LIMIT_SLOT, generate.PATH_LIMIT_COUNTER)


class TheDiffieHellmanParameters(unittest.TestCase):
    """B571: RFC 7919's ffdhe2048, read back by OpenSSL as that named group."""

    def test_the_parameters_are_the_named_group(self) -> None:
        openssl = shutil.which("openssl")
        if openssl is None:
            self.skipTest("openssl is not installed here")
        done = subprocess.run(
            [openssl, "pkeyparam", "-text", "-noout"],
            input=tls_policy.FFDHE2048.encode(),
            capture_output=True,
            check=True,
        )
        self.assertIn("GROUP: ffdhe2048", done.stdout.decode())
        self.assertIn("(2048 bit)", done.stdout.decode())

    def test_the_file_name_is_the_one_the_release_takes(self) -> None:
        from haprion.release_layout import TLS_NAME

        self.assertRegex(tls_policy.DH_PARAMS_FILE, TLS_NAME)


class TheProfilesNarrowTheBuiltInOnes(unittest.TestCase):
    """B572, B579, B580: a TLS profile keeps some of the catalogue's names, in its order."""

    #
    # The three bind lines as they were before profiles (26-12-11, read from
    # the policy dictionary that wrote them out by hand): built from profiles
    # now, they must not move by a byte, or every cluster would publish again.
    #
    BUILT_IN = {
        "intermediate": "72c2949327e5aadc0833bbcf92d74e4fa056c19a4f58baaece2ab2a7b5b3fca4",
        "modern": "5e66a6f16ad004e2d7e2ce5a0595bcd836b795eed9a0cd8519ba1c06919faad5",
        "tls12only": "cfdfe00e81a2989755a04a29fa1b895cd00522d58901dfca284226a565d2950a",
    }

    def test_the_built_in_lines_are_the_ones_written_before_profiles(self) -> None:
        self.assertEqual(
            {name: digest(line) for name, line in tls_policy.TLS_POLICIES.items()}, self.BUILT_IN
        )

    def test_the_built_in_names_are_the_ones_a_vip_may_name(self) -> None:
        from haprion.config import TLS_POLICY_NAMES

        self.assertEqual(sorted(tls_policy.BUILT_IN_PROFILES), sorted(TLS_POLICY_NAMES))
        self.assertEqual(sorted(tls_policy.BUILT_IN_LABELS), sorted(TLS_POLICY_NAMES))
        for name in TLS_POLICY_NAMES:
            with self.subTest(name=name):
                self.assertTrue(tls_policy.PROFILE_NAME.fullmatch(name))

    def test_a_profile_writes_its_versions_lists_and_curves_in_that_order(self) -> None:
        profile = tls_policy.TlsProfile(
            name="partner",
            versions="tls12-13",
            tls13_suites=("TLS_CHACHA20_POLY1305_SHA256",),
            tls12_ciphers=("ECDHE-RSA-AES128-GCM-SHA256",),
            curves=("X25519MLKEM768", "P-256"),
        )

        self.assertEqual(
            tls_policy.profile_terms(profile),
            " ssl-min-ver TLSv1.2 ciphers ECDHE-RSA-AES128-GCM-SHA256"
            " ciphersuites TLS_CHACHA20_POLY1305_SHA256 curves X25519MLKEM768:P-256",
        )

    def test_tls_1_2_only_closes_the_top_and_writes_no_suites(self) -> None:
        profile = tls_policy.TlsProfile(
            name="old-client", versions="tls12", tls12_ciphers=("ECDHE-RSA-AES256-GCM-SHA384",)
        )

        self.assertEqual(
            tls_policy.profile_terms(profile),
            " ssl-min-ver TLSv1.2 ssl-max-ver TLSv1.2 ciphers ECDHE-RSA-AES256-GCM-SHA384",
        )

    def test_without_curves_the_node_decides(self) -> None:
        """B580: no `curves` term at all, as no built-in policy writes one."""

        profile = tls_policy.TlsProfile(
            name="chacha", versions="tls13", tls13_suites=("TLS_CHACHA20_POLY1305_SHA256",)
        )

        self.assertNotIn("curves", tls_policy.profile_terms(profile))
        for line in tls_policy.TLS_POLICIES.values():
            self.assertNotIn("curves", line)

    def test_the_catalogue_is_what_the_built_in_lists_are_made_of(self) -> None:
        self.assertEqual(
            tls_policy.TLS_1_2_CIPHERS.split(":"), list(tls_policy.TLS_1_2_CIPHER_NAMES)
        )
        self.assertEqual(
            tls_policy.TLS_1_3_CIPHERSUITES.split(":"), list(tls_policy.TLS_1_3_SUITE_NAMES)
        )
        self.assertEqual(tls_policy.CURVE_NAMES[0], "X25519MLKEM768")

    def test_a_built_in_name_wins_over_a_profile_of_the_same_name(self) -> None:
        mine = tls_policy.TlsProfile(name="modern", versions="tls12", tls12_ciphers=("x",))

        self.assertIs(
            tls_policy.profile_named("modern", {"modern": mine}),
            tls_policy.BUILT_IN_PROFILES["modern"],
        )
        self.assertIsNone(tls_policy.profile_named("missing", {}))


class WhichKeyATls12ProfileCanServe(unittest.TestCase):
    """26-12-10: `haproxy -c` accepts a list that fits no certificate; the client refuses."""

    def profile(self, versions: str, *ciphers: str) -> tls_policy.TlsProfile:
        return tls_policy.TlsProfile(
            name="p",
            versions=versions,
            tls13_suites=() if versions == "tls12" else ("TLS_AES_128_GCM_SHA256",),
            tls12_ciphers=() if versions == "tls13" else ciphers,
        )

    def test_an_rsa_key_needs_an_rsa_cipher(self) -> None:
        self.assertFalse(
            tls_policy.serves_key(self.profile("tls12", "ECDHE-ECDSA-AES128-GCM-SHA256"), "rsa")
        )
        self.assertTrue(
            tls_policy.serves_key(self.profile("tls12", "DHE-RSA-AES128-GCM-SHA256"), "rsa")
        )
        self.assertTrue(
            tls_policy.serves_key(self.profile("tls12-13", "ECDHE-RSA-AES128-GCM-SHA256"), "rsa")
        )

    def test_an_ecdsa_key_needs_an_ecdsa_cipher(self) -> None:
        self.assertFalse(
            tls_policy.serves_key(
                self.profile(
                    "tls12-13", "ECDHE-RSA-AES128-GCM-SHA256", "DHE-RSA-AES128-GCM-SHA256"
                ),
                "ecdsa",
            )
        )
        self.assertTrue(
            tls_policy.serves_key(self.profile("tls12", "ECDHE-ECDSA-AES256-GCM-SHA384"), "ecdsa")
        )

    def test_tls_1_3_only_serves_any_key(self) -> None:
        for key in ("rsa", "ecdsa"):
            with self.subTest(key=key):
                self.assertTrue(tls_policy.serves_key(self.profile("tls13"), key))

    def test_every_built_in_profile_serves_both_kinds(self) -> None:
        for name, profile in tls_policy.BUILT_IN_PROFILES.items():
            for key in ("rsa", "ecdsa"):
                with self.subTest(policy=name, key=key):
                    self.assertTrue(tls_policy.serves_key(profile, key))

    def test_a_key_of_another_kind_is_not_judged(self) -> None:
        self.assertTrue(
            tls_policy.serves_key(self.profile("tls12", "ECDHE-RSA-AES128-GCM-SHA256"), "dsa")
        )
