"""The cluster's own settings: external log targets and the metrics exporter (Fas 15).

Held here: the document has one parser and one canonical form; a target is an
address and never a name, because a name that does not resolve at a reload
fails the whole configuration; the exporter's port, which it takes on every
address, is refused where anything else already listens; and every managed
publish carries the settings over, so changing an object does not quietly
switch the cluster's logging off.
"""

from __future__ import annotations

import unittest

from haprion.cluster_settings import (
    DEFAULT_DISK_MIB,
    LOCATION,
    MAX_BYTES,
    NOTHING,
    AcmeChallenge,
    ClusterSettings,
    LogTarget,
    Metrics,
    Peers,
    document_result,
    dump_document,
    load_document,
    profiles_from_result,
)
from haprion.config import ConfigError
from haprion.generate import (
    CLUSTER_FILE,
    HTTP_TRAFFIC_LOG_FORMAT,
    TRAFFIC_LOG_PROFILE,
    GeneratedLayer,
    GeneratorError,
    generate,
)
from haprion.golden import GOLDEN, arguments, objects
from haprion.managed_publish import managed_files
from haprion.reservations import load_reservations
from haprion.tls_policy import (
    CURVE_NAMES,
    MAX_DESCRIPTION,
    MAX_PROFILES,
    TLS_1_2_CIPHER_NAMES,
    TLS_1_3_SUITE_NAMES,
    TlsProfile,
)
from tests.test_managed_publish import NETWORK, PROXY, cluster

GRAYLOG = b"""
log_targets:
  graylog:
    address: 192.0.2.20
    port: 6514
metrics:
  port: 8405
  sources: [192.0.2.0/24]
"""


class TheDocument(unittest.TestCase):
    def test_no_file_and_an_empty_one_are_nothing(self) -> None:
        self.assertEqual(load_document(None), NOTHING)
        self.assertEqual(load_document(b"{}"), NOTHING)
        self.assertEqual(dump_document(NOTHING), b"{}\n")

    def test_it_reads_with_defaults_and_writes_back_the_same(self) -> None:
        settings = load_document(GRAYLOG)
        self.assertEqual(
            settings,
            ClusterSettings(
                log_targets=(LogTarget("graylog", "192.0.2.20", 6514, DEFAULT_DISK_MIB, False),),
                metrics=Metrics(8405, ("192.0.2.0/24",)),
            ),
        )
        self.assertEqual(load_document(dump_document(settings)), settings)

    def test_a_target_is_an_address_and_never_a_name(self) -> None:
        for address in ("graylog.example.com", "localhost", "192.0.2.300", 7):
            with self.subTest(address=address), self.assertRaisesRegex(ConfigError, "address"):
                load_document(f"log_targets: {{g: {{address: {address}, port: 6514}}}}".encode())
        self.assertEqual(
            load_document(b"log_targets: {g: {address: '2001:db8::30', port: 6514}}")
            .log_targets[0]
            .address,
            "2001:db8::30",
        )

    def test_what_the_document_refuses(self) -> None:
        for document in (
            b"extra: 1",
            b"log_targets: {Graylog: {address: 192.0.2.20, port: 6514}}",
            b"log_targets: {g: {address: 192.0.2.20, port: 0}}",
            b"log_targets: {g: {address: 192.0.2.20, port: 6514, buffer_kib: 32}}",
            b"log_targets: {g: {address: 192.0.2.20, port: 6514, disk_mib: 32}}",
            b"log_targets: {g: {address: 192.0.2.20, port: 6514, disk_mib: 70000}}",
            b"log_targets: {g: {address: 192.0.2.20, port: 6514, disk_mib: '1g'}}",
            b"log_targets: {g: {address: 192.0.2.20, port: 6514, tls: 'yes'}}",
            b"log_targets: {g: {address: 192.0.2.20, port: 6514, colour: red}}",
            b"log_targets: {a: {address: 192.0.2.20, port: 6514}, b: {address: 192.0.2.20, port: 6514}}",
            b"log_targets: {a: {address: 192.0.2.1, port: 1}, b: {address: 192.0.2.2, port: 1},"
            b" c: {address: 192.0.2.3, port: 1}, d: {address: 192.0.2.4, port: 1},"
            b" e: {address: 192.0.2.5, port: 1}}",
            b"metrics: {port: 8405}",
            b"metrics: {port: 8405, sources: []}",
            b"metrics: {port: 8405, sources: [192.0.2.5/24]}",
            b"metrics: {port: 8405, sources: [192.0.2.0/24, 192.0.2.0/24]}",
            b"metrics: [8405]",
            b"not_logged_from: 192.0.2.40",
            b"not_logged_from: [monitor.example.com]",
            b"not_logged_from: [192.0.2.40/24]",
            b"not_logged_from: [192.0.2.40, 192.0.2.40/32]",
            b"not_logged_from: [" + b", ".join(b"192.0.2.%d" % n for n in range(33)) + b"]",
            b"\xff",
        ):
            with self.subTest(document=document), self.assertRaises(ConfigError):
                load_document(document)


class TheGeneratedLayer(unittest.TestCase):
    def generate(
        self, case: str, settings: ClusterSettings, reservations: bytes = b"{}"
    ) -> GeneratedLayer:
        options = arguments(GOLDEN / case)
        options["settings"] = settings
        return generate(
            objects(GOLDEN / case), reservations=load_reservations(reservations), **options
        )

    def test_one_line_serves_the_day_file_and_every_receiver(self) -> None:
        #
        # B286, B287: HAProxy writes one record, with its node, to the syslog
        # socket; rsyslog writes it to the day file and forwards it. No ring.
        #
        settings = load_document(GRAYLOG)
        options = arguments(GOLDEN / "minimal")
        options["settings"] = settings
        for traffic_logging in (True, False):
            with self.subTest(traffic_logging=traffic_logging):
                layer = generate(
                    objects(GOLDEN / "minimal"), traffic_logging=traffic_logging, **options
                )
                frontends = layer.configuration["1000-frontends.cfg"]
                self.assertEqual(frontends.count("log-profile "), 1)
                self.assertIn(f"format local profile {TRAFFIC_LOG_PROFILE} local2", frontends)
                self.assertNotIn("log ring@", frontends)
                self.assertNotIn("\nring ", layer.configuration.get(CLUSTER_FILE, ""))
                forward = layer.rsyslog_files["forward.conf"]
                self.assertIn('target="192.0.2.20"', forward)
                self.assertIn('queue.timeoutEnqueue="0"', forward)
                self.assertIn('queue.size="20000"', forward)
                self.assertEqual("    stop\n" in forward, not traffic_logging)
        self.assertIn("%(node)H", HTTP_TRAFFIC_LOG_FORMAT)

    def test_without_receivers_nothing_is_forwarded(self) -> None:
        layer = generate(
            objects(GOLDEN / "minimal"), traffic_logging=True, **arguments(GOLDEN / "minimal")
        )
        self.assertEqual(layer.rsyslog_files, {})
        self.assertIn(
            f"format local profile {TRAFFIC_LOG_PROFILE} local2",
            layer.configuration["1000-frontends.cfg"],
        )

    def test_the_old_memory_buffer_is_read_and_no_longer_written(self) -> None:
        settings = load_document(
            b"log_targets: {g: {address: 192.0.2.20, port: 6514, buffer_kib: 4096}}"
        )
        self.assertEqual(settings.log_targets[0].disk_mib, DEFAULT_DISK_MIB)
        written = dump_document(settings)
        self.assertNotIn(b"buffer_kib", written)
        self.assertIn(b"disk_mib: 1024", written)

    def test_sources_not_logged_are_read_and_written_back(self) -> None:
        settings = load_document(b"not_logged_from: [192.0.2.40, '2001:db8::/64']")

        self.assertEqual(settings.not_logged_from, ("192.0.2.40/32", "2001:db8::/64"))
        self.assertEqual(load_document(dump_document(settings)), settings)

    def test_sources_not_logged_quiet_every_http_frontend_and_nothing_without(self) -> None:
        quiet = self.generate(
            "minimal", load_document(b"not_logged_from: [192.0.2.40]")
        ).configuration["1000-frontends.cfg"]
        plain = self.generate("minimal", NOTHING).configuration["1000-frontends.cfg"]

        frontends = quiet.count("\nfrontend ")
        self.assertGreater(frontends, 0)
        self.assertEqual(quiet.count("    acl mgd-not-logged src 192.0.2.40/32\n"), frontends)
        self.assertEqual(
            quiet.count(
                "    http-after-response set-log-level silent if mgd-not-logged { status lt 400 }\n"
            ),
            frontends,
        )
        self.assertNotIn("mgd-not-logged", plain)

    def test_nothing_set_writes_no_cluster_file(self) -> None:
        self.assertNotIn(CLUSTER_FILE, self.generate("minimal", NOTHING).configuration)

    def test_the_exporter_listens_on_the_nodes_own_addresses_and_never_a_vip(self) -> None:
        """26-10-15: a VIP holds only its objects' ports, so an object may take the number."""

        for case, port in (("tcp", 5432), ("https", 443), ("minimal", 80)):
            with self.subTest(case=case, port=port):
                layer = self.generate(
                    case, ClusterSettings(metrics=Metrics(port, ("192.0.2.0/24",)))
                )
                cluster_file = layer.configuration["1000-cluster.cfg"]
                self.assertIn(
                    f"    bind 192.0.2.1:{port},192.0.2.2:{port} guid-prefix ", cluster_file
                )
                self.assertNotIn(f"bind :{port}", cluster_file)

    def test_the_metrics_port_is_refused_where_the_handwritten_half_reserved_it(self) -> None:
        for reservations in (b"tcp_ports: [8405]", b"tcp_ports: ['192.0.2.99:8405']"):
            with (
                self.subTest(reservations=reservations),
                self.assertRaisesRegex(GeneratorError, "reserved"),
            ):
                self.generate(
                    "minimal",
                    ClusterSettings(metrics=Metrics(8405, ("192.0.2.0/24",))),
                    reservations,
                )


class EveryPublishCarriesTheSettings(unittest.TestCase):
    def test_a_publish_without_a_new_document_keeps_the_base_one(self) -> None:
        base = {
            "managed/proxies/shop.yaml": PROXY,
            "managed/network.yaml": NETWORK,
            LOCATION: GRAYLOG,
        }
        kept = managed_files(
            base,
            network_document=NETWORK,
            cluster=cluster(),
            node_addresses=lambda: (("node-a", "192.0.2.1"),),
        )
        self.assertEqual(kept[LOCATION], GRAYLOG)
        self.assertIn("managed/generated/1000-cluster.cfg", kept)

        emptied = managed_files(
            base,
            network_document=NETWORK,
            cluster=cluster(),
            settings_document=b"{}\n",
        )
        self.assertNotIn("managed/generated/1000-cluster.cfg", emptied)


class SharingIsLookedUpOnlyWhenItIsOn(unittest.TestCase):
    """The nodes' addresses are asked for by a publish that shares or exports, and only then."""

    def publish(self, settings: bytes) -> tuple[dict[str, bytes], list[str]]:
        asked: list[str] = []

        def nodes() -> tuple[tuple[str, str], ...]:
            asked.append("nodes")
            return (("node-a", "192.0.2.1"), ("node-b", "192.0.2.2"))

        files = managed_files(
            {"managed/proxies/shop.yaml": PROXY, "managed/network.yaml": NETWORK},
            network_document=NETWORK,
            cluster=cluster(),
            settings_document=settings,
            node_addresses=nodes,
        )
        return files, asked

    def test_a_cluster_that_shares_writes_the_section(self) -> None:
        files, asked = self.publish(b"peers:\n  port: 10000\n")
        self.assertEqual(asked, ["nodes"])
        written = files["managed/generated/1000-cluster.cfg"].decode()
        self.assertIn("peers mgd-peers\n    peer node-a 192.0.2.1:10000\n", written)

    def test_a_cluster_that_exports_metrics_asks_too(self) -> None:
        files, asked = self.publish(b"metrics:\n  port: 8405\n  sources: [192.0.2.0/24]\n")
        self.assertEqual(asked, ["nodes"])
        written = files["managed/generated/1000-cluster.cfg"].decode()
        self.assertIn("    bind 192.0.2.1:8405,192.0.2.2:8405 guid-prefix ", written)

    def test_a_cluster_that_does_not_asks_nothing(self) -> None:
        _, asked = self.publish(b"{}\n")
        self.assertEqual(asked, [])

    def test_the_metrics_port_is_not_the_peers_port(self) -> None:
        with self.assertRaisesRegex(ConfigError, "same port for metrics and peers"):
            load_document(
                b"metrics:\n  port: 8405\n  sources: [192.0.2.0/24]\npeers:\n  port: 8405\n"
            )


if __name__ == "__main__":
    unittest.main()


class TheClusterSOwnTlsProfiles(unittest.TestCase):
    """B572, B579, B580: a profile narrows a built-in one, from a fixed catalogue."""

    CHACHA = (
        b"tls_profiles:\n"
        b"  tls13-chacha:\n"
        b"    description: ChaCha20 only\n"
        b"    versions: tls13\n"
        b"    tls13_suites: [TLS_CHACHA20_POLY1305_SHA256]\n"
        b"    curves: [X25519, X25519MLKEM768]\n"
    )

    def refused(self, profile: str, name: str = "p") -> str:
        document = f"tls_profiles:\n  {name}:\n" + "".join(
            f"    {line}\n" for line in profile.strip().splitlines()
        )
        with self.assertRaises(ConfigError) as raised:
            load_document(document.encode())
        return str(raised.exception)

    def test_a_profile_is_read_with_its_lists_in_catalogue_order(self) -> None:
        settings = load_document(self.CHACHA)

        self.assertEqual(
            settings.tls_profiles,
            (
                TlsProfile(
                    name="tls13-chacha",
                    versions="tls13",
                    tls13_suites=("TLS_CHACHA20_POLY1305_SHA256",),
                    curves=("X25519MLKEM768", "X25519"),
                    description="ChaCha20 only",
                ),
            ),
        )
        self.assertEqual(load_document(dump_document(settings)), settings)
        self.assertIn(b"- X25519MLKEM768\n    - X25519\n", dump_document(settings))

    def test_without_curves_the_profile_takes_the_node_default(self) -> None:
        settings = load_document(
            b"tls_profiles:\n  p:\n    versions: tls12\n    tls12_ciphers: [DHE-RSA-AES128-GCM-SHA256]\n"
        )

        self.assertIsNone(settings.tls_profiles[0].curves)
        self.assertNotIn(b"curves", dump_document(settings))
        self.assertIn(
            "curves",
            self.refused("versions: tls13\ntls13_suites: [TLS_AES_128_GCM_SHA256]\ncurves: []"),
        )

    def test_the_file_writes_only_the_lists_its_versions_use(self) -> None:
        settings = load_document(self.CHACHA)

        self.assertNotIn(b"tls12_ciphers", dump_document(settings))
        self.assertIn(
            "TLS 1.3 only",
            self.refused(
                "versions: tls13\ntls13_suites: [TLS_AES_128_GCM_SHA256]\n"
                "tls12_ciphers: [ECDHE-RSA-AES128-GCM-SHA256]"
            ),
        )
        self.assertIn(
            "TLS 1.2 only",
            self.refused(
                "versions: tls12\ntls12_ciphers: [ECDHE-RSA-AES128-GCM-SHA256]\n"
                "tls13_suites: [TLS_AES_128_GCM_SHA256]"
            ),
        )

    def test_what_the_versions_need_must_be_listed(self) -> None:
        self.assertIn(
            "tls13_suites",
            self.refused("versions: tls12-13\ntls12_ciphers: [DHE-RSA-AES128-GCM-SHA256]"),
        )
        self.assertIn(
            "tls12_ciphers",
            self.refused("versions: tls12-13\ntls13_suites: [TLS_AES_128_GCM_SHA256]"),
        )
        self.assertIn("versions", self.refused("tls13_suites: [TLS_AES_128_GCM_SHA256]"))
        self.assertIn(
            "versions", self.refused("versions: tls11\ntls12_ciphers: [DHE-RSA-AES128-GCM-SHA256]")
        )

    def test_nothing_outside_the_catalogue_is_taken(self) -> None:
        for line, word in (
            ("versions: tls13\ntls13_suites: [TLS_AES_128_CCM_SHA256]", "TLS_AES_128_CCM_SHA256"),
            ("versions: tls12\ntls12_ciphers: [AES128-SHA]", "AES128-SHA"),
            ("versions: tls12\ntls12_ciphers: [DHE-RSA-AES128-GCM-SHA256]\ncurves: [X448]", "X448"),
            (
                "versions: tls13\ntls13_suites: [TLS_AES_128_GCM_SHA256, TLS_AES_128_GCM_SHA256]",
                "twice",
            ),
            ("versions: tls13\ntls13_suites: [{a: 1}]", "does not offer"),
            (
                "versions: tls13\ntls13_suites: [TLS_AES_128_GCM_SHA256]\nciphers: x",
                "unknown field",
            ),
        ):
            with self.subTest(line=line):
                self.assertIn(word, self.refused(line))

    def test_a_name_is_lowercase_and_never_a_built_in_one(self) -> None:
        good = "versions: tls13\ntls13_suites: [TLS_AES_128_GCM_SHA256]"
        for name in ("modern", "intermediate", "tls12only"):
            with self.subTest(name=name):
                self.assertIn("built-in", self.refused(good, name=name))
        for name in ("Upper", "9lives", "a" * 33, "with_underscore"):
            with self.subTest(name=name):
                self.assertIn("lowercase letter", self.refused(good, name=name))

    def test_the_description_is_one_short_line(self) -> None:
        good = "versions: tls13\ntls13_suites: [TLS_AES_128_GCM_SHA256]\n"
        self.assertIn("200", self.refused(good + f"description: {'x' * 201}"))
        self.assertIn("one line", self.refused(good + 'description: "a\\tb"'))

    def test_at_most_sixteen(self) -> None:
        entry = "    versions: tls13\n    tls13_suites: [TLS_AES_128_GCM_SHA256]\n"
        document = "tls_profiles:\n" + "".join(f"  p{n}:\n{entry}" for n in range(MAX_PROFILES + 1))

        with self.assertRaises(ConfigError) as raised:
            load_document(document.encode())
        self.assertIn(f"more than {MAX_PROFILES}", str(raised.exception))

    def test_the_fullest_document_fits_the_limit(self) -> None:
        """Every field at its largest, descriptions of the widest escape YAML writes."""

        address = "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"
        sources = tuple(f"2001:db8:ffff:ffff:ffff:ffff:ffff:{0xF000 + n:x}/128" for n in range(32))
        settings = ClusterSettings(
            log_targets=tuple(
                LogTarget(
                    name=f"t{n}" + "x" * 22,
                    address=f"2001:db8:ffff:ffff:ffff:ffff:ffff:fff{n}",
                    port=65535,
                    disk_mib=65536,
                    tls=True,
                )
                for n in range(4)
            ),
            metrics=Metrics(port=65535, sources=sources),
            peers=Peers(port=65534),
            acme_challenge=AcmeChallenge(address=address, port=65533),
            not_logged_from=sources,
            tls_profiles=tuple(
                TlsProfile(
                    name=f"p{n:02d}" + "x" * 29,
                    versions="tls12-13",
                    tls13_suites=TLS_1_3_SUITE_NAMES,
                    tls12_ciphers=TLS_1_2_CIPHER_NAMES,
                    curves=CURVE_NAMES,
                    description="\U0001f512" * MAX_DESCRIPTION,
                )
                for n in range(MAX_PROFILES)
            ),
        )
        document = dump_document(settings)

        self.assertLessEqual(len(document), MAX_BYTES)
        self.assertEqual(load_document(document), settings)

    def test_the_helper_reports_the_profiles_as_the_file_has_them(self) -> None:
        result = document_result(load_document(self.CHACHA))

        self.assertEqual(
            result["tls_profiles"],
            [
                {
                    "name": "tls13-chacha",
                    "description": "ChaCha20 only",
                    "versions": "tls13",
                    "tls13_suites": ["TLS_CHACHA20_POLY1305_SHA256"],
                    "tls12_ciphers": [],
                    "curves": ["X25519MLKEM768", "X25519"],
                }
            ],
        )

    def test_a_reading_s_profiles_come_back_as_the_file_had_them(self) -> None:
        """B579: the way back the export and the pages that keep the profiles share."""

        settings = load_document(self.CHACHA)

        self.assertEqual(profiles_from_result(document_result(settings)), settings.tls_profiles)
        self.assertEqual(profiles_from_result({}), ())
        self.assertEqual(profiles_from_result(None), ())

    def test_a_reading_that_cannot_be_a_file_is_refused_not_dropped(self) -> None:
        for raw, word in (
            ("chacha", "list of profiles"),
            ([{"versions": "tls13"}], "without a name"),
            (
                [{"name": "a", "versions": "tls13", "tls13_suites": ["TLS_AES_128_GCM_SHA256"]}]
                * 2,
                "twice",
            ),
            ([{"name": "a", "versions": "tls13"}], "tls13_suites"),
        ):
            with self.subTest(raw=raw), self.assertRaises(ConfigError) as raised:
                profiles_from_result({"tls_profiles": raw})
            self.assertIn(word, str(raised.exception))
