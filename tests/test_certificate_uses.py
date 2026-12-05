"""What an object's configuration names of the registry's certificates (B552).

One answer - `certificate_uses` - for the generator's checks, the deletion
and retargeting guards and the certificate page. A CA named only on a server
line of the object's advanced config was named to none of them: the guards
let it be removed from the cluster and the generator let it through, and only
HAProxy on the node then refused the publish.
"""

from __future__ import annotations

import unittest
from unittest import mock

from haprion import advanced
from haprion.generate import GeneratorError, generate
from haprion.golden import DEFAULT_VIPS
from haprion.proxy_model import (
    CertificateUse,
    ModelError,
    certificate_uses,
    load_proxy,
    load_written,
)

CA = "/etc/haproxy/certs/ca/"


def by_hand(*lines: str, certificate: str = "") -> bytes:
    """An object whose one pool its advanced config writes, with `lines` as that text."""

    listen = "  protocol: http"
    if certificate:
        listen = f"  protocol: https\n  certificate: {certificate}"
    text = "".join(f"  {line}\n" for line in lines)
    return (
        "schema: 1\nname: shop\nhostnames: [shop.example.com]\n"
        f"listen:\n{listen}\n"
        "routes:\n  - path: /\n    backend: pool\n"
        "backends:\n  pool:\n    servers: []\n"
        f"advanced: |\n{text}"
    ).encode()


VERIFIED_BY_FORM = b"""\
schema: 1
name: shop
hostnames: [shop.example.com]
listen:
  protocol: https
  certificate: shop-cert
routes:
  - path: /
    backend: pool
backends:
  pool:
    balance: roundrobin
    tls:
      verify: ca
      ca: corp-root
    health:
      type: disabled
    servers:
      - host: pool-a.example.net
        port: 8443
"""

SERVER = "server s1 pool-a.example.net:8443 ssl verify required sni str(pool-a.example.net)"


class TheTextsAuthorityFiles(unittest.TestCase):
    def files(self, text: str, *, handwritten: bool = True) -> tuple[str, ...]:
        placement = advanced.place(
            text, name="shop", protocol="http", rate_limit=False, handwritten=handwritten
        )
        return advanced.authority_files(placement)

    def test_a_server_line_s_ca_file_under_the_authorities(self) -> None:
        self.assertEqual(self.files(f"{SERVER} ca-file {CA}corp-root.pem\n"), ("corp-root.pem",))
        self.assertEqual(
            self.files(f"default-server ssl verify required ca-file {CA}corp-root.pem\n"),
            ("corp-root.pem",),
        )
        self.assertEqual(
            self.files(f"server-template s 2 pool-a.example.net:8443 ssl ca-file {CA}b.pem\n"),
            ("b.pem",),
        )

    def test_the_system_store_and_a_name_that_is_no_parameter_are_not_files(self) -> None:
        self.assertEqual(self.files(f"{SERVER} ca-file @system-ca\n"), ())
        # A server called `ca-file` names nothing: the name is not a parameter.
        self.assertEqual(self.files("server ca-file pool-a.example.net:8443 ssl\n"), ())

    def test_a_line_the_text_does_not_write_names_nothing(self) -> None:
        # A pool line where the form writes the pool is skipped, and a refused one is not written.
        self.assertEqual(self.files(f"{SERVER} ca-file {CA}corp-root.pem\n", handwritten=False), ())
        self.assertEqual(self.files(f"{SERVER} ca-file {CA}x/../a.pem\n"), ())

    def test_the_id_is_the_file_less_pem(self) -> None:
        self.assertEqual(advanced.authority_id("corp-root.pem"), "corp-root")
        self.assertIsNone(advanced.authority_id("corp-root"))
        self.assertIsNone(advanced.authority_id("Corp.pem"))


class TheServerLinesParametersAreReadOnce(unittest.TestCase):
    """The write rule and the file list read a server line's parameters from one place."""

    LINES: dict[tuple[str, ...], str] = {
        ("server",): "server s1 pool-a.example.net:8443 ssl ca-file {file}",
        ("server-template",): "server-template s 2 pool-a.example.net:8443 ssl ca-file {file}",
        ("default-server",): "default-server ssl verify required ca-file {file}",
    }

    def read(self, keyword: tuple[str, ...], file_name: str) -> tuple[str, tuple[str, ...]]:
        text = self.LINES[keyword].format(file=file_name)
        placement = advanced.place(
            text + "\n", name="shop", protocol="http", rate_limit=False, handwritten=True
        )
        problem = advanced._server_problem(advanced.words(text), keyword)
        return problem, advanced.authority_files(placement)

    def test_every_keyword_gives_the_same_file_to_both(self) -> None:
        self.assertEqual(set(self.LINES), set(advanced._SERVER_PARAMETERS_AT))
        for keyword in advanced._SERVER_PARAMETERS_AT:
            with self.subTest(keyword=keyword):
                self.assertEqual(self.read(keyword, f"{CA}a.pem"), ("", ("a.pem",)))
                problem, files = self.read(keyword, "/etc/elsewhere/a.pem")
                self.assertIn("authorities under", problem)
                self.assertEqual(files, ())

    def test_moving_where_the_parameters_start_moves_both(self) -> None:
        for keyword in advanced._SERVER_PARAMETERS_AT:
            with self.subTest(keyword=keyword):
                moved = {**advanced._SERVER_PARAMETERS_AT, keyword: 99}
                with mock.patch.object(advanced, "_SERVER_PARAMETERS_AT", moved):
                    self.assertEqual(self.read(keyword, "/etc/elsewhere/a.pem"), ("", ()))


class WhatAnObjectNames(unittest.TestCase):
    def test_the_listener_and_a_pool_s_authority_by_its_form(self) -> None:
        self.assertEqual(
            certificate_uses(load_proxy("shop", VERIFIED_BY_FORM)),
            (
                CertificateUse("shop-cert", "listener"),
                CertificateUse("corp-root", "authority", "pool"),
            ),
        )

    def test_an_authority_in_advanced_config_has_no_pool(self) -> None:
        proxy = load_proxy(
            "shop",
            by_hand(
                f"{SERVER} ca-file {CA}corp-root.pem",
                f"server s2 pool-b.example.net:8443 ssl ca-file {CA}corp-root.pem",
                certificate="shop-cert",
            ),
        )
        self.assertEqual(
            certificate_uses(proxy),
            (CertificateUse("shop-cert", "listener"), CertificateUse("corp-root", "authority")),
        )

    def test_an_http_object_without_tls_names_nothing(self) -> None:
        self.assertEqual(certificate_uses(load_proxy("shop", by_hand(SERVER))), ())


class TheGeneratorHoldsAdvancedConfigToTheCarriedAuthorities(unittest.TestCase):
    def generated(
        self, document: bytes, authorities: tuple[str, ...], certificates: tuple[str, ...] = ()
    ) -> None:
        generate(
            [load_proxy("shop", document)],
            vips=dict(DEFAULT_VIPS),
            default_vip="main",
            authorities=authorities,
            certificates=certificates,
        )

    def test_a_carried_authority_passes(self) -> None:
        self.generated(by_hand(f"{SERVER} ca-file {CA}corp-root.pem"), ("corp-root",))

    def test_one_the_cluster_does_not_carry_is_refused_by_name(self) -> None:
        with self.assertRaises(GeneratorError) as raised:
            self.generated(by_hand(f"{SERVER} ca-file {CA}corp-root.pem"), ("other",))
        self.assertIn("corp-root", str(raised.exception))
        self.assertIn("does not carry", str(raised.exception))
        self.assertIn("in its advanced config", str(raised.exception))

    def test_a_pool_s_form_is_named_where_it_chose_the_ca(self) -> None:
        with self.assertRaises(GeneratorError) as raised:
            self.generated(VERIFIED_BY_FORM, ("other",), ("shop-cert",))
        self.assertIn("in pool pool", str(raised.exception))
        self.assertNotIn("advanced config", str(raised.exception))

    def test_a_file_not_of_the_published_form_is_refused(self) -> None:
        with self.assertRaises(GeneratorError) as raised:
            self.generated(by_hand(f"{SERVER} ca-file {CA}corp-root"), ("corp-root",))
        self.assertIn("name one as <ID>.pem", str(raised.exception))


class TheWriteRuleHoldsTheSameFileForm(unittest.TestCase):
    """A saved object is one a publish takes: the form rule is a write rule, not a read rule."""

    def test_a_file_not_of_the_published_form_cannot_be_written(self) -> None:
        for file_name in ("corp-root.crt", "Corp-Root.pem", "corp-root"):
            with self.subTest(file_name=file_name):
                document = by_hand(f"{SERVER} ca-file {CA}{file_name}")
                with self.assertRaises(ModelError) as raised:
                    load_written("shop", document)
                self.assertIn("name one as <ID>.pem", str(raised.exception))

    def test_a_stored_object_with_such_a_file_is_still_read(self) -> None:
        document = by_hand(f"{SERVER} ca-file {CA}corp-root.crt")
        load_proxy("shop", document)

    def test_a_file_of_the_published_form_can_be_written(self) -> None:
        load_written("shop", by_hand(f"{SERVER} ca-file {CA}corp-root.pem"))

    def test_the_write_rule_and_the_generator_say_the_same_about_a_file(self) -> None:
        document = by_hand(f"{SERVER} ca-file {CA}corp-root.crt")
        problem = advanced.authority_file_problem("corp-root.crt")
        with self.assertRaises(ModelError) as written:
            load_written("shop", document)
        with self.assertRaises(GeneratorError) as generated:
            generate(
                [load_proxy("shop", document)],
                vips=dict(DEFAULT_VIPS),
                default_vip="main",
                authorities=("corp-root",),
            )
        self.assertIn(problem, str(written.exception))
        self.assertIn(problem, str(generated.exception))


if __name__ == "__main__":
    unittest.main()
