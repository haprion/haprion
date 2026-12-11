"""A VIP's TLS profile, as the generator resolves and holds it (B572, B579, B580).

The profiles are in `managed/cluster.yaml` and the VIPs that name them in
`managed/network.yaml`; the generator is the one reader of both, so it is where
a name the cluster does not have is refused, where HTTP/3 is held to a profile
that speaks TLS 1.3, and where a certificate is held to the TLS 1.2 ciphers its
VIP's profile offers (26-12-10: `haproxy -c` accepts a list that fits no
certificate, and every TLS 1.2 client is refused).
"""

from __future__ import annotations

import unittest
from dataclasses import replace
from typing import Any

from haprion.cluster_settings import NOTHING
from haprion.config import Vip
from haprion.generate import GeneratorError, generate
from haprion.golden import GOLDEN, arguments, objects
from haprion.proxy_model import Proxy, load_proxy

CASE = GOLDEN / "tls-profiles"


def proxy(name: str, vip: str, certificate: str, hostname: str, tls: str | None = None) -> Proxy:
    own = f"  tls: {tls}\n" if tls else ""
    return load_proxy(
        name,
        (
            f"schema: 1\nname: {name}\nhostnames: [{hostname}]\n"
            f"listen:\n  protocol: https\n  vip: {vip}\n  certificate: {certificate}\n{own}"
            f"routes:\n  - path: /\n    backend: {name}-web\n"
            f"backends:\n  {name}-web:\n    balance: roundrobin\n"
            "    servers:\n      - host: 198.51.100.10\n        port: 8080\n"
        ).encode(),
    )


class ProfileCase(unittest.TestCase):
    def options(self, **changed: Any) -> dict[str, Any]:
        options = arguments(CASE)
        options.update(changed)
        return options

    def refusal(self, proxies: list[Proxy] | None = None, **changed: Any) -> str:
        with self.assertRaises(GeneratorError) as raised:
            generate(objects(CASE) if proxies is None else proxies, **self.options(**changed))
        return str(raised.exception)


class AVipNamesAProfileTheClusterHas(ProfileCase):
    def test_the_profile_s_terms_are_on_the_tcp_and_the_quic_bind(self) -> None:
        frontends = generate(objects(CASE), **self.options()).configuration["1000-frontends.cfg"]

        terms = (
            " ssl-min-ver TLSv1.3 ciphersuites TLS_CHACHA20_POLY1305_SHA256"
            " curves X25519MLKEM768:X25519 "
        )
        self.assertEqual(frontends.count(terms), 2)

    def test_a_name_the_cluster_does_not_have_is_refused(self) -> None:
        message = self.refusal(settings=NOTHING)

        self.assertIn("names the TLS profile", message)
        self.assertIn("which this cluster does not have", message)
        self.assertIn("Settings", message)

    def test_a_vip_nothing_is_served_on_is_held_to_it_too(self) -> None:
        options = self.options()
        vips = dict(options["vips"])
        vips["spare"] = Vip(name="spare", address="203.0.113.20", tls_policy="nowhere")

        message = self.refusal(vips=vips)

        self.assertIn("the VIP spare names the TLS profile nowhere", message)

    def test_a_built_in_name_needs_no_profile(self) -> None:
        options = self.options(settings=NOTHING)
        options["vips"] = {
            name: replace(vip, tls_policy="intermediate") for name, vip in options["vips"].items()
        }

        generate(objects(CASE), **options)

    def test_http3_needs_a_profile_that_speaks_tls_1_3(self) -> None:
        options = self.options()
        settings = options["settings"]
        tls12 = replace(settings.profiles()["tls12-rsa"], versions="tls12", tls13_suites=())
        vips = dict(options["vips"])
        vips["public"] = replace(vips["public"], tls_policy="tls12-rsa")

        message = self.refusal(
            vips=vips,
            settings=replace(
                settings,
                tls_profiles=tuple(
                    tls12 if profile.name == "tls12-rsa" else profile
                    for profile in settings.tls_profiles
                ),
            ),
        )

        self.assertIn("HTTP/3 needs TLS 1.3", message)
        self.assertIn("tls12-rsa", message)


class ACertificateIsHeldToItsVipSProfile(ProfileCase):
    """The partner VIP's profile offers only ECDHE-RSA ciphers for TLS 1.2."""

    KEYS = {"wildcard-example-com": "ecdsa", "example.net": "rsa", "example.com": "ecdsa"}

    def test_keys_the_profiles_can_serve_pass(self) -> None:
        generate(objects(CASE), **self.options(certificate_keys=self.KEYS))

    def test_a_key_the_profile_has_no_cipher_for_is_refused(self) -> None:
        keys = {**self.KEYS, "example.net": "ecdsa"}

        message = self.refusal(certificate_keys=keys)

        self.assertIn("the VIP partner serves the certificate example.net", message)
        self.assertIn("ECDSA key", message)
        self.assertIn("tls12-rsa", message)
        self.assertIn("ECDHE-ECDSA", message)

    def test_the_mismatch_override_is_about_names_not_keys(self) -> None:
        keys = {**self.KEYS, "example.net": "ecdsa"}

        self.refusal(certificate_keys=keys, allow_certificate_mismatch=True)

    def test_a_tls_1_3_only_profile_serves_any_key(self) -> None:
        keys = {**self.KEYS, "wildcard-example-com": "rsa"}

        generate(objects(CASE), **self.options(certificate_keys=keys))

    def test_a_key_that_could_not_be_read_is_not_checked(self) -> None:
        keys = {"wildcard-example-com": "ecdsa"}

        generate(objects(CASE), **self.options(certificate_keys=keys))
        generate(objects(CASE), **self.options(certificate_keys=None))

    def test_an_object_with_its_own_tls_is_not_held_to_the_vip_s_profile(self) -> None:
        proxies = [
            *objects(CASE),
            proxy("own", "partner", "wildcard-example-com", "own.example.com", tls="intermediate"),
        ]

        generate(proxies, **self.options(certificate_keys=self.KEYS))

    def test_but_the_list_s_first_line_takes_the_vip_s_profile(self) -> None:
        #
        # `_crt_list` writes the alphabetically first certificate once more
        # with no terms of its own, for a client that sends no name; that line
        # is served under the bind line's, the VIP's, profile.
        #
        proxies = [
            *objects(CASE),
            proxy("own", "partner", "example.com", "own.example.com", tls="intermediate"),
        ]

        message = self.refusal(proxies, certificate_keys=self.KEYS)

        self.assertIn("serves the certificate example.com", message)


if __name__ == "__main__":
    unittest.main()
