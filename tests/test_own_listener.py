"""A server that is the proxy's own VIP and port (26-12-25)."""

from __future__ import annotations

import unittest
from unittest import mock

from haprion import own_listener, server_names
from haprion.config import Vip
from haprion.proxy_model import Proxy, load_proxy

VIPS = {
    "main": Vip(name="main", address="192.0.2.20"),
    "second": Vip(name="second", address="192.0.2.21"),
}


def web(*servers: tuple[str, int], listen: str = "protocol: https\n  certificate: shop") -> Proxy:
    lines = "".join(f"      - host: {host}\n        port: {port}\n" for host, port in servers)
    return load_proxy(
        "shop",
        (
            f"schema: 1\nname: shop\nhostnames: [shop.example.com]\nlisten:\n  {listen}\n"
            "routes:\n  - path: /\n    match: prefix\n    backend: shop\n"
            "backends:\n  shop:\n    balance: roundrobin\n    health:\n      type: tcp\n"
            f"    servers:\n{lines}"
        ).encode(),
    )


def tcp(host: str, port: int) -> Proxy:
    return load_proxy(
        "db",
        (
            "schema: 1\nname: db\nlisten:\n  protocol: tcp\n  port: 5432\nbackend: db\n"
            "backends:\n  db:\n    balance: roundrobin\n    health:\n      type: tcp\n"
            f"    servers:\n      - host: {host}\n        port: {port}\n"
        ).encode(),
    )


def said(
    proxy: Proxy, addresses: dict[str, str | None] | None = None, **kwargs: object
) -> list[str]:
    return own_listener.warnings(proxy, VIPS, "main", addresses or {}, **kwargs)  # type: ignore[arg-type]


class AServerThatIsTheProxyItself(unittest.TestCase):
    def test_the_vip_on_the_listener_s_port_is_said(self) -> None:
        for proxy in (web(("192.0.2.20", 443)), tcp("192.0.2.20", 5432)):
            with self.subTest(proxy=proxy.name):
                found = said(proxy)
                self.assertEqual(len(found), 1)
                self.assertIn("is this proxy's own address", found[0])

    def test_another_port_and_another_address_are_other_services(self) -> None:
        for proxy in (
            web(("192.0.2.20", 8443), ("192.0.2.20", 80), ("192.0.2.21", 443)),
            tcp("192.0.2.20", 5433),
            tcp("198.51.100.10", 5432),
        ):
            with self.subTest(proxy=proxy):
                self.assertEqual(said(proxy), [])

    def test_port_80_counts_where_the_proxy_redirects_http(self) -> None:
        redirecting = "protocol: https\n  certificate: shop\n  redirect_http: true"

        self.assertEqual(len(said(web(("192.0.2.20", 80), listen=redirecting))), 1)

    def test_the_proxy_s_own_vip_is_the_one_that_counts(self) -> None:
        listen = "protocol: https\n  certificate: shop\n  vip: second"

        self.assertEqual(len(said(web(("192.0.2.21", 443), listen=listen))), 1)
        self.assertEqual(said(web(("192.0.2.20", 443), listen=listen)), [])

    def test_a_name_that_points_to_the_vip_is_said_and_one_that_does_not_is_not(self) -> None:
        proxy = web(("shop.example.com", 443), ("app.example.com", 443))
        addresses: dict[str, str | None] = {
            "shop.example.com": "192.0.2.20",
            "app.example.com": "198.51.100.10",
        }

        (sentence,) = said(proxy, addresses)
        self.assertIn("shop.example.com:443 points to 192.0.2.20", sentence)
        self.assertEqual(said(proxy), [])

    def test_a_name_that_points_back_on_one_node_is_said_for_that_node(self) -> None:
        proxy = web(("app.example.com", 443))
        nodes = {"app.example.com": {"node-a": "198.51.100.10", "node-b": "192.0.2.20"}}

        (sentence,) = said(proxy, {"app.example.com": "198.51.100.10"}, nodes=nodes)
        self.assertIn("points on node-b to 192.0.2.20", sentence)
        self.assertNotIn("node-a", sentence)

    def test_only_names_on_the_proxy_s_own_port_are_looked_up(self) -> None:
        proxy = web(("app.example.com", 8443), ("192.0.2.20", 443), ("shop.example.com", 443))

        self.assertEqual(own_listener.names([proxy]), ["shop.example.com"])

    def test_the_names_give_their_addresses(self) -> None:
        known = {"app.example.com": "198.51.100.10"}
        with mock.patch("haprion.server_names.first_address", side_effect=known.get):
            found = server_names.lookups([web(("app.example.com", 443), ("typo.example.com", 443))])
        self.assertEqual((found.addresses, found.unresolved), (known, ["typo.example.com"]))
        self.assertEqual(server_names.lookups([]).addresses, {})


if __name__ == "__main__":
    unittest.main()
