"""Which generated frontends an object's routing is written into (B553, 2026-12-05).

The interface keys the owner of a request on the frontend it arrived at and the
host name it carried, so the engine says which frontends each object is in. The
function that says it and the generator's grouping read one listing, and this
test holds them to the file they produce.
"""

from __future__ import annotations

import re
import unittest
from typing import Any

from haprion import golden
from haprion.config import Network, Vip
from haprion.generate import generate, object_frontends, vip_of
from haprion.objects import objects_result
from haprion.proxy_model import Proxy, load_proxy

COMMIT = "a" * 40

VIPS = {
    "v1": Vip(name="v1", address="192.0.2.20"),
    "v2": Vip(name="v2", address="198.51.100.20"),
}


def site(name: str, protocol: str, vip: str, *, redirect: bool = False) -> str:
    listen = f"  protocol: {protocol}\n  vip: {vip}\n"
    if protocol == "https":
        listen += "  certificate: wildcard-example-com\n"
    if redirect:
        listen += "  redirect_http: true\n"
    return (
        f"schema: 1\nname: {name}\nhostnames: [{name}.example.com]\nlisten:\n{listen}"
        f"routes:\n  - path: /\n    backend: {name}-pool\nbackends:\n  {name}-pool:\n"
        "    balance: roundrobin\n    health:\n      type: disabled\n    servers:\n"
        "      - host: 198.51.100.10\n        port: 8080\n"
    )


TCP = (
    "schema: 1\nname: db\nlisten:\n  protocol: tcp\n  port: 5432\n  vip: v2\n"
    "backend: db-pool\nbackends:\n  db-pool:\n    balance: leastconn\n    health:\n"
    "      type: tcp\n    servers:\n      - host: 198.51.100.10\n        port: 5432\n"
)
DNS = (
    "schema: 1\nname: resolver\nlisten:\n  protocol: dns\n  port: 53\n  vip: v1\n"
    "backend: dns-pool\nbackends:\n  dns-pool:\n    balance: firstAvailable\n"
    "    health:\n      type: disabled\n    servers:\n      - host: 192.0.2.61\n        port: 53\n"
)

DOCUMENTS = {
    "shop": site("shop", "https", "v1", redirect=True),
    "blog": site("blog", "http", "v1"),
    "intranet": site("intranet", "https", "v2"),
    "wiki": site("wiki", "http", "v2"),
    "db": TCP,
    "resolver": DNS,
}


def frontends_naming(text: str, markers: tuple[str, ...]) -> set[str]:
    """The `frontend` sections of a file that contain any of the markers."""

    found: set[str] = set()
    for section in re.split(r"(?m)^(?=frontend )", text):
        head = re.match(r"frontend (\S+)", section)
        if head and any(marker in section for marker in markers):
            found.add(head.group(1))
    return found


class TheFrontendsAnObjectIsWrittenInto(unittest.TestCase):
    def setUp(self) -> None:
        self.proxies: dict[str, Proxy] = {
            name: load_proxy(name, document.encode()) for name, document in DOCUMENTS.items()
        }
        arguments: dict[str, Any] = golden.arguments(golden.GOLDEN / "https")
        arguments.update(vips=VIPS, default_vip="v1")
        self.arguments = arguments
        self.text = generate(list(self.proxies.values()), **arguments).configuration[
            "1000-frontends.cfg"
        ]

    def test_each_object_is_in_the_frontends_that_name_it(self) -> None:
        for name, proxy in self.proxies.items():
            vip = vip_of(proxy, VIPS, "v1")
            #
            # What names an object in a frontend, read from the file and not
            # from the grouping: its host name, or the pool a raw port forwards to.
            #
            markers = tuple(proxy.hostnames) or (f"{name}-pool",)
            self.assertEqual(
                set(object_frontends(proxy, vip)),
                frontends_naming(self.text, markers) if proxy.hostnames or name == "db" else set(),
                name,
            )

    def test_the_shapes(self) -> None:
        def of(name: str) -> list[str]:
            return object_frontends(self.proxies[name], vip_of(self.proxies[name], VIPS, "v1"))

        self.assertEqual(of("shop"), ["mgd-v1-https", "mgd-v1-http"])
        self.assertEqual(of("blog"), ["mgd-v1-http"])
        self.assertEqual(of("intranet"), ["mgd-v2-https"])
        self.assertEqual(of("db"), ["mgd-v2-tcp-5432"])
        self.assertEqual(of("resolver"), [])

    def test_the_objects_envelope_carries_them(self) -> None:
        files = {f"managed/proxies/{name}.yaml": text.encode() for name, text in DOCUMENTS.items()}
        network = Network(vips=VIPS, default_vip="v1", sources={}, networks={})
        result: dict[str, Any] = objects_result(files, COMMIT, network=network)
        listed = {entry["name"]: entry["frontends"] for entry in result["objects"]}

        self.assertEqual(listed["shop"], ["mgd-v1-https", "mgd-v1-http"])
        self.assertEqual(listed["db"], ["mgd-v2-tcp-5432"])
        self.assertEqual(listed["resolver"], [])
        #
        # No network, no address to name the frontends by.
        #
        bare: dict[str, Any] = objects_result(files, COMMIT)
        self.assertEqual({entry["frontends"] for entry in bare["objects"]}, {None})
        broken: dict[str, Any] = objects_result({"managed/proxies/x.yaml": b"schema: 1\n"}, COMMIT)
        self.assertIsNone(broken["objects"][0]["frontends"])


if __name__ == "__main__":
    unittest.main()
