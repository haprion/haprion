"""Reading a stored object back into the form that produced it.

`build_document` has always been able to turn a form into a document. The
editor needs the other direction, and the risk there is not that it fails - it
is that it succeeds partially, drops what it has no field for, and writes the
remainder back as if it were the whole object. Every test below is about that
one failure.
"""

from __future__ import annotations

import dataclasses
import unittest
from typing import Any

import yaml
from haprion.proxy_model import Redirect, Route

from haprion_ui.preview import (
    DEFAULTS,
    Unexpressible,
    build_document,
    form_from_document,
    route_cards,
    route_rewrite,
)

SHOP = """
schema: 1
name: shop
hostnames: [shop.example.com]
listen:
  protocol: http
routes:
  - path: /
    backend: web
backends:
  web:
    balance: roundrobin
    health:
      type: disabled
    servers:
      - host: 192.0.2.10
        port: 8080
"""


class ReadingAnObjectBackIntoTheForm(unittest.TestCase):
    def test_a_plain_object_opens(self) -> None:
        form = form_from_document(SHOP)

        self.assertEqual(form["name"], "shop")
        self.assertEqual(form["protocol"], "http")
        self.assertEqual(form["hostnames"], "shop.example.com")
        self.assertEqual(form["servers"], "192.0.2.10:8080")

    def test_what_it_reads_produces_the_same_document(self) -> None:
        """The property the editor depends on, stated directly.

        Opening an object and saving it without touching anything must not
        change it. Anything else means the editor edits by being opened.
        """

        self.assertEqual(
            build_document(form_from_document(SHOP)),
            build_document(form_from_document(build_document(form_from_document(SHOP)))),
        )

    def test_every_field_the_form_offers_survives_the_trip(self) -> None:
        filled = dict(
            DEFAULTS,
            name="app",
            hostnames="app.example.com, www.example.com",
            protocol="https",
            vip="dmz",
            source="outbound",
            certificate="wildcard-example-com",
            hsts=True,
            hsts_subdomains=True,
            balance="hdr",
            balance_key="X-Tenant",
            cookie="hap_app",
            servers="198.51.100.10:8080\n198.51.100.11:8080",
            health_type="http",
            health_path="/healthz",
            health_host="app.example.com",
            health_port="9000",
            backend_tls="system",
            max_connections="50",
            server_timeout="5m",
            slow_start="30s",
            allow_from=("office",),
            allow_ranges="203.0.113.0/24",
            maintenance=True,
            maintenance_message="Åter kl. 09:00",
            maintenance_through_from=("office",),
            maintenance_through_ranges="203.0.113.10/32\ncountry:SE",
            unavailable_message="No server answered for %URL%",
            request_headers="X-Tenant: acme\n+X-Trace: 1\n-X-Debug",
            response_headers="X-Frame-Options: DENY\n-Server",
            route_path=["/old"],
            route_match=["prefix"],
            route_to=["redirect"],
            route_server=[""],
            route_location=["https://example.net/new"],
            route_status=["308"],
        )
        document = build_document(filled)

        read = form_from_document(document, networks=("office", "vpn"))

        self.assertEqual(build_document(read), document)

    def test_a_group_is_told_apart_from_an_address(self) -> None:
        """Split by what the cluster defines, never by what a name looks like."""

        document = build_document(
            dict(
                DEFAULTS,
                servers="198.51.100.10:8080",
                allow_from=("office",),
                allow_ranges="203.0.113.0/24",
            )
        )

        read = form_from_document(document, networks=("office",))

        self.assertEqual(read["allow_from"], ("office",))
        self.assertEqual(read["allow_ranges"], "203.0.113.0/24")

    def test_a_group_the_cluster_no_longer_defines_becomes_an_address(self) -> None:
        """Not silently dropped.

        A group removed from the network description leaves objects naming it.
        Putting it in the free-text box keeps it in the document, so the person
        sees it and the publish refuses it - rather than the editor quietly
        widening who may reach the site.
        """

        document = build_document(
            dict(DEFAULTS, servers="198.51.100.10:8080", allow_from=("office",))
        )

        read = form_from_document(document, networks=())

        self.assertEqual(read["allow_from"], ())
        self.assertEqual(read["allow_ranges"], "office")

    def test_a_tcp_object_opens(self) -> None:
        document = build_document(
            dict(
                DEFAULTS,
                servers="198.51.100.10:8080",
                protocol="tcp",
                tcp_port="5432",
                hostnames="",
                certificate="",
            )
        )

        read = form_from_document(document)

        self.assertEqual(read["protocol"], "tcp")
        self.assertEqual(read["tcp_port"], "5432")
        self.assertEqual(build_document(read), document)

    def test_key_order_is_not_a_difference(self) -> None:
        """The author's ordering is the author's, and carries no meaning."""

        reordered = """
schema: 1
name: shop
backends:
  web:
    balance: roundrobin
    health:
      type: disabled
    servers:
      - host: 192.0.2.10
        port: 8080
routes:
  - path: /
    backend: web
listen:
  protocol: http
hostnames: [shop.example.com]
"""

        self.assertEqual(form_from_document(reordered)["name"], "shop")

    def test_a_second_backend_and_its_route_open_and_are_written_back(self) -> None:
        """Several pools and routes (B578): opened, and the same object comes back."""

        document = SHOP.replace(
            "  - path: /\n    backend: web",
            "  - path: /\n    backend: web\n  - path: /api\n    backend: api\n"
            "    strip_prefix: /api\n  - path: /health\n    match: exact\n    backend: web",
        ).replace(
            "backends:\n  web:",
            "backends:\n  api:\n    balance: leastconn\n"
            "    health:\n      type: tcp\n"
            "    servers:\n      - host: 192.0.2.11\n        port: 9000\n  web:",
        )

        form = form_from_document(document)

        self.assertEqual(form["backend"], "web")
        self.assertEqual(
            [(pool["key"], pool["backend"], pool["servers"]) for pool in form["pools"]],
            [("1", "api", "192.0.2.11:9000")],
        )
        self.assertEqual(form["route_path"], ["/api", "/health"])
        self.assertEqual(form["route_to"], ["pool:1", "pool:0"])
        self.assertEqual(form["route_server"], ["/", ""])
        self.assertEqual(yaml.safe_load(build_document(form)), yaml.safe_load(document))

    def test_a_backend_no_route_uses_opens_as_a_pool(self) -> None:
        """The form does not decide what the model refuses: saving it is refused there."""

        document = SHOP.replace(
            "backends:\n  web:",
            "backends:\n  api:\n    balance: roundrobin\n"
            "    health:\n      type: disabled\n"
            "    servers:\n      - host: 192.0.2.11\n        port: 8080\n  web:",
        )

        form = form_from_document(document)

        self.assertEqual([pool["backend"] for pool in form["pools"]], ["api"])

    def test_an_object_without_a_root_route_to_a_backend_is_refused(self) -> None:
        document = SHOP.replace("  - path: /\n    backend: web", "  - path: /app\n    backend: web")

        with self.assertRaises(Unexpressible) as raised:
            form_from_document(document)

        self.assertIn("routes", str(raised.exception))

    def test_a_document_that_is_not_an_object_is_refused(self) -> None:
        with self.assertRaises(Unexpressible):
            form_from_document("- not a mapping\n")


class OneFieldSaysWhatThePathBecomes(unittest.TestCase):
    """*Path at server* (B583): what matched *Path* is replaced by it."""

    def with_routes(self, routes: str, backends: str = "") -> str:
        document = SHOP.replace("  - path: /\n    backend: web\n", routes)
        return document.replace("backends:\n", "backends:\n" + backends) if backends else document

    def card(self, path: str, to: str, server: str, default: str = "") -> dict[str, Any]:
        form = form_from_document(SHOP)
        form.update(
            default_server=default,
            route_path=[path],
            route_match=["prefix"],
            route_to=[to],
            route_server=[server],
            route_location=[""],
            route_status=["301"],
        )
        return form

    def test_the_four_ways_a_path_reaches_the_server(self) -> None:
        self.assertEqual(route_rewrite("/api", ""), {})
        self.assertEqual(route_rewrite("/api", "/"), {"strip_prefix": "/api"})
        self.assertEqual(
            route_rewrite("/api/", "/v2"), {"strip_prefix": "/api", "add_prefix": "/v2"}
        )
        self.assertEqual(route_rewrite("/", "/app"), {"add_prefix": "/app"})
        self.assertEqual(route_rewrite("/", "/"), {})

    def test_a_path_at_server_of_slashes_alone_is_refused_but_for_the_root(self) -> None:
        """Review 26-12-23, L1: `//` was shown as typed and written as no prefix."""

        for server in ("//", "///"):
            for form in (
                self.card("/api", "pool:0", server),
                self.card("/api", "pool:0", "", server),
            ):
                with (
                    self.subTest(server=server, whole_site=bool(form["default_server"])),
                    self.assertRaisesRegex(ValueError, f"not {server}$"),
                ):
                    build_document(form)

    def test_everything_else_opens_with_its_prefix_and_is_written_back(self) -> None:
        document = self.with_routes("  - path: /\n    backend: web\n    add_prefix: /app\n")

        form = form_from_document(document)

        self.assertEqual(form["default_server"], "/app")
        self.assertEqual(yaml.safe_load(build_document(form)), yaml.safe_load(document))

    def test_a_whole_path_replaced_opens_as_its_new_path(self) -> None:
        document = self.with_routes(
            "  - path: /\n    backend: web\n  - path: /api\n    backend: api\n"
            "    strip_prefix: /api\n    add_prefix: /v2\n",
            "  api:\n    balance: roundrobin\n    health:\n      type: disabled\n"
            "    servers:\n      - host: 192.0.2.11\n        port: 8080\n",
        )

        form = form_from_document(document)

        self.assertEqual(form["route_server"], ["/v2"])
        self.assertEqual(yaml.safe_load(build_document(form)), yaml.safe_load(document))

    def test_a_rewrite_the_field_cannot_say_is_refused_with_its_route(self) -> None:
        backends = (
            "  api:\n    balance: roundrobin\n    health:\n      type: disabled\n"
            "    servers:\n      - host: 192.0.2.11\n        port: 8080\n"
        )
        for rewrite in ("strip_prefix: /api", "add_prefix: /v2"):
            with self.subTest(rewrite):
                document = self.with_routes(
                    "  - path: /\n    backend: web\n  - path: /api/v1\n    backend: api\n"
                    f"    {rewrite}\n",
                    backends,
                )
                with self.assertRaises(Unexpressible) as raised:
                    form_from_document(document)
                self.assertIn("/api/v1", str(raised.exception))

    def test_routes_to_one_backend_rewrite_each_their_own_way(self) -> None:
        """B585: /old-api to /new-api on the backend everything else goes to, unchanged."""

        written = yaml.safe_load(build_document(self.card("/old-api", "pool:0", "/new-api")))

        self.assertEqual(
            written["routes"],
            [
                {"path": "/", "backend": "web"},
                {
                    "path": "/old-api",
                    "backend": "web",
                    "strip_prefix": "/old-api",
                    "add_prefix": "/new-api",
                },
            ],
        )

    def test_a_path_at_server_is_a_path(self) -> None:
        with self.assertRaisesRegex(ValueError, r"^shop\.routes\[1\] Path at server is a path"):
            build_document(self.card("/api", "pool:0", "v2"))
        with self.assertRaisesRegex(ValueError, r"^shop\.routes\[0\] Path at server is a path"):
            build_document(self.card("/api", "redirect", "", default="app"))


class EverythingElseMayRedirect(unittest.TestCase):
    """B584: `/` everything else may redirect, and the whole site moves."""

    MOVED = """
schema: 1
name: shop
hostnames: [shop.example.com]
listen:
  protocol: http
routes:
  - path: /
    redirect:
      location: https://example.net/
      status: 301
"""

    def test_a_site_that_only_redirects_opens_and_is_written_back(self) -> None:
        form = form_from_document(self.MOVED)

        self.assertEqual(
            (form["default_to"], form["default_location"], form["default_status"]),
            ("redirect", "https://example.net/", "301"),
        )
        self.assertEqual(form["backend"], "")
        self.assertEqual(yaml.safe_load(build_document(form)), yaml.safe_load(self.MOVED))

    def test_the_backend_a_card_goes_to_is_the_first_pool(self) -> None:
        document = self.MOVED + (
            "  - path: /streaming\n    backend: streaming\n"
            "backends:\n  streaming:\n    balance: roundrobin\n    health:\n"
            "      type: disabled\n    servers:\n      - host: 192.0.2.30\n        port: 3000\n"
        )

        form = form_from_document(document)

        self.assertEqual(form["backend"], "streaming")
        self.assertEqual(form["pools"], [])
        self.assertEqual(form["route_to"], ["pool:0"])
        self.assertEqual(yaml.safe_load(build_document(form)), yaml.safe_load(document))

    def test_a_first_pool_nothing_goes_to_is_not_written(self) -> None:
        form = form_from_document(SHOP)
        form.update(default_to="redirect", default_location="https://example.net/")

        written = yaml.safe_load(build_document(form))

        self.assertNotIn("backends", written)
        self.assertEqual(
            written["routes"],
            [{"path": "/", "redirect": {"location": "https://example.net/", "status": 301}}],
        )

    def test_a_redirect_that_keeps_the_path_opens_and_is_written_back(self) -> None:
        """B586: on everything else and on a card alike."""

        document = self.MOVED.replace(
            "      status: 301\n", "      status: 301\n      keep_path: true\n"
        ) + (
            "  - path: /docs\n    redirect:\n      location: https://example.net/manual\n"
            "      status: 308\n      keep_path: true\n"
        )

        form = form_from_document(document)

        self.assertIs(form["default_keep"], True)
        self.assertEqual(form["route_keep"], ["yes"])
        self.assertEqual(
            route_cards(form)[0]["summary"], "prefix · 308 to https://example.net/manual/…"
        )
        self.assertEqual(yaml.safe_load(build_document(form)), yaml.safe_load(document))

    def test_every_default_the_model_has_opens_in_the_form(self) -> None:
        """Review 26-12-13, GA-02: a default written out is the same object.

        The fields are counted from the model, so a default it gains and the
        round-trip check does not know fails here and not on somebody's object.
        """

        said = {
            ("Route", "match"): "prefix",
            ("Redirect", "status"): 301,
            ("Redirect", "keep_path"): False,
        }
        defaults = {("Route", "match")}
        for kind in (Route, Redirect):
            for field in dataclasses.fields(kind):
                if field.default is not dataclasses.MISSING and field.default is not None:
                    defaults.add((kind.__name__, field.name))
        self.assertEqual(defaults, set(said), "a default the form has no answer for")

        for (model, name), value in said.items():
            with self.subTest(f"{model}.{name}"):
                document = yaml.safe_load(self.MOVED)
                route = document["routes"][0]
                (route if model == "Route" else route["redirect"])[name] = value
                implicit = yaml.safe_load(self.MOVED)

                form = form_from_document(yaml.safe_dump(document))

                self.assertEqual(
                    yaml.safe_load(build_document(form)),
                    yaml.safe_load(build_document(form_from_document(yaml.safe_dump(implicit)))),
                )

    def test_a_redirect_with_nowhere_to_go_is_refused_on_its_card(self) -> None:
        form = form_from_document(SHOP)
        form.update(default_to="redirect", default_location="")

        with self.assertRaisesRegex(
            ValueError, r"^shop\.routes\[0\]\.redirect\.location is required"
        ):
            build_document(form)


class WhatTheFormMayOffer(unittest.TestCase):
    """The choices carry addresses, not just names.

    Which address a site is served on is the thing being chosen. A list of
    names asks the reader to remember a mapping that lives on another page,
    and the mapping is what they came here to be sure about.
    """

    def test_a_vip_is_offered_with_its_address(self) -> None:
        from haprion_ui.preview import PREVIEW_CLUSTER, choices

        offered = choices(PREVIEW_CLUSTER)
        vips = offered["vips"]

        if not isinstance(vips, list):
            raise AssertionError(f"vips is not a list: {vips!r}")
        self.assertIn({"name": "dmz", "address": "198.51.100.20"}, vips)
        self.assertEqual(offered["default_vip_address"], "192.0.2.20")

    def test_a_source_is_offered_with_its_address(self) -> None:
        from haprion_ui.preview import PREVIEW_CLUSTER, choices

        self.assertEqual(
            choices(PREVIEW_CLUSTER)["sources"],
            [{"name": "outbound", "address": "192.0.2.35"}],
        )

    def test_an_address_that_has_not_been_read_is_left_empty(self) -> None:
        """Never guessed. The option still names the VIP; the choice is real."""

        from haprion_ui.preview import named_addresses

        self.assertEqual(named_addresses({"main": ""}), [{"name": "main", "address": ""}])

    def test_the_form_opens_without_a_hostname(self) -> None:
        """So the placeholder shows what several names look like."""

        self.assertEqual(DEFAULTS["hostnames"], "")

    def test_the_form_opens_without_a_server(self) -> None:
        """The example address is the placeholder's, never a value saved unread."""

        self.assertEqual(DEFAULTS["servers"], "")


class ASiteMayNameItsOwnTlsPolicy(unittest.TestCase):
    """The field exists because a bind line belongs to an address, not a site.

    Several sites answer on one VIP through SNI and share its bind line, so the
    VIP's policy is the default for all of them. HAProxy will still hold one
    certificate on that frontend to different terms than the next, which is
    what this writes.
    """

    def document(self, **fields: str) -> dict[str, Any]:
        form = dict(DEFAULTS, servers="198.51.100.10:8080")
        form.update({"protocol": "https", "certificate": "shop", **fields})
        document: dict[str, Any] = yaml.safe_load(build_document(form))
        return document

    def test_a_named_policy_reaches_the_frontend(self) -> None:
        self.assertEqual(self.document(listen_tls_policy="modern")["listen"]["tls"], "modern")

    def test_a_site_that_names_none_writes_no_key(self) -> None:
        """Not an empty string: the VIP deciding is the case that needs no words.

        A key written for every object would move every site off its VIP's
        policy the moment somebody opened its page and pressed save.
        """

        self.assertNotIn("tls", self.document()["listen"])
