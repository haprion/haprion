"""The generator's input, held to the shape the golden files will assume.

Every refusal below is a message somebody reads while wondering why their site
is not working. They are tested for what they say, not only for the fact that
something was raised: "invalid configuration" is technically a refusal and
practically useless.
"""

from __future__ import annotations

import dataclasses
import itertools
import json
import re
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import Any

import yaml

from haprion.generate import _header_lines
from haprion.proxy_model import (
    COMMON_KEYS,
    DNS_REFUSED_KEYS,
    FORBIDDEN_IN_MESSAGE,
    HTTP_ONLY_KEYS,
    NAME,
    PROXY_KEYS,
    REDIRECT_STATUS,
    SYSLOG_REFUSED_KEYS,
    TCP_ONLY_KEYS,
    WAF_KEYED_FIELDS,
    DynamicBlock,
    Health,
    ModelError,
    Proxy,
    RateLimit,
    Redirect,
    WafException,
    dump_document,
    load_proxy,
    load_written,
    name_refusal,
    read_fragment,
)

MINIMAL = b"""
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


def with_lines(*replacements: tuple[str, str]) -> bytes:
    text = MINIMAL.decode()
    for old, new in replacements:
        assert old in text, old
        text = text.replace(old, new)
    return text.encode()


class TheSmallestUsableObject(unittest.TestCase):
    def test_it_loads_and_defaults_the_things_that_have_obvious_defaults(self) -> None:
        proxy = load_proxy("shop", MINIMAL)

        self.assertEqual(proxy.hostnames, ("shop.example.com",))
        self.assertEqual(proxy.listen.protocol, "http")
        self.assertFalse(proxy.listen.redirect_http)
        #
        # `match` defaults to prefix because that is what almost every route
        # wants, and an exact route is the deliberate exception.
        #
        self.assertEqual(proxy.routes[0].match, "prefix")
        self.assertIsNone(proxy.routes[0].strip_prefix)

    def test_an_unknown_field_is_refused_rather_than_ignored(self) -> None:
        """A key nobody expected is a typo or a feature this version lacks.

        Ignoring it silently means the writer believes something is configured
        that is not, which surfaces as a proxy that quietly does the wrong
        thing.
        """

        with self.assertRaises(ModelError) as caught:
            load_proxy("shop", with_lines(("  protocol: http", "  protocol: http\n  sni: yes")))

        self.assertIn("unknown field", str(caught.exception))

    def test_a_tls_policy_on_a_listener_without_tls_is_refused(self) -> None:
        """`tls` was this test's example of an unknown field until it became one.

        It is refused still, and for a better reason: there is no handshake on
        a plain http listener to hold to anything, so a policy there is a
        setting somebody would believe was doing something.
        """

        with self.assertRaises(ModelError) as caught:
            load_proxy("shop", with_lines(("  protocol: http", "  protocol: http\n  tls: modern")))

        self.assertIn("only meaningful for https", str(caught.exception))

    def test_the_document_must_agree_with_the_file_it_is_in(self) -> None:
        """Two sources for one identity is how a rename generates the old name."""

        with self.assertRaises(ModelError) as caught:
            load_proxy("shop", with_lines(("name: shop", "name: something-else")))

        self.assertIn("must match the file", str(caught.exception))


class ANoteForWhoeverComesNext(unittest.TestCase):
    """`description` on the object and `reason` on a WAF exception (26-10-10)."""

    def test_a_description_reads_and_is_empty_where_nobody_wrote_one(self) -> None:
        described = load_proxy(
            "shop", with_lines(("listen:", "description: The shop, ask the web team\nlisten:"))
        )

        self.assertEqual("The shop, ask the web team", described.description)
        self.assertEqual("", load_proxy("shop", MINIMAL).description)

    def test_a_description_is_one_short_line(self) -> None:
        for value, word in (
            ("[a list]", "must be text"),
            ("'" + "x" * 201 + "'", "at most 200"),
            ('"two\\nlines"', "one line without control characters (U+000A)"),
            ('"bell\\a"', "one line without control characters (U+0007)"),
            ('"tab\\there"', "one line without control characters (U+0009)"),
            ("' padded'", "begin or end"),
        ):
            with self.subTest(value), self.assertRaises(ModelError) as raised:
                load_proxy("shop", with_lines(("listen:", f"description: {value}\nlisten:")))
            self.assertIn(word, str(raised.exception))

    def test_an_exception_names_an_upload_by_its_field(self) -> None:
        for field, taken in (
            ("FILES:upload", True),
            ("FILES:files[]", True),
            ("FILES_NAMES:upload", True),
            # A field without a name, and a collection the engine gives no key.
            ("FILES", False),
            ("FILES:", False),
            ("FILES_COMBINED_SIZE:upload", False),
        ):
            with self.subTest(field=field):
                document = with_lines(
                    (
                        "routes:",
                        f"waf:\n  exceptions:\n    - {{rule: 933110, field: '{field}'}}\nroutes:",
                    )
                )
                if taken:
                    waf = load_proxy("shop", document).waf
                    assert waf is not None
                    self.assertEqual(waf.exceptions[0].field, field)
                    continue
                with self.assertRaises(ModelError) as raised:
                    load_proxy("shop", document)
                self.assertIn("must name a part of the request", str(raised.exception))

    def test_every_collection_an_exception_can_name_was_measured(self) -> None:
        """B604: a collection joins the list only when the engine was seen to respect an exception for it."""

        measured = {
            "ARGS",
            "ARGS_GET",
            "ARGS_NAMES",
            "REQUEST_COOKIES",
            "REQUEST_COOKIES_NAMES",
            "REQUEST_HEADERS",
            "FILES",
            "FILES_NAMES",
        }
        unmeasured = {"ARGS_POST"}  # no rule of the rule set reads it in its first link
        self.assertEqual(set(WAF_KEYED_FIELDS), measured | unmeasured)

    def test_a_waf_exception_keeps_its_reason(self) -> None:
        waf = load_proxy(
            "shop",
            with_lines(
                (
                    "routes:",
                    "waf:\n  exceptions:\n    - {rule: 942100, reason: SQL examples in the docs}\n"
                    "routes:",
                )
            ),
        ).waf

        self.assertEqual("SQL examples in the docs", waf.exceptions[0].reason if waf else None)

    def test_a_reason_is_held_to_the_same_line(self) -> None:
        with self.assertRaises(ModelError) as raised:
            load_proxy(
                "shop",
                with_lines(
                    ("routes:", "waf:\n  exceptions:\n    - {rule: 942100, reason: [x]}\nroutes:")
                ),
            )

        self.assertIn("exceptions[0].reason must be text", str(raised.exception))


class RoutesAndPaths(unittest.TestCase):
    def test_a_route_naming_no_backend_is_refused(self) -> None:
        with self.assertRaises(ModelError) as caught:
            load_proxy("shop", with_lines(("    backend: web", "    backend: gone")))

        self.assertIn("names no backend", str(caught.exception))

    def test_a_backend_no_route_uses_is_refused(self) -> None:
        """Either a leftover edit or a route somebody forgot. Both worth saying."""

        with self.assertRaises(ModelError) as caught:
            load_proxy(
                "shop",
                with_lines(
                    (
                        "      - host: 192.0.2.10\n        port: 8080",
                        "      - host: 192.0.2.10\n        port: 8080\n"
                        "  orphan:\n    balance: roundrobin\n    health:\n      type: disabled\n"
                        "    servers:\n      - host: 192.0.2.30\n        port: 80",
                    )
                ),
            )

        self.assertIn("orphan", str(caught.exception))

    def test_a_quote_in_a_path_is_refused(self) -> None:
        """1A-7: HAProxy's parser reads `'` as a quote, so `/a'b'c` matched `/abc`."""

        for line in (
            "  - path: \"/a'b'c\"",
            '  - path: /x\n    strip_prefix: /x\n    add_prefix: "/v\'2"',
        ):
            with self.subTest(line=line), self.assertRaises(ModelError):
                load_proxy("shop", with_lines(("  - path: /", line)))

    def test_a_prefix_of_slashes_alone_is_refused_when_written_and_read_when_stored(self) -> None:
        """Review 26-12-23, L1: `//` was read as no prefix, without a word."""

        for lines in (
            "  - path: /\n    add_prefix: //",
            "  - path: /\n    add_prefix: ///",
            "  - path: /\n    strip_prefix: //",
        ):
            document = with_lines(("  - path: /", lines))
            with self.subTest(lines=lines):
                with self.assertRaisesRegex(ModelError, "must be an absolute path below /, not //"):
                    load_written("shop", document)
                stored = load_proxy("shop", document).routes[0]
                self.assertEqual((stored.strip_prefix, stored.add_prefix), (None, None))

        redirect = with_lines(
            (
                "  - path: /\n    backend: web",
                "  - path: /\n    strip_prefix: //\n    redirect:\n"
                "      location: https://example.net\n      status: 301",
            )
        )
        with self.assertRaisesRegex(ModelError, "strip_prefix must be an absolute path below /"):
            load_written("shop", redirect)

        kept = with_lines(("  - path: /", "  - path: /\n    add_prefix: /v2/"))
        self.assertEqual(load_written("shop", kept).routes[0].add_prefix, "/v2")

    def test_a_server_host_that_is_neither_address_nor_name_is_refused(self) -> None:
        """`name::8080` in the form is the host `name:`; it passed until a node refused it
        at the deploy (Fas 18, finding 82)."""

        for host in ("'mgr.example.com:'", "'shop example.com'", "'http://shop.example.com'"):
            with self.subTest(host=host), self.assertRaises(ModelError) as caught:
                load_proxy("shop", with_lines(("host: 192.0.2.10", f"host: {host}")))
            self.assertIn("must be an IP address or a host name", str(caught.exception))

    def test_a_server_host_may_be_an_address_or_a_name_in_any_case(self) -> None:
        for host in (
            "node-a.example.com",
            "Node-A.Example.com",
            "'[2001:db8::10]'",
            "198.51.100.7",
        ):
            with self.subTest(host=host):
                load_proxy("shop", with_lines(("host: 192.0.2.10", f"host: {host}")))

    def test_a_trailing_slash_is_the_same_route(self) -> None:
        """`/api` and `/api/` are one rule; what is forwarded is the prefix fields' business."""

        proxy = load_proxy("shop", with_lines(("  - path: /", "  - path: /api/")))

        self.assertEqual(proxy.routes[0].path, "/api")

    def test_specificity_is_counted_in_segments_not_characters(self) -> None:
        """`/a/b` beats `/abcdef`: depth is a stronger statement than length."""

        deep = load_proxy("shop", with_lines(("  - path: /", "  - path: /a/b")))
        long = load_proxy("shop", with_lines(("  - path: /", "  - path: /abcdef")))

        self.assertGreater(deep.routes[0].segments, long.routes[0].segments)

    def test_stripping_a_prefix_the_route_does_not_have_is_refused(self) -> None:
        with self.assertRaises(ModelError) as caught:
            load_proxy(
                "shop",
                with_lines(("  - path: /", "  - path: /api\n    strip_prefix: /other")),
            )

        self.assertIn("prefix of the route's own path", str(caught.exception))


class ListenersAndCertificates(unittest.TestCase):
    def test_https_without_a_certificate_is_refused(self) -> None:
        with self.assertRaises(ModelError) as caught:
            load_proxy("shop", with_lines(("  protocol: http", "  protocol: https")))

        self.assertIn("certificate is required", str(caught.exception))

    def test_a_certificate_on_a_plain_listener_is_refused(self) -> None:
        """Not ignored: it means the writer believes the site is encrypted."""

        with self.assertRaises(ModelError) as caught:
            load_proxy(
                "shop", with_lines(("  protocol: http", "  protocol: http\n  certificate: x"))
            )

        self.assertIn("only meaningful for https", str(caught.exception))

    def test_redirecting_to_https_that_does_not_exist_is_refused(self) -> None:
        """Otherwise it generates a redirect loop instead of an error."""

        with self.assertRaises(ModelError) as caught:
            load_proxy(
                "shop", with_lines(("  protocol: http", "  protocol: http\n  redirect_http: true"))
            )

        self.assertIn("requires protocol: https", str(caught.exception))


class AWholeSiteMayRedirect(unittest.TestCase):
    """B584: an http or https object whose every route redirects needs no pool."""

    REDIRECT = (
        "routes:\n  - path: /\n    backend: web\n",
        "routes:\n  - path: /\n    redirect:\n      location: https://example.net/\n"
        "      status: 301\n",
    )

    def test_an_object_that_only_redirects_has_no_backend(self) -> None:
        text = with_lines(self.REDIRECT).decode()
        document = text[: text.index("backends:")].encode()

        proxy = load_proxy("shop", document)

        redirect = proxy.routes[0].redirect
        self.assertEqual(proxy.backends, {})
        self.assertEqual(redirect.location if redirect else None, "https://example.net/")

    def keeping(self, location: str, keep: str = "true") -> bytes:
        route = self.REDIRECT[1].replace("https://example.net/", location)
        text = with_lines((self.REDIRECT[0], route + f"      keep_path: {keep}\n")).decode()
        return text[: text.index("backends:")].encode()

    def test_a_redirect_that_keeps_the_path_has_no_query_in_its_location(self) -> None:
        """B586: the path is put after the location."""

        self.assertTrue(load_proxy("shop", self.keeping("https://example.net")).routes[0].redirect)
        for location in ("https://example.net/?a=1", "https://example.net/#top"):
            with self.subTest(location), self.assertRaises(ModelError) as caught:
                load_proxy("shop", self.keeping(location))
            self.assertIn("has no ? or #", str(caught.exception))
        with self.assertRaises(ModelError) as caught:
            load_proxy("shop", self.keeping("https://example.net", keep="1"))
        self.assertIn("keep_path must be true or false", str(caught.exception))

    def test_a_redirect_that_keeps_the_path_back_to_its_own_route_is_a_loop(self) -> None:
        with self.assertRaises(ModelError) as caught:
            load_proxy("shop", self.keeping("https://shop.example.com/new"))
        self.assertIn("redirect loop", str(caught.exception))

    def test_a_location_a_browser_reads_to_another_host_is_refused(self) -> None:
        """Review 26-12-13, GA-04: `\\` is `/` to a browser, and `user@` hides the host."""

        for location in (
            "https://shop.example.com\\@evil.example.net/",
            "https://example.net\\/path",
            "https://example.net/path\\x",
            "https://user@example.net/",
            "https://user:pw@example.net/",
            "http://@example.net/",
        ):
            with self.subTest(location), self.assertRaises(ModelError) as caught:
                load_proxy("shop", self.keeping(location, keep="false"))
            self.assertIn("backslash or a user name", str(caught.exception))
        load_proxy("shop", self.keeping("https://example.net/a@b", keep="false"))

    def test_a_route_to_a_backend_still_needs_the_backend(self) -> None:
        text = MINIMAL.decode()
        with self.assertRaises(ModelError) as caught:
            load_proxy("shop", text[: text.index("backends:")].encode())
        self.assertIn("names no backend", str(caught.exception))

    def test_a_raw_port_still_needs_its_backend(self) -> None:
        document = b"""
schema: 1
name: db
listen:
  protocol: tcp
  port: 5432
backend: web
"""
        with self.assertRaises(ModelError) as caught:
            load_proxy("db", document)
        self.assertIn("at least one backend", str(caught.exception))


class BackendsAndHealth(unittest.TestCase):
    def test_the_same_server_twice_is_refused(self) -> None:
        """A copied line makes a pool look twice as healthy as it is."""

        with self.assertRaises(ModelError) as caught:
            load_proxy(
                "shop",
                with_lines(
                    (
                        "      - host: 192.0.2.10\n        port: 8080",
                        "      - host: 192.0.2.10\n        port: 8080\n"
                        "      - host: 192.0.2.10\n        port: 8080",
                    )
                ),
            )

        self.assertIn("same host and port twice", str(caught.exception))

    def test_one_server_spelled_two_ways_is_the_same_server(self) -> None:
        """Code review 26-10-30 again, R10: three spellings of one IPv6 address were
        three servers, and the bracketed one was looked up as a name."""

        for first, second in (
            ("'[2001:db8::10]'", "2001:db8::10"),
            ("2001:DB8:0::10", "2001:db8::10"),
            ("www.example.com", "WWW.example.com"),
        ):
            with self.subTest(first), self.assertRaisesRegex(ModelError, "same host and port"):
                load_proxy(
                    "shop",
                    with_lines(
                        (
                            "      - host: 192.0.2.10\n        port: 8080",
                            f"      - host: {first}\n        port: 8080\n"
                            f"      - host: {second}\n        port: 8080",
                        )
                    ),
                )

    def test_an_address_is_kept_in_its_one_spelling(self) -> None:
        proxy = load_proxy(
            "shop",
            with_lines(
                (
                    "      - host: 192.0.2.10\n        port: 8080",
                    "      - host: '[2001:DB8::10]'\n        port: 8080",
                )
            ),
        )

        self.assertEqual(next(iter(proxy.backends.values())).servers[0].host, "2001:db8::10")

    def test_a_pool_of_only_backup_servers_is_refused(self) -> None:
        """The form refused it and the engine did not (review 2026-10-24)."""

        with self.assertRaises(ModelError) as caught:
            load_proxy(
                "shop",
                with_lines(
                    (
                        "      - host: 192.0.2.10\n        port: 8080",
                        "      - host: 192.0.2.10\n        port: 8080\n        backup: true",
                    )
                ),
            )

        self.assertIn("every server is a backup", str(caught.exception))

    def test_a_port_that_is_a_boolean_is_refused(self) -> None:
        """`port: true` is 1 in Python. The same trap the worker's payload has."""

        with self.assertRaises(ModelError) as caught:
            load_proxy("shop", with_lines(("        port: 8080", "        port: true")))

        self.assertIn("port number", str(caught.exception))

    def test_an_http_health_check_needs_a_path(self) -> None:
        with self.assertRaises(ModelError) as caught:
            load_proxy("shop", with_lines(("      type: disabled", "      type: http")))

        self.assertIn("absolute path", str(caught.exception))

    def test_a_path_on_a_tcp_health_check_is_refused(self) -> None:
        with self.assertRaises(ModelError) as caught:
            load_proxy(
                "shop", with_lines(("      type: disabled", "      type: tcp\n      path: /x"))
            )

        self.assertIn("means nothing for a tcp health check", str(caught.exception))


class ThingsThatAreNotAProxyObject(unittest.TestCase):
    def test_a_document_that_is_not_a_mapping_is_refused(self) -> None:
        for document in (b"- a list\n", b"just a string\n", b""):
            with self.subTest(document=document), self.assertRaises(ModelError):
                load_proxy("shop", document)

    def test_invalid_yaml_says_so_rather_than_raising_a_parser_error(self) -> None:
        with self.assertRaises(ModelError) as caught:
            load_proxy("shop", b"schema: 1\n  bad: indentation\n")

        self.assertIn("not valid YAML", str(caught.exception))

    def test_a_document_beyond_the_size_limit_is_refused_before_parsing(self) -> None:
        with self.assertRaises(ModelError) as caught:
            load_proxy("shop", b"# " + b"x" * (256 * 1024))

        self.assertIn("size limit", str(caught.exception))


class TheBalancingAlgorithms(unittest.TestCase):
    """Which algorithms an object may ask for, and which it may not.

    The list is deliberately shorter than HAProxy's. Everything left out takes
    an expression as its argument, and a field somebody writes an expression
    into is the raw configuration syntax this project has decided not to offer.
    """

    def test_every_offered_algorithm_loads(self) -> None:
        for algorithm in (
            "roundrobin",
            "static-rr",
            "leastconn",
            "first",
            "source",
            "uri",
            "random",
        ):
            with self.subTest(algorithm):
                proxy = load_proxy(
                    "shop", with_lines(("balance: roundrobin", f"balance: {algorithm}"))
                )

                self.assertEqual(proxy.backends["web"].balance, algorithm)

    def test_an_algorithm_that_hashes_by_name_must_be_told_the_name(self) -> None:
        with self.assertRaises(ModelError) as raised:
            load_proxy("shop", with_lines(("balance: roundrobin", "balance: url_param")))

        self.assertIn("balance_key is required", str(raised.exception))

    def test_a_header_and_a_parameter_are_validated_as_what_they_are(self) -> None:
        for balance, key in (("hdr", "X-Tenant"), ("url_param", "userid")):
            with self.subTest(balance):
                proxy = load_proxy(
                    "shop",
                    with_lines(
                        ("balance: roundrobin", f"balance: {balance}\n    balance_key: {key}")
                    ),
                )

                self.assertEqual(proxy.backends["web"].balance_key, key)

        with self.assertRaises(ModelError) as raised:
            load_proxy(
                "shop",
                with_lines(("balance: roundrobin", "balance: hdr\n    balance_key: not a header")),
            )

        self.assertIn("header name", str(raised.exception))

    def test_a_balance_key_with_a_trailing_line_break_is_refused(self) -> None:
        # B450, X04: `$` matches before a final line break, so `X-Tenant\n` loaded and
        # wrote `balance hdr(X-Tenant` and a line holding `)`.
        for balance in ("hdr", "url_param"):
            with self.subTest(balance), self.assertRaises(ModelError):
                load_proxy(
                    "shop",
                    with_lines(
                        ("balance: roundrobin", f'balance: {balance}\n    balance_key: "userid\\n"')
                    ),
                )

    def test_a_key_next_to_an_algorithm_that_ignores_it_is_refused(self) -> None:
        """Silently ignoring it would leave somebody believing the pool is sticky."""

        with self.assertRaises(ModelError) as raised:
            load_proxy(
                "shop",
                with_lines(("balance: roundrobin", "balance: roundrobin\n    balance_key: Host")),
            )

        self.assertIn("means nothing", str(raised.exception))

    def test_a_free_haproxy_expression_is_not_an_option(self) -> None:
        """`hash <expression>` is the escape hatch this project decided not to have."""

        with self.assertRaises(ModelError) as raised:
            load_proxy("shop", with_lines(("balance: roundrobin", "balance: hash")))

        self.assertIn("roundrobin", str(raised.exception))


class TheMonitorVariants(unittest.TestCase):
    """Six monitor types as three independent choices.

    An ADC lists TCP, TCP-ECV, HTTP, HTTP-ECV, HTTPS and HTTPS-ECV as separate
    monitors. Here they are combinations of which protocol the check speaks,
    whether it runs over TLS, and whether it reads the answer - the same
    reasoning that made four path modes two optional fields.
    """

    def health(self, body: str) -> Health:
        document = with_lines(("    health:\n      type: disabled", f"    health:\n{body}"))
        return load_proxy("shop", document).backends["web"].health

    def test_a_plain_tcp_check_needs_nothing_but_its_type(self) -> None:
        health = self.health("      type: tcp")

        self.assertEqual(health.interval, "2s")
        self.assertEqual((health.rise, health.fall), (2, 3))

    def test_a_content_check_sends_and_expects_together(self) -> None:
        health = self.health("      type: tcp\n      send: PING\n      expect: PONG")

        self.assertEqual((health.send, health.expect), ("PING", "PONG"))

    def test_sending_without_expecting_proves_nothing_a_connection_did_not(self) -> None:
        with self.assertRaises(ModelError) as raised:
            self.health("      type: tcp\n      send: PING")

        self.assertIn("what the answer must contain", str(raised.exception))

    def test_a_service_that_greets_first_is_only_listened_to(self) -> None:
        health = self.health("      type: tcp\n      expect: SSH-2.0")

        self.assertEqual((health.send, health.expect), (None, "SSH-2.0"))

    def test_an_ldap_or_smtp_check_is_a_tcp_object_s(self) -> None:
        """A site's servers answer http; one that answered LDAP could serve no request."""

        for kind in ("ldap", "smtp"):
            with self.subTest(kind), self.assertRaises(ModelError) as raised:
                self.health(f"      type: {kind}")
            self.assertIn("is for tcp objects", str(raised.exception))
            document = (
                "schema: 1\nname: mail\nlisten: {protocol: tcp, port: 25}\nbackend: mail\n"
                "backends:\n  mail:\n    balance: roundrobin\n"
                f"    health: {{type: {kind}, tls: true, port: 465}}\n"
                "    servers: [{host: 198.51.100.10, port: 25}]\n"
            )
            health = load_proxy("mail", document.encode()).backends["mail"].health
            self.assertEqual((health.type, health.tls, health.port), (kind, True, 465))

    def test_a_helo_name_is_an_smtp_check_s_and_a_hostname(self) -> None:
        for body, said in (
            ("      type: ldap\n      helo: lb.example.com", "helo means nothing for a ldap"),
            ("      type: tcp\n      helo: lb.example.com", "helo means nothing for a tcp"),
            ("      type: smtp\n      helo: 'lb example'", "helo must be a hostname"),
            ("      type: smtp\n      expect: '220'", "expect means nothing for a smtp"),
        ):
            with self.subTest(body), self.assertRaises(ModelError) as raised:
                self.health(body)
            self.assertIn(said, str(raised.exception))

    def test_an_http_check_carries_a_host_header_when_asked(self) -> None:
        """Without it a name-based backend answers 404 and a healthy pool reads down."""

        health = self.health("      type: http\n      path: /healthz\n      host: app.example.com")

        self.assertEqual(health.host, "app.example.com")
        self.assertEqual(health.expect_status, "200-399")

    def test_the_fast_and_down_intervals_are_absent_unless_written(self) -> None:
        self.assertIsNone(self.health("      type: tcp").fast_interval)

        health = self.health("      type: tcp\n      fast_interval: 1s\n      down_interval: 3s")

        self.assertEqual((health.fast_interval, health.down_interval), ("1s", "3s"))

    def test_a_fast_interval_that_is_not_a_duration_is_refused(self) -> None:
        with self.assertRaises(ModelError) as raised:
            self.health("      type: tcp\n      fast_interval: soon")

        self.assertIn("fast_interval must be a duration", str(raised.exception))

    def test_a_disabled_check_cannot_also_be_configured(self) -> None:
        with self.assertRaises(ModelError) as raised:
            self.health("      type: disabled\n      interval: 5s")

        self.assertIn("disabled", str(raised.exception))

    def test_a_probe_value_that_would_break_the_line_is_refused(self) -> None:
        with self.assertRaises(ModelError) as raised:
            self.health('      type: tcp\n      send: "a b"\n      expect: c')

        self.assertIn("without spaces", str(raised.exception))

    def test_a_tls_check_on_a_plain_pool_is_allowed_and_says_so(self) -> None:
        """A health endpoint on its own TLS port. The generator writes `verify none`.

        Refused until 2026-09-05, because what was generated for it - a TLS
        check against a server line with no TLS words at all - is refused by
        HAProxy. `verify none` alone answers that without making the pool TLS,
        measured `L7OK 200`, so the object may say it.
        """

        health = self.health("      type: http\n      tls: true\n      path: /healthz")

        self.assertIs(health.tls, True)

    def test_saying_nothing_about_tls_is_not_saying_no(self) -> None:
        """The distinction `no-check-ssl` exists for: no opinion, against plaintext."""

        self.assertIsNone(self.health("      type: http\n      path: /healthz").tls)
        self.assertIs(
            self.health("      type: http\n      tls: false\n      path: /healthz").tls, False
        )

    def test_tls_must_still_be_a_boolean(self) -> None:
        with self.assertRaises(ModelError) as raised:
            self.health("      type: http\n      tls: maybe\n      path: /healthz")

        self.assertIn("true or false", str(raised.exception))


class WhoMayReachAnObject(unittest.TestCase):
    """`allow_from` takes a group the cluster named, or a range written here.

    The named form is better where it fits, because the addresses then live in
    the cluster configuration and the object means the same thing everywhere it
    is published. A range that belongs to one site and nothing else has no
    business being named cluster-wide, though, and writing it in the object is
    the honest answer rather than a workaround.
    """

    def allow(self, entries: str) -> tuple[str, ...]:
        document = with_lines(("routes:", f"allow_from: [{entries}]\nroutes:"))
        return load_proxy("shop", document).allow_from

    def test_a_group_name_and_a_range_may_sit_in_the_same_list(self) -> None:
        self.assertEqual(self.allow("office, 198.51.100.0/24"), ("office", "198.51.100.0/24"))

    def test_a_single_address_is_a_range_of_one(self) -> None:
        self.assertEqual(self.allow("198.51.100.10"), ("198.51.100.10/32",))

    def test_a_country_is_two_letters_in_upper_case(self) -> None:
        self.assertEqual(self.allow("country:se, office"), ("country:SE", "office"))
        with self.assertRaises(ModelError) as raised:
            self.allow("country:SWE")
        self.assertIn("two letters", str(raised.exception))

    def test_a_range_meaning_everywhere_is_refused(self) -> None:
        """It reads as a restriction and enforces nothing, which is worse than none."""

        with self.assertRaises(ModelError) as raised:
            self.allow("192.0.2.0/0")

        self.assertIn("entire address family", str(raised.exception))

    def test_something_that_is_neither_says_which_it_is_not(self) -> None:
        with self.assertRaises(ModelError) as raised:
            self.allow("'Office Network'")

        self.assertIn("neither a group name nor an address", str(raised.exception))

    def test_a_group_is_named_by_the_network_s_rule_for_a_group(self) -> None:
        from haprion import blocklists, config, proxy_model

        self.assertEqual(proxy_model.GROUP.pattern, config.NAME.pattern)
        long_name = "g" + "-" * 62
        self.assertTrue(config.NAME.fullmatch(long_name))
        self.allow(long_name)
        for refused in ("office_net", "g" + "-" * 63):
            with self.subTest(refused=refused), self.assertRaises(ModelError):
                self.allow(refused)
        #
        # Every blocklist name is a group name.
        #
        self.assertTrue(config.NAME.pattern.endswith("{0,62}$"))
        self.assertTrue(blocklists.NAME.pattern.endswith("{0,39}$"))


class HowOftenOnePathMayBeAskedFor(unittest.TestCase):
    """`path_limits` (B517, 11; B520)."""

    def load(self, block: str, document: bytes = MINIMAL) -> Any:
        text = document.decode().replace("routes:", f"{block}\nroutes:", 1)
        return load_proxy("shop", text.encode())

    def refused(self, block: str, document: bytes = MINIMAL) -> str:
        with self.assertRaises(ModelError) as raised:
            self.load(block, document)
        return str(raised.exception)

    def test_a_limit_reads_its_path_as_the_rules_do(self) -> None:
        proxy = self.load(
            "path_limits:\n  - path: /login/\n    match: exact\n    max_requests: 5\n"
            "    window: 10s\n  - path: /api\n    max_requests: 50\n    window: 1m"
        )
        self.assertEqual(
            [
                (limit.path, limit.path_match, limit.max_requests, limit.window)
                for limit in proxy.path_limits
            ],
            [("/login", "exact", 5, "10s"), ("/api", "prefix", 50, "1m")],
        )

    def test_a_path_written_otherwise_than_it_reads_is_refused(self) -> None:
        for path in ("/a%2fb", "//a", "/a;b", "/./a", "/a/..", "/a.", "a"):
            with self.subTest(path=path):
                problem = self.refused(
                    f"path_limits:\n  - path: '{path}'\n    max_requests: 5\n    window: 10s"
                )
                self.assertIn("shop.path_limits[0].path", problem)

    def test_the_count_and_the_window_are_both_needed(self) -> None:
        self.assertIn(
            "max_requests must be a count",
            self.refused("path_limits:\n  - path: /a\n    window: 10s"),
        )
        self.assertIn(
            "window must be a duration",
            self.refused("path_limits:\n  - path: /a\n    max_requests: 5"),
        )
        self.assertIn(
            "match must be one of",
            self.refused(
                "path_limits:\n  - path: /a\n    match: regex\n    max_requests: 5\n    window: 10s"
            ),
        )

    def test_one_path_is_limited_once_whatever_its_case(self) -> None:
        problem = self.refused(
            "path_limits:\n  - path: /Login\n    max_requests: 5\n    window: 10s\n"
            "  - path: /login\n    max_requests: 9\n    window: 1m"
        )
        self.assertIn("limits the same path twice", problem)
        self.load(
            "path_limits:\n  - path: /login\n    max_requests: 5\n    window: 10s\n"
            "  - path: /login\n    match: exact\n    max_requests: 9\n    window: 1m"
        )

    def test_the_list_is_bounded(self) -> None:
        many = "".join(
            f"\n  - path: /p{index}\n    max_requests: 5\n    window: 10s" for index in range(21)
        )
        self.assertIn("at most 20 limits", self.refused(f"path_limits:{many}"))

    def test_a_raw_port_has_no_path_to_count(self) -> None:
        tcp = b"""schema: 1
name: shop
listen:
  protocol: tcp
  port: 5432
backend: db
backends:
  db:
    balance: roundrobin
    health:
      type: disabled
    servers:
      - host: 192.0.2.10
        port: 5432
"""
        with self.assertRaises(ModelError) as raised:
            load_proxy(
                "shop",
                tcp.replace(
                    b"backend: db\n",
                    b"path_limits:\n  - path: /a\n    max_requests: 5\n    window: 10s\nbackend: db\n",
                ),
            )
        self.assertIn("path_limits means nothing", str(raised.exception))

    def test_the_advanced_text_may_not_count_on_the_limits_slot(self) -> None:
        problem = self.refused(
            "path_limits:\n  - path: /a\n    max_requests: 5\n    window: 10s\n"
            "advanced: |\n  http-request track-sc5 src table shop-own\n"
            "  backend shop-own\n    stick-table type ip size 1k store http_req_rate(10s)"
        )
        self.assertIn("sc5 is this object's path limits", problem)


class WhoAndWhatAnObjectRefuses(unittest.TestCase):
    """`deny_from`, `deny_rules` and `max_request_body` (Fas 21, B227)."""

    def load(self, block: str) -> Any:
        return load_proxy("shop", with_lines(("routes:", f"{block}\nroutes:")))

    def refused(self, block: str) -> str:
        with self.assertRaises(ModelError) as raised:
            self.load(block)
        return str(raised.exception)

    def test_raw_length_limits_by_protocol_and_value(self) -> None:
        for key in ("max_path_length", "max_query_length"):
            self.assertIsNone(getattr(self.load(""), key))
            for name, doc in (("db", TCP), ("resolver", DNS), ("logs", SYSLOG)):
                with self.subTest(key=key, name=name), self.assertRaisesRegex(ModelError, key):
                    load_proxy(name, doc + f"\n{key}: 1\n".encode())
            for protocol in ("http", "https"):
                doc = (
                    MINIMAL
                    if protocol == "http"
                    else MINIMAL.replace(
                        b"protocol: http", b"protocol: https\n  certificate: example"
                    )
                )
                for value in (
                    "null",
                    "false",
                    "true",
                    "-1",
                    "0",
                    "1",
                    "15000",
                    "15001",
                    "1k",
                    "'1'",
                    "1.5",
                    "9" * 1000,
                ):
                    with self.subTest(key=key, protocol=protocol, value=value):
                        raw = doc + f"\n{key}: {value}\n".encode()
                        if value in ("1", "15000"):
                            self.assertEqual(getattr(load_proxy("shop", raw), key), int(value))
                        else:
                            with self.assertRaisesRegex(ModelError, key):
                                load_proxy("shop", raw)

    def test_all_access_condition_combinations(self) -> None:
        for path, query, header, source in itertools.product(
            (None, "prefix", "exact", "contains"),
            (False, True),
            (None, "equals", "prefix", "contains", "present"),
            (None, False, True),
        ):
            data: dict[str, Any] = {"name": "sample"}
            if path:
                data.update(path="AbÉ" if path == "contains" else "/a", match=path)
            if query:
                data["query"] = {"contains": 'AbÉ"'}
            if header:
                data["header"] = {"name": "X-Test", header: True if header == "present" else "Ab"}
            if source is not None:
                data.update(source=["192.0.2.0/24"], source_negate=source)
            block = "deny_rules: " + json.dumps([data])
            with self.subTest(data=data):
                if len(data) == 1:
                    self.assertIn("no condition", self.refused(block))
                    continue
                rule = self.load(block).deny_rules[0]
                self.assertEqual(rule.path, "abÉ" if path == "contains" else data.get("path"))
                self.assertEqual(rule.path_match, path or "prefix")
                self.assertEqual(rule.query_contains, 'abÉ"' if query else None)
                self.assertEqual(rule.header.match if rule.header else None, header)
                if header == "present":
                    self.assertIsNone(rule.header.value)
                self.assertEqual(bool(rule.sources), source is not None)
                self.assertEqual(rule.source_negate, bool(source))

    def test_fragment_fields_share_every_boundary(self) -> None:
        for field in ("path", "query"):
            # YAML itself rejects surrogate escapes before model validation.
            with self.assertRaisesRegex(ModelError, field):
                read_fragment("\ud800", field)

            def block(value: object, field: str = field) -> str:
                condition = (
                    {"path": value, "match": "contains"}
                    if field == "path"
                    else {"query": {"contains": value}}
                )
                return "deny_rules: " + json.dumps(
                    [{"name": "sample", "methods": ["GET"], **condition}]
                )

            bad: object
            for bad in (
                None,
                1,
                True,
                [],
                "",
                "a" * 257,
                " a",
                "a ",
                "#a",
                "a'b",
                *(f"a{chr(n)}b" for n in (*range(32), 127, 133, 8232, 8233)),
            ):
                with self.subTest(field=field, bad=bad):
                    self.assertIn(f".{field}", self.refused(block(bad)))
            for good in ('"', "É" * 256, "A #B"):
                with self.subTest(field=field, good=good):
                    rule = self.load(block(good)).deny_rules[0]
                    self.assertEqual(
                        rule.path if field == "path" else rule.query_contains,
                        good.replace("A", "a").replace("B", "b"),
                    )

    def test_an_escape_in_a_fragment_is_refused_where_every_reader_takes_one(self) -> None:
        from haprion.path_lists import PathListError, checked_paths

        def rule_path(value: str) -> None:
            self.load(
                "deny_rules: "
                + json.dumps([{"name": "sample", "path": value, "match": "contains"}])
            )

        def rule_query(value: str) -> None:
            self.load(
                "deny_rules: " + json.dumps([{"name": "sample", "query": {"contains": value}}])
            )

        def path_list(value: str) -> None:
            checked_paths([value], match="contains")

        readers = (
            (rule_path, ModelError),
            (rule_query, ModelError),
            (path_list, PathListError),
        )
        for reader, error in readers:
            for bad, named in (
                ("%2e%2e%2f", "%2e"),
                ("%3C", "%3C"),
                ("a%2Fb", "%2F"),
                ("x%2e", "%2e"),
                ("%2E", "%2E"),
            ):
                with (
                    self.subTest(reader=reader.__name__, bad=bad),
                    self.assertRaisesRegex(
                        error, f"holds {named}: write it decoded, Haprion decodes once"
                    ),
                ):
                    reader(bad)
            for good in ("50%", "%zz", "100% sure", "%2", "a%", "%%2"):
                with self.subTest(reader=reader.__name__, good=good):
                    reader(good)

    def test_a_plus_is_refused_in_a_query_fragment_and_kept_in_a_path_one(self) -> None:
        """The query is decoded with `+` read as a space; a path is not."""

        from haprion.path_lists import checked_paths

        def rule_path(value: str) -> None:
            self.load(
                "deny_rules: "
                + json.dumps([{"name": "sample", "path": value, "match": "contains"}])
            )

        def rule_query(value: str) -> None:
            self.load(
                "deny_rules: " + json.dumps([{"name": "sample", "query": {"contains": value}}])
            )

        def path_list(value: str) -> None:
            checked_paths([value], match="contains")

        for value in ("union+select", "+", "a+", "c++"):
            with (
                self.subTest(reader="rule_query", value=value),
                self.assertRaisesRegex(
                    ModelError, "holds [+]: write a space, a [+] in a query is a space"
                ),
            ):
                rule_query(value)
            for reader in (rule_path, path_list):
                with self.subTest(reader=reader.__name__, value=value):
                    reader(value)
        rule_query("union select")

    def test_a_character_nobody_can_see_is_refused_where_text_is_compared_byte_for_byte(
        self,
    ) -> None:
        """Format characters, line and paragraph separators and every space but U+0020, in every reader."""

        from haprion.path_lists import PathListError, checked_paths

        def rule_path(value: str) -> None:
            self.load(
                "deny_rules: "
                + json.dumps([{"name": "sample", "path": value, "match": "contains"}])
            )

        def rule_query(value: str) -> None:
            self.load(
                "deny_rules: " + json.dumps([{"name": "sample", "query": {"contains": value}}])
            )

        def path_list(value: str) -> None:
            checked_paths([value], match="contains")

        def header(match: str) -> Callable[[str], None]:
            def read(value: str) -> None:
                self.load(
                    "deny_rules: "
                    + json.dumps([{"name": "sample", "header": {"name": "X-A", match: value}}])
                )

            read.__name__ = f"header_{match}"
            return read

        readers: tuple[tuple[Callable[[str], None], type[Exception]], ...] = (
            (rule_path, ModelError),
            (rule_query, ModelError),
            (path_list, PathListError),
            (header("equals"), ModelError),
            (header("prefix"), ModelError),
            (header("contains"), ModelError),
        )
        invisible = {
            "Cf": ("\u200b", "\ufeff", "\u202e", "\u00ad", "\u2066"),
            "Zs": ("\u00a0", "\u3000", "\u2003", "\u202f", "\u2009"),
            "Zl": ("\u2028",),
            "Zp": ("\u2029",),
        }
        for reader, error in readers:
            for category, characters in invisible.items():
                for character in characters:
                    named = f"U+{ord(character):04X}"
                    for text in (f"a{character}b", f"a{character}", f"{character}a", character):
                        with (
                            self.subTest(reader=reader.__name__, category=category, text=text),
                            self.assertRaisesRegex(
                                error, re.escape(f"invisible character ({named})")
                            ),
                        ):
                            reader(text)
            for fine in ("a b", "AbÉ", "日本"):
                with self.subTest(reader=reader.__name__, fine=fine):
                    reader(fine)

    def test_the_manual_says_where_a_character_nobody_can_see_is_refused(self) -> None:
        manual = " ".join(
            (Path(__file__).resolve().parents[1] / "docs/user-manual.md").read_text().split()
        )
        for sentence in (
            "*Query contains* takes no control character and no invisible character",
            "A header value may hold no control character",
            "it may not hold `'`, a control character (`U+0080` to `U+009F` too)",
        ):
            with self.subTest(sentence=sentence):
                self.assertIn(sentence, manual)

    def test_a_c1_control_is_refused_wherever_a_control_is(self) -> None:
        """U+0080 to U+009F: nothing draws them, and each refusal of one, or of a C0, names it."""

        from haprion.path_lists import PathListError, checked_paths

        def condition(body: dict[str, Callable[[str], object]]) -> Callable[[str], None]:
            def read(value: str) -> None:
                rule = {"name": "sample", **{k: v(value) for k, v in body.items()}}
                self.load("deny_rules: " + json.dumps([rule]))

            return read

        def path_list(value: str) -> None:
            checked_paths([value], match="contains")

        def header_edit(value: str) -> None:
            load_proxy(
                "shop",
                with_lines(
                    (
                        "routes:",
                        f"headers:\n  request:\n    set:\n      X-A: {json.dumps(value)}\nroutes:",
                    )
                ),
            )

        def redirect(value: str) -> None:
            route = (
                "routes:\n  - path: /\n    redirect:\n      location: "
                f"{json.dumps('https://example.net/' + value)}\n      status: 301\n"
            )
            text = with_lines((AWholeSiteMayRedirect.REDIRECT[0], route)).decode()
            load_proxy("shop", text[: text.index("backends:")].encode())

        readers: dict[str, tuple[Callable[[str], None], type[Exception]]] = {
            "path contains": (condition({"path": str, "match": lambda _: "contains"}), ModelError),
            "query contains": (condition({"query": lambda v: {"contains": v}}), ModelError),
            "path list": (path_list, PathListError),
            "header equals": (
                condition({"header": lambda v: {"name": "X-A", "equals": v}}),
                ModelError,
            ),
            "header prefix": (
                condition({"header": lambda v: {"name": "X-A", "prefix": v}}),
                ModelError,
            ),
            "header contains": (
                condition({"header": lambda v: {"name": "X-A", "contains": v}}),
                ModelError,
            ),
            "header edit value": (header_edit, ModelError),
            "redirect location": (redirect, ModelError),
        }
        for reader, (read, error) in readers.items():
            for code in (0x01, 0x09, 0x1F, 0x7F, *range(0x80, 0xA0)):
                named = f"control character \\(U\\+{code:04X}\\)"
                for text in (f"a{chr(code)}b", chr(code)):
                    with (
                        self.subTest(reader=reader, character=f"U+{code:04X}", text=text),
                        self.assertRaisesRegex(error, named),
                    ):
                        read(text)
            if reader != "redirect location":
                with self.subTest(reader=reader, fine="U+00A1 is not a control"):
                    read("a\u00a1b")

    def test_malformed_conditions_do_not_fall_back_to_methods(self) -> None:
        for condition in (
            "match: contains",
            "match: unknown, path: /x",
            "query: null",
            "query: {}",
            "query: x",
            "query: {contains: a, equals: b}",
            "header: {present: true}",
            "header: {name: 'bad name', present: true}",
            "header: {name: X, present: true, value: x}",
        ):
            with self.subTest(condition):
                self.assertIn(
                    condition.split(":")[0],
                    self.refused("deny_rules: [{name: sample, methods: [GET], " + condition + "}]"),
                )
        for value in ("false", "1", "null", "'true'", "''"):
            with self.subTest(value):
                self.assertIn(
                    "present",
                    self.refused(
                        "deny_rules: [{name: sample, header: {name: X, present: " + value + "}}]"
                    ),
                )
        ways = {"equals": "x", "prefix": "x", "contains": "x", "present": True}
        for size in (0, 2, 3, 4):
            for keys in itertools.combinations(ways, size):
                with self.subTest(keys=keys):
                    header = {"name": "X", **{k: ways[k] for k in keys}}
                    self.assertIn(
                        "exactly one",
                        self.refused(
                            "deny_rules: " + json.dumps([{"name": "sample", "header": header}])
                        ),
                    )

    def test_a_new_refusal_only_looks_until_told_to_deny(self) -> None:
        proxy = self.load("deny_from:\n  sources: [office]\ndeny_rules:\n  - name: a\n    path: /x")
        self.assertEqual(proxy.deny_from.mode, "log")
        self.assertEqual(proxy.deny_rules[0].mode, "log")

    def test_a_rule_reads_every_condition_it_names(self) -> None:
        proxy = self.load(
            "deny_rules:\n  - name: admin\n    mode: deny\n    path: /admin/\n"
            "    match: exact\n    methods: [POST, DELETE]\n"
            "    header: {name: User-Agent, contains: sqlmap}\n    source: [198.51.100.7]"
        )
        rule = proxy.deny_rules[0]
        self.assertEqual(
            (rule.path, rule.path_match, rule.methods, rule.sources),
            ("/admin", "exact", ("DELETE", "POST"), ("198.51.100.7/32",)),
        )
        self.assertEqual(
            (rule.header.name, rule.header.match, rule.header.value),
            ("User-Agent", "contains", "sqlmap"),
        )

    def test_all_but_needs_the_sources_it_excepts(self) -> None:
        self.assertIn(
            "needs the sources",
            self.refused("deny_rules:\n  - name: a\n    path: /x\n    source_negate: true"),
        )
        proxy = self.load(
            "deny_rules:\n  - name: a\n    path: /x\n    source: [office]\n    source_negate: true"
        )
        self.assertTrue(proxy.deny_rules[0].source_negate)

    def test_a_rule_without_a_condition_would_refuse_everything(self) -> None:
        self.assertIn(
            "names no condition", self.refused("deny_rules:\n  - name: all\n    mode: deny")
        )

    def test_a_path_every_path_has_is_no_condition(self) -> None:
        """`/` as a prefix or inside the path holds for every request; as `exact` it is the root alone."""

        others = {
            "nothing": "",
            "methods": "    methods: [POST]\n",
            "query": "    query: {contains: x}\n",
            "header": "    header: {name: X-A, present: true}\n",
            "source": "    source: [198.51.100.7]\n",
        }
        for match in ("prefix", "contains", "exact"):
            for other, lines in others.items():
                block = f"deny_rules:\n  - name: a\n    path: /\n    match: {match}\n{lines}"
                with self.subTest(match=match, other=other):
                    if match == "exact" or other != "nothing":
                        rule = self.load(block).deny_rules[0]
                        self.assertEqual((rule.path, rule.path_match), ("/", match))
                    else:
                        self.assertIn("names no condition", self.refused(block))
        # `match` left out is a prefix.
        self.assertIn("names no condition", self.refused("deny_rules:\n  - name: a\n    path: /"))

    def test_a_header_value_is_refused_where_the_header_is_compared_without_its_ends(self) -> None:
        """HAProxy trims the whole header value's ends, not the text it is compared with.

        So a leading space can never be met by `equals` or `prefix`, a trailing
        one never by `equals`; `prefix: "Bearer "` meets `Bearer token` and
        not `BearerX`, and `contains` finds a space wherever it is.
        """

        refused_at = {
            ("equals", "lead"): "begin or end with a space",
            ("equals", "trail"): "begin or end with a space",
            ("equals", "both"): "begin or end with a space",
            ("prefix", "lead"): "begin with a space",
            ("prefix", "both"): "begin with a space",
        }
        edges = {"none": "a b", "lead": " a b", "trail": "a b ", "both": "  a b  "}
        for match in ("equals", "prefix", "contains"):
            for edge, value in edges.items():
                with self.subTest(match=match, edge=edge):
                    document = {"name": "a", "header": {"name": "X-A", match: value}}
                    block = "deny_rules: " + json.dumps([document])
                    word = refused_at.get((match, edge))
                    if word is None:
                        self.assertEqual(self.load(block).deny_rules[0].header.value, value)
                    else:
                        self.assertIn(word, self.refused(block))

    def test_the_names_the_generator_writes_are_not_a_rule_s(self) -> None:
        for name in (
            "deny-from",
            "body-limit",
            "body-unbounded",
            "path-dots",
            "path-chars",
            "query-chars",
            "path-length",
            "query-length",
            "deny-paths",
            "crs",
            "waf-engine",
            "waf-body",
            "dynamic-block",
        ):
            with self.subTest(name):
                self.assertIn(
                    "generator itself", self.refused(f"deny_rules:\n  - name: {name}\n    path: /x")
                )

    def test_a_name_that_starts_like_a_prefix_queries_match_on_is_not_a_rule_s(self) -> None:
        """`waf-engine` and `dynamic-block` are matched on their beginning (26-11-01)."""

        for name in ("waf-engine-x", "waf-engineer", "dynamic-block-office"):
            with self.subTest(name):
                self.assertIn(
                    "starts like",
                    self.refused(f"deny_rules:\n  - name: {name}\n    path: /x"),
                )
        self.load("deny_rules:\n  - name: waf-rule\n    path: /x")

    def test_a_rule_path_is_written_as_it_reads_decoded(self) -> None:
        # Review 2026-10-04 F2: the rule reads the decoded, slash-merged path.
        for path in ("/a%20b", "/a//b", "/./a", "/a/..", "/a/./b"):
            with self.subTest(path):
                self.assertIn(
                    "as it reads decoded",
                    self.refused(f"deny_rules:\n  - name: a\n    path: '{path}'"),
                )
        self.assertEqual(
            self.load("deny_rules:\n  - name: a\n    path: /.well-known/a..b").deny_rules[0].path,
            "/.well-known/a..b",
        )

    def test_a_rule_path_that_could_never_match_is_refused(self) -> None:
        # Review 26-10-09 F1: `;parameters` and a segment's trailing dots are cut first.
        for path in ("/admin;x", "/admin./x", "/admin."):
            with self.subTest(path):
                self.assertIn(
                    "no %, //, ;, . or ..",
                    self.refused(f"deny_rules:\n  - name: a\n    path: '{path}'"),
                )
        self.assertEqual(
            self.load("deny_rules:\n  - name: a\n    path: /Admin/v1.2/x").deny_rules[0].path,
            "/Admin/v1.2/x",
        )

    def test_two_spellings_of_one_time_are_one_table_in_minutes(self) -> None:
        """Review 26-11-21, U03: `60m` and `1h` share a table, named and ordered by minutes."""

        from haprion.generate import rule_block_table, rule_block_times

        self.assertEqual(rule_block_table("shop", "1h"), rule_block_table("shop", "60m"))
        self.assertEqual(rule_block_table("shop", "2h"), "mgd-shop-ruleblock-120m")
        for first, second in (("60m", "1h"), ("1h", "60m"), ("30m", "1h")):
            rule = (
                f"deny_rules:\n  - name: a\n    path: /a\n    mode: block\n    block_for: {first}\n"
                f"  - name: b\n    path: /b\n    mode: block\n    block_for: {second}\n"
                f"  - name: c\n    path: /c\n    mode: block\n    block_for: 2h"
            )
            with self.subTest(first=first, second=second):
                times = rule_block_times(self.load(rule))
                self.assertEqual(
                    times, ("60m", "120m") if first != "30m" else ("30m", "60m", "120m")
                )

    def test_a_blocking_rule_carries_its_own_time(self) -> None:
        """B525: no dynamic blocking needed; the rule says how long, 1m to 24h."""

        rule = "deny_rules:\n  - name: env-probe\n    path: /.env\n    mode: block"
        alone = self.load(f"{rule}\n    block_for: 2h")
        self.assertIsNone(alone.dynamic_block)
        self.assertEqual((alone.deny_rules[0].mode, alone.deny_rules[0].block_for), ("block", "2h"))
        for value in ("0m", "25h", "90s", "1d", "30"):
            with self.subTest(value):
                self.assertIn("block_for", self.refused(f"{rule}\n    block_for: {value}"))
        self.assertIn(
            "is in log mode",
            self.refused("deny_rules:\n  - name: a\n    path: /x\n    block_for: 30m"),
        )
        self.assertIn(
            "one of: log, deny", self.refused("deny_from:\n  mode: block\n  sources: [office]")
        )

    def test_a_blocking_rule_without_a_time_keeps_what_it_had(self) -> None:
        """A 1.3.0 rule: the dynamic block's time, which held it then; else 30m."""

        rule = "deny_rules:\n  - name: env-probe\n    path: /.env\n    mode: block"
        block = "dynamic_block:\n  window: 10s\n  max_errors: 20\n  block_for: 1h"
        self.assertEqual(self.load(f"{block}\n{rule}").deny_rules[0].block_for, "1h")
        self.assertEqual(self.load(rule).deny_rules[0].block_for, "30m")
        self.assertIsNone(
            self.load("deny_rules:\n  - name: a\n    path: /x").deny_rules[0].block_for
        )

    def test_never_blocked_belongs_to_the_object(self) -> None:
        """B525: one list for every block; the older dynamic_block.exempt still reads."""

        self.assertEqual(
            self.load("never_blocked: [office, 192.0.2.10]").never_blocked,
            ("office", "192.0.2.10/32"),
        )
        older = "dynamic_block:\n  max_errors: 20\n  block_for: 1h\n  exempt: [office]"
        self.assertEqual(self.load(older).never_blocked, ("office",))
        self.assertIn("say the same thing", self.refused(f"{older}\nnever_blocked: [vpn]"))
        self.assertIn("too wide", self.refused("never_blocked: [country:SE]"))

    def test_two_rules_may_not_share_a_name(self) -> None:
        block = "deny_rules:\n  - name: a\n    path: /x\n  - name: a\n    path: /y"
        self.assertIn("same rule twice", self.refused(block))

    def test_a_header_value_is_text_without_a_single_quote(self) -> None:
        self.assertIn(
            "single quote",
            self.refused('deny_rules:\n  - name: a\n    header: {name: X-A, equals: "it\'s"}'),
        )
        self.assertIn(
            "exactly one",
            self.refused("deny_rules:\n  - name: a\n    header: {name: X-A, equals: a, prefix: b}"),
        )

    def test_a_method_is_one_http_knows(self) -> None:
        self.assertIn(
            "methods must list", self.refused("deny_rules:\n  - name: a\n    methods: [get]")
        )

    def test_refusing_everywhere_is_turning_the_site_off(self) -> None:
        self.assertIn(
            "may not refuse an entire address family",
            self.refused("deny_from:\n  mode: deny\n  sources: [0.0.0.0/0]"),
        )

    def test_a_body_size_reads_in_binary_units_within_bounds(self) -> None:
        self.assertEqual(self.load("max_request_body: 10m").max_request_body, 10 * 1024**2)
        self.assertEqual(self.load("max_request_body: 2048").max_request_body, 2048)
        for wrong in ("512", "0k", "10M", "200g", "yes"):
            with self.subTest(wrong):
                self.assertIn("max_request_body", self.refused(f"max_request_body: {wrong}"))

    def test_a_raw_port_refuses_by_address_only_and_only_for_real(self) -> None:
        tcp = TCP.decode()
        denied = load_proxy(
            "db",
            tcp.replace(
                "backend: pool", "deny_from:\n  mode: deny\n  sources: [office]\nbackend: pool"
            ).encode(),
        )
        assert denied.deny_from is not None
        self.assertEqual(denied.deny_from.mode, "deny")
        for block in (
            "deny_from:\n  sources: [office]",
            "max_request_body: 1m",
            "deny_rules:\n  - name: a\n    path: /x",
        ):
            with self.subTest(block), self.assertRaises(ModelError):
                load_proxy("db", tcp.replace("backend: pool", f"{block}\nbackend: pool").encode())


class TheWafEngineOnAnObject(unittest.TestCase):
    """`waf` (Fas 21 del B, B232)."""

    def load(self, block: str) -> Any:
        return load_proxy("shop", with_lines(("routes:", f"{block}\nroutes:")))

    def refused(self, block: str) -> str:
        with self.assertRaises(ModelError) as raised:
            self.load(block)
        return str(raised.exception)

    def test_an_object_without_the_key_is_not_seen_by_the_engine(self) -> None:
        self.assertIsNone(load_proxy("shop", MINIMAL).waf)

    def test_large_bodies_are_paths_written_as_an_exception_s_are(self) -> None:
        # Review 2026-10-04 F1, B243.
        waf = self.load("waf:\n  mode: block\n  large_bodies: [/upload/, /api/files]").waf
        self.assertEqual(waf.large_bodies, ("/api/files", "/upload"))
        self.assertEqual(self.load("waf: {}").waf.large_bodies, ())
        for paths in ("[/a%20b]", "[/a/../b]", "[a]", "[/x, /x/]"):
            with self.subTest(paths), self.assertRaises(ModelError):
                self.load(f"waf:\n  large_bodies: {paths}")
        # 26-12-08: a `*` segment is a pattern only in an exception's paths.
        with self.assertRaisesRegex(ModelError, "large_bodies names exact paths"):
            self.load("waf:\n  large_bodies: ['/api/*/upload']")

    def test_an_exception_s_star_segment_covers_any_one_segment(self) -> None:
        """26-12-08: /api/assets/*/thumbnail, for the thumbnail of every picture."""

        from haprion.proxy_model import waf_path_covers

        waf = self.load(
            "waf:\n  exceptions:\n    - {rule: 942100, field: ARGS:c, paths: ['/api/assets/*/thumbnail']}"
        ).waf
        self.assertEqual(waf.exceptions[0].paths, ("/api/assets/*/thumbnail",))
        pattern = "/api/assets/*/thumbnail"
        for path, covered in (
            ("/api/assets/012b96b7-21cb-4edd-90d5-458e91be5ffb/thumbnail", True),
            ("/api/assets/x/thumbnail", True),
            ("/api/assets//thumbnail", False),
            ("/api/assets/a/b/thumbnail", False),
            ("/api/assets/a/original", False),
            ("/api/assets/*/thumbnail", True),
        ):
            with self.subTest(path=path):
                self.assertIs(waf_path_covers(pattern, path), covered)
        # Without a `*` segment the comparison is exact, a `*` inside a name included.
        self.assertTrue(waf_path_covers("/a*b", "/a*b"))
        self.assertFalse(waf_path_covers("/a*b", "/axb"))
        self.assertFalse(waf_path_covers("/search", "/search/"))

    def test_a_new_engine_only_looks_refuses_on_error_and_starts_at_level_one(self) -> None:
        waf = self.load("waf: {}").waf
        self.assertEqual(
            (waf.mode, waf.on_engine_error, waf.paranoia, waf.exceptions),
            ("log", "deny", 1, ()),
        )

    def test_every_field_reads_and_each_exception_keeps_its_scope(self) -> None:
        waf = self.load(
            "waf:\n  mode: block\n  on_engine_error: deny\n  paranoia: 2\n"
            "  exceptions:\n"
            "    - rule: 942100\n      field: ARGS:json.q\n      paths: [/search, /find]\n"
            "      by: admin\n      at: 2026-10-03T09:10:00Z\n"
            "    - rule: 920350\n"
            "    - {rule: 913100, field: 'REQUEST_HEADERS:User-Agent'}\n"
            "    - {rule: 930120, field: REQUEST_FILENAME, paths: [/files/]}"
        ).waf
        self.assertEqual((waf.mode, waf.on_engine_error, waf.paranoia), ("block", "deny", 2))
        self.assertEqual(
            waf.exceptions,
            (
                WafException(
                    942100, "ARGS:json.q", ("/find", "/search"), "admin", "2026-10-03T09:10:00Z"
                ),
                WafException(920350),
                WafException(913100, "REQUEST_HEADERS:User-Agent"),
                WafException(930120, "REQUEST_FILENAME", ("/files/",)),
            ),
        )

    def test_the_old_exclusion_list_says_what_replaced_it(self) -> None:
        self.assertIn("replaced by exceptions", self.refused("waf: {exclude_rules: [920350]}"))

    def test_an_exception_writes_nothing_into_the_engine_it_was_not_meant_to(self) -> None:
        for exception, word in (
            ("{rule: 200002}", "rule"),
            ("{rule: '942100'}", "rule"),
            ("{rule: 949110}", "turn the engine off"),  # the blocking decision itself
            ("{rule: 980170}", "turn the engine off"),
            ("{field: ARGS:q}", "rule"),
            ("{rule: 942100, field: 'ARGS:q;942200'}", "field"),
            ("{rule: 942100, field: 'ARGS:a b'}", "field"),
            ("{rule: 942100, field: 'ARGS:\"x\"'}", "field"),
            ("{rule: 942100, field: 'ARGS:a,ctl:ruleEngine=Off'}", "field"),
            ("{rule: 942100, field: 'TX:score'}", "field"),
            ("{rule: 942100, field: REQUEST_HEADERS}", "field"),  # keyed, without its key
            ("{rule: 942100, paths: [search]}", "paths"),
            ("{rule: 942100, paths: ['/a b']}", "paths"),
            ("{rule: 942100, paths: ['/a\"b']}", "paths"),
            ("{rule: 942100, paths: ['/a%20b']}", "paths"),
            ("{rule: 942100, paths: ['/a//b']}", "paths"),
            ("{rule: 942100, paths: ['/a/../b']}", "paths"),
            ("{rule: 942100, paths: ['/a/.']}", "paths"),
            ("{rule: 942100, paths: [/a, /a]}", "paths"),
            ("{rule: 942100, paths: [" + ", ".join(f"/p{n}" for n in range(21)) + "]}", "paths"),
            ("{rule: 942100, by: " + "a" * 65 + "}", "by"),
            ("{rule: 942100, at: 2026-10-03}", "at"),
            ("{rule: 942100, at: '2026-10-03 09:10:00'}", "at"),
            ("{rule: 942100, at: 2026-10-03T11:10:00+02:00}", "at"),  # UTC only
            ("{rule: 942100, why: x}", "why"),
        ):
            with self.subTest(exception):
                self.assertIn(word, self.refused(f"waf: {{exceptions: [{exception}]}}"))

    def test_only_the_detecting_rule_files_can_be_allowed(self) -> None:
        # B450, X02: an exception for 901130 or 901140 let SQLi, XSS and LFI through
        # with 200 and no finding at all.
        for rule in (901130, 901140, 901450, 900000, 900510, 910100, 945000, 949110, 957000):
            with self.subTest(rule), self.assertRaises(ModelError) as caught:
                self.load(f"waf: {{exceptions: [{{rule: {rule}}}]}}")
            self.assertIn("turn the engine off", str(caught.exception))
        for rule in (959100, 960000, 980170, 999999):
            with self.subTest(rule), self.assertRaises(ModelError):
                self.load(f"waf: {{exceptions: [{{rule: {rule}}}]}}")
        for rule in (911100, 920350, 944999):
            with self.subTest(rule):
                self.load(f"waf: {{exceptions: [{{rule: {rule}}}]}}")

    def test_a_rule_that_inspects_the_response_cannot_be_allowed(self) -> None:
        """B609: the engine is not given the response, so 950xxx to 956xxx never run."""

        for rule in (950100, 951120, 953110, 956999):
            with self.subTest(rule), self.assertRaises(ModelError) as caught:
                self.load(f"waf: {{exceptions: [{{rule: {rule}}}]}}")
            self.assertIn(
                "inspects the response, which the engine is not given", str(caught.exception)
            )
        for rule in (949110, 957000, 959100):
            with self.subTest(rule), self.assertRaises(ModelError) as caught:
                self.load(f"waf: {{exceptions: [{{rule: {rule}}}]}}")
            self.assertNotIn("inspects the response", str(caught.exception))

    def test_the_same_rule_on_the_same_scope_twice_is_refused(self) -> None:
        self.assertIn(
            "twice",
            self.refused(
                "waf: {exceptions: [{rule: 942100, paths: [/a]}, {rule: 942100, paths: [/a]}]}"
            ),
        )
        # The same rule on another scope is another exception.
        self.load("waf: {exceptions: [{rule: 942100, paths: [/a]}, {rule: 942100, field: ARGS:q}]}")

    def test_two_spellings_of_one_field_are_the_same_scope_twice(self) -> None:
        """O1-P3-1: the engine takes a key without regard to case, so the check does (`waf_field_key`)."""

        for collection in WAF_KEYED_FIELDS:
            for one, other in (
                (f"{collection}:Q", f"{collection}:q"),
                (f"{collection}:q", f"{collection}:Q"),
            ):
                with self.subTest(one=one, other=other):
                    self.assertIn(
                        "twice",
                        self.refused(
                            f"waf: {{exceptions: [{{rule: 942100, field: '{one}', paths: [/b, /a]}}, "
                            f"{{rule: 942100, field: '{other}', paths: [/a, /b]}}]}}"
                        ),
                    )
        # Another collection, rule or path is another exception.
        self.load(
            "waf: {exceptions: [{rule: 942100, field: 'ARGS:Q'}, {rule: 942100, field: 'ARGS_GET:q'}, "
            "{rule: 942100, field: 'ARGS:q', paths: [/a]}, {rule: 942110, field: 'ARGS:q'}]}"
        )

    def test_off_keeps_the_settings_and_inspects_nothing(self) -> None:
        proxy = self.load("waf: {mode: off, paranoia: 3, exceptions: [{rule: 920350}]}")
        assert proxy.waf is not None
        self.assertEqual((proxy.waf.mode, proxy.waf.paranoia), ("off", 3))
        self.assertEqual(len(proxy.waf.exceptions), 1)
        self.assertIsNone(proxy.inspected)
        logging = self.load("waf: {mode: log}")
        self.assertIs(logging.inspected, logging.waf)

    def test_an_object_may_observe_a_level_above_the_one_it_blocks_at(self) -> None:
        # B557: the rules up to `observe` run and log; only those up to `paranoia` refuse.
        for block, observe in (
            ("waf: {mode: block}", None),
            ("waf: {mode: block, observe: 2}", 2),
            ("waf: {mode: log, paranoia: 2, observe: 4}", 4),
            ("waf: {mode: off, paranoia: 3, observe: 4}", 4),
        ):
            with self.subTest(block):
                proxy = self.load(block)
                assert proxy.waf is not None
                self.assertEqual(proxy.waf.observe, observe)

    def test_an_object_may_name_an_application_the_rule_set_has_exceptions_for(self) -> None:
        # B569: the three whose plugins pass their own tests through the engine (B573).
        plain = self.load("waf: {mode: block}")
        assert plain.waf is not None
        self.assertIsNone(plain.waf.application)
        for name in ("nextcloud", "phpmyadmin", "wordpress"):
            with self.subTest(name):
                proxy = self.load(f"waf: {{mode: block, application: {name}}}")
                assert proxy.waf is not None
                self.assertEqual(proxy.waf.application, name)
        # Kept with the engine off, as the strictness is.
        off = self.load("waf: {mode: off, application: wordpress}")
        assert off.waf is not None
        self.assertEqual(off.waf.application, "wordpress")
        self.assertIsNone(off.inspected)

    def test_values_outside_their_range_are_refused_by_name(self) -> None:
        for block, field in (
            ("waf: {mode: deny}", "mode"),
            ("waf: {mode: on}", "mode"),
            ("waf: {on_engine_error: block}", "on_engine_error"),
            ("waf: {paranoia: 5}", "paranoia"),
            ("waf: {paranoia: true}", "paranoia"),
            ("waf: {observe: 1}", "observe"),
            ("waf: {observe: 5}", "observe"),
            ("waf: {observe: true}", "observe"),
            ("waf: {observe: '2'}", "observe"),
            ("waf: {application: drupal}", "application must be one of: nextcloud, phpmyadmin"),
            ("waf: {application: Nextcloud}", "application"),
            ("waf: {application: [nextcloud]}", "application"),
            ("waf: {application: {nextcloud: 1}}", "application"),
            ("waf: {application: 1}", "application"),
            ("waf: {application: ''}", "application"),
            ("waf: {paranoia: 2, observe: 2}", "higher than the strictness"),
            ("waf: {paranoia: 3, observe: 2}", "higher than the strictness"),
            ("waf: {exceptions: {rule: 942100}}", "exceptions"),
            ("waf: {level: 2}", "level"),
        ):
            with self.subTest(block):
                self.assertIn(field, self.refused(block))

    def test_crs_is_a_name_only_the_engine_writes_on_a_record(self) -> None:
        self.assertIn("generator itself", self.refused("deny_rules:\n  - name: crs\n    path: /x"))

    def test_a_raw_port_has_no_request_for_the_engine_to_read(self) -> None:
        self.assertIn("waf", HTTP_ONLY_KEYS)
        tcp = TCP.decode()
        with self.assertRaises(ModelError):
            load_proxy("db", tcp.replace("backend: pool", "waf: {}\nbackend: pool").encode())


class HowMuchOneSourceMayAsk(unittest.TestCase):
    """`rate_limit`: requests for http, new connections for tcp, never both."""

    def http(self, block: str) -> RateLimit | None:
        document = with_lines(("routes:", f"rate_limit:\n{block}\nroutes:"))
        return load_proxy("shop", document).rate_limit

    def tcp(self, block: str) -> RateLimit | None:
        document = TCP.replace(
            b"backend: pool\n", f"rate_limit:\n{block}\nbackend: pool\n".encode()
        )
        return load_proxy("db", document).rate_limit

    def test_there_is_no_limit_unless_one_is_written(self) -> None:
        self.assertIsNone(load_proxy("shop", MINIMAL).rate_limit)

    def test_the_window_is_the_cluster_s_default_when_left_out(self) -> None:
        self.assertEqual(
            self.http("  max_requests: 100"), RateLimit(window="10s", max_requests=100)
        )

    def test_a_tcp_object_counts_connections(self) -> None:
        self.assertEqual(
            self.tcp("  window: 1m\n  max_new_connections: 20"),
            RateLimit(window="1m", max_new_connections=20),
        )

    def test_the_threshold_of_the_other_shape_is_refused_with_the_reason(self) -> None:
        """Ignoring it would publish the object with no limit at all."""

        with self.assertRaises(ModelError) as raised:
            self.tcp("  max_requests: 20")
        self.assertIn("a tcp object has no requests", str(raised.exception))

        with self.assertRaises(ModelError) as raised:
            self.http("  max_new_connections: 20")
        self.assertIn("counts requests, not connections", str(raised.exception))

    def test_a_limit_without_a_threshold_is_refused(self) -> None:
        with self.assertRaises(ModelError) as raised:
            self.http("  window: 10s")

        self.assertIn("max_requests must be a count", str(raised.exception))

    def test_a_threshold_that_is_not_a_positive_count_is_refused(self) -> None:
        for value in ("0", "-1", "true", "'100'", "1000001"):
            with self.subTest(value), self.assertRaises(ModelError):
                self.http(f"  max_requests: {value}")

    def test_a_window_that_is_not_seconds_or_minutes_is_refused(self) -> None:
        for value in ("500ms", "1h", "10", "0s"):
            with self.subTest(value), self.assertRaises(ModelError) as raised:
                self.http(f"  window: {value}\n  max_requests: 5")
            self.assertIn("window must be a duration", str(raised.exception))


class AnAddressBlockedForAWhile(unittest.TestCase):
    """`dynamic_block` (B271): a trigger, a time, an answer and who is never blocked."""

    def http(self, block: str) -> DynamicBlock | None:
        document = with_lines(("routes:", f"dynamic_block:\n{block}\nroutes:"))
        return load_proxy("shop", document).dynamic_block

    def tcp(self, block: str) -> DynamicBlock | None:
        document = TCP.replace(
            b"backend: pool\n", f"dynamic_block:\n{block}\nbackend: pool\n".encode()
        )
        return load_proxy("db", document).dynamic_block

    def refused(self, reader: Any, block: str) -> str:
        with self.assertRaises(ModelError) as raised:
            reader(block)
        return str(raised.exception)

    def test_there_is_no_block_unless_one_is_written(self) -> None:
        self.assertIsNone(load_proxy("shop", MINIMAL).dynamic_block)

    def test_the_window_and_the_answer_have_defaults(self) -> None:
        self.assertEqual(
            self.http("  max_requests: 300\n  block_for: 30m"),
            DynamicBlock(window="10s", block_for="30m", max_requests=300, status=404),
        )

    def test_both_triggers_and_an_exemption(self) -> None:
        block = self.http(
            "  window: 1m\n  max_requests: 300\n  max_errors: 20\n  block_for: 2h\n"
            "  status: 429\n  exempt: [office, 192.0.2.10]"
        )
        self.assertEqual(
            block,
            DynamicBlock(window="1m", block_for="2h", max_requests=300, max_errors=20, status=429),
        )

    def test_a_tcp_object_counts_connections_and_is_not_answered(self) -> None:
        self.assertEqual(
            self.tcp("  max_new_connections: 50\n  block_for: 1m"),
            DynamicBlock(window="10s", block_for="1m", max_new_connections=50),
        )
        self.assertIn(
            "has no requests", self.refused(self.tcp, "  max_requests: 5\n  block_for: 1m")
        )
        self.assertIn(
            "closed, not answered",
            self.refused(self.tcp, "  max_new_connections: 5\n  block_for: 1m\n  status: 404"),
        )
        self.assertIn(
            "counts requests and errors",
            self.refused(self.http, "  max_new_connections: 5\n  block_for: 1m"),
        )

    def test_without_a_trigger_nothing_would_start_a_block(self) -> None:
        self.assertIn("nothing would start a block", self.refused(self.http, "  block_for: 30m"))

    def test_the_time_is_a_minute_to_a_day(self) -> None:
        for value in ("1m", "24h", "1440m"):
            with self.subTest(value):
                self.assertIsNotNone(self.http(f"  max_errors: 5\n  block_for: {value}"))
        for value in ("0m", "25h", "1441m", "30s", "30", "1d"):
            with self.subTest(value):
                self.assertIn(
                    "block_for must be",
                    self.refused(self.http, f"  max_errors: 5\n  block_for: {value}"),
                )
        self.assertIn("block_for must be", self.refused(self.http, "  max_errors: 5"))

    def test_the_answer_is_one_of_three(self) -> None:
        for value in ("200", "500", "true", "'404'"):
            with self.subTest(value):
                self.assertIn(
                    "status must be one of: 403, 404, 429",
                    self.refused(self.http, f"  max_errors: 5\n  block_for: 1m\n  status: {value}"),
                )

    def test_a_country_is_too_wide_to_exempt(self) -> None:
        self.assertIn(
            "too wide",
            self.refused(self.http, "  max_errors: 5\n  block_for: 1m\n  exempt: [country:SE]"),
        )

    def test_dns_and_syslog_refuse_it(self) -> None:
        self.assertIn("dynamic_block", COMMON_KEYS)
        self.assertIn("dynamic_block", DNS_REFUSED_KEYS)
        self.assertIn("dynamic_block", SYSLOG_REFUSED_KEYS)


class TheHealthCheckMayUseItsOwnPort(unittest.TestCase):
    def test_a_check_port_is_separate_from_the_traffic_port(self) -> None:
        """Plenty of systems answer health on a management port of their own."""

        document = with_lines(
            ("    health:\n      type: disabled", "    health:\n      type: tcp\n      port: 8413")
        )

        self.assertEqual(load_proxy("shop", document).backends["web"].health.port, 8413)

    def test_absent_means_the_server_s_own_port(self) -> None:
        document = with_lines(("    health:\n      type: disabled", "    health:\n      type: tcp"))

        self.assertIsNone(load_proxy("shop", document).backends["web"].health.port)


class TheHttpCheckChoosesItsMethod(unittest.TestCase):
    """B517 p. 3: GET, HEAD or OPTIONS; no free text, and HEAD looks in no body."""

    def check(self, lines: str) -> bytes:
        return with_lines(
            (
                "    health:\n      type: disabled",
                f"    health:\n      type: http\n      path: /{lines}",
            )
        )

    def test_absent_is_get(self) -> None:
        self.assertEqual(load_proxy("shop", self.check("")).backends["web"].health.method, "GET")

    def test_head_and_options_are_kept(self) -> None:
        for method in ("GET", "HEAD", "OPTIONS"):
            with self.subTest(method=method):
                health = (
                    load_proxy("shop", self.check(f"\n      method: {method}"))
                    .backends["web"]
                    .health
                )
                self.assertEqual(health.method, method)

    def test_any_other_method_is_refused(self) -> None:
        for method in ("POST", "DELETE", "get", "7"):
            with self.subTest(method=method), self.assertRaises(ModelError) as raised:
                load_proxy("shop", self.check(f"\n      method: {method}"))
            self.assertIn("method must be one of: GET, HEAD, OPTIONS", str(raised.exception))

    def test_head_with_an_expected_body_is_refused(self) -> None:
        with self.assertRaises(ModelError) as raised:
            load_proxy("shop", self.check("\n      method: HEAD\n      expect_body: ready"))
        self.assertIn("cannot be checked with HEAD", str(raised.exception))
        health = (
            load_proxy("shop", self.check("\n      method: OPTIONS\n      expect_body: ready"))
            .backends["web"]
            .health
        )
        self.assertEqual((health.method, health.expect_body), ("OPTIONS", "ready"))

    def test_a_tcp_check_has_no_method(self) -> None:
        document = with_lines(
            (
                "    health:\n      type: disabled",
                "    health:\n      type: tcp\n      method: HEAD",
            )
        )
        with self.assertRaises(ModelError) as raised:
            load_proxy("shop", document)
        self.assertIn("method means nothing for a tcp health check", str(raised.exception))


class APoolMaySpeakHttp2(unittest.TestCase):
    """B517 p. 14: `http_version` 1.1 or 2, on an http or https object's pool only."""

    def pool(self, line: str) -> bytes:
        return with_lines(("    balance: roundrobin\n", f"    balance: roundrobin\n    {line}\n"))

    def test_absent_is_http_1_1(self) -> None:
        self.assertEqual(load_proxy("shop", MINIMAL).backends["web"].http_version, "1.1")

    def test_text_or_number_is_one_choice(self) -> None:
        for written, read in (
            ('http_version: "2"', "2"),
            ("http_version: 2", "2"),
            ("http_version: 1.1", "1.1"),
            ('http_version: "1.1"', "1.1"),
        ):
            with self.subTest(written=written):
                pool = load_proxy("shop", self.pool(written)).backends["web"]
                self.assertEqual(pool.http_version, read)

    def test_any_other_version_is_refused(self) -> None:
        for written in (
            "http_version: 3",
            "http_version: h2",
            "http_version: true",
            "http_version: 2.0",
        ):
            with self.subTest(written=written), self.assertRaises(ModelError) as raised:
                load_proxy("shop", self.pool(written))
            self.assertIn("http_version must be one of: 1.1, 2", str(raised.exception))

    def test_a_tcp_object_s_pool_speaks_no_http(self) -> None:
        document = TCP.replace(
            b"    balance: leastconn\n", b'    balance: leastconn\n    http_version: "2"\n'
        )
        with self.assertRaises(ModelError) as raised:
            load_proxy("db", document)
        self.assertIn("http_version is for an http or https object's pool", str(raised.exception))


class TakingASiteOutOfServiceWithoutDeletingIt(unittest.TestCase):
    """`maintenance` keeps the object and stops serving it.

    The alternative people reach for is deleting the object, which loses the
    routes, the pools and the checks, and makes the way back a rewrite from
    memory.
    """

    def maintain(self, body: str) -> bytes:
        return with_lines(("routes:", f"maintenance:\n{body}\nroutes:"))

    def test_the_message_is_what_the_visitor_is_told(self) -> None:
        proxy = load_proxy("shop", self.maintain("  message: Back at 18:00."))

        assert proxy.maintenance is not None
        self.assertEqual(proxy.maintenance.message, "Back at 18:00.")

    def test_an_object_that_says_nothing_is_serving(self) -> None:
        self.assertIsNone(load_proxy("shop", MINIMAL).maintenance)

    def test_maintenance_without_a_message_is_refused(self) -> None:
        """A maintenance mode with nothing to say is the naked 503 on purpose."""

        with self.assertRaises(ModelError) as raised:
            load_proxy("shop", self.maintain("  message: ''"))

        self.assertIn("readable text", str(raised.exception))

    def test_a_quote_is_refused_because_it_would_end_the_line(self) -> None:
        with self.assertRaises(ModelError) as raised:
            load_proxy("shop", self.maintain('  message: Back at 18:00" '))

        self.assertIn("double quotes", str(raised.exception))

    def test_a_dollar_sign_is_carried_rather_than_refused(self) -> None:
        """The expansion is HAProxy's, and the generator escapes it there.

        Measured on 3.4.4: `$HOME` inside double quotes becomes the node's own
        path, and `\\$HOME` is the four characters a visitor should read. The
        model has no reason to take a dollar out of a sentence about money.
        """

        proxy = load_proxy("shop", self.maintain("  message: Back at 18:00, refunds cost $0."))

        assert proxy.maintenance is not None
        self.assertEqual(proxy.maintenance.message, "Back at 18:00, refunds cost $0.")


class WhatAVisitorIsToldWhenNothingAnswers(unittest.TestCase):
    """`unavailable` is the page the site cannot serve for itself."""

    def unavailable(self, body: str) -> bytes:
        return with_lines(("routes:", f"unavailable:\n{body}\nroutes:"))

    def test_the_message_is_carried(self) -> None:
        proxy = load_proxy("shop", self.unavailable("  message: The shop is not answering."))

        assert proxy.unavailable is not None
        self.assertEqual(proxy.unavailable.message, "The shop is not answering.")

    def test_absent_means_haproxy_s_own_text(self) -> None:
        self.assertIsNone(load_proxy("shop", MINIMAL).unavailable)

    def test_it_is_held_to_the_same_rule_as_the_maintenance_message(self) -> None:
        """Both end up in the same kind of quoted configuration line."""

        with self.assertRaises(ModelError) as raised:
            load_proxy("shop", self.unavailable('  message: Ask " somebody'))

        self.assertIn("double quotes", str(raised.exception))

    def test_it_is_separate_from_maintenance(self) -> None:
        """One is deliberate and one is a failure; a site may describe both."""

        document = with_lines(
            (
                "routes:",
                "maintenance:\n  message: Back at 18:00.\n"
                "unavailable:\n  message: The shop is not answering.\nroutes:",
            )
        )
        proxy = load_proxy("shop", document)

        assert proxy.maintenance is not None and proxy.unavailable is not None
        self.assertNotEqual(proxy.maintenance.message, proxy.unavailable.message)


class TheOneThingAMessageMayAskToHaveFilledIn(unittest.TestCase):
    def message(self, text: str) -> bytes:
        return with_lines(("routes:", f"unavailable:\n  message: {text}\nroutes:"))

    def test_the_token_is_carried_through_the_model_unchanged(self) -> None:
        """The model keeps what was written; the generator is where it is filled in."""

        proxy = load_proxy("shop", self.message("The site %URL% is not answering."))

        assert proxy.unavailable is not None
        self.assertEqual(proxy.unavailable.message, "The site %URL% is not answering.")

    def test_a_token_this_version_does_not_fill_in_is_refused(self) -> None:
        """Otherwise it reaches a visitor as the literal word between percent signs."""

        with self.assertRaises(ModelError) as raised:
            load_proxy("shop", self.message("The site %SITE% is not answering."))

        self.assertIn("%SITE%", str(raised.exception))
        self.assertIn("%URL%", str(raised.exception))

    def test_a_lone_percent_sign_is_still_ordinary_text(self) -> None:
        proxy = load_proxy("shop", self.message("100% of the pool is down."))

        assert proxy.unavailable is not None
        self.assertIn("100%", proxy.unavailable.message)

    def test_a_word_in_any_language_between_percent_signs_is_refused_too(self) -> None:
        with self.assertRaises(ModelError) as raised:
            load_proxy("shop", self.message("Sidan %ÅTERKOMST% svarar inte."))

        self.assertIn("%ÅTERKOMST%", str(raised.exception))


class AMessageIsAnyLineThatPrints(unittest.TestCase):
    """Both messages, one rule: whatever a person can read, and nothing they cannot see."""

    KEYS = ("maintenance", "unavailable")

    def load(self, key: str, message: str) -> Proxy:
        document = yaml.safe_load(MINIMAL)
        document[key] = {"message": message}
        return load_proxy("shop", dump_document(document).encode())

    def test_every_printable_character_but_two_is_carried(self) -> None:
        for key in self.KEYS:
            for code in [*range(0x20, 0x7F), *range(0xA1, 0x180), 0x20AC, 0x65E5, 0x1F600]:
                character = chr(code)
                if character in FORBIDDEN_IN_MESSAGE or not character.isprintable():
                    continue
                with self.subTest(key=key, character=character):
                    proxy = self.load(key, f"a{character}b")
                    held = getattr(proxy, key)
                    self.assertEqual(held.message, f"a{character}b")

    def test_what_does_not_show_is_refused_by_its_code_point(self) -> None:
        for key in self.KEYS:
            for code in [*range(0x20), 0x7F, *range(0x80, 0xA1), 0xAD, 0x200B, 0x202E, 0x2028]:
                with self.subTest(key=key, code=hex(code)):
                    with self.assertRaises(ModelError) as raised:
                        self.load(key, f"a{chr(code)}b")
                    self.assertIn(f"U+{code:04X}", str(raised.exception))

    def test_the_length_is_counted_in_characters(self) -> None:
        for key in self.KEYS:
            self.assertEqual(len(getattr(self.load(key, "ö" * 200), key).message), 200)
            for message in ("ö" * 201, "", 'a"b', "a\\b"):
                with self.subTest(key=key, message=message), self.assertRaises(ModelError):
                    self.load(key, message)

    def test_the_stored_document_is_written_as_it_reads(self) -> None:
        text = dump_document({"maintenance": {"message": "Tjänsten är nere 😀"}})

        self.assertIn("Tjänsten är nere 😀", text)

    def test_every_character_reads_back_as_itself(self) -> None:
        for lines in ("a{}b", "a{}b\n  c{}\n"):
            for code in [0x09, *range(0x80, 0x180), 0x2028, 0x2029, 0xFEFF, 0x1F600]:
                value = lines.replace("{}", chr(code))
                with self.subTest(code=hex(code), lines=lines):
                    self.assertEqual(yaml.safe_load(dump_document({"k": value})), {"k": value})


class ProtectingOneServerFromMoreThanItCanServe(unittest.TestCase):
    """`max_connections` bounds a server; `slow_start` bounds how fast it returns."""

    def backend(self, *lines: str) -> bytes:
        added = "".join(f"    {line}\n" for line in lines)
        return with_lines(("  web:\n", f"  web:\n{added}"))

    def checked(self, *lines: str) -> bytes:
        document = self.backend(*lines).decode()
        return document.replace("      type: disabled", "      type: tcp").encode()

    def test_a_connection_limit_is_carried(self) -> None:
        self.assertEqual(
            load_proxy("shop", self.backend("max_connections: 50")).backends["web"].max_connections,
            50,
        )

    def test_absent_means_no_limit(self) -> None:
        self.assertIsNone(load_proxy("shop", MINIMAL).backends["web"].max_connections)

    def test_a_limit_of_nothing_is_refused(self) -> None:
        with self.assertRaises(ModelError) as raised:
            load_proxy("shop", self.backend("max_connections: 0"))

        self.assertIn("per server", str(raised.exception))

    def test_a_ramp_is_carried(self) -> None:
        proxy = load_proxy("shop", self.checked("slow_start: 30s"))

        self.assertEqual(proxy.backends["web"].slow_start, "30s")

    def test_a_ramp_without_a_health_check_is_refused(self) -> None:
        """HAProxy applies it when a failed server returns, which needs checks to see."""

        with self.assertRaises(ModelError) as raised:
            load_proxy("shop", self.backend("slow_start: 30s"))

        self.assertIn("health check", str(raised.exception))

    def test_a_ramp_no_longer_than_the_check_interval_is_refused(self) -> None:
        """The weight moves one step per check, so a shorter ramp is one step."""

        with self.assertRaises(ModelError) as raised:
            load_proxy("shop", self.checked("slow_start: 2s"))

        self.assertIn("check interval", str(raised.exception))


class WaitingLongerForASlowServer(unittest.TestCase):
    """`server_timeout` is one pool's wait for silence, up to 99 minutes (B290)."""

    def backend(self, line: str) -> bytes:
        return with_lines(("  web:\n", f"  web:\n    {line}\n"))

    def test_a_timeout_is_carried(self) -> None:
        proxy = load_proxy("shop", self.backend("server_timeout: 5m"))

        self.assertEqual(proxy.backends["web"].server_timeout, "5m")

    def test_absent_is_the_generators_default(self) -> None:
        self.assertIsNone(load_proxy("shop", MINIMAL).backends["web"].server_timeout)

    def test_the_ceiling_is_accepted_in_any_unit(self) -> None:
        for value in ("99m", "5940s"):
            with self.subTest(value):
                proxy = load_proxy("shop", self.backend(f"server_timeout: {value}"))
                self.assertEqual(proxy.backends["web"].server_timeout, value)

    def test_past_the_ceiling_or_not_a_duration_is_refused(self) -> None:
        for value in ("100m", "5941s", "5m30s", "0s", "1h", "300"):
            with self.subTest(value), self.assertRaises(ModelError) as raised:
                load_proxy("shop", self.backend(f"server_timeout: {value}"))
            self.assertIn("at most 99m", str(raised.exception))


class EditingTheHeadersThatPassThrough(unittest.TestCase):
    """Three questions with answers, not a list of operations."""

    def headers(self, body: str) -> bytes:
        return with_lines(("routes:", f"headers:\n{body}\nroutes:"))

    def test_each_direction_is_read_separately(self) -> None:
        proxy = load_proxy(
            "shop",
            self.headers(
                "  request:\n    set:\n      X-Tenant: acme\n  response:\n    delete: [Server]"
            ),
        )

        self.assertEqual(proxy.headers.request.assign, (("X-Tenant", "acme"),))
        self.assertEqual(proxy.headers.response.remove, ("Server",))

    def test_an_object_that_says_nothing_touches_nothing(self) -> None:
        self.assertFalse(load_proxy("shop", MINIMAL).headers)

    def test_one_header_under_two_actions_is_refused(self) -> None:
        """Which one wins would be decided by whichever order this module writes."""

        with self.assertRaises(ModelError) as raised:
            load_proxy(
                "shop",
                self.headers("  request:\n    set:\n      X-Tenant: acme\n    delete: [x-tenant]"),
            )

        self.assertIn("both", str(raised.exception))

    def test_the_forwarded_headers_belong_to_the_cluster(self) -> None:
        """An object setting one would overwrite a measured fact with a guess."""

        with self.assertRaises(ModelError) as raised:
            load_proxy(
                "shop", self.headers("  request:\n    set:\n      X-Forwarded-For: 203.0.113.1")
            )

        self.assertIn("the connection actually was", str(raised.exception))

    def test_the_request_id_belongs_to_the_cluster(self) -> None:
        """B523: the traffic record carries the ID the cluster gave; an object's would find none."""

        for headers in (
            "  request:\n    set:\n      X-Request-ID: mine",
            "  request:\n    delete: [x-request-id]",
        ):
            with self.subTest(headers=headers), self.assertRaises(ModelError) as raised:
                load_proxy("shop", self.headers(headers))
            self.assertIn("as the request's ID", str(raised.exception))

    def test_the_cluster_writes_no_forwarded_header_or_id_in_a_response(self) -> None:
        """Only the request side is reserved; an app's own copy may be changed in the response."""

        proxy = load_proxy(
            "shop",
            self.headers(
                "  response:\n    set:\n      X-Request-ID: mine\n"
                "    add:\n      X-Forwarded-Host: a.example.com\n"
                "    delete: [x-forwarded-for, X-Forwarded-Proto]"
            ),
        )

        lines = _header_lines(proxy)
        for expected in (
            "http-response set-header X-Request-ID 'mine'",
            "http-response add-header X-Forwarded-Host 'a.example.com'",
            "http-response del-header x-forwarded-for",
            "http-response del-header X-Forwarded-Proto",
        ):
            self.assertIn("    " + expected, lines)
        for name in ("X-Request-ID", "X-Forwarded-Host"):
            with self.subTest(name=name), self.assertRaises(ModelError):
                load_proxy("shop", self.headers(f"  request:\n    add:\n      {name}: x"))

    def test_a_policy_with_quoted_keywords_and_a_few_kilobytes_is_kept(self) -> None:
        """A CSP quotes 'self' and runs long (B496, 2); the generator escapes the quote."""

        policy = "default-src 'self'; img-src 'none'; " + "a" * (4096 - 36)
        proxy = load_proxy(
            "shop",
            self.headers(f'  response:\n    set:\n      Content-Security-Policy: "{policy}"'),
        )

        self.assertEqual(proxy.headers.response.assign, (("Content-Security-Policy", policy),))
        with self.assertRaises(ModelError) as raised:
            load_proxy("shop", self.headers(f'  response:\n    set:\n      X-A: "{policy}a"'))
        self.assertIn("between 1 and 4096", str(raised.exception))

    def test_a_line_break_is_refused_where_it_is_still_a_value(self) -> None:
        """The one injection an HTTP header carries, stopped at the model.

        A CR or an LF inside a value ends the header and starts whatever
        follows it - a second header, or a response body. It has to be refused
        here rather than escaped where the line is written: the generator
        writes a configuration line, and by the time HAProxy reads that line
        the break has already become structure.

        Written as YAML escapes in a double-quoted scalar, so the bytes really
        do reach the model rather than being folded away by the parser.
        """

        for name, written in (("carriage return", "\\r"), ("line feed", "\\n")):
            document = self.headers(
                f'  request:\n    set:\n      X-Note: "a{written}X-Admin: true"'
            )
            with self.subTest(name), self.assertRaises(ModelError) as raised:
                load_proxy("shop", document)

            self.assertIn("line breaks", str(raised.exception))

    def test_a_redirect_target_may_not_carry_a_line_break_either(self) -> None:
        """Same value, same injection, a different field that writes a line."""

        document = with_lines(
            (
                "  - path: /\n    backend: web\n",
                "  - path: /old\n    redirect:\n"
                '      location: "https://example.com/\\r\\nX-Admin: true"\n',
            )
        )

        with self.assertRaises(ModelError) as raised:
            load_proxy("shop", document)

        self.assertIn("location", str(raised.exception))

    def test_a_control_character_is_refused_in_a_header_value_and_a_redirect(self) -> None:
        # B450, X05: only CR, LF and NUL were. A tab is refused too, as the generator
        # holds every modelled value to no control character at all. One check to a
        # subTest, so the first that fails does not hide the others (XX02).
        def redirect(location: str) -> bytes:
            return with_lines(
                (
                    "  - path: /\n    backend: web\n",
                    "  - path: /\n    backend: web\n  - path: /old\n    redirect:\n"
                    f'      location: "{location}"\n',
                )
            )

        def deny(value: str) -> bytes:
            return with_lines(
                (
                    "routes:",
                    f"deny_rules:\n  - name: a\n    header: {{name: X-A, equals: {value}}}\nroutes:",
                )
            )

        load_proxy("shop", self.headers('  request:\n    set:\n      X-Ctl: "ab"'))
        load_proxy("shop", redirect("https://example.com/x"))
        load_proxy("shop", deny('"ab"'))
        for character in ("\\x0b", "\\x1b", "\\x7f", "\\t"):
            value = f'"a{character}b"'
            with self.subTest(character, field="header value"):
                with self.assertRaises(ModelError) as raised:
                    load_proxy("shop", self.headers(f"  request:\n    set:\n      X-Ctl: {value}"))
                self.assertIn("control", str(raised.exception))
            with self.subTest(character, field="redirect"):
                with self.assertRaises(ModelError) as raised:
                    load_proxy("shop", redirect(f"https://example.com/{character}x"))
                self.assertIn("control", str(raised.exception))
            with self.subTest(character, field="deny rule"):
                with self.assertRaises(ModelError) as raised:
                    load_proxy("shop", deny(value))
                self.assertIn("control", str(raised.exception))

    def test_a_value_yaml_read_as_a_boolean_says_so(self) -> None:
        with self.assertRaises(ModelError) as raised:
            load_proxy("shop", self.headers("  request:\n    set:\n      X-Trace: yes"))

        self.assertIn("quote it", str(raised.exception))

    def test_a_name_that_is_not_a_header_name_is_refused(self) -> None:
        with self.assertRaises(ModelError) as raised:
            load_proxy("shop", self.headers("  request:\n    delete: ['X Tenant']"))

        self.assertIn("not a header name", str(raised.exception))

    def test_a_name_haproxy_s_grammar_would_read_as_another_is_refused(self) -> None:
        """Code review 26-10-30, E2: HAProxy drops an empty quote pair and ends a line at
        `#`, so `X-Forwarded-For''` set the cluster's own header past the reserved-name
        check, and `X-Keep#this` deleted `X-Keep`."""

        for body in (
            "  request:\n    set:\n      \"X-Forwarded-For''\": 203.0.113.9",
            "  request:\n    delete: ['X-Keep#this']",
            "  request:\n    delete: ['X-`a`']",
            "  response:\n    delete: ['X-%a']",
            "  response:\n    delete: ['X-$a']",
        ):
            with self.subTest(body):
                with self.assertRaises(ModelError) as raised:
                    load_proxy("shop", self.headers(body))

                self.assertIn("not a header name", str(raised.exception))

    def test_every_name_allowed_is_one_word_as_haproxy_reads_it(self) -> None:
        from haprion import advanced
        from haprion.proxy_model import HEADER_NAME

        for code in range(0x21, 0x7F):
            name = f"X-{chr(code)}a"
            if HEADER_NAME.fullmatch(name):
                with self.subTest(name):
                    self.assertEqual(advanced.words(f"set-header {name}"), ["set-header", name])


class ARouteMayAnswerInsteadOfForwarding(unittest.TestCase):
    """Exactly one of `backend` and `redirect`, never both and never neither."""

    def route(self, body: str) -> bytes:
        return with_lines(
            ("  - path: /\n    backend: web\n", f"  - path: /\n    backend: web\n{body}")
        )

    def test_a_redirect_carries_its_location_and_status(self) -> None:
        proxy = load_proxy(
            "shop",
            self.route(
                "  - path: /old\n    redirect:\n"
                "      location: https://example.net/new\n      status: 308\n"
            ),
        )

        redirect = proxy.routes[1].redirect
        assert redirect is not None
        self.assertEqual((redirect.location, redirect.status), ("https://example.net/new", 308))
        self.assertIsNone(proxy.routes[1].backend)

    def test_permanent_is_the_default(self) -> None:
        proxy = load_proxy(
            "shop",
            self.route("  - path: /old\n    redirect:\n      location: https://example.net/new\n"),
        )

        redirect = proxy.routes[1].redirect
        assert redirect is not None
        self.assertEqual(redirect.status, 301)

    def test_both_at_once_is_refused(self) -> None:
        with self.assertRaises(ModelError) as raised:
            load_proxy(
                "shop",
                self.route(
                    "  - path: /old\n    backend: web\n    redirect:\n"
                    "      location: https://example.net/new\n"
                ),
            )

        self.assertIn("exactly one", str(raised.exception))

    def test_a_rewrite_beside_a_redirect_is_refused(self) -> None:
        """It describes what a pool is handed, and a redirect hands a pool nothing."""

        with self.assertRaises(ModelError) as raised:
            load_proxy(
                "shop",
                self.route(
                    "  - path: /old\n    strip_prefix: /old\n    redirect:\n"
                    "      location: https://example.net/new\n"
                ),
            )

        self.assertIn("rewrites the path", str(raised.exception))

    def test_a_status_that_is_not_a_redirect_is_refused(self) -> None:
        with self.assertRaises(ModelError) as raised:
            load_proxy(
                "shop",
                self.route(
                    "  - path: /old\n    redirect:\n"
                    "      location: https://example.net/new\n      status: 200\n"
                ),
            )

        self.assertIn("308", str(raised.exception))

    def test_a_location_that_is_not_absolute_is_refused(self) -> None:
        with self.assertRaises(ModelError) as raised:
            load_proxy("shop", self.route("  - path: /old\n    redirect:\n      location: /new\n"))

        self.assertIn("absolute", str(raised.exception))

    def test_a_location_without_a_host_or_with_a_port_that_is_none_is_refused(self) -> None:
        """`http://` passed the prefix test and sent the browser nowhere (review 26-12-12, L2)."""

        for location in (
            "http://",
            "https:///destination",
            "https://:443/",
            "https://example.net:0/",
            "https://example.net:99999/",
            "https://example.net:port/",
            "https://exa_mple.net/",
        ):
            with self.subTest(location), self.assertRaises(ModelError):
                load_proxy(
                    "shop",
                    self.route(f"  - path: /old\n    redirect:\n      location: '{location}'\n"),
                )

    def test_a_location_with_an_address_or_a_port_of_its_own_loads(self) -> None:
        for location in (
            "https://192.0.2.10/new",
            "https://[2001:db8::1]:8443/new",
            "http://example.net:8080",
        ):
            with self.subTest(location):
                load_proxy(
                    "shop",
                    self.route(f"  - path: /old\n    redirect:\n      location: '{location}'\n"),
                )


class ARedirectMayNotLeadBackToItself(unittest.TestCase):
    """A route ignores a trailing slash, so `/docs` -> `/docs/` is a loop (B577)."""

    def routes(self, body: str, hostnames: str = "[shop.example.com]") -> bytes:
        return with_lines(
            ("hostnames: [shop.example.com]", f"hostnames: {hostnames}"),
            ("  - path: /\n    backend: web\n", f"  - path: /\n    backend: web\n{body}"),
        )

    @staticmethod
    def redirect(
        path: str,
        location: str,
        match: str = "exact",
        keep: bool = False,
        status: int = 301,
    ) -> str:
        return (
            f"  - path: {path}\n    match: {match}\n    redirect:\n      location: {location}\n"
            f"      status: {status}\n" + ("      keep_path: true\n" if keep else "")
        )

    def assert_loop(self, document: bytes) -> None:
        with self.assertRaises(ModelError) as raised:
            load_proxy("shop", document)
        self.assertIn("redirect loop", str(raised.exception))

    def test_an_added_trailing_slash_on_the_own_name_is_refused(self) -> None:
        self.assert_loop(self.routes(self.redirect("/docs", "https://shop.example.com/docs/")))

    def test_the_scheme_and_the_case_of_the_name_do_not_matter(self) -> None:
        for location in ("http://shop.example.com/docs/", "https://SHOP.example.com:443/docs"):
            with self.subTest(location):
                self.assert_loop(self.routes(self.redirect("/docs", location)))

    def test_a_name_the_wildcard_answers_for_is_an_own_name(self) -> None:
        self.assert_loop(
            self.routes(
                self.redirect("/docs", "https://a.example.com/docs/"),
                hostnames="[shop.example.com, '*.example.com']",
            )
        )

    def test_a_prefix_route_sending_below_itself_is_refused(self) -> None:
        self.assert_loop(
            self.routes(self.redirect("/old", "https://shop.example.com/old/new", "prefix"))
        )

    def test_two_redirects_sending_to_each_other_are_refused(self) -> None:
        self.assert_loop(
            self.routes(
                self.redirect("/a", "https://shop.example.com/b")
                + self.redirect("/b", "https://shop.example.com/a")
            )
        )

    def keeping_loop(self, keep: bool = True, status: int = 301) -> bytes:
        """`/b/c` goes to `/a/c`, which keeps its path and goes back to `/b/c` (review 26-12-13, GA-01)."""

        return self.routes(
            self.redirect("/a", "https://shop.example.com/b", "prefix", keep, status)
            + self.redirect("/b/c", "https://shop.example.com/a/c", "prefix", False, status)
        )

    def test_a_loop_that_keeps_the_path_is_refused(self) -> None:
        self.assert_loop(self.keeping_loop())

    def test_the_same_redirects_that_do_not_keep_the_path_are_no_loop(self) -> None:
        load_proxy("shop", self.keeping_loop(keep=False))

    def test_a_redirect_that_keeps_the_path_to_a_route_that_answers_is_no_loop(self) -> None:
        load_proxy(
            "shop",
            self.routes(
                self.redirect("/old", "https://shop.example.com/", "prefix", keep=True)
                + "  - path: /\n    match: exact\n    backend: web\n"
            ),
        )

    def test_every_field_of_a_redirect_is_tried_against_the_loop_check(self) -> None:
        """Review 26-12-13, GA-01: a field `Redirect` gains and nothing here tries fails.

        The loop check reads where a redirect goes through the one rule
        (`route_match.redirect_hop`), and each field says here how it may
        change the answer.
        """

        def location() -> None:
            self.assert_loop(self.routes(self.redirect("/docs", "https://shop.example.com/docs/")))
            load_proxy("shop", self.routes(self.redirect("/docs", "https://example.net/docs/")))

        def status() -> None:
            for code in REDIRECT_STATUS:
                with self.subTest(status=code):
                    self.assert_loop(self.keeping_loop(status=code))

        def keep_path() -> None:
            self.assert_loop(self.keeping_loop(keep=True))
            load_proxy("shop", self.keeping_loop(keep=False))

        tried = {"location": location, "status": status, "keep_path": keep_path}
        self.assertEqual({field.name for field in dataclasses.fields(Redirect)}, set(tried))
        for name, case in tried.items():
            with self.subTest(name):
                case()

    def test_a_port_of_its_own_is_not_followed(self) -> None:
        """`https://<own name>:8443/` may be a service outside Haprion (review 26-12-12, L2)."""

        load_proxy(
            "shop", self.routes(self.redirect("/docs", "https://shop.example.com:8443/docs/"))
        )

    def test_root_exact_to_a_deeper_path_loads(self) -> None:
        """The form the redirects in use have: the pool's `/` takes the deeper path."""

        proxy = load_proxy("shop", self.routes(self.redirect("/", "https://shop.example.com/app/")))

        self.assertEqual(len(proxy.routes), 2)

    def test_a_deeper_route_that_wins_the_target_is_no_loop(self) -> None:
        load_proxy(
            "shop",
            self.routes(
                self.redirect("/old", "https://shop.example.com/old/app", "prefix")
                + "  - path: /old/app\n    backend: web\n"
            ),
        )

    def test_another_name_and_a_query_alone_are_no_loop(self) -> None:
        for location in (
            "https://example.net/docs/",
            "https://a.b.example.com/docs",
            "https://shop.example.com/elsewhere?from=/docs",
        ):
            with self.subTest(location):
                load_proxy(
                    "shop",
                    self.routes(
                        self.redirect("/docs", location),
                        hostnames="[shop.example.com, '*.example.com']",
                    ),
                )


TCP = b"""
schema: 1
name: db
listen:
  protocol: tcp
  port: 5432
backend: pool
backends:
  pool:
    balance: leastconn
    health:
      type: tcp
    servers:
      - host: 198.51.100.10
        port: 5432
"""


class ARawPortIsASmallerObject(unittest.TestCase):
    """A tcp object is an address, a port and one pool. Nothing else fits."""

    def tcp(self, *replacements: tuple[bytes, bytes]) -> bytes:
        document = TCP
        for old, new in replacements:
            assert old in document, old
            document = document.replace(old, new)
        return document

    def test_it_loads_with_no_hostnames_and_no_routes(self) -> None:
        proxy = load_proxy("db", TCP)

        self.assertEqual((proxy.hostnames, proxy.routes), ((), ()))
        self.assertEqual((proxy.listen.port, proxy.backend), (5432, "pool"))

    def test_a_port_is_required(self) -> None:
        with self.assertRaises(ModelError) as raised:
            load_proxy("db", self.tcp((b"  port: 5432\n", b"")))

        self.assertIn("required for tcp", str(raised.exception))

    def test_http_may_not_name_a_port(self) -> None:
        """The cluster owns those, and an object naming one would be ignored."""

        document = MINIMAL.replace(b"  protocol: http", b"  protocol: http\n  port: 8080")

        with self.assertRaises(ModelError) as raised:
            load_proxy("shop", document)

        self.assertIn("only meaningful for tcp", str(raised.exception))

    def test_hostnames_are_refused_rather_than_ignored(self) -> None:
        with self.assertRaises(ModelError) as raised:
            load_proxy("db", self.tcp((b"listen:", b"hostnames: [db.example.com]\nlisten:")))

        self.assertIn("no Host header", str(raised.exception))

    def test_routes_are_refused_rather_than_ignored(self) -> None:
        with self.assertRaises(ModelError) as raised:
            load_proxy(
                "db", self.tcp((b"backend: pool\n", b"routes:\n  - path: /\n    backend: pool\n"))
            )

        self.assertIn("no path", str(raised.exception))

    def test_a_balance_that_hashes_an_http_request_is_refused(self) -> None:
        """HAProxy falls back to roundrobin with a warning and exits 0."""

        with self.assertRaises(ModelError) as raised:
            load_proxy("db", self.tcp((b"balance: leastconn", b"balance: uri")))

        self.assertIn("roundrobin", str(raised.exception))

    def test_session_persistence_is_refused_rather_than_ignored(self) -> None:
        with self.assertRaises(ModelError) as raised:
            load_proxy("db", self.tcp((b"    health:", b"    cookie: SRV\n    health:")))

        self.assertIn("ignores it in tcp mode", str(raised.exception))

    def test_every_http_only_key_is_refused_on_a_raw_port(self) -> None:
        """Driven by the table, so this cannot go stale while the table grows.

        The refusal fires on the key being present at all, so the value here is
        only enough YAML to parse.
        """

        for key in HTTP_ONLY_KEYS:
            body = f"{key}: []\n".encode()
            with self.subTest(key), self.assertRaises(ModelError) as raised:
                load_proxy("db", self.tcp((b"listen:", body + b"listen:")))

            self.assertIn(f"db.{key} means nothing for a tcp object", str(raised.exception))

    def test_every_tcp_only_key_is_refused_on_an_http_object(self) -> None:
        for key in TCP_ONLY_KEYS:
            body = f"{key}: web\n".encode()
            with self.subTest(key), self.assertRaises(ModelError) as raised:
                load_proxy("shop", with_lines(("routes:", body.decode() + "routes:")))

            self.assertIn(
                f"shop.{key} means nothing for an http or https object", str(raised.exception)
            )

    def test_a_key_belongs_to_exactly_one_shape(self) -> None:
        """What makes forgetting loud instead of silent.

        A key in neither group is in no allowlist either, so an object carrying
        it is refused for every shape rather than being ignored in `mode tcp` -
        and a key in both groups would be refused for every shape as well,
        which is why the two sets may not overlap.
        """

        self.assertEqual(PROXY_KEYS, COMMON_KEYS | set(HTTP_ONLY_KEYS) | set(TCP_ONLY_KEYS))
        self.assertEqual(set(HTTP_ONLY_KEYS) & set(TCP_ONLY_KEYS), set())
        self.assertEqual(COMMON_KEYS & (set(HTTP_ONLY_KEYS) | set(TCP_ONLY_KEYS)), set())

    def test_a_key_no_shape_claims_is_refused_for_both(self) -> None:
        for shape, document in (
            ("db", self.tcp((b"listen:", b"invented: 1\nlisten:"))),
            ("shop", MINIMAL + b"invented: 1\n"),
        ):
            with self.subTest(shape), self.assertRaises(ModelError) as raised:
                load_proxy(shape, document)

            self.assertIn("invented", str(raised.exception))

    def test_terminating_tls_is_what_https_is_for(self) -> None:
        """Refused by the listener itself, which already allows it only for https."""

        with self.assertRaises(ModelError) as raised:
            load_proxy("db", self.tcp((b"  port: 5432", b"  port: 5432\n  certificate: example")))

        self.assertIn("only meaningful for https", str(raised.exception))


DNS = b"""
schema: 1
name: resolver
listen:
  protocol: dns
  port: 53
backend: dns
allow_from: [office]
backends:
  dns:
    balance: roundrobin
    health:
      type: dns
    servers:
      - host: 192.0.2.53
        port: 53
      - host: 192.0.2.54
        port: 53
"""


def dns(*replacements: tuple[bytes, bytes]) -> bytes:
    document = DNS
    for old, new in replacements:
        assert old in document, old
        document = document.replace(old, new)
    return document


class AResolverIsServedByDnsdist(unittest.TestCase):
    """A dns object (Fas 19, B249): a tcp object's shape, in dnsdist's vocabulary."""

    def refused(self, document: bytes) -> str:
        with self.assertRaises(ModelError) as raised:
            load_proxy("resolver", document)
        return str(raised.exception)

    def test_it_loads_with_dnsdist_defaults_for_the_check(self) -> None:
        proxy = load_proxy("resolver", DNS)
        health = proxy.backends["dns"].health

        self.assertEqual(
            (proxy.listen.protocol, proxy.listen.port, proxy.backend), ("dns", 53, "dns")
        )
        self.assertEqual(
            (health.query_name, health.query_type, health.interval, health.rise, health.fall),
            ("a.root-servers.net.", "A", "1s", 1, 1),
        )

    def test_a_query_name_is_written_absolute(self) -> None:
        proxy = load_proxy(
            "resolver", dns((b"type: dns", b"type: dns\n      query_name: example.com"))
        )

        self.assertEqual(proxy.backends["dns"].health.query_name, "example.com.")

    def test_a_name_must_resolve_only_when_the_object_says_so(self) -> None:
        def loaded(field: bytes) -> bool:
            document = dns((b"type: dns", b"type: dns" + field))
            return load_proxy("resolver", document).backends["dns"].health.must_resolve

        self.assertFalse(loaded(b""))
        self.assertFalse(loaded(b"\n      must_resolve: false"))
        self.assertTrue(loaded(b"\n      must_resolve: true"))
        self.assertIn(
            "must_resolve must be true or false",
            self.refused(dns((b"type: dns", b"type: dns\n      must_resolve: 'yes'"))),
        )

    def test_must_resolve_is_refused_on_every_other_check(self) -> None:
        for kind in ("http", "tcp"):
            with self.subTest(kind), self.assertRaises(ModelError) as raised:
                load_proxy(
                    "shop",
                    with_lines(("type: disabled", f"type: {kind}\n      must_resolve: true")),
                )
            self.assertIn("must_resolve means nothing for a", str(raised.exception))

    def test_every_dns_policy_loads_and_haproxys_are_refused(self) -> None:
        for balance in ("roundrobin", "leastOutstanding", "firstAvailable", "chashed"):
            with self.subTest(balance):
                load_proxy("resolver", dns((b"roundrobin", balance.encode())))
        self.assertIn("must be one of", self.refused(dns((b"roundrobin", b"leastconn"))))

    def test_a_dns_policy_is_refused_on_a_pool_haproxy_serves(self) -> None:
        with self.assertRaises(ModelError) as raised:
            load_proxy("shop", with_lines(("roundrobin", "firstAvailable")))
        self.assertIn("is a dns policy", str(raised.exception))

    def test_a_dns_check_is_refused_on_a_pool_haproxy_serves(self) -> None:
        with self.assertRaises(ModelError) as raised:
            load_proxy("shop", with_lines(("type: disabled", "type: dns")))
        self.assertIn("a dns check is for dns objects", str(raised.exception))

    def test_an_interval_finer_than_a_second_is_refused(self) -> None:
        for interval in (b"500ms", b"1500ms", b"2m"):
            with self.subTest(interval):
                message = self.refused(
                    dns((b"type: dns", b"type: dns\n      interval: " + interval))
                )
                self.assertIn("whole seconds", message)

    def test_what_dnsdist_cannot_be_told_is_refused(self) -> None:
        for field in (b"port: 5353", b"tls: true", b"fast_interval: 1s", b"path: /", b"send: x"):
            with self.subTest(field):
                message = self.refused(dns((b"type: dns", b"type: dns\n      " + field)))
                self.assertIn("means nothing for a dns health check", message)

    def test_a_backup_server_is_refused_with_the_way_to_say_it(self) -> None:
        message = self.refused(
            dns(
                (
                    b"port: 53\n      - host: 192.0.2.54",
                    b"port: 53\n        backup: true\n      - host: 192.0.2.54",
                )
            )
        )
        self.assertIn("firstAvailable", message)

    def test_a_server_may_be_named_and_is_looked_up_when_generated(self) -> None:
        """B252: the generator writes the address; the model keeps the name."""

        proxy = load_proxy("resolver", dns((b"192.0.2.54", b"ns2.example.com")))
        self.assertIn("ns2.example.com", [server.host for server in proxy.backends["dns"].servers])

    def test_a_server_that_is_neither_address_nor_name_is_refused(self) -> None:
        """The name is written into the file as a comment beside its address."""

        message = self.refused(dns((b"192.0.2.54", b"'ns2 example'")))
        self.assertIn("must be an IP address or a host name, not 'ns2 example'", message)

    def test_pool_settings_dnsdist_has_no_line_for_are_refused(self) -> None:
        for field in (
            b"cookie: s",
            b"max_connections: 10",
            b"server_timeout: 5m",
            b"tls: {verify: none}",
        ):
            with self.subTest(field):
                self.assertIn(
                    "means nothing for a dns object",
                    self.refused(
                        dns((b"balance: roundrobin", b"balance: roundrobin\n    " + field))
                    ),
                )

    def test_haproxys_features_are_refused_by_name(self) -> None:
        for key in DNS_REFUSED_KEYS:
            with self.subTest(key):
                message = self.refused(
                    dns((b"backend: dns", f"{key}: {{}}\nbackend: dns".encode()))
                )
                self.assertIn(f"resolver.{key} means nothing for a dns object", message)

    def test_without_allow_from_it_answers_everybody_like_any_object(self) -> None:
        self.assertEqual(
            load_proxy("resolver", dns((b"allow_from: [office]\n", b""))).allow_from, ()
        )

    def test_a_country_is_refused(self) -> None:
        self.assertIn("countries", self.refused(dns((b"[office]", b"[country:SE]"))))

    def test_a_port_is_required(self) -> None:
        self.assertIn(
            "port is required for dns", self.refused(dns((b"  port: 53\nbackend", b"backend")))
        )


SYSLOG = b"""
schema: 1
name: logs
listen:
  protocol: syslog
  port: 514
backend: receivers
backends:
  receivers:
    balance: roundrobin
    health:
      type: udp
    servers:
      - host: 192.0.2.71
        port: 514
      - host: 192.0.2.72
        port: 514
"""


def syslog(*replacements: tuple[bytes, bytes]) -> bytes:
    document = SYSLOG
    for old, new in replacements:
        assert old in document, old
        document = document.replace(old, new)
    return document


class SyslogIsForwardedByIpvs(unittest.TestCase):
    """A syslog object (Fas 19b, B256): a port and a pool, in what keepalived can be told."""

    def refused(self, document: bytes) -> str:
        with self.assertRaises(ModelError) as raised:
            load_proxy("logs", document)
        return str(raised.exception)

    def test_it_loads_with_a_udp_check_and_haproxys_timing(self) -> None:
        proxy = load_proxy("logs", SYSLOG)
        health = proxy.backends["receivers"].health

        self.assertEqual(
            (proxy.listen.protocol, proxy.listen.port, proxy.backend),
            ("syslog", 514, "receivers"),
        )
        self.assertEqual((health.type, health.interval, health.fall), ("udp", "2s", 3))

    def test_the_three_schedulers_load_and_the_rest_are_refused(self) -> None:
        for balance in ("roundrobin", "source", "firstAvailable"):
            with self.subTest(balance):
                load_proxy("logs", syslog((b"roundrobin", balance.encode())))
        for refused in (b"leastconn", b"chashed", b"leastOutstanding"):
            with self.subTest(refused):
                self.assertIn("for a syslog object", self.refused(syslog((b"roundrobin", refused))))

    def test_a_tcp_check_may_name_a_port(self) -> None:
        proxy = load_proxy(
            "logs", syslog((b"type: udp", b"type: tcp\n      port: 601\n      interval: 500ms"))
        )
        health = proxy.backends["receivers"].health

        self.assertEqual((health.type, health.port, health.interval), ("tcp", 601, "500ms"))

    def test_what_keepalived_cannot_check_with_is_refused(self) -> None:
        for check in (b"type: http\n      path: /", b"type: dns"):
            with self.subTest(check):
                self.assertIn(
                    "must be a udp or tcp check", self.refused(syslog((b"type: udp", check)))
                )
        for field in (b"send: x\n      expect: y", b"rise: 2", b"fast_interval: 1s", b"tls: true"):
            with self.subTest(field):
                message = self.refused(syslog((b"type: udp", b"type: tcp\n      " + field)))
                self.assertIn("keepalived's tcp check connects to a port", message)

    def test_a_udp_check_says_nothing_but_how_often_and_how_many(self) -> None:
        for field in (b"port: 601", b"send: x", b"tls: true", b"query_name: a."):
            with self.subTest(field):
                message = self.refused(syslog((b"type: udp", b"type: udp\n      " + field)))
                self.assertIn("means nothing for a udp health check", message)
        for field in (b"rise: 2", b"down_interval: 1s"):
            with self.subTest(field):
                message = self.refused(syslog((b"type: udp", b"type: udp\n      " + field)))
                self.assertIn("keepalived checks this pool", message)

    def test_a_udp_check_is_refused_where_haproxy_or_dnsdist_checks(self) -> None:
        with self.assertRaises(ModelError) as raised:
            load_proxy("shop", with_lines(("type: disabled", "type: udp")))
        self.assertIn("a udp check is for syslog objects", str(raised.exception))
        with self.assertRaises(ModelError) as raised:
            load_proxy("resolver", dns((b"type: dns", b"type: udp")))
        self.assertIn("must be a dns check", str(raised.exception))

    def test_a_receiver_is_an_address(self) -> None:
        message = self.refused(syslog((b"192.0.2.72", b"logs.example.com")))
        self.assertIn("must be addresses for IPVS: logs.example.com", message)

    def test_a_backup_receiver_is_refused_with_the_way_to_say_it(self) -> None:
        message = self.refused(
            syslog(
                (
                    b"port: 514\n      - host: 192.0.2.72",
                    b"port: 514\n        backup: true\n      - host: 192.0.2.72",
                )
            )
        )
        self.assertIn("firstAvailable", message)

    def test_pool_settings_ipvs_has_no_line_for_are_refused(self) -> None:
        for field in (
            b"cookie: s",
            b"max_connections: 10",
            b"server_timeout: 5m",
            b"slow_start: 10s",
        ):
            with self.subTest(field):
                self.assertIn(
                    "means nothing for a syslog object",
                    self.refused(
                        syslog((b"balance: roundrobin", b"balance: roundrobin\n    " + field))
                    ),
                )

    def test_haproxys_features_and_the_sender_lists_are_refused_by_name(self) -> None:
        for key in SYSLOG_REFUSED_KEYS:
            with self.subTest(key):
                message = self.refused(
                    syslog((b"backend: receivers", f"{key}: {{}}\nbackend: receivers".encode()))
                )
                self.assertIn(f"logs.{key} means nothing for a syslog object", message)

    def test_the_messages_leave_with_the_senders_address(self) -> None:
        message = self.refused(
            syslog((b"  port: 514\nbackend", b"  port: 514\n  source: out\nbackend"))
        )
        self.assertIn("the sender's own address", message)

    def test_a_port_is_required(self) -> None:
        self.assertIn(
            "port is required for syslog",
            self.refused(syslog((b"  port: 514\nbackend", b"backend"))),
        )


class WhyANameWasRefused(unittest.TestCase):
    """The refusal names the character, not just the rule.

    A name is usually copied from the hostname it serves, and the two things
    that make one unusable - a dot and a capital - are invisible as mistakes
    until somebody says which one it was.
    """

    def test_the_offending_character_is_quoted_back(self) -> None:
        self.assertEqual(name_refusal("ftp2.example.com"), "'.' is not allowed")
        self.assertEqual(name_refusal("ftp:2"), "':' is not allowed")

    def test_an_underscore_is_a_name_and_not_a_refusal(self) -> None:
        """Let in by B72, and proved against a real HAProxy before it was."""

        self.assertIsNotNone(NAME.match("lb-01-admin_web"))
        self.assertIsNotNone(NAME.match("admin_web"))
        self.assertIsNone(NAME.match("_leading"))

    def test_capitals_are_one_rule_rather_than_a_list_of_letters(self) -> None:
        self.assertEqual(name_refusal("FTP2"), "capital letters are not allowed")
        self.assertEqual(
            name_refusal("ftp2.EX"), "'.' is not allowed and capital letters are not allowed"
        )

    def test_a_name_of_allowed_characters_is_refused_for_its_shape(self) -> None:
        self.assertEqual(name_refusal("2ftp"), "it must start with a letter")
        self.assertEqual(name_refusal("a" * 41), "it is longer than 40 characters")

    def test_the_model_says_it_where_the_name_is_read(self) -> None:
        with self.assertRaises(ModelError) as raised:
            load_proxy(
                "ftp2.example.com", MINIMAL.replace(b"name: shop", b"name: ftp2.example.com")
            )
        self.assertIn("'.' is not allowed", str(raised.exception))


class AServersWeight(unittest.TestCase):
    """B263: a server's share of the pool, 1 to 256, where an algorithm honours it."""

    SERVER = "      - host: 192.0.2.10\n        port: 8080\n"

    def weighted(self, value: str, balance: str = "roundrobin") -> bytes:
        return with_lines(
            ("balance: roundrobin", f"balance: {balance}"),
            (self.SERVER, f"{self.SERVER}        weight: {value}\n"),
        )

    def test_a_weight_is_kept_and_none_is_haproxys_default(self) -> None:
        self.assertEqual(
            load_proxy("shop", self.weighted("50")).backends["web"].servers[0].weight, 50
        )
        self.assertIsNone(load_proxy("shop", MINIMAL).backends["web"].servers[0].weight)

    def test_the_range_is_one_to_256(self) -> None:
        for value in ("1", "256"):
            with self.subTest(value):
                load_proxy("shop", self.weighted(value))
        for value in ("0", "257", "-1", "true", '"50"', "1.5"):
            with self.subTest(value), self.assertRaises(ModelError) as raised:
                load_proxy("shop", self.weighted(value))
            self.assertIn("weight must be a whole number from 1 to 256", str(raised.exception))
            #
            # Nought is what somebody writes to take a server out; the
            # refusal says where that is done instead (B263).
            #
            self.assertEqual("drain it under Servers" in str(raised.exception), value == "0")

    def test_first_ignores_weights_so_it_refuses_them(self) -> None:
        with self.assertRaises(ModelError) as raised:
            load_proxy("shop", self.weighted("50", balance="first"))

        self.assertIn("balance first ignores weights", str(raised.exception))

    def test_every_other_algorithm_takes_them(self) -> None:
        for balance in ("roundrobin", "static-rr", "leastconn", "source", "uri", "random"):
            with self.subTest(balance):
                load_proxy("shop", self.weighted("50", balance=balance))

    def test_dns_and_syslog_pools_have_no_weight(self) -> None:
        for protocol, pool, words in (
            ("dns", "allow_from: [192.0.2.0/24]\n", "a dns pool's servers have no weight"),
            ("syslog", "", "a syslog pool's receivers have no weight"),
        ):
            document = f"""schema: 1
name: pool
listen: {{protocol: {protocol}, port: 514}}
backend: pool-servers
{pool}backends:
  pool-servers:
    balance: roundrobin
    servers: [{{host: 198.51.100.53, port: 53, weight: 5}}]
""".encode()
            with self.subTest(protocol), self.assertRaises(ModelError) as raised:
                load_proxy("pool", document)
            self.assertIn(words, str(raised.exception))


class AnInternationalNameIsKeptInItsAsciiForm(unittest.TestCase):
    """B517, 9: written as it looks, read as `xn--`, one spelling everywhere after."""

    def named(self, hostnames: str) -> tuple[str, ...]:
        document = with_lines(("hostnames: [shop.example.com]", f"hostnames: {hostnames}"))
        return load_proxy("shop", document).hostnames

    def refused(self, hostnames: str) -> str:
        with self.assertRaises(ModelError) as raised:
            self.named(hostnames)
        return str(raised.exception)

    def test_a_unicode_name_and_a_wildcard_are_read_as_xn(self) -> None:
        self.assertEqual(
            self.named("[bücher.example.com, '*.exämple.com']"),
            ("xn--bcher-kva.example.com", "*.xn--exmple-cua.com"),
        )

    def test_an_ascii_name_is_left_as_it_was(self) -> None:
        self.assertEqual(self.named("[xn--bcher-kva.example.com]"), ("xn--bcher-kva.example.com",))

    def test_both_spellings_of_one_name_are_one_name_twice(self) -> None:
        self.assertIn(
            "same hostname twice", self.refused("[bücher.example.com, xn--bcher-kva.example.com]")
        )

    def test_a_letter_whose_form_depends_on_the_idna_version_is_refused(self) -> None:
        self.assertIn("IDNA version", self.refused("[straße.example.com]"))
        self.assertIn("another dot", self.refused("[bücher。example.com]"))
