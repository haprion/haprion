"""A proxy's own page says what the proxy is set to, and each line opens the form there."""

from __future__ import annotations

import re
import unittest
from dataclasses import replace
from html import unescape
from urllib.parse import parse_qs, urlsplit

from haprion_ui import demo, proxy_settings
from haprion_ui.form_groups import GROUPS
from haprion_ui.preview import DEFAULTS, _pool_fields, build_document
from haprion_ui.templates import TEMPLATES
from tests.test_login import configuration
from tests.test_object_page import DraftReading

VIP = "VIP public, 192.0.2.20"


def document(**fields: object) -> str:
    form = dict(DEFAULTS) | {
        "name": "shop",
        "hostnames": "shop.example.com",
        "certificate": "example.com",
        "servers": "198.51.100.10:8080",
        "health_type": "http",
        "redirect_http": False,
    }
    return build_document(form | fields)


def pool(key: str, name: str, **fields: object) -> dict[str, object]:
    return {
        "key": key,
        **_pool_fields({}, name),
        "servers": "api.example.com:9000",
        "balance": "leastconn",
        "health_type": "http",
        "health_path": "/v1/health",
        **fields,
    }


ROUTED: dict[str, object] = {
    "backend": "web",
    "route_path": ["/api", "/old"],
    "route_match": ["prefix", "exact"],
    "route_to": ["pool:1", "redirect"],
    "route_server": ["", ""],
    "route_location": ["", "https://example.net/new"],
    "route_status": ["301", "302"],
    "route_keep": ["", ""],
    "pools": [pool("1", "api", backend_tls="system", max_connections="100")],
}


def settings(
    text: str, *, groups: tuple[str, ...] | None = ("office",), opened: str | None = None
) -> proxy_settings.Settings:
    found = proxy_settings.of(text, vip=VIP, groups=groups, opened=opened)
    if found is None:
        raise AssertionError("the form cannot say the document")
    return found


def parts(found: proxy_settings.Settings) -> dict[str, dict[str, proxy_settings.Row]]:
    return {
        f"{part.title} {part.name}".strip(): {row.name: row for row in part.rows}
        for column in found.columns
        for part in column
    }


class WhatTheLinesSay(unittest.TestCase):
    def test_the_headings_are_the_form_s_and_each_pool_has_its_own(self) -> None:
        found = parts(settings(document(**ROUTED)))

        self.assertEqual(
            list(found),
            [
                "Frontend",
                "Routes & rewrites",
                "Backend web",
                "Health check web",
                "Backend api",
                "Health check api",
            ],
        )
        self.assertEqual(found["Backend web"]["Connections"].said, "No TLS to the servers")
        self.assertEqual(found["Backend api"]["Connections"].said, "TLS, verified · 100 per server")
        self.assertNotIn("Headers", found["Backend api"])
        self.assertEqual(found["Health check api"]["Check"].said, "http · /v1/health")

    def test_the_routes_are_the_form_s_cards(self) -> None:
        rows = parts(settings(document(**ROUTED)))["Routes & rewrites"]

        self.assertEqual(
            {name: row.said for name, row in rows.items()},
            {
                "/": "everything else → web",
                "/api": "prefix → api",
                "/old": "exact · 302 to https://example.net/new",
            },
        )
        self.assertEqual(rows["/api"].opens, {"open": "route:prefix:/api"})

    def test_a_site_that_only_redirects_has_no_backend_part(self) -> None:
        found = parts(
            settings(
                document(
                    servers="",
                    health_type="disabled",
                    default_to="redirect",
                    default_location="https://example.net/",
                    default_status="301",
                )
            )
        )

        self.assertEqual(list(found), ["Frontend", "Routes & rewrites"])
        self.assertEqual(
            found["Routes & rewrites"]["/"].said, "everything · 301 to https://example.net/"
        )

    def test_what_nobody_set_is_told_from_what_somebody_did(self) -> None:
        rows = parts(settings(document(rate_limit="5", rate_window="10s")))["Frontend"]

        self.assertFalse(rows["Limits"].untouched)
        self.assertFalse(rows["Listens on"].untouched)
        self.assertEqual(
            [name for name, row in rows.items() if row.untouched],
            ["TLS and HSTS", "Access", "Dynamic blocking", "WAF", "Maintenance page"],
        )

    def test_a_group_and_a_blocklist_are_named_and_told_apart(self) -> None:
        text = document(allow_from=("office",), deny_from=("scanners",))

        row = parts(settings(text))["Frontend"]["Access"]
        self.assertEqual(row.said, "From office · blocklist scanners")
        self.assertFalse(row.untouched)
        #
        # Unread, a name may be either, and is not called a blocklist.
        #
        self.assertEqual(
            parts(settings(text, groups=None))["Frontend"]["Access"].said, "From office"
        )

    def test_a_group_is_named_everywhere_though_the_groups_are_not_read(self) -> None:
        text = document(
            maintenance=True,
            maintenance_message="Back at noon",
            maintenance_through_from=("office",),
            waf_mode="block",
            waf_log_only_from=("office",),
            waf_log_only_ranges="192.0.2.7",
        )
        for groups in (("office",), None):
            with self.subTest(groups=groups):
                rows = parts(settings(text, groups=groups))["Frontend"]
                self.assertEqual(
                    rows["Maintenance page"].said, "Out of service · office let through"
                )
                self.assertTrue(rows["WAF"].said.endswith("office · 1 address only logged"))

    def test_the_waf_line_is_there_where_the_form_has_the_group(self) -> None:
        plain = document()
        used = document(waf_mode="log")
        kept = document(waf_exceptions='[{"rule": 942100}]')
        for text, offered, shown in (
            (plain, True, True),
            (plain, False, False),
            (used, False, True),
            (kept, False, True),
        ):
            with self.subTest(offered=offered, shown=shown):
                found = proxy_settings.of(
                    text, vip=VIP, groups=(), opened=None, waf_offered=offered
                )
                drawn = found is not None and "WAF" in parts(found)["Frontend"]
                self.assertEqual(drawn, shown)

    def test_each_protocol_has_the_lines_the_form_has_for_it(self) -> None:
        for protocol, port, expected in (
            (
                "tcp",
                "5432",
                {
                    "Frontend": ["Listens on", "Access", "Limits", "Dynamic blocking"],
                    "Backend shop": ["Balancing", "Connections"],
                    "Health check shop": ["Check", "Check details", "Timing"],
                },
            ),
            (
                "dns",
                "53",
                {
                    "Frontend": ["Listens on", "Access"],
                    "Backend shop": ["Balancing", "Connections"],
                    "Health check shop": ["Check", "Timing"],
                },
            ),
            (
                "syslog",
                "514",
                {
                    "Frontend": ["Listens on"],
                    "Backend shop": ["Balancing"],
                    "Health check shop": ["Check", "Timing"],
                },
            ),
        ):
            with self.subTest(protocol=protocol):
                kind = {"tcp": "tcp", "dns": "dns", "syslog": "udp"}[protocol]
                found = parts(
                    settings(
                        document(
                            protocol=protocol,
                            hostnames="",
                            certificate="",
                            tcp_port=port,
                            servers=f"198.51.100.10:{port}",
                            health_type=kind,
                            balance="wrr" if protocol != "tcp" else "leastconn",
                        )
                    )
                )
                self.assertEqual({part: list(rows) for part, rows in found.items()}, expected)
                self.assertEqual(
                    found["Frontend"]["Listens on"].said,
                    f"{protocol.upper()} · port {port} · {VIP}",
                )

    def test_a_document_the_form_cannot_say_has_no_lines(self) -> None:
        self.assertIsNone(proxy_settings.of("name: shop\n", vip=VIP, groups=(), opened=None))

    def test_a_pool_the_advanced_config_writes_is_said_to_be(self) -> None:
        found = settings(
            document(
                servers="",
                health_type="disabled",
                handwritten_pool=True,
                advanced="backend shop\n  server a 198.51.100.10:8080\n",
            )
        )
        rows = parts(found)

        self.assertEqual(found.advanced_lines, 2)
        self.assertEqual(rows["Backend shop"]["Connections"].said, "Written in the advanced config")
        self.assertNotIn("Balancing", rows["Backend shop"])
        self.assertNotIn("Health check shop", rows)

    def test_a_further_pool_is_opened_where_the_draft_has_it(self) -> None:
        stored = document(**ROUTED)
        moved = document(
            **ROUTED
            | {
                "route_path": ["/aa", "/api"],
                "route_match": ["prefix", "prefix"],
                "route_to": ["pool:1", "pool:2"],
                "pools": [pool("1", "first"), pool("2", "api")],
            }
        )
        gone = document(backend="web")
        for opened, expected in (
            (None, {"open": "pool-1-connections"}),
            (moved, {"open": "pool-2-connections"}),
            (gone, {}),
            ("not: a proxy\n", {}),
        ):
            with self.subTest(opened=opened):
                row = parts(settings(stored, opened=opened))["Backend api"]["Connections"]
                self.assertEqual(row.opens, expected)


class EachLineOpensTheFormWhereItIs(DraftReading):
    """Every link of the page is followed, and the form has what it names."""

    def page(self, role: str = "admin") -> str:
        self.account = replace(self.account, role=role)
        client = self.client(replace(configuration(), demo_fixture=True, management_writes=True))
        self.sign_in(client)
        self.opened = client
        answer = client.get("/proxies/edge-demo/public-web")
        self.assertEqual(answer.status_code, 200)
        return str(answer.text)

    def links(self, text: str) -> list[str]:
        listed = text.split('<div class="settings-list">', 1)[1].split("path-test", 1)[0]
        return [
            unescape(found) for found in re.findall(r'class="setting[^"]*" href="([^"]+)"', listed)
        ]

    def test_every_link_lands_in_the_form(self) -> None:
        links = self.links(self.page())

        self.assertEqual(len(links), 16)
        for link in links:
            with self.subTest(link=link):
                form = self.opened.get(link)
                self.assertEqual(form.status_code, 200)
                asked = parse_qs(urlsplit(link).query)
                if "focus" in asked:
                    self.assertIn(f'data-focus="{asked["focus"][0]}"', form.text)
                    self.assertIn(f'name="{asked["focus"][0]}"', form.text)
                    continue
                key = asked["open"][0]
                self.assertIn(f'data-open="{key}"', form.text)
                drawn = re.findall(rf'<details[^>]*data-group="{re.escape(key)}"[^>]*>', form.text)
                self.assertEqual(len(drawn), 1)
                self.assertIn(" open", drawn[0])

    def test_a_reader_sees_the_lines_and_opens_nothing(self) -> None:
        text = self.page("reader")

        self.assertIn('<div class="setting"><span class="setting-name">Hostnames', text)
        self.assertEqual(self.links(text), [])

    def test_the_demo_proxy_is_one_the_form_can_say(self) -> None:
        self.assertIsNotNone(proxy_settings.of(demo.PUBLIC_WEB, vip=VIP, groups=(), opened=None))


class TheFormAndTheGroupsAgree(unittest.TestCase):
    def test_every_group_says_which_shapes_it_is_drawn_for(self) -> None:
        """The template asks the group, so a list written beside the call would be a second one."""

        loader = TEMPLATES.env.loader
        if loader is None:
            raise AssertionError("no templates")
        source = loader.get_source(TEMPLATES.env, "_object-form.html")[0]
        for key, group in GROUPS.items():
            with self.subTest(group=key):
                call = re.search(rf"call group\((?:gs|groups)\.{key}, (.*?)\) %}}", source)
                self.assertIsNotNone(call)
                self.assertIn(
                    f".{key}.{'checks' if group.checks else 'protocols'}", call[1] if call else ""
                )


if __name__ == "__main__":
    unittest.main()
