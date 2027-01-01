"""An open proxy's settings in words, for who cannot change them or not in that version (B643)."""

from __future__ import annotations

import html as entities
import re
import unittest
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

from haprion.proxy_model import ModelError, load_proxy

from haprion_ui import db, moments, setting_changes, view_choice
from haprion_ui.form_groups import GROUPS, POOL_GROUPS
from haprion_ui.pages.panel import MOVED
from haprion_ui.preview import fields_and_rest, pool_names
from tests.panel_world import document
from tests.test_login import configuration
from tests.test_panel import DOCUMENTS, LIMITED, PanelTestCase, words
from tests.test_setting_changes import FULL, documents, places, without, written

LINK = re.compile(r'<a data-panel-part="([^"]+)"[^>]* href="([^"]*)"( data-drawer)?')


class SettingsToBeRead(PanelTestCase):
    def links(self, client: Any, page: str) -> dict[str, tuple[str, bool]]:
        """Where each part of the cable leads, and whether it opens in the drawer."""

        answer = client.get(page)
        self.assertEqual(answer.status_code, 200)
        cable = answer.text.partition('class="panel-legend"')[0]
        return {
            part: (entities.unescape(href), bool(drawer))
            for part, href, drawer in LINK.findall(cable)
        }

    def read(self, client: Any, address: str) -> str:
        answer = client.get(address)
        self.assertEqual(answer.status_code, 200, address)
        return words(answer.text.partition('class="panel-reading"')[2].partition(">")[2])

    def test_who_cannot_change_it_reads_it_in_the_drawer(self) -> None:
        for how, query in (
            ({"role": "reader"}, ""),
            ({"role": "reader"}, "?time=next"),
            ({"writes": False}, ""),
            ({}, "?time=-1"),
        ):
            with self.subTest(how=how, query=query):
                client = self.open(**how)
                links = self.links(client, f"/panel/alpha/shop{query}")
                self.assertEqual(len(links), 9)
                for part, (href, drawer) in links.items():
                    self.assertTrue(drawer, part)
                    self.assertTrue(self.read(client, href), part)

    def test_who_can_change_it_comes_to_the_editor_as_before(self) -> None:
        for query in ("", "?time=next"):
            for part, (href, drawer) in self.links(
                self.open(), f"/panel/alpha/shop{query}"
            ).items():
                self.assertIn("/proxies/alpha/shop/edit?", href, part)
                self.assertFalse(drawer, part)

    def test_it_is_of_the_version_that_is_drawn(self) -> None:
        client = self.open()
        now = self.read(client, "/panel/alpha/shop/settings?part=backend%3Ashop")
        then = self.read(client, "/panel/alpha/shop/settings?time=-1&part=backend%3Ashop")
        self.assertIn("192.0.2.11:8080", now)
        self.assertNotIn("192.0.2.11:8080", then)
        then = self.read(client, "/panel/alpha/shop/settings?time=-1&part=limits")
        self.assertIn("Since then: Rate limit", then)
        self.assertIn("No rate limit", then)
        self.alpha.save("shop", document("shop", servers=3))
        coming = self.read(client, "/panel/alpha/shop/settings?time=next&part=backend%3Ashop")
        self.assertIn("192.0.2.12:8080", coming)

    def test_every_entry_is_said_in_the_form_s_words(self) -> None:
        self.alpha.publish("operator", full=FULL)
        self.alpha.nodes = {"node-a": (7, True), "node-b": (7, False)}
        client = self.open(role="reader")
        made = datetime(2026, 12, 1, 10, tzinfo=UTC)
        said = {
            part: self.read(client, href)
            for part, (href, _drawer) in self.links(client, "/panel/alpha/full").items()
        }
        for part, expected in {
            "frontend": (
                "Hostnames full.example.com",
                "VIP Default — main, 192.0.2.20",
                "TLS policy TLS 1.3 only",
                "Redirect HTTP to HTTPS On",
                "HSTS Off",
            ),
            "access": (
                "Reachable from Everywhere",
                "Denied paths /.env",
                "Denied paths — mode deny and block the address",
                "Rule writes",
                "Path /admin",
                "Methods POST, PUT",
            ),
            "blocking": ("Block on deny rules 300", "Blocked answer 429"),
            "maintenance": ("Maintenance message Back at noon", "Let through office"),
            "waf": (
                "CRS strictness level 2",
                f"942100 (/search) · admin · {moments.moment(made)} · Ours · counter 2",
            ),
            "headers": ("Request headers +X-Trace: 1",),
            "route-0": ("/old", "Redirect to https://example.net/new", "Status 302"),
            "route-1": ("Everything else", "Goes to web"),
            "to-1": (
                "Servers app.example.net:8443",
                "Source The VIP's own — 192.0.2.25",
                "TLS to the servers TLS, verify against a CA",
                "Server timeout 90s",
            ),
        }.items():
            for line in expected:
                with self.subTest(part=part, line=line):
                    self.assertIn(line, said[part])

    def test_what_is_not_set_says_what_holds_instead(self) -> None:
        client = self.open(role="reader")
        for part, expected in (
            ("waf", "WAF Off"),
            ("blocking", "Dynamic blocking Off"),
            ("headers", "Headers None"),
            ("access", "Reachable from Everywhere"),
            ("frontend", "Use VIP settings — TLS 1.2 and 1.3"),
        ):
            said = self.read(client, f"/panel/alpha/shop/settings?part={part}")
            self.assertIn(expected, said)
            self.assertNotIn(setting_changes.NOT_SET, said)

    def test_a_protocol_has_its_own_settings_only(self) -> None:
        self.alpha.publish("operator", **DOCUMENTS)
        self.alpha.nodes = {"node-a": (7, True), "node-b": (7, False)}
        client = self.open(role="reader")
        links = self.links(client, "/panel/alpha/database")
        self.assertNotIn("waf", links)
        self.assertIn("Port 5432", self.read(client, links["frontend"][0]))
        servers = self.read(client, links["to-0"][0])
        self.assertIn("PROXY protocol Off", servers)
        self.assertNotIn("Protocol to the servers", servers)
        self.assertEqual(
            client.get("/panel/alpha/database/settings?part=waf").status_code,
            404,
        )

    def test_what_the_form_does_not_have_is_said_there_too(self) -> None:
        text = document("shop", extra="advanced: |\n  http-request deny if { path /x }\n")
        self.alpha.versions[6]["shop"] = text
        client = self.open(role="reader")
        said = self.read(client, "/panel/alpha/shop/settings?part=limits")
        self.assertIn("Advanced config also applies here.", said)

    def test_a_path_that_ends_with_a_slash_is_found_from_the_cable(self) -> None:
        self.alpha.publish("operator", full=FULL.replace("path: /old,", "path: /old/,"))
        self.alpha.nodes = {"node-a": (7, True), "node-b": (7, False)}
        client = self.open(role="reader")
        route = self.links(client, "/panel/alpha/full")["route-0"][0]
        self.assertIn("Redirect to https://example.net/new", self.read(client, route))
        client = self.open()
        route = self.links(client, "/panel/alpha/full")["route-0"][0]
        client.cookies.set(view_choice.COOKIE, "panel", domain="manager.example.com")
        cards = re.findall(
            r'<details class="rule-card"( open)? data-route data-group="([^"]+)"',
            client.get(route).text,
        )
        self.assertIn((" open", "route:prefix:/old"), cards)

    def test_it_says_when_it_is_not_what_the_cable_was_drawn_with(self) -> None:
        """*Next* stands still under its reader, and the drawer is read when it is opened."""

        self.alpha.save("shop", document("shop", servers=2, extra=LIMITED))
        client = self.open(role="reader")
        links = self.links(client, "/panel/alpha/shop?time=next")
        limits, backend = links["limits"][0], links["to-0"][0]
        self.assertNotIn(MOVED, self.read(client, limits))
        self.alpha.save("shop", document("shop"), stage=db.DRAFT)
        said = self.read(client, limits)
        self.assertIn(MOVED, said)
        self.assertIn("No rate limit", said)
        self.alpha.save(
            "shop",
            document("shop").replace("shop:", "web:").replace("backend: shop", "backend: web"),
            stage=db.DRAFT,
        )
        said = self.read(client, backend)
        self.assertIn(f"{MOVED} This part is not there any more.", said)
        self.alpha.save("shop", "schema: 99\nname: shop\n", stage=db.DRAFT)
        said = self.read(client, backend)
        self.assertIn(f"{MOVED} Cannot be read: shop.schema", said)
        self.assertNotIn("not there any more", said)
        self.alpha.layers = []
        self.alpha.publish("operator", shop=None)
        self.alpha.nodes = {"node-a": (7, True), "node-b": (7, False)}
        self.assertIn(f"{MOVED} There is no proxy of this name.", self.read(client, limits))

    def test_what_is_not_there_is_not_found(self) -> None:
        client = self.open()
        for address in (
            "/panel/alpha/shop/settings",
            "/panel/alpha/shop/settings?part=nothing",
            "/panel/alpha/shop/settings?part=timing",
            "/panel/alpha/shop/settings?part=route%3Aprefix%3A/none",
            "/panel/alpha/shop/settings?part=backend%3Anone",
            "/panel/alpha/none/settings?part=limits",
            "/panel/gamma/shop/settings?part=limits",
            "/panel/alpha/.shop/settings?part=limits",
            "/panel/alpha/shop/settings?time=-3&part=limits",
        ):
            with self.subTest(address=address):
                self.assertEqual(client.get(address, follow_redirects=False).status_code, 404)
        stranger = self.client(replace(configuration(), clusters=self.world.names))
        answer = stranger.get("/panel/alpha/shop/settings?part=limits", follow_redirects=False)
        self.assertEqual(answer.headers["location"], "/login")


class EveryField(unittest.TestCase):
    def test_whatever_is_taken_out_of_a_document_is_seen_in_some_part(self) -> None:
        """As `EveryFieldIsNamed` holds a version's *Changes* to it."""

        tried = 0
        for name, data in documents().items():
            before = written(data)
            for place in places(data):
                after = written(without(data, place))
                try:
                    load_proxy(data["name"], after.encode())
                except ModelError:
                    continue
                named = [
                    row
                    for row in setting_changes.changed(before, after)
                    if row.key and row.key != "advanced"
                ]
                if named:
                    tried += 1
                    with self.subTest(document=name, place=place):
                        self.assertNotEqual(self.cards(before), self.cards(after), named)
        self.assertGreater(tried, 150)

    def cards(self, document: str) -> list[tuple[setting_changes.Card, ...]]:
        form = fields_and_rest(document)[0]
        if form is None:
            return []
        paths = ("/", *map(":".join, zip(form["route_match"], form["route_path"], strict=True)))
        return [
            setting_changes.cards(form, part)
            for part in (
                "frontend",
                *(key for key in GROUPS if key not in POOL_GROUPS),
                *(f"route:{path}" for path in paths),
                *(f"backend:{pool}" for pool in pool_names(form).values()),
            )
        ]
