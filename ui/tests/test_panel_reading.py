"""An open proxy's settings in words, for who cannot change them or not in that version (B643)."""

from __future__ import annotations

import copy
import html as entities
import re
import unittest
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

import yaml
from haprion.proxy_model import ModelError, load_proxy

from haprion_ui import (
    db,
    moments,
    panel_proxy,
    panel_reading,
    panel_rows,
    setting_changes,
    view_choice,
)
from haprion_ui.form_groups import BLOCKS, GROUPS, POOL_GROUPS
from haprion_ui.pages.panel import MOVED
from haprion_ui.panel_reading import Step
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
        self.assertIn("Servers 192.0.2.10:8080 Since then: 192.0.2.11:8080 added", then)
        then = self.read(client, "/panel/alpha/shop/settings?time=-1&part=limits")
        self.assertIn("Rate limit Not set → 200", then)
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

    def test_what_stands_with_the_first_backend_frames_it(self) -> None:
        """The proxy's own PROXY protocol and source address are read there, so they are marked there."""

        text = DOCUMENTS["database"]
        other = text.replace("balance: leastconn", "balance: leastconn, proxy_protocol: v2")
        self.assertNotEqual(text, other)
        self.alpha.publish("operator", database=text)
        self.alpha.publish("operator", database=other)
        self.alpha.nodes = {"node-a": (8, True), "node-b": (8, False)}
        client = self.open()
        html = client.get("/panel/alpha/database?time=-1").text
        frame = re.search(r'<a data-panel-part="to-0"[^>]*class="([^"]*)"', html)
        self.assertIn("is-since", frame.group(1) if frame else "")
        said = self.read(client, self.links(client, "/panel/alpha/database?time=-1")["to-0"][0])
        self.assertIn("PROXY protocol Off → On", said)

    def test_what_the_network_changed_for_it_is_marked_too(self) -> None:
        self.alpha.vip[5], self.alpha.tls[5] = "192.0.2.99", "modern"
        client = self.open()
        said = self.read(client, "/panel/alpha/shop/settings?time=-1&part=frontend")
        self.assertIn("VIP Default — main, 192.0.2.99 → Default — main, 192.0.2.20", said)
        self.assertIn("Use VIP settings — TLS 1.3 only → Use VIP settings — TLS 1.2 and 1.3", said)
        self.assertIn("differs from Now", said)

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


def step(kind: str, before: str, after: str) -> Step:
    one, other = (fields_and_rest(text)[0] for text in (before, after))
    if one is None or other is None:
        raise ValueError("the form cannot read it")
    return Step(kind, one, {}, other, {})


def marks(part: str, *steps: Step) -> dict[str, tuple[str, str, str]]:
    """What is marked of a part that is drawn as the first step has it before, or the last after."""

    shown = steps[0].before if steps[0].kind == "since" else steps[-1].after
    found = {}
    for card in panel_reading.build(part, shown, {}, steps):
        if card.kind:
            found[card.title] = (card.kind, "", card.said)
        for line in card.lines:
            if line.kind:
                found[f"{card.title}: {line.label}"] = (line.kind, line.before, line.after)
    return found


class WhatDiffers(unittest.TestCase):
    """Each row that differs is marked as its frame is, with both values in the order of time."""

    def test_the_last_step_that_changed_a_row_is_the_one_it_bears(self) -> None:
        def shop(requests: int, window: str) -> str:
            return document(
                "shop", extra=f"rate_limit:\n  max_requests: {requests}\n  window: {window}\n"
            )

        first, second, third = shop(100, "10s"), shop(200, "20s"), shop(200, "30s")
        self.assertEqual(
            marks("limits", step("changed", first, second), step("draft", second, third)),
            {
                "Limits: Rate limit": ("changed", "100", "200"),
                "Limits: Rate window": ("draft", "20s", "30s"),
            },
        )
        self.assertEqual(
            marks("limits", step("since", first, third))["Limits: Rate limit"],
            ("since", "100", "200"),
        )
        self.assertEqual(marks("limits", step("since", first, first)), {})

    def test_a_rule_that_came_or_went_says_so_and_their_order_too(self) -> None:
        data = yaml.safe_load(FULL)
        [writes] = data["deny_rules"]
        other = {**writes, "name": "other"}
        both = written({**data, "deny_rules": [writes, other]})
        turned = written({**data, "deny_rules": [other, writes]})
        self.assertEqual(
            marks("access", step("since", written(data), both)),
            {"Rule other": ("since", "", "Since then: Added")},
        )
        self.assertEqual(
            marks("access", step("since", both, written(data))),
            {"Rule other": ("since", "", "Since then: Removed")},
        )
        self.assertEqual(
            marks("access", step("draft", both, turned)),
            {"Rules": ("draft", "", "Draft: In another order: Rule other, Rule writes")},
        )

    def test_a_backend_under_another_name_is_the_same_one(self) -> None:
        before = document("shop")
        after = before.replace("  shop:", "  web:").replace("backend: shop", "backend: web")
        named = {"Backend name": ("shop", "web")}
        for part, kind in (("backend:shop", "since"), ("backend:web", "changed")):
            title = part.partition(":")[2]
            self.assertEqual(
                marks(part, step(kind, before, after)),
                {f"{title}: {label}": (kind, *values) for label, values in named.items()},
            )
        self.assertEqual(
            marks("route:/", step("since", before, after)),
            {"Everything else: Goes to": ("since", "shop", "web")},
        )

    def test_a_backend_that_is_gone_is_said_to_be(self) -> None:
        data = yaml.safe_load(document("shop"))
        more = copy.deepcopy(data)
        more["backends"]["extra"] = {
            **copy.deepcopy(data["backends"]["shop"]),
            "servers": [{"host": "192.0.2.77", "port": 1}],
        }
        more["routes"].insert(0, {"path": "/x", "backend": "extra"})
        self.assertEqual(
            marks("backend:extra", step("since", written(more), written(data))),
            {"extra": ("since", "", "Since then: Removed")},
        )
        self.assertEqual(
            marks("route:prefix:/x", step("changed", written(data), written(more))),
            {"/x": ("changed", "", "Not running yet: Added")},
        )

    def test_a_backend_written_by_hand_is_said_to_be_and_no_field_of_it(self) -> None:
        data = yaml.safe_load(document("shop"))
        by_hand = {
            **data,
            "backends": {"shop": {"servers": []}},
            "advanced": "server s1 192.0.2.40:80 check\n",
        }
        for one, other, said in (
            (data, by_hand, "Written in the advanced config"),
            (by_hand, data, "Changed"),
        ):
            self.assertEqual(
                marks("backend:shop", step("since", written(one), written(other))),
                {"shop": ("since", "", f"Since then: {said}")},
            )

    def test_a_route_is_the_same_one_with_a_slash_after_it(self) -> None:
        slashed = FULL.replace("path: /old,", "path: /old/,")
        self.assertNotEqual(slashed, FULL)
        part = "route:prefix:/old"
        self.assertEqual(marks(part, step("since", slashed, FULL)), {})
        elsewhere = FULL.replace("https://example.net/new", "https://example.net/newer")
        self.assertEqual(
            marks(part, step("since", slashed, elsewhere)),
            {
                "/old/: Redirect to": (
                    "since",
                    "https://example.net/new",
                    "https://example.net/newer",
                )
            },
        )

    def test_a_long_list_is_all_there_beside_what_became_of_it(self) -> None:
        listed = [f"192.0.2.{number}" for number in range(1, 31)]
        before = document("shop", extra="allow_from:\n" + "".join(f"- {one}\n" for one in listed))
        [found] = marks("access", step("since", before, document("shop"))).values()
        self.assertEqual(found, ("since", ", ".join(listed), "Everywhere"))

    def test_a_list_says_what_came_and_what_went(self) -> None:
        before = document("shop", extra="allow_from:\n- office\n- 192.0.2.0/24\n")
        after = document("shop", extra="allow_from:\n- office\n- 198.51.100.0/24\n")
        self.assertEqual(
            marks("access", step("since", before, after)),
            {
                "Access: Reachable from": (
                    "since",
                    "",
                    "Since then: 198.51.100.0/24 added · 192.0.2.0/24 removed",
                )
            },
        )
        self.assertEqual(
            marks("access", step("since", document("shop"), after)),
            {"Access: Reachable from": ("since", "Everywhere", "office, 198.51.100.0/24")},
        )


class EveryField(unittest.TestCase):
    def test_a_frame_on_the_cable_has_its_rows_in_the_drawer_and_no_other_has(self) -> None:
        tried = 0
        for name, data in documents().items():
            before = written(data)
            for place in places(data):
                after = written(without(data, place))
                try:
                    load_proxy(data["name"], after.encode())
                except ModelError:
                    continue
                for one, other in ((before, after), (after, before)):
                    held = step("since", one, other)
                    rows = {row.key for row in setting_changes.changed(one, other)}
                    frames = {
                        "frontend": bool(rows & {*BLOCKS["frontend"], *BLOCKS["tls"]}),
                        **{
                            key: bool(rows & {*BLOCKS[key], *panel_rows._KEYS.get(key, ())})
                            for key, group in GROUPS.items()
                            if key not in POOL_GROUPS
                            and key != "tls"
                            and held.before["protocol"] in group.protocols.split()
                        },
                    }
                    now = panel_proxy._routes(held.after)
                    for (match, path), said in panel_proxy._routes(held.before).items():
                        if held.before["protocol"] in ("http", "https"):
                            part = "/" if path == "/" else f"{match}:{path}"
                            frames[f"route:{part}"] = now.get((match, path)) != said
                    pools = panel_proxy._pools(held.after)
                    first = bool(rows & panel_proxy.OF_THE_FIRST)
                    for pool, values in panel_proxy._pools(held.before).items():
                        frames[f"backend:{pool}"] = pools.get(pool) != values or first
                        first = False
                    for part, framed in frames.items():
                        tried += framed
                        with self.subTest(document=name, place=place, part=part):
                            self.assertEqual(bool(marks(part, held)), framed)
        self.assertGreater(tried, 300)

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
