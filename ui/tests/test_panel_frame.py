"""The same addresses in the two frames."""

from __future__ import annotations

import re
from typing import Any
from unittest import mock

from haprion_ui import db, view_choice
from haprion_ui.templates import STATIC_DIRECTORY
from tests.panel_world import Cluster, document
from tests.test_feature_switches import switch
from tests.test_panel import PanelTestCase, words
from tests.test_saved_changes import saved


def nav(html: str, name: str = "primary-nav") -> str:
    return html.partition(f'class="{name}"')[2].partition(">")[2].partition("</nav>")[0]


class Frame(PanelTestCase):
    def chosen(self, **how: Any) -> Any:
        client = self.open(**how)
        client.cookies.set(view_choice.COOKIE, "panel", domain="manager.example.com")
        return client

    def test_sections(self) -> None:
        client = self.chosen()
        for name, result in {
            "read_cluster_frontends": [],
            "read_cluster_backends": [],
            "waf_verdicts": {},
            "waf_observed": {},
            "waf_request_count": 0,
            "waf_counted": {},
            "waf_findings": [],
        }.items():
            self.enterContext(mock.patch.object(db, name, return_value=result))
        for current, paths in {
            "Panel": ["/panel", "/", "/proxies", "/search"],
            "Versions": ["/history"],
            "Certificates": ["/certificates"],
            "Logs": ["/logs", "/waf", "/metrics", "/jobs"],
            "Settings": ["/network", "/backups", "/settings"],
        }.items():
            for path in paths:
                with self.subTest(path):
                    html = client.get(path).text
                    self.assertIn('data-view="panel"', html.partition(">\n<head>")[0])
                    menu = nav(html)
                    self.assertEqual(words(menu), "Panel Versions Certificates Logs Settings")
                    self.assertEqual(menu.count("aria-current"), 1)
                    self.assertRegex(menu, f'aria-current="page"[^>]*>{current}</a>')
                    self.assertIn('href="/network"', menu)
                    self.assertIn('data-view="classic"', html)

    def test_narrow_and_classic(self) -> None:
        client = self.chosen()
        classic = self.open().get("/history").text
        for value in ("01", "true", "1%22", "1"):
            client.cookies.set("haprion_ui_narrow", value, domain="manager.example.com")
            html = client.get("/history").text
            self.assertEqual('data-view="panel"' in html.split("<head>")[0], value != "1")
        self.assertEqual(nav(html), nav(classic))
        self.assertNotIn("data-view", classic.split("<head>")[0])
        self.assertIn('data-view="panel"', client.get("/panel").text.split("<head>")[0])
        anonymous = self.client()
        anonymous.cookies.set(view_choice.COOKIE, "panel")
        self.assertNotIn("data-view", anonymous.get("/login").text)

    def test_submenus(self) -> None:
        for how in ({"role": "reader"}, {"writes": False}, {}):
            client = self.chosen(**how)
            menu = nav(client.get("/network").text, "frame-tabs")
            self.assertIn("Network", menu)
            self.assertIn("Node backups", menu)
            self.assertEqual("/settings?place=" in menu, not how)
        self.assertEqual(
            words(nav(client.get("/jobs").text, "frame-tabs")),
            "Traffic logs WAF logs Metrics Events",
        )
        for key in ("waf_engine", "virtual_patching", "node_backups"):
            self.switches[key] = switch(key, enabled=False)
        self.assertNotIn("WAF logs", nav(client.get("/logs").text, "frame-tabs"))
        self.assertNotIn("Node backups", nav(client.get("/network").text, "frame-tabs"))

    @mock.patch("haprion_ui.location_data.card", return_value={"rows": []})
    def test_each_card_has_one_place(self, _location: Any) -> None:
        self.switches["virtual_patching"] = switch("virtual_patching", enabled=True)
        client = self.chosen()
        pattern = r'<section class="cluster-card settings-card[^"]*" id="([^"]+)"'
        cards = re.findall(
            pattern, (STATIC_DIRECTORY.parent / "templates/settings.html").read_text()
        )
        shown = []
        for place in ("nodes", "access", "lists", "features"):
            html = client.get("/settings?place=" + place).text
            self.assertIn(
                f'href="/settings?place={place}" aria-current="page"', nav(html, "frame-tabs")
            )
            shown.extend(re.findall(pattern, html))
        self.assertCountEqual(shown, cards)
        for path in ("/settings", "/settings?place=other"):
            self.assertIn("Interface certificate", client.get(path).text)
        self.assertCountEqual(
            re.findall(pattern, self.open().get("/settings?place=lists").text), cards
        )
        self.assertIn(
            'href="/settings?place=access" aria-current="page"',
            nav(client.get("/settings/api-tokens").text, "frame-tabs"),
        )

    def test_all_clusters_even_on_one_open_proxy(self) -> None:
        beta = Cluster("beta", 3, {3: {"wiki": document("wiki")}}, {"node-c": (3, True)})
        self.world.clusters["beta"] = beta
        beta.save("wiki", document("wiki"), stage=db.DRAFT)
        self.alpha.save("docs", None)
        client = self.chosen(writes=False)
        self.assertIn("1 saved · 1 draft", client.get("/panel/alpha/shop").text)
        html = client.get("/changes").text
        self.assertIn("wiki", html)
        self.assertNotIn("/edit", html)
        self.assertNotIn("/settings/clusters", html)
        self.alpha.objects_error = "unavailable"
        self.assertIn("not known", client.get("/account/password").text)

    def test_only_the_panel_frame_reads_the_summary(self) -> None:
        client = self.open()
        with mock.patch("haprion_ui.changes.read", side_effect=RuntimeError) as read:
            client.get("/account/password")
            read.assert_not_called()
            client.cookies.set(view_choice.COOKIE, "panel", domain="manager.example.com")
            with self.assertLogs("haprion_ui.changes"):
                self.assertIn("not known", client.get("/account/password").text)
            read.assert_called_once()

    def test_changes(self) -> None:
        client = self.chosen()
        self.assertIn("nothing waits", client.get("/history").text)
        self.alpha.nodes["node-a"] = (5, True)
        self.assertIn("deploy waits", client.get("/history").text)
        self.assertIn("Deploy v6", client.get("/changes").text)
        self.alpha.save("docs", None)
        self.alpha.save("shop", document("shop"), stage=db.DRAFT)
        changes = {key: saved(key, "{}", cluster="alpha") for key in ("network", "settings")}
        with mock.patch.object(db, "cluster_changes", return_value=changes):
            self.assertIn("3 saved · 1 draft", client.get("/panel").text)
            for role in ("admin", "reader"):
                html = self.chosen(role=role).get("/changes").text.partition("<main")[2]
                for part in (
                    "docs",
                    "Removal",
                    "shop",
                    "Draft",
                    "Network description",
                    "Logs",
                    "3 saved · 1 draft",
                ):
                    self.assertIn(part, html)
                self.assertEqual("/docs/edit" in html, role == "admin")
                self.assertIn("/proxies/alpha/shop", html)
        self.assertIn('id="cluster-alpha"', client.get("/history").text)
        classic = self.open().get("/changes", follow_redirects=False)
        self.assertEqual(classic.headers["location"], "/history")
