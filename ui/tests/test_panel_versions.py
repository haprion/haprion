"""*Versions* in the panel view: which node runs which version."""

import re
from typing import Any

from haprion_ui import view_choice
from tests.test_cluster_state import SILENT
from tests.test_panel import PanelTestCase, words


def rows(html: str) -> dict[str, str]:
    found = re.findall(r"<tr data-version-page.*?</tr>", html, re.S)
    return {words(row).split()[0]: row for row in found}


class Versions(PanelTestCase):
    def chosen(self) -> Any:
        client = self.open()
        client.cookies.set(view_choice.COOKIE, "panel", domain="manager.example.com")
        return client

    def test_the_nodes_stand_on_the_version_they_run(self) -> None:
        self.alpha.nodes["node-a"] = (5, True)
        shown = rows(self.chosen().get("/history").text)
        self.assertIn("node-a", shown["v5"])
        self.assertIn("node-b", shown["v6"])
        self.assertNotIn("node-a", shown["v6"])
        self.assertIn("is-up", shown["v5"])

    def test_a_silent_node_stands_where_it_last_was(self) -> None:
        self.alpha.nodes["node-b"] = (6, SILENT)
        self.alpha.said_earlier("node-b", 5)
        shown = rows(self.chosen().get("/history").text)
        self.assertIn("node-b", shown["v5"])
        self.assertIn("Not answering. Said so", shown["v5"])
        self.assertIn("is-unknown", shown["v5"])

    def test_the_classic_page_has_its_own_table(self) -> None:
        html = self.open().get("/history").text
        self.assertNotIn("Runs on", html)
        self.assertNotIn("data-drawer", html)
        self.assertIn("data-version-changes", html)
        self.assertNotIn("data-place", html)
