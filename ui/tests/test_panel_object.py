"""The dashboard's, the list's and the proxy's page in the panel view (B642)."""

from __future__ import annotations

import re
from typing import Any
from unittest import mock

from haprion_ui import auth, db
from tests.panel_world import RESTRICTED, document
from tests.test_panel import PanelTestCase, words


def forms(html: str) -> set[tuple[str, tuple[str, ...]]]:
    """Every form in the page's body, by where it posts and the fields it sends."""

    found = re.findall(r'<form [^>]*action="([^"]+)"(.*?)</form>', html.partition("<main")[2], re.S)
    return {
        (action, tuple(sorted(set(re.findall(r' name="([^"]+)"', body)) - {"return_to"})))
        for action, body in found
    }


class TheProxysPage(PanelTestCase):
    def test_it_has_the_cable_and_every_form_of_the_classic_page(self) -> None:
        classic = self.open().get("/proxies/alpha/shop").text
        html = self.chosen().get("/proxies/alpha/shop").text
        self.assertIn('data-panel-part="frontend"', html)
        self.assertLessEqual(forms(classic), forms(html))
        self.assertTrue(any(action.endswith("/servers") for action, _ in forms(html)))

    def test_the_panel_leads_to_each_part_of_it_and_back(self) -> None:
        client = self.chosen()
        html = client.get("/panel/alpha/shop?time=next").text
        for label, part in (("Servers", "servers"), ("YAML", "yaml")):
            href = re.search(rf'href="([^"]+)">{label}<', html)
            self.assertIsNotNone(href)
            if href is None:
                continue
            page = client.get(href.group(1).replace("&amp;", "&").partition("#")[0]).text
            self.assertIn(f"#{part}", href.group(1))
            self.assertIn(f'id="{part}"', page)
            self.assertIn('href="/panel/alpha/shop?time=next"', page)
        self.assertRegex(html, r"/proxies/alpha/shop/remove[^>]*data-drawer>Remove<")

    def test_a_reader_reads_it_all_and_changes_nothing(self) -> None:
        html = self.chosen(role="reader").get("/proxies/alpha/shop").text
        self.assertIn('id="servers"', html)
        self.assertEqual({action for action, _ in forms(html)}, {"/proxies/alpha/shop"})
        for path in ("/panel/alpha/shop", "/proxies/alpha/shop"):
            page = self.chosen(role="reader").get(path).text.partition("<main")[2]
            self.assertNotIn("/remove", page)
            self.assertNotIn("open=advanced", page)

    def test_a_draft_that_is_stored_nowhere_has_a_page(self) -> None:
        self.alpha.save("wiki", document("wiki"), stage=db.DRAFT)
        answer = self.chosen().get("/proxies/alpha/wiki")
        self.assertEqual(answer.status_code, 200)
        self.assertIn("A draft", answer.text)


class WhatTheDashboardHas(PanelTestCase):
    def test_a_cluster_has_its_card_behind_its_name(self) -> None:
        client = self.chosen()
        self.assertIn('href="/clusters/alpha/facts" data-drawer', client.get("/panel").text)
        text = words(client.get("/clusters/alpha/facts").text)
        for part in ("node-a", "node-b", "VIP owner", "Published version", "Deploy configuration"):
            self.assertIn(part, text)
        self.assertEqual(client.get("/clusters/gamma/facts").status_code, 404)
        classic = self.open().get("/clusters/alpha/facts", follow_redirects=False)
        self.assertEqual(classic.headers["location"], "/#cluster-alpha")
        self.assertNotIn("<form", self.main(self.chosen(role="reader"), "/clusters/alpha/facts"))

    def main(self, client: Any, path: str) -> str:
        return str(client.get(path).text).partition("<main")[2].partition("</main>")[0]

    def test_a_trouble_is_acknowledged_where_it_is_read(self) -> None:
        self.alpha.job("failed", code="validation_failed")
        client = self.chosen()
        html = self.main(client, "/panel?q=shop&alarm=jobs")
        form = html.partition('action="/attention/acknowledge"')[2].partition("</form>")[0]
        sent = dict(re.findall(r'name="([^"]+)" value="([^"]*)"', form))
        sent[auth.CSRF_FIELD] = auth.csrf_token(client.cookies.get(auth.SESSION_COOKIE, ""))
        sent["return_to"] = sent["return_to"].replace("&amp;", "&")
        with (
            mock.patch.object(db, "acknowledge_attention", return_value=True) as kept,
            mock.patch.object(db, "record_audit_event"),
        ):
            answer = client.post("/attention/acknowledge", data=sent, follow_redirects=False)
        kept.assert_called_once()
        self.assertEqual(answer.headers["location"], "/panel?q=shop&alarm=jobs")
        self.assertNotIn(
            "/attention/acknowledge", self.main(self.chosen(role="reader"), "/panel?alarm=jobs")
        )

    def test_the_list_a_setting_is_used_by_is_a_word_in_the_filter(self) -> None:
        client = self.chosen()
        found = client.get("/proxies?cluster=alpha&group=office").text
        self.assertEqual(set(self.rows(found)), {"docs"})
        #
        # The count is of what is published, deployed or not, and so is the list.
        #
        self.alpha.publish("anna", fresh=document("fresh", extra=RESTRICTED))
        found = client.get("/proxies?cluster=alpha&group=office").text
        self.assertEqual(set(self.rows(found)), {"docs", "fresh"})
        # A change that takes the group away does not until it is published.
        for stage in (db.DRAFT, db.SAVED):
            with self.subTest(stage=stage):
                self.alpha.save("fresh", document("fresh"), stage=stage)
                rows = self.rows(client.get("/proxies?cluster=alpha&group=office").text)
                self.assertEqual(set(rows), {"docs", "fresh"})
                self.assertIn("group office, published", rows["fresh"])
        # Nor does a draft that takes away what a saved change gives.
        self.alpha.save("shop", document("shop", extra=RESTRICTED))
        self.alpha.save("shop", document("shop"), stage=db.DRAFT)
        rows = self.rows(client.get("/proxies?cluster=alpha&group=office").text)
        self.assertEqual(set(rows), {"docs", "fresh", "shop"})
        self.assertIn("group office, saved", rows["shop"])
        self.assertEqual(set(self.rows(client.get("/panel?q=group:office").text)), {"docs"})
        self.assertEqual(
            set(self.rows(client.get("/panel?q=cluster:alpha vip:main").text)),
            {"docs", "old", "shop"},
        )
        self.assertEqual(set(self.rows(client.get("/panel?q=vip:mai").text)), set())
        self.assertEqual(set(self.rows(client.get("/panel?q=cluster:beta vip:main").text)), set())

    def test_the_review_is_beside_the_lever(self) -> None:
        html = self.main(self.chosen(), "/panel")
        self.assertRegex(html, r'href="/proxies/review"><span>Protection review <b [^>]*>\d+</b>')
        self.assertIn('href="/proxies/last-request"', html)
