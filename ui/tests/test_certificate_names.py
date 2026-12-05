"""*Named by* on a certificate's details (B552): what the proxies' configuration names."""

from __future__ import annotations

import copy
import unittest
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest import mock

from haprion_ui.certificate_names import NOTES, NamedBy, named_by
from haprion_ui.db import ClusterObjects, ProxyDraft
from haprion_ui.pages import certificates as page
from haprion_ui.reading import OBJECTS_SOURCE, read_source
from tests.test_login import LoginTestCase, configuration

SITE = """schema: 1
name: {name}
hostnames: [{name}.example.com]
listen:
  protocol: https
  certificate: {certificate}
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

VERIFIED = """schema: 1
name: {name}
hostnames: [{name}.example.com]
listen:
  protocol: http
routes:
  - path: /
    backend: pool
backends:
  pool:
    balance: roundrobin
    tls:
      verify: ca
      ca: corp-root
    health:
      type: disabled
    servers:
      - host: pool-a.example.net
        port: 8443
"""

BY_HAND = """schema: 1
name: {name}
hostnames: [{name}.example.com]
listen:
  protocol: http
routes:
  - path: /
    backend: pool
backends:
  pool:
    servers: []
advanced: |
  server s1 pool-a.example.net:8443 ssl verify required sni str(pool-a.example.net) ca-file /etc/haproxy/certs/ca/corp-root.pem
"""


def site(name: str, certificate: str = "shared") -> str:
    return SITE.format(name=name, certificate=certificate)


def stored(cluster: str, *documents: tuple[str, str]) -> ClusterObjects:
    return ClusterObjects(
        cluster=cluster,
        observed_at=datetime(2026, 12, 5, tzinfo=UTC),
        outcome="done",
        result={
            "commit": "a" * 40,
            "objects": [
                {"name": name, "document": document, "readable": True, "protocol": "https"}
                for name, document in documents
            ],
        },
        warnings=[],
        error=None,
        poll_error=None,
    )


def work(
    cluster: str, name: str, stage: str, document: str = "", *, deleted: bool = False
) -> ProxyDraft:
    return ProxyDraft(
        cluster=cluster,
        object_id=name,
        yaml=document,
        base_version=1,
        base_hash="a" * 40,
        revision=1,
        updated_by="operator",
        updated_at=datetime(2026, 12, 5, tzinfo=UTC),
        deleted=deleted,
        stage=stage,
    )


class WhatIsNamedAndHowFarItHasCome(unittest.TestCase):
    """The four cases the proposal named, and the work that changes a stored use."""

    def test_a_shared_certificate_lists_each_proxy_and_the_default(self) -> None:
        found = named_by(
            "shared",
            ("alpha", "beta"),
            [
                stored("alpha", ("shop", site("shop")), ("blog", site("blog", "other"))),
                stored("beta", ("api", site("api"))),
            ],
            {},
            {"alpha": "shared", "beta": "other"},
        )
        self.assertEqual(
            found, (NamedBy("alpha"), NamedBy("alpha", "shop"), NamedBy("beta", "api"))
        )

    def test_work_not_published_is_said_for_what_it_is(self) -> None:
        found = named_by(
            "shared",
            ("alpha",),
            [stored("alpha", ("shop", site("shop")), ("blog", site("blog")))],
            {
                "alpha": [
                    work("alpha", "shop", "draft", site("shop", "other")),
                    work("alpha", "blog", "saved", deleted=True),
                    work("alpha", "new", "saved", site("new")),
                    work("alpha", "next", "draft", site("next")),
                    work("alpha", "half", "draft", "schema: 1\nname: half\n"),
                ]
            },
            {},
        )
        self.assertEqual(
            [(line.proxy, line.note) for line in found],
            [
                ("blog", "the saved change removes the proxy"),
                ("new", "saved change, not published"),
                ("next", "only in a draft"),
                ("shop", "the draft names another"),
            ],
        )

    def test_the_saved_change_is_asked_before_the_draft_on_top_of_it(self) -> None:
        """The saved change is what the next publish takes; the draft is not finished work."""
        for draft in ("other", "shared"):
            with self.subTest(draft=draft):
                found = named_by(
                    "shared",
                    ("alpha",),
                    [stored("alpha", ("shop", site("shop")))],
                    {
                        "alpha": [
                            work("alpha", "shop", "saved", site("shop", "other")),
                            work("alpha", "shop", "draft", site("shop", draft)),
                        ]
                    },
                    {},
                )
                self.assertEqual(
                    [(line.proxy, line.stage) for line in found], [("shop", "changed:saved")]
                )

    def test_a_saved_change_that_keeps_the_use_leaves_the_draft_to_speak(self) -> None:
        found = named_by(
            "shared",
            ("alpha",),
            [stored("alpha", ("shop", site("shop")))],
            {
                "alpha": [
                    work("alpha", "shop", "saved", site("shop")),
                    work("alpha", "shop", "draft", site("shop", "other")),
                ]
            },
            {},
        )
        self.assertEqual([(line.proxy, line.stage) for line in found], [("shop", "changed:draft")])

    def test_a_saved_removal_is_said_whatever_the_draft_on_top_does(self) -> None:
        found = named_by(
            "shared",
            ("alpha",),
            [stored("alpha", ("shop", site("shop")))],
            {
                "alpha": [
                    work("alpha", "shop", "saved", deleted=True),
                    work("alpha", "shop", "draft", site("shop")),
                ]
            },
            {},
        )
        self.assertEqual([(line.proxy, line.stage) for line in found], [("shop", "removed:saved")])

    def test_a_ca_is_named_by_a_pool_s_form_or_by_advanced_config(self) -> None:
        found = named_by(
            "corp-root",
            ("alpha",),
            [
                stored(
                    "alpha",
                    ("api", VERIFIED.format(name="api")),
                    ("raw", BY_HAND.format(name="raw")),
                )
            ],
            {},
            {},
        )
        self.assertEqual(
            found,
            (
                NamedBy("alpha", "api", authority=True, pool="pool"),
                NamedBy("alpha", "raw", authority=True),
            ),
        )

    def test_a_cluster_not_listed_is_not_shown(self) -> None:
        found = named_by(
            "shared",
            ("alpha",),
            [stored("beta", ("api", site("api")))],
            {"beta": [work("beta", "next", "draft", site("next"))]},
            {"beta": "shared"},
        )
        self.assertEqual(found, (NamedBy("alpha", unread=True),))

    def test_a_listed_cluster_whose_proxies_were_not_read_is_said(self) -> None:
        unlisted = replace(stored("beta"), result={"commit": "a" * 40})
        for readings in (
            [stored("alpha", ("shop", site("shop")))],
            [stored("alpha", ("shop", site("shop"))), unlisted],
        ):
            with self.subTest(readings=len(readings)):
                found = named_by("shared", ("alpha", "beta"), readings, {}, {})
                self.assertEqual(found, (NamedBy("alpha", "shop"), NamedBy("beta", unread=True)))

    def test_a_stored_proxy_that_could_not_be_read_is_said_in_a_cluster_that_was(self) -> None:
        reading = stored("alpha", ("shop", site("shop")), ("api", "not: [a proxy"))
        objects = reading.result["objects"]  # type: ignore[index]
        objects[1] = {**objects[1], "readable": False, "problem": "cannot be read"}

        found = named_by("shared", ("alpha",), [reading], {}, {})

        self.assertEqual(found, (NamedBy("alpha", "shop"), NamedBy("alpha", "api", unread=True)))

    def test_a_cluster_read_with_no_proxies_is_not_unread(self) -> None:
        found = named_by("shared", ("alpha",), [stored("alpha")], {}, {})
        self.assertEqual(found, ())


class TheManualSaysEveryNote(unittest.TestCase):
    def test_each_note_the_page_writes_is_in_the_manual(self) -> None:
        manual = Path(__file__).resolve().parents[2] / "docs" / "user-manual.md"
        text = " ".join(manual.read_text(encoding="utf-8").split())
        for stage, note in NOTES.items():
            with self.subTest(stage):
                self.assertIn(f"*{note}*", text)


class TheDetailsSayIt(LoginTestCase):
    def page(self, query: str, drafts: list[ProxyDraft]) -> str:
        client: Any = self.client(replace(configuration(), demo_fixture=True))
        self.sign_in(client)
        with mock.patch(
            "haprion_ui.db.cluster_drafts",
            side_effect=lambda _c, cluster: [row for row in drafts if row.cluster == cluster],
        ):
            answer = client.get(f"/certificates{query}")
        self.assertEqual(answer.status_code, 200)
        return str(answer.text)

    def test_the_open_certificate_names_its_proxies_and_default(self) -> None:
        body = self.page(
            "?view=registry&open=demo.example.pem",
            [work("service-demo", "intranet", "draft", site("intranet", "demo.example.pem"))],
        )
        names = body.split('registry-detail-names">')[1].split("</div>")[0]

        self.assertIn("Default certificate of edge-demo", names)
        self.assertIn('<a href="/proxies/edge-demo/public-web">public-web</a>', names)
        self.assertIn(
            '<a href="/proxies/service-demo/intranet">intranet</a> '
            '<span class="target-kind">service-demo</span> · '
            '<span class="named-stage">only in a draft</span>',
            names,
        )

    def test_a_closed_row_reads_no_drafts(self) -> None:
        drafts = mock.MagicMock(return_value=[])
        client: Any = self.client(replace(configuration(), demo_fixture=True))
        self.sign_in(client)
        with mock.patch("haprion_ui.db.cluster_drafts", drafts):
            body = client.get("/certificates?view=registry").text
        self.assertNotIn("Named by", body)
        drafts.assert_not_called()

    def test_a_cluster_not_read_is_one_line_under_named_by(self) -> None:
        real = read_source

        def unread(request: Any, config: Any, source: Any, **kw: Any) -> Any:
            clusters, rows = real(request, config, source, **kw)
            if source is OBJECTS_SOURCE:
                rows = [row for row in rows if row.cluster != "edge-demo"]
            return clusters, rows

        client: Any = self.client(replace(configuration(), demo_fixture=True))
        self.sign_in(client)
        with mock.patch.object(page, "read_source", unread):
            body = client.get("/certificates?view=registry&open=demo.example.pem").text
        names = body.split('registry-detail-names">')[1].split("</div>")[0]
        self.assertIn("<span>Proxies of edge-demo not read</span>", names)
        self.assertNotIn("Proxies of service-demo", names)

    def test_a_proxy_that_could_not_be_read_is_one_line_under_named_by(self) -> None:
        real = read_source

        def damage(result: Any) -> Any:
            result = copy.deepcopy(result)
            for entry in result["objects"]:
                if entry["name"] == "public-web":
                    entry["readable"] = False
            return result

        def damaged(request: Any, config: Any, source: Any, **kw: Any) -> Any:
            clusters, rows = real(request, config, source, **kw)
            if source is OBJECTS_SOURCE:
                rows = [
                    replace(row, result=damage(row.result)) if row.cluster == "edge-demo" else row
                    for row in rows
                ]
            return clusters, rows

        client: Any = self.client(replace(configuration(), demo_fixture=True))
        self.sign_in(client)
        with mock.patch.object(page, "read_source", damaged):
            body = client.get("/certificates?view=registry&open=demo.example.pem").text
        names = body.split('registry-detail-names">')[1].split("</div>")[0]
        self.assertIn(
            '<span><a href="/proxies/edge-demo/public-web">public-web</a> in edge-demo '
            "could not be read</span>",
            names,
        )
        self.assertNotIn("Proxies of edge-demo", names)


if __name__ == "__main__":
    unittest.main()
