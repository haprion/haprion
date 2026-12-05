"""*Test a path* on an object's page (B496, 7)."""

from __future__ import annotations

import unittest
from dataclasses import replace
from typing import Any

from haprion_ui.db import ProxyDraft
from haprion_ui.path_question import PathQuestion, path_question
from tests.test_login import configuration
from tests.test_object_page import DraftReading

SHOP = """schema: 1
name: shop
hostnames: [shop.example.com]
listen:
  protocol: http
routes:
  - path: /
    backend: web
  - path: /api
    backend: api
    strip_prefix: /api
backends:
  web:
    balance: roundrobin
    health:
      type: disabled
    servers:
      - host: 192.0.2.10
        port: 8080
  api:
    balance: roundrobin
    health:
      type: disabled
    servers:
      - host: 192.0.2.20
        port: 8080
"""


def draft(stage: str, yaml: str = SHOP, *, deleted: bool = False) -> ProxyDraft:
    from datetime import UTC, datetime

    return ProxyDraft(
        cluster="alpha",
        object_id="shop",
        yaml=yaml,
        base_version=1,
        base_hash="0" * 40,
        revision=1,
        updated_by="operator",
        updated_at=datetime(2026, 11, 8, tzinfo=UTC),
        deleted=deleted,
        stage=stage,
    )


def to_pool(pool: str) -> str:
    """SHOP with the pool /api goes to renamed `pool`: where a change would send it."""

    return SHOP.replace("    backend: api\n", f"    backend: {pool}\n").replace(
        "  api:\n", f"  {pool}:\n"
    )


def asked(
    document: str,
    path: str | None,
    *,
    saved: ProxyDraft | None = None,
    work: ProxyDraft | None = None,
    variant: str | None = None,
) -> PathQuestion:
    """The field for `shop`, which an http object always has."""

    question = path_question("shop", document, path, saved=saved, draft=work, variant=variant)
    if question is None:
        raise AssertionError("an http object has the field")
    return question


class TheAnswerUnderTheField(unittest.TestCase):
    def test_nothing_asked_is_an_empty_field(self) -> None:
        for nothing in (None, ""):
            with self.subTest(nothing=nothing):
                found = asked(SHOP, nothing)
                self.assertEqual((found.asked, found.answer), ("", ""))

    def test_an_object_that_does_not_route_by_path_has_no_field(self) -> None:
        self.assertIsNone(path_question("db", None, "/", None))

    def test_the_answer_is_the_engine_s_sentence(self) -> None:
        found = asked(SHOP, "/api/users?limit=10")

        self.assertEqual(found.answer, "Route /api · pool api · the server gets /users?limit=10")
        self.assertEqual(found.tone, "healthy")

    def test_a_refused_path_says_why_where_the_answer_would_be(self) -> None:
        found = asked(SHOP, "api")

        self.assertEqual((found.tone, found.asked), ("critical", "api"))
        self.assertIn("A path starts with /", found.answer)


class TheVersionTested(unittest.TestCase):
    """B549, 22: the stored object, the saved change over it or the draft over that - each named."""

    def test_each_version_answers_for_itself(self) -> None:
        layers = {
            "saved": draft("saved", to_pool("second")),
            "work": draft("draft", to_pool("third")),
        }
        for variant, pool in (
            ("stored", "api"),
            ("saved", "second"),
            ("draft", "third"),
            (None, "api"),
        ):
            with self.subTest(variant=variant):
                found = asked(SHOP, "/api/users", **layers, variant=variant)
                self.assertEqual(found.variant, variant or "stored")
                self.assertIn(f"pool {pool} ", found.answer)
                self.assertEqual(
                    found.variants,
                    (("stored", "Stored"), ("saved", "Saved change"), ("draft", "Draft")),
                )

    def test_only_the_stored_object_offers_no_choice(self) -> None:
        found = asked(SHOP, "/api")
        self.assertEqual((found.variants, found.variant), ((), "stored"))
        self.assertEqual(found.notes, ())

    def test_work_that_removes_the_object_is_not_offered(self) -> None:
        found = asked(
            SHOP, "/api", saved=draft("saved", to_pool("second")), work=draft("draft", deleted=True)
        )
        self.assertEqual(found.variants, (("stored", "Stored"), ("saved", "Saved change")))

    def test_work_gone_since_is_said_and_not_answered_from_another_version(self) -> None:
        found = asked(SHOP, "/api", variant="draft")
        self.assertEqual((found.answer, found.tone), ("This proxy has no draft now", "warning"))
        self.assertEqual(found.variant, "stored")
        found = asked(SHOP, "/api", work=draft("draft"), variant="saved")
        self.assertEqual(found.answer, "This proxy has no saved change now")

    def test_a_draft_the_engine_cannot_read_says_so(self) -> None:
        found = asked(SHOP, "/api", work=draft("draft", "schema: 1\nname: shop\n"), variant="draft")
        self.assertEqual(found.tone, "critical")
        self.assertIn("shop cannot be read", found.answer)

    def test_an_unknown_version_is_the_stored_one(self) -> None:
        found = asked(SHOP, "/api", work=draft("draft", to_pool("second")), variant="published")
        self.assertEqual(found.variant, "stored")
        self.assertIn("pool api ", found.answer)


def _public_web_to_new() -> str:
    """The demo's public-web with its one pool renamed `new`: a draft that routes / elsewhere."""

    from haprion_ui import demo

    document: str = next(
        item["document"]
        for row in demo.object_rows()
        for item in row.result["objects"]
        if row.cluster == "edge-demo" and item["name"] == "public-web"
    )
    return document.replace("    backend: web\n", "    backend: new\n").replace(
        "  web:\n", "  new:\n"
    )


PUBLIC_WEB_TO_NEW = _public_web_to_new()


class TheFieldOnThePage(DraftReading):
    def page(self, query: str = "") -> str:
        client: Any = self.client(replace(configuration(), demo_fixture=True))
        self.sign_in(client)
        answer = client.get(f"/proxies/edge-demo/public-web{query}")
        self.assertEqual(answer.status_code, 200)
        return str(answer.text)

    def test_the_field_sits_under_the_publication_line_for_every_reader(self) -> None:
        body = self.page()

        self.assertIn(
            '<form class="path-test" method="get" action="/proxies/edge-demo/public-web">', body
        )
        self.assertNotIn('class="path-answer"', body)

    def test_the_choice_is_offered_with_work_and_keeps_the_path(self) -> None:
        self.assertNotIn('name="variant"', self.page("?path=%2F"))
        self.draft = draft("draft", PUBLIC_WEB_TO_NEW)
        body = self.page("?path=%2Fabout&variant=draft")

        self.assertIn('name="path" value="/about"', body)
        self.assertIn('<input type="radio" name="variant" value="stored"> Stored', body)
        self.assertIn('<input type="radio" name="variant" value="draft" checked> Draft', body)
        self.assertIn("pool new", body)
        stored = self.page("?path=%2Fabout&variant=stored")
        self.assertIn("pool web", stored)

    def test_a_path_asked_is_answered_and_kept_in_the_field(self) -> None:
        body = self.page("?path=%2Fabout%3Fx%3D1")

        self.assertIn('name="path" value="/about?x=1"', body)
        self.assertIn("Route / · pool web · the server gets /about?x=1", body)


if __name__ == "__main__":
    unittest.main()
