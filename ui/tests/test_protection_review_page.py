"""Protection review as a page: the view, Accept, Undo, its switches and the links into the form (B517, 12)."""

from __future__ import annotations

import re
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any
from unittest import mock

from haprion_ui.db import ClusterInventory, ReviewAck, ReviewView
from haprion_ui.templates import STATIC_DIRECTORY
from tests.test_editor_page import OBJECTS, EditorTestCase

AT = datetime(2026, 11, 20, 9, 0, tzinfo=UTC)
# The tab: the number in the warning colour while a row is open, and no number after.
ONE_TO_REVIEW = '<span>Protection review <b class="status-badge status-badge-warning">1</b></span>'
NONE_TO_REVIEW = "<span>Protection review</span>"


def inventory(*by_hand: str, poll_error: str | None = None) -> ClusterInventory:
    """alpha's published frontends, with the proxies written by hand named."""

    return ClusterInventory(
        cluster="alpha",
        observed_at=AT,
        outcome="done",
        result={
            "version": "v9",
            "proxies": [
                {
                    "name": name,
                    "protocol": "http",
                    "managed": False,
                    "enabled": True,
                    "hostnames": [f"{name}.example.com"],
                    "ports": [80],
                    "backend_count": 1,
                }
                for name in by_hand
            ],
        }
        if poll_error is None
        else {},
        warnings=[],
        error=None,
        poll_error=poll_error,
    )


class TheReviewPage(EditorTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.review_acks: dict[tuple[str, str], ReviewAck] = {}
        self.view = ReviewView()
        self.accepted: list[dict[str, Any]] = []
        self.undone: list[dict[str, Any]] = []
        self.views: list[ReviewView] = []
        self.audited: list[str] = []
        self.forgotten: list[set[tuple[str, str]]] = []
        for target, side_effect in (
            ("review_state", lambda _c: (dict(self.review_acks), self.view)),
            ("accept_review", self._accept),
            ("undo_review", self._undo),
            ("set_review_view", self._set_view),
            ("record_audit_event", self._audit),
            ("forget_review_acks", lambda _c, gone: self.forgotten.append(set(gone))),
        ):
            patch = mock.patch(f"haprion_ui.db.{target}", side_effect=side_effect)
            patch.start()
            self.addCleanup(patch.stop)

    def _accept(self, _c: object, **values: Any) -> None:
        self.accepted.append(values)

    def _undo(self, _c: object, **values: Any) -> bool:
        self.undone.append(values)
        return True

    def _set_view(self, _c: object, view: ReviewView, **_kw: Any) -> None:
        self.views.append(view)

    def _audit(self, _c: object, **values: Any) -> None:
        if values["action"] != "login":
            self.audited.append(values["action"])

    def row(self, page: str, name: str) -> str:
        found = re.search(rf'<tr data-href="/proxies/alpha/{name}"[^>]*>.*?</tr>', page, re.S)
        if found is None:
            self.fail(f"no row for {name}")
        return found[0]

    def test_a_row_says_what_protects_it_less_and_an_admin_may_accept_it(self) -> None:
        page = self.editor().get("/proxies/review").text

        shop = self.row(page, "shop")
        self.assertIn("No rate limit", shop)
        self.assertIn('href="/proxies/alpha/shop/edit?open=limits&amp;focus=rate_limit"', shop)
        self.assertIn(">Everywhere<", shop)
        self.assertIn(">Accept</button>", shop)
        self.assertIn(ONE_TO_REVIEW, page)
        self.assertIn("1 to review", page)

    def test_accept_takes_the_marks_that_were_shown(self) -> None:
        client = self.editor()
        shown = re.findall(
            r'name="seen" value="([^"]+)"', self.row(client.get("/proxies/review").text, "shop")
        )
        self.assertIn("no-rate-limit", shown)

        answer = self.submit(
            client, "/proxies/review/accept", cluster="alpha", name="shop", seen=shown
        )

        self.assertEqual(answer.status_code, 303)
        self.assertEqual(len(self.accepted), 1)
        self.assertEqual(self.accepted[0]["subject"], "shop")
        self.assertEqual(self.accepted[0]["weaknesses"], shown)
        self.assertEqual(self.audited, ["protection_review_accepted"])

    def test_a_mark_that_came_after_the_page_is_not_accepted_with_it(self) -> None:
        client = self.editor()
        self.submit(
            client,
            "/proxies/review/accept",
            cluster="alpha",
            name="shop",
            seen=["no-rate-limit", "gone-since"],
        )
        self.assertEqual(self.accepted[0]["weaknesses"], ["no-rate-limit"])
        self.accepted.clear()
        self.submit(client, "/proxies/review/accept", cluster="alpha", name="shop")
        self.assertEqual(self.accepted, [])

    def test_an_older_page_takes_nothing_back_that_somebody_accepted_since(self) -> None:
        self.review_acks[("alpha", "shop")] = ReviewAck(frozenset({"waf-off"}), "admin", AT)
        client = self.editor()
        asked = {"cluster": "alpha", "name": "shop", "seen": ["no-rate-limit"]}
        self.submit(client, "/proxies/review/accept", **asked)
        self.assertEqual(set(self.accepted[0]["weaknesses"]), {"waf-off", "no-rate-limit"})
        self.accepted.clear()
        every = frozenset({"patching-off", "waf-off", "no-rate-limit", "no-hsts"})
        self.review_acks[("alpha", "shop")] = ReviewAck(every, "admin", AT)
        self.submit(client, "/proxies/review/accept", **asked)
        self.assertEqual(self.accepted, [])

    def test_it_goes_back_to_the_page_it_was_pressed_on_and_to_no_other(self) -> None:
        own = "/proxies/alpha/shop/edit?open=limits"
        for asked, led in (
            (own, own),
            ("", "/proxies/review"),
            ("https://attacker.example.com/", "/proxies/review"),
            ("//attacker.example.com/", "/proxies/review"),
        ):
            for what in ("accept", "undo"):
                with self.subTest(what, asked=asked):
                    answer = self.submit(
                        self.editor(),
                        f"/proxies/review/{what}",
                        cluster="alpha",
                        name="shop",
                        return_to=asked,
                    )
                    self.assertEqual(answer.headers["location"], led)

    def test_a_row_the_page_does_not_show_is_accepted_by_nothing(self) -> None:
        self.submit(self.editor(), "/proxies/review/accept", cluster="alpha", name="nobody")

        self.assertEqual(self.accepted, [])
        self.assertEqual(self.audited, [])

    def test_an_accepted_row_is_dimmed_with_who_and_undo(self) -> None:
        self.review_acks[("alpha", "shop")] = ReviewAck(
            frozenset({"patching-off", "waf-off", "no-rate-limit"}), "operator", AT
        )
        page = self.editor().get("/proxies/review").text

        shop = self.row(page, "shop")
        self.assertIn('class="is-accepted"', shop)
        self.assertIn("Accepted by operator", shop)
        self.assertIn(">Undo</button>", shop)
        self.assertIn(NONE_TO_REVIEW, page)

    def test_without_the_proxies_with_nothing_to_review_an_accepted_row_is_gone_too(self) -> None:
        """26-12-22: only a row that never had a mark went, so the switch looked dead."""

        self.view = ReviewView(show_clean=False)
        client = self.editor()
        self.row(client.get("/proxies/review").text, "shop")

        self.review_acks[("alpha", "shop")] = ReviewAck(
            frozenset({"patching-off", "waf-off", "no-rate-limit"}), "operator", AT
        )
        page = client.get("/proxies/review").text
        self.assertNotIn('data-href="/proxies/alpha/shop"', page)
        self.assertIn("Nothing to review", page)
        self.assertIn("1 accepted", page)

    def test_a_mark_that_came_since_says_new(self) -> None:
        self.review_acks[("alpha", "shop")] = ReviewAck(frozenset({"waf-off"}), "operator", AT)
        shop = self.row(self.editor().get("/proxies/review").text, "shop")

        self.assertIn('<span class="review-new">New</span>&nbsp;· No rate limit', shop)
        self.assertIn("was-accepted", shop)

    def test_undo_takes_the_acceptance_back(self) -> None:
        self.submit(self.editor(), "/proxies/review/undo", cluster="alpha", name="shop")

        self.assertEqual(self.undone, [{"cluster": "alpha", "subject": "shop"}])
        self.assertEqual(self.audited, ["protection_review_undone"])

    def test_a_cluster_switch_hides_it_for_everybody(self) -> None:
        client = self.editor()

        self.submit(client, "/proxies/review/view", switch="cluster", cluster="alpha", on="0")
        self.submit(client, "/proxies/review/view", switch="clean", on="0")

        self.assertEqual(
            self.views,
            [
                ReviewView(show_clean=True, hidden_clusters=frozenset({"alpha"})),
                ReviewView(show_clean=False, hidden_clusters=frozenset()),
            ],
        )
        self.view = self.views[0]
        page = client.get("/proxies/review").text
        self.assertNotIn('id="review-alpha"', page)
        self.assertIn(NONE_TO_REVIEW, page)

    def test_a_switch_asked_for_nothing_is_refused(self) -> None:
        answer = self.submit(self.editor(), "/proxies/review/view", switch="other", on="1")

        self.assertEqual(answer.status_code, 400)
        self.assertEqual(self.views, [])

    def test_a_reader_reads_the_review_and_changes_nothing(self) -> None:
        self.account = replace(self.account, role="reader")
        client = self.client(replace(self.editor().app.state.config, management_writes=True))
        self.sign_in(client)

        page = client.get("/proxies/review").text

        self.assertIn("No rate limit", page)
        self.assertIn('href="/proxies/alpha/shop"', page)
        self.assertNotIn("/edit?open=", page)
        self.assertNotIn(">Accept</button>", page)
        self.assertRegex(page, r'class="toggle-switch"[^>]*disabled')

    def test_a_failed_reading_forgets_no_acceptance(self) -> None:
        self.review_acks[("alpha", "shop")] = ReviewAck(frozenset({"waf-off"}), "operator", AT)
        failed = replace(OBJECTS, outcome="unavailable", result={})

        with mock.patch("haprion_ui.db.cluster_objects", return_value=[failed]):
            self.assertEqual(self.editor().get("/proxies/review").status_code, 200)

        self.assertEqual(self.forgotten, [])

    def test_a_good_reading_without_the_object_forgets_its_acceptance(self) -> None:
        self.review_acks[("alpha", "old")] = ReviewAck(frozenset({"waf-off"}), "operator", AT)

        with mock.patch("haprion_ui.db.cluster_inventories", return_value=[inventory()]):
            self.assertEqual(self.editor().get("/proxies/review").status_code, 200)

        self.assertEqual(self.forgotten, [{("alpha", "old")}])

    def test_a_failed_inventory_forgets_no_acceptance_of_a_proxy_written_by_hand(self) -> None:
        self.review_acks[("alpha", "legacy")] = ReviewAck(frozenset({"waf-off"}), "operator", AT)
        failed = inventory(poll_error="the helper did not answer")

        with mock.patch("haprion_ui.db.cluster_inventories", return_value=[failed]):
            self.assertEqual(self.editor().get("/proxies/review").status_code, 200)

        self.assertEqual(self.forgotten, [])

    def test_a_good_inventory_keeps_the_acceptance_of_a_proxy_written_by_hand(self) -> None:
        self.review_acks[("alpha", "legacy")] = ReviewAck(frozenset({"waf-off"}), "operator", AT)

        with mock.patch("haprion_ui.db.cluster_inventories", return_value=[inventory("legacy")]):
            self.assertEqual(self.editor().get("/proxies/review").status_code, 200)

        self.assertEqual(self.forgotten, [])

    def test_every_form_on_the_page_keeps_the_reader_s_place(self) -> None:
        """Pass U: Accept, Undo and the switches redirect back; page.js puts the reader back."""

        page = self.editor().get("/proxies/review").text
        forms = re.findall(r"<form [^>]*>", page)
        self.assertTrue(any("/proxies/review/accept" in form for form in forms))
        self.assertTrue(any("/proxies/review/view" in form for form in forms))
        template = (STATIC_DIRECTORY.parent / "templates" / "proxy-review.html").read_text()
        self.assertEqual(template.count('method="post"'), template.count("data-keep-place"))
        for form in forms:
            if 'action="/proxies/review/' in form:
                with self.subTest(form):
                    self.assertIn("data-keep-place", form)

    def test_the_tab_is_on_the_proxies_page_too(self) -> None:
        page = self.editor().get("/proxies").text

        self.assertIn('href="/proxies/review"', page)
        self.assertIn(ONE_TO_REVIEW, page)


class TheFormOpensAtAField(EditorTestCase):
    def test_a_link_opens_its_group_and_names_the_field(self) -> None:
        page = self.editor().get("/proxies/alpha/shop/edit?open=limits&focus=rate_limit").text

        self.assertIn('data-focus="rate_limit"', page)
        title = page.index('<span class="form-group-title">Limits</span>')
        opening = page[page.rindex("<details", 0, title) : title].split(">")[0]
        self.assertIn(" open", opening)

    def test_a_further_pool_s_group_and_field_are_known_by_their_prefix(self) -> None:
        """B578: `pool-<n>-` before the first pool's names, and nothing else."""

        page = (
            self.editor()
            .get("/proxies/alpha/shop/edit?open=pool-1-connections&focus=pool-1-backend_tls")
            .text
        )
        self.assertIn('data-focus="pool-1-backend_tls"', page)

        page = self.editor().get("/proxies/alpha/shop/edit?focus=pool-0-backend_tls").text
        self.assertNotIn("data-focus", page)

    def test_a_group_or_field_the_form_does_not_have_is_ignored(self) -> None:
        page = self.editor().get("/proxies/alpha/shop/edit?open=nothing&focus=x%22y").text

        self.assertNotIn("data-focus", page)
        self.assertNotRegex(page, r'<details class="form-group"[^>]* open')
