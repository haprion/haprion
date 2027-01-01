"""Every link of a rack leads straight to what it is drawn as, in each of the lever's times."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from html import unescape
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from haprion_ui.db import ReviewAck, ReviewView
from tests.panel_world import RESTRICTED, document
from tests.test_panel import LIMITED
from tests.test_panel_back import EarlierCase
from tests.test_panel_editor import TCP
from tests.test_setting_changes import FULL, RESOLVER

AWAY = (
    "schema: 1\nname: away\nhostnames: [away.example.com]\n"
    "listen: {protocol: https, certificate: wildcard}\n"
    "routes:\n- {path: /, redirect: {location: 'https://new.example.com/', status: 301}}\n"
)
AT = datetime(2026, 8, 31, 12, 0, tzinfo=UTC)
GAPS = frozenset({"patching-off", "waf-off", "no-rate-limit"})


class TheLinksOfARack(EarlierCase):
    def setUp(self) -> None:
        super().setUp()
        kinds = {
            "full": FULL,
            "stream": TCP,
            "resolver": RESOLVER,
            "away": AWAY,
            "odd": document("odd").replace("name: odd\n", "name: odd\nunknown_word: 1\n"),
            "broken": "schema: [",
        }
        for number in (2, 3, 4, 5, 6):
            self.alpha.versions[number].update(kinds)

    def links(self, html: str, cluster: str = "alpha") -> list[tuple[str, bool]]:
        return [
            (unescape(href), "data-drawer" in tag)
            for tag, href in re.findall(
                r'(<a data-panel-part="[^"]+"[^>]* href="([^"]+)"[^>]*>)', self.rack(html, cluster)
            )
        ]

    def test_each_is_answered_and_what_is_read_opens_over_the_rack(self) -> None:
        for role in ("admin", "reader"):
            client = self.open(role=role)
            answers: dict[str, int] = {}
            for time in ("now", "next", "-1", "-2", "-3"):
                found = self.links(str(client.get(f"/panel?time={time}").text))
                self.assertGreater(len(found), 20)
                for href, drawer in found:
                    with self.subTest(role=role, time=time, href=href):
                        if href not in answers:
                            answers[href] = client.get(href).status_code
                        self.assertEqual(answers[href], 200)
                        address = urlsplit(href)
                        self.assertEqual(drawer, address.path.endswith("/settings"))
                        if drawer:
                            asked = parse_qs(address.query).get("time", ["now"])
                            self.assertEqual(asked, [time])

    def test_an_earlier_version_s_part_is_opened_and_its_name_opens_the_cable(self) -> None:
        found = self.links(self.page("?time=-1"))
        shop = [(urlsplit(href), drawer) for href, drawer in found if "/shop" in href]
        self.assertEqual([one.path for one, drawer in shop if not drawer], ["/panel/alpha/shop"])
        parts = {parse_qs(one.query)["part"][0] for one, drawer in shop if drawer}
        self.assertLessEqual({"access", "waf", "blocking", "limits", "backend:shop"}, parts)


class AGapThatIsAccepted(EarlierCase):
    """What is accepted today is so of an earlier version too, where it covers what was missing then."""

    def accepted(self, acks: dict[tuple[str, str], ReviewAck], time: str) -> int:
        with mock.patch("haprion_ui.db.review_state", side_effect=lambda _c: (acks, ReviewView())):
            html = self.page(f"?time={time}")
        row = self.rack(html).partition('data-panel-row="docs"')[2].partition("data-panel-row")[0]
        return row.count("is-accepted")

    def test_by_what_was_missing_then(self) -> None:
        ack = ReviewAck(GAPS, "operator", AT)
        for time in ("now", "next", "-1", "-2", "-3"):
            with self.subTest(time=time):
                self.assertEqual(self.accepted({}, time), 0)
                self.assertEqual(self.accepted({("alpha", "docs"): ack}, time), 2)
                less = ReviewAck(frozenset({"no-rate-limit"}), "operator", AT)
                self.assertEqual(self.accepted({("alpha", "docs"): less}, time), 1)

    def test_what_was_set_then_is_drawn_as_set(self) -> None:
        self.alpha.versions[4]["docs"] = document("docs", extra=RESTRICTED + LIMITED)
        ack = ReviewAck(GAPS, "operator", AT)
        self.assertEqual(self.accepted({("alpha", "docs"): ack}, "-1"), 1)
