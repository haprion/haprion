"""The object form's folded groups: every field somewhere, and a line saying what each holds."""

from __future__ import annotations

import unittest

from haprion_ui.form_groups import ALWAYS_SHOWN, CARRIED, GROUPS, ROUTES, form_groups, pool_groups
from haprion_ui.preview import DEFAULTS


def form(**overrides: object) -> dict[str, object]:
    return dict(DEFAULTS) | overrides


class EveryFieldHasExactlyOnePlace(unittest.TestCase):
    """A field added to the form and to neither list would be drawn nowhere."""

    def test_the_groups_and_the_short_list_cover_the_form_once(self) -> None:
        placed = [
            *ALWAYS_SHOWN,
            *CARRIED,
            *ROUTES,
            *(field for group in GROUPS.values() for field in group.fields),
        ]

        self.assertEqual(sorted(placed), sorted(set(placed)), "a field sits in two places")
        self.assertEqual(set(placed), set(DEFAULTS))


class TheClosedLineSaysWhatTheGroupHolds(unittest.TestCase):
    def test_the_rate_limit_is_read_with_its_default_window(self) -> None:
        self.assertEqual(
            form_groups(form(rate_limit="5"))["limits"].summary,
            "at most 5 per 10s",
        )

    def test_a_further_pool_s_lines_are_its_own_without_the_source(self) -> None:
        """The object's source is said on the first pool's line, not again (B578)."""

        states = pool_groups(
            form(source="outbound", backend_tls="system"),
            {"key": "2", "backend_tls": "", "server_timeout": "5m", "health_type": "http"},
        )

        self.assertEqual(states["connections"].summary, "No TLS to the servers · server timeout 5m")
        self.assertEqual(states["connections"].key, "pool-2-connections")
        self.assertEqual(set(states), {"connections", "check", "timing"})

    def test_a_server_timeout_is_named_on_the_closed_line(self) -> None:
        summary = form_groups(form(server_timeout="5m"))["connections"].summary

        self.assertIn("server timeout 5m", summary)

    def test_http2_and_the_method_are_named_on_the_closed_lines(self) -> None:
        """B517 p. 3 and 14."""

        states = form_groups(form(backend_http_version="2", health_method="HEAD"))
        self.assertIn("HTTP/2", states["connections"].summary)
        self.assertIn("HEAD", states["check"].summary)
        self.assertNotIn("HTTP/2", form_groups(form())["connections"].summary)

    def test_empty_groups_say_so(self) -> None:
        states = form_groups(form())

        self.assertEqual(states["headers"].summary, "None")
        self.assertEqual(states["timing"].summary, "Defaults")


class TheAccessGroupSaysWhatItsRulesDo(unittest.TestCase):
    """Fas 21: yellow for what only looks, red for what refuses."""

    def test_rules_and_the_deny_list_are_counted_by_mode(self) -> None:
        state = form_groups(
            {
                "rule_mode": ["deny", "log"],
                "rule_query": ["one", "two"],
                "deny_ranges": "203.0.113.0/24",
                "deny_mode": "log",
            }
        )["access"]

        self.assertEqual(
            [(badge.text, badge.kind) for badge in state.badges],
            [("2 logging", "warning"), ("1 denying", "unknown")],
        )

    def test_blocking_rules_are_counted_apart_from_denying_ones(self) -> None:
        state = form_groups({"rule_mode": ["block", "block", "deny", "deny", "deny", "log"]})[
            "access"
        ]

        self.assertEqual(
            [(badge.text, badge.kind) for badge in state.badges],
            [("1 logging", "warning"), ("3 denying", "unknown"), ("2 blocking", "unknown")],
        )

    def test_the_blocked_count_goes_where_the_blocks_come_from(self) -> None:
        """Review 26-11-21, U06: Dynamic blocking never says "Off · N blocked"."""

        by_rule = form_groups(form(rule_mode=["block"]), 3)
        self.assertEqual(by_rule["blocking"].summary, "Off")
        self.assertEqual(by_rule["access"].summary, "From everywhere · 3 blocked")
        dynamic = form_groups(form(block_requests="300", block_for="30m", rule_mode=["block"]), 3)
        self.assertTrue(dynamic["blocking"].summary.endswith(" · 3 blocked"), dynamic)
        self.assertNotIn("blocked", dynamic["access"].summary)

    def test_limits_hold_the_rate_the_paths_and_the_body_and_access_does_not(self) -> None:
        limits = GROUPS["limits"].fields
        access = GROUPS["access"].fields
        for field in (
            "rate_limit",
            "rate_window",
            "max_request_body",
            "max_path_length",
            "max_query_length",
            "limit_path",
            "limit_match",
            "limit_requests",
            "limit_window",
        ):
            self.assertIn(field, limits)
            self.assertNotIn(field, access)
        for field in (
            "allow_from",
            "deny_from",
            "rule_block_for",
            "rule_query",
            "block_exempt_from",
        ):
            self.assertIn(field, access)
        self.assertNotIn("block_exempt_from", GROUPS["blocking"].fields)
        self.assertEqual(
            form_groups(
                form(
                    max_request_body="1m",
                    rate_limit="5",
                    max_path_length="12",
                    max_query_length="34",
                )
            )["limits"].summary,
            "at most 5 per 10s · body ≤ 1m · path ≤ 12 · query ≤ 34",
        )
        titles = [state.title for state in form_groups(form()).values()]
        self.assertEqual(titles[1:4], ["Access", "Limits", "Dynamic blocking"])

    def test_the_maintenance_line_names_who_is_let_through_while_the_page_is_up(self) -> None:
        through = {
            "maintenance_through_from": ["office"],
            "maintenance_through_ranges": "192.0.2.1\n192.0.2.2",
        }
        for on, extra, expected in (
            (True, {}, "Out of service"),
            (True, through, "Out of service · office · 2 addresses let through"),
            (False, through, "Serving"),
        ):
            with self.subTest(on=on, extra=extra):
                groups = form_groups(form(maintenance=on, **extra))
                self.assertEqual(groups["maintenance"].summary, expected)

    def test_an_object_without_rules_shows_no_badge(self) -> None:
        self.assertEqual(form_groups({})["access"].badges, ())

    def test_the_blocklists_under_denied_are_named_on_access_s_line(self) -> None:
        # 26-11-14: a list chosen under Denied was not to be found with the group closed.
        lists = ("spamhaus-drop", "firehol-level1", "community")
        one = form_groups(form(deny_from=["office", "spamhaus-drop"]), blocklists=lists)
        self.assertEqual(one["access"].summary, "From everywhere · blocklist spamhaus-drop")
        two = form_groups(form(deny_from=["spamhaus-drop", "community"]), blocklists=lists)
        self.assertTrue(two["access"].summary.endswith("blocklists spamhaus-drop, community"), two)
        three = form_groups(form(deny_from=list(lists)), blocklists=lists)
        self.assertTrue(three["access"].summary.endswith(" · 3 blocklists"), three)
        none = form_groups(form(deny_from=["office"]), blocklists=lists)
        self.assertNotIn("blocklist", none["access"].summary)
