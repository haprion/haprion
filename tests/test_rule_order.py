"""A deny rule an earlier one leaves nothing to (26-12-25)."""

from __future__ import annotations

import unittest
from typing import Any

import yaml

from haprion import rule_order
from haprion.proxy_model import Proxy, load_proxy


def shop(*rules: dict[str, Any]) -> Proxy:
    named = [
        {"name": name, "mode": "deny", **rule}
        for name, rule in zip(("first", "second", "third"), rules, strict=False)
    ]
    document = {
        "schema": 1,
        "name": "shop",
        "hostnames": ["shop.example.com"],
        "listen": {"protocol": "http"},
        "deny_rules": named,
        "routes": [{"path": "/", "backend": "web"}],
        "backends": {
            "web": {
                "balance": "roundrobin",
                "health": {"type": "disabled"},
                "servers": [{"host": "192.0.2.10", "port": 8080}],
            }
        },
    }
    return load_proxy("shop", yaml.safe_dump(document).encode())


EXPORT = {"path": "/admin/export", "methods": ["POST"], "mode": "block", "block_for": "30m"}


class ARuleThatNeverApplies(unittest.TestCase):
    def covered(self, earlier: dict[str, Any], later: dict[str, Any]) -> bool:
        return rule_order.shadowed(shop(earlier, later)) == {"second": "first"}

    def test_a_denied_prefix_leaves_nothing_to_a_block_under_it(self) -> None:
        proxy = shop({"path": "/admin"}, EXPORT)

        self.assertEqual(
            rule_order.warnings(proxy),
            [
                "The rule second never applies: first, before it, already denies every request "
                "it matches"
            ],
        )
        self.assertTrue(self.covered({"path": "/Admin", "mode": "block"}, EXPORT))

    def test_what_leaves_the_later_rule_something(self) -> None:
        for earlier in (
            {"path": "/admin", "mode": "log"},
            {"path": "/admin", "match": "exact"},
            {"path": "/admin", "methods": ["GET"]},
            {"path": "/admin", "source": ["198.51.100.0/24"]},
            {"path": "/admin", "query": {"contains": "x"}},
            {"path": "/admin", "header": {"name": "X-Test", "present": True}},
            {"path": "/admin/exp"},
        ):
            with self.subTest(earlier=earlier):
                self.assertFalse(self.covered(earlier, EXPORT))

    def test_a_prefix_is_whole_segments(self) -> None:
        self.assertFalse(self.covered({"path": "/admin"}, {"path": "/administrator"}))

    def test_the_order_counts(self) -> None:
        self.assertEqual(rule_order.shadowed(shop(EXPORT, {"path": "/admin"})), {})

    def test_two_rules_that_cover_it_together_say_nothing(self) -> None:
        both = {"path": "/admin", "methods": ["GET", "POST"]}
        proxy = shop(
            {"path": "/admin", "methods": ["GET"]}, {"path": "/admin", "methods": ["POST"]}, both
        )

        self.assertEqual(rule_order.shadowed(proxy), {})

    def test_text_in_the_path_and_the_query(self) -> None:
        inside = {"path": "admin", "match": "contains"}
        self.assertTrue(self.covered(inside, {"path": "/x/admin/y"}))
        self.assertTrue(self.covered(inside, {"path": "/admin.php", "match": "contains"}))
        self.assertFalse(self.covered({"path": "/admin"}, inside))
        self.assertTrue(
            self.covered({"query": {"contains": "../"}}, {"query": {"contains": "../../"}})
        )
        self.assertFalse(
            self.covered({"query": {"contains": "../../"}}, {"query": {"contains": "../"}})
        )

    def test_a_method_rule_covers_only_the_methods_it_names(self) -> None:
        self.assertTrue(
            self.covered({"methods": ["PUT", "DELETE"]}, {"path": "/a", "methods": ["PUT"]})
        )
        self.assertFalse(self.covered({"methods": ["PUT"]}, {"path": "/a"}))

    def test_headers_and_sources(self) -> None:
        present = {"header": {"name": "x-test", "present": True}}
        equals = {"header": {"name": "X-Test", "equals": "1"}}
        self.assertTrue(self.covered(present, equals))
        self.assertFalse(self.covered(equals, present))
        self.assertTrue(self.covered({"source": ["a", "b"]}, {"source": ["b"]}))
        self.assertFalse(self.covered({"source": ["a"]}, {"source": ["a", "b"]}))
        outside_a = {"source": ["a"], "source_negate": True}
        outside_both = {"source": ["a", "b"], "source_negate": True}
        self.assertTrue(self.covered(outside_a, outside_both))
        self.assertFalse(self.covered(outside_both, outside_a))
        self.assertFalse(self.covered(outside_a, {"source": ["b"]}))


if __name__ == "__main__":
    unittest.main()
