"""What a node makes of its dynamic blocking tables (B271).

Extracted from `install/node/haprion-node-status` verbatim and run against
output captured from HAProxy 3.4.6 (26-10-10), the way `test_node_peers` reads
`show peers`. The same functions read two live nodes in
`test_dynamic_block_live`.
"""

from __future__ import annotations

import ipaddress
import re
import unittest
from pathlib import Path
from typing import Any

from haprion.generate import BLOCK_REASONS

SCRIPT = Path(__file__).resolve().parents[1] / "install" / "node" / "haprion-node-status"
PARSING = re.compile(r"^BLOCKED_TABLE = .*?(?=^def read_blocked\()", re.DOTALL | re.MULTILINE)

TABLES = """\
# table: mgd-main-http, type: ipv6, size:1048576, used:12
# table: web, type: ipv6, size:1048576, used:3
# table: mgd-shop-dynblock-rate, type: ipv6, size:1048576, used:40
# table: mgd-shop-dynblock, type: ipv6, size:1048576, used:2
# table: mgd-db-dynblock, type: ipv6, size:1048576, used:0

"""
ENTRIES = """\
# table: mgd-shop-dynblock, type: ipv6, size:1048576, used:2
0x7f149cc751c8: key=::ffff:192.0.2.7 use=0 exp=1793254 shard=0 gpc0=0
0x7f149cc751d0: key=2001:db8::7 use=1 exp=59000 shard=1 gpc0=0

"""
#
# B424: the same table when its entries say why they were placed (`gpt0`), and
# one that was placed by a configuration with no such data, or with a value this
# reading does not know.
#
REASONED = """\
# table: mgd-shop-dynblock, type: ipv6, size:1048576, used:5
0x1: key=::ffff:192.0.2.1 use=0 exp=1000 shard=0 gpt0=1 gpc0=1
0x2: key=::ffff:192.0.2.2 use=0 exp=2000 shard=0 gpt0=2 gpc0=1
0x3: key=::ffff:192.0.2.3 use=0 exp=3000 shard=0 gpt0=3 gpc0=1
0x4: key=::ffff:192.0.2.4 use=0 exp=4000 shard=0 gpt0=4 gpc0=1
0x5: key=::ffff:192.0.2.5 use=0 exp=5000 shard=0 gpt0=0 gpc0=1
0x6: key=::ffff:192.0.2.6 use=0 exp=6000 shard=0 gpt0=9 gpc0=1
0x7: key=::ffff:192.0.2.7 use=0 exp=7000 shard=0 gpc0=1

"""


def parsing() -> dict[str, Any]:
    found = PARSING.search(SCRIPT.read_text())
    assert found, "the parsing is no longer where the test extracts it from"
    namespace: dict[str, Any] = {"re": re, "ipaddress": ipaddress}
    exec(found.group(0), namespace)  # noqa: S102 - the file under test, read from disk
    return namespace


def blocked_counts(node_status: dict[str, Any], text: str) -> dict[str, int]:
    """`show table` as {object: blocked count}, summed over the object's tables."""

    found = node_status["blocked_tables_by_object"](text)
    return {name: sum(tables.values()) for name, tables in found.items()}


class ReadingTheBlockedTables(unittest.TestCase):
    def setUp(self) -> None:
        self.parsing = parsing()

    def test_the_node_knows_every_reason_the_generator_stores(self) -> None:
        """Two copies, the node script's and the generator's; one added alone is a reason never shown."""

        self.assertEqual(self.parsing["BLOCK_REASONS"], BLOCK_REASONS)

    def test_only_the_blocked_tables_count_by_object(self) -> None:
        self.assertEqual(blocked_counts(self.parsing, TABLES), {"shop": 2, "db": 0})

    def test_an_entry_is_an_address_and_its_time_left(self) -> None:
        self.assertEqual(
            self.parsing["parse_blocked_entries"](ENTRIES),
            [
                {"address": "192.0.2.7", "expires_in_ms": 1793254, "reason": None},
                {"address": "2001:db8::7", "expires_in_ms": 59000, "reason": None},
            ],
        )

    def test_an_entry_says_why_it_was_placed_or_nothing(self) -> None:
        found = self.parsing["parse_blocked_entries"](REASONED)
        self.assertEqual(
            [entry["reason"] for entry in found],
            ["requests", "errors", "connections", "manual", None, None, None],
        )

    def test_the_listing_stops_at_a_hundred(self) -> None:
        many = "".join(
            f"0x1: key=::ffff:192.0.2.{index % 250} use=0 exp={index} gpc0=0\n"
            for index in range(150)
        )
        self.assertEqual(len(self.parsing["parse_blocked_entries"](many)), 100)

    def test_the_shape_is_the_generator_s_name(self) -> None:
        from haprion.generate import block_tables

        counted, blocked = block_tables("a-b_c")
        text = (
            f"# table: {counted}, type: ipv6, size:1, used:9\n"
            f"# table: {blocked}, type: ipv6, size:1, used:1\n"
        )
        self.assertEqual(blocked_counts(self.parsing, text), {"a-b_c": 1})

    def test_a_rule_s_tables_count_with_the_dynamic_block_s(self) -> None:
        """B525: one table per time the object's deny rules block for, summed per object."""

        from haprion.generate import block_tables, rule_block_table

        counted, blocked = block_tables("shop")
        text = (
            f"# table: {counted}, type: ipv6, size:1, used:9\n"
            f"# table: {blocked}, type: ipv6, size:1, used:2\n"
            f"# table: {rule_block_table('shop', '30m')}, type: ipv6, size:1, used:3\n"
            f"# table: {rule_block_table('shop', '2h')}, type: ipv6, size:1, used:1\n"
            f"# table: {rule_block_table('probe', '1h')}, type: ipv6, size:1, used:4\n"
            "# table: mgd-shop-pathlimit-0, type: ipv6, size:1, used:7\n"
        )
        self.assertEqual(blocked_counts(self.parsing, text), {"shop": 6, "probe": 4})
        self.assertEqual(
            self.parsing["blocked_tables_by_object"](text)["shop"],
            {blocked: 2, "mgd-shop-ruleblock-30m": 3, "mgd-shop-ruleblock-120m": 1},
        )


if __name__ == "__main__":
    unittest.main()
