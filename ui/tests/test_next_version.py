"""The proxies as the next publish leaves them (pass 53)."""

from __future__ import annotations

import unittest
import unittest.mock
from datetime import UTC, datetime
from typing import Any

from haprion.config import Network, Vip
from haprion.objects import objects_result

from haprion_ui import db, next_version, objects

DOCUMENT = """schema: 1
name: {name}
hostnames: [{name}.example.com]
listen:
  protocol: http
routes:
  - path: /
    backend: web
backends:
  web:
    balance: roundrobin
    health:
      type: disabled
    servers:
      - host: {host}
        port: 8080
"""


def network(address: str = "192.0.2.10") -> Network:
    vip = Vip(name="web", address=address, source=None)
    return Network(vips={"web": vip}, default_vip="web", sources={}, networks={})


def document(name: str, host: str = "192.0.2.50") -> str:
    return DOCUMENT.format(name=name, host=host)


def row(name: str, **said: Any) -> db.ProxyDraft:
    facts: dict[str, Any] = {
        "cluster": "alpha",
        "object_id": name,
        "yaml": document(name, "192.0.2.60"),
        "base_version": 1,
        "base_hash": "a" * 40,
        "revision": 1,
        "updated_by": "admin",
        "updated_at": datetime(2026, 12, 31, tzinfo=UTC),
        "deleted": False,
        "stage": db.SAVED,
        **said,
    }
    return db.ProxyDraft(**facts)


class TheNextVersion(unittest.TestCase):
    def setUp(self) -> None:
        listed: Any = objects_result(
            {f"managed/proxies/{name}.yaml": document(name).encode() for name in ("blog", "shop")},
            "a" * 40,
            network=network(),
        )["objects"]
        self.stored = [view for view in map(objects.object_view, listed) if view is not None]

    def after(self, *layers: db.ProxyDraft, **options: Any) -> dict[str, str]:
        """Each proxy's name and server."""

        found = next_version.views(self.stored, layers, options.pop("on", network()), **options)
        return {view.name: view.document.split("host: ")[1].split("\n")[0] for view in found}

    def test_nothing_saved_is_the_newest_version_and_reads_nothing(self) -> None:
        with unittest.mock.patch.object(objects, "object_view") as read:
            found = next_version.views(self.stored, (), network())
        self.assertEqual(found, tuple(self.stored))
        read.assert_not_called()

    def test_what_is_saved_goes_out_and_a_draft_never_does(self) -> None:
        self.assertEqual(
            self.after(
                row("shop"), row("shop", yaml=document("shop", "192.0.2.99"), stage=db.DRAFT)
            ),
            {"blog": "192.0.2.50", "shop": "192.0.2.60"},
        )
        self.assertEqual(
            self.after(row("wiki", stage=db.DRAFT), row("blog", deleted=True, stage=db.DRAFT)),
            {"blog": "192.0.2.50", "shop": "192.0.2.50"},
        )

    def test_new_removed_and_renamed(self) -> None:
        self.assertEqual(
            self.after(row("wiki"), row("blog", yaml="", deleted=True)),
            {"shop": "192.0.2.50", "wiki": "192.0.2.60"},
        )
        self.assertEqual(
            self.after(row("store", replaces="shop")),
            {"blog": "192.0.2.50", "store": "192.0.2.60"},
        )

    def test_a_name_let_go_and_taken_in_one_publish_is_the_new_one_in_either_order(self) -> None:
        renamed, taken = row("store", replaces="shop"), row("shop")
        for layers in ((renamed, taken), (taken, renamed)):
            self.assertEqual(
                self.after(*layers),
                {"blog": "192.0.2.50", "shop": "192.0.2.60", "store": "192.0.2.60"},
            )

    def test_only_what_is_saved_is_read_again_unless_the_network_is_too(self) -> None:
        def addresses(**options: Any) -> dict[str, str | None]:
            found = next_version.views(
                self.stored, (row("shop"),), network("192.0.2.20"), **options
            )
            return {
                view.name: str(view.addresses.vip.address) if view.addresses is not None else None
                for view in found
            }

        self.assertEqual(addresses(), {"blog": "192.0.2.10", "shop": "192.0.2.20"})
        self.assertEqual(
            addresses(network_changed=True), {"blog": "192.0.2.20", "shop": "192.0.2.20"}
        )

    def test_one_that_cannot_be_read_is_there_with_its_problem(self) -> None:
        broken = document("shop").replace("protocol: http", "protocol: gopher")
        found = {
            view.name: view
            for view in next_version.views(self.stored, (row("shop", yaml=broken),), network())
        }
        self.assertFalse(found["shop"].readable)
        self.assertIn("protocol", found["shop"].problem or "")


if __name__ == "__main__":
    unittest.main()
