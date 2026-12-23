"""An exact name let go that a subdomain answers from then on is said before the publish (B635, 27)."""

from __future__ import annotations

import re
import unittest
from collections.abc import Sequence
from dataclasses import replace
from types import SimpleNamespace
from typing import Any
from unittest import mock

from haprion.config import Network, Vip

from haprion_ui.name_takeover import Takeover, takeovers
from haprion_ui.objects import ObjectView
from tests.test_editor_page import COMMIT, NETWORK, OBJECTS, SHOP, EditorTestCase
from tests.test_package import row

VIPS = {
    "main": Vip(name="main", address="192.0.2.20", source=None),
    "second": Vip(name="second", address="192.0.2.21", source=None),
}
DESCRIBED = Network(vips=VIPS, default_vip="main", sources={}, networks={})


def document(name: str, *hostnames: str, vip: str = "") -> str:
    listed = "\n".join(f'- "{hostname}"' for hostname in hostnames)
    text = SHOP.replace("name: shop", f"name: {name}").replace("- shop.example.com", listed)
    text = text.replace("  web:\n", f"  {name}-web:\n").replace(
        "backend: web", f"backend: {name}-web"
    )
    return text.replace("protocol: http\n", f"protocol: http\n  vip: {vip}\n") if vip else text


def stored(name: str, *hostnames: str, vip: str = "") -> ObjectView:
    text = document(name, *hostnames, vip=vip)
    return ObjectView(
        name=name,
        document=text,
        readable=True,
        problem=None,
        protocol="http",
        hostnames=hostnames,
        line_count=len(text.splitlines()),
        ports=(80,),
    )


def saved(name: str, *hostnames: str, replaces: str | None = None, vip: str = "") -> Any:
    return SimpleNamespace(
        object_id=name,
        yaml=document(name, *hostnames, vip=vip) if hostnames else "",
        deleted=not hostnames,
        replaces=replaces,
    )


PORTAL = stored("portal", "*.apps.example.com")
OLD = stored("old-app", "old.apps.example.com", "old.example.net")


class WhoAnswersANameLetGo(unittest.TestCase):
    def found(
        self, views: Sequence[ObjectView], *rows: Any, network: Network | None = DESCRIBED
    ) -> dict[str, tuple[Takeover, ...]]:
        return dict(takeovers(views, rows, network))

    TAKEN = (Takeover("old.apps.example.com", "portal"),)

    def test_a_removed_proxy_s_name_under_a_subdomain_is_taken_over(self) -> None:
        self.assertEqual(self.found([PORTAL, OLD], saved("old-app")), {"old-app": self.TAKEN})

    def test_one_name_taken_out_is_enough(self) -> None:
        self.assertEqual(
            self.found([PORTAL, OLD], saved("old-app", "old.example.net")),
            {"old-app": self.TAKEN},
        )

    def test_a_rename_that_drops_it_is_said_on_the_new_name(self) -> None:
        self.assertEqual(
            self.found([PORTAL, OLD], saved("new-app", "old.example.net", replaces="old-app")),
            {"new-app": self.TAKEN},
        )

    def test_a_name_that_is_kept_or_moved_goes_nowhere(self) -> None:
        for what, rows in (
            ("kept", [saved("old-app", "old.apps.example.com")]),
            ("renamed", [saved("new-app", "old.apps.example.com", replaces="old-app")]),
            ("moved", [saved("old-app"), saved("other", "old.apps.example.com")]),
        ):
            with self.subTest(what):
                self.assertEqual(self.found([PORTAL, OLD], *rows), {})

    def test_the_subdomain_removed_in_the_same_publish_takes_nothing(self) -> None:
        self.assertEqual(self.found([PORTAL, OLD], saved("old-app"), saved("portal")), {})

    def test_a_subdomain_saved_in_the_same_publish_takes_it(self) -> None:
        self.assertEqual(
            self.found([OLD], saved("old-app"), saved("portal", "*.apps.example.com")),
            {"old-app": self.TAKEN},
        )

    def test_a_subdomain_on_another_address_or_port_takes_nothing(self) -> None:
        elsewhere = stored("portal", "*.apps.example.com", vip="second")
        self.assertEqual(self.found([elsewhere, OLD], saved("old-app")), {})
        https = replace(
            PORTAL,
            document=PORTAL.document.replace(
                "protocol: http\n", "protocol: https\n  certificate: apps\n"
            ),
        )
        self.assertEqual(self.found([https, OLD], saved("old-app")), {})

    def test_the_star_is_one_label(self) -> None:
        deep = stored("deep", "a.b.apps.example.com", "apps.example.com")
        self.assertEqual(self.found([PORTAL, deep], saved("deep")), {})

    def test_its_own_subdomain_is_no_other_receiver(self) -> None:
        both = stored("portal", "*.apps.example.com", "old.apps.example.com")
        self.assertEqual(self.found([both], saved("portal", "*.apps.example.com")), {})

    def test_an_address_that_is_not_known_is_said_as_not_certain(self) -> None:
        self.assertEqual(
            self.found([PORTAL, OLD], saved("old-app"), network=None),
            {"old-app": (Takeover("old.apps.example.com", "portal", certain=False),)},
        )

    def test_a_document_nobody_can_read_says_nothing(self) -> None:
        broken = saved("old-app", "old.example.net")
        broken.yaml = "schema: 1\nname: ["
        self.assertEqual(self.found([PORTAL, OLD], broken), {})


class ThePagesSayIt(EditorTestCase):
    LINE = re.compile(
        r'old\.apps\.example\.com</span> <span class="warning-text">will be answered by '
        r'<a href="/proxies/alpha/portal">portal</a></span>'
    )

    def setUp(self) -> None:
        super().setUp()
        self.rows: list[Any] = []
        entries = [
            {
                "name": view.name,
                "document": view.document,
                "readable": True,
                "problem": None,
                "protocol": "http",
                "hostnames": list(view.hostnames),
            }
            for view in (PORTAL, OLD)
        ]
        listed = replace(OBJECTS, result={"commit": COMMIT, "objects": entries})
        for target, answer in (
            ("cluster_objects", lambda _c, **_kw: [listed]),
            ("cluster_networks", lambda _c, **_kw: [NETWORK]),
            ("cluster_drafts", lambda _c, _cluster: list(self.rows)),
        ):
            patch = mock.patch(f"haprion_ui.db.{target}", side_effect=answer)
            patch.start()
            self.addCleanup(patch.stop)

    def test_versions_and_the_dashboard_say_it_under_the_change(self) -> None:
        self.rows = [row("old-app", yaml="", deleted=True, base_document=OLD.document)]
        client = self.editor()
        for page in ("/history", "/"):
            with self.subTest(page):
                self.assertRegex(client.get(page).text, self.LINE)

    def test_the_removal_says_what_happens_to_each_name(self) -> None:
        page = self.editor().get("/proxies/alpha/old-app/remove").text
        self.assertRegex(page, self.LINE)
        self.assertIn("<li>old.example.net stops being served.</li>", page)

    def test_a_removal_whose_name_is_saved_on_another_proxy_names_that_one(self) -> None:
        self.rows = [row("other", yaml=document("other", "old.example.net"), base_document="")]
        page = self.editor().get("/proxies/alpha/old-app/remove").text
        self.assertRegex(page, r'old\.example\.net</span> [^\n]*/proxies/alpha/other">other</a>')
        self.assertNotIn("being served.</li>", page)


if __name__ == "__main__":
    unittest.main()
