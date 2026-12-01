"""A list's remove page says one thing, and its route does what the page said (review 26-12-01, U3).

The path list's page said "No proxy names it" beside the proxies that did,
and over a usage that could not be told; the blocklist's *Remove* stayed
enabled while a cluster was unread, and the route refused it afterwards.
Four states for each list: free, named by a proxy, usage unknown, and the
queue taken by a certificate job.
"""

from __future__ import annotations

import re
import unittest
from collections.abc import Callable
from dataclasses import replace
from typing import Any
from unittest import mock

from haprion_ui import auth, db, jobs
from tests.test_blocklist_view import BlocklistRouteTestCase, blocklist_row
from tests.test_path_list_view import (
    KEY,
    NAMED,
    NOW,
    PathListRouteTestCase,
    list_row,
    objects_reading,
    site,
)

BUTTON = re.compile(r'<button class="danger-button" type="submit"( disabled)?>Remove')


def draft(cluster: str, name: str, document: str) -> db.ProxyDraft:
    return db.ProxyDraft(
        cluster=cluster,
        object_id=name,
        yaml=document,
        base_version=None,
        base_hash="a" * 40,
        revision=1,
        updated_by="admin",
        updated_at=NOW,
        deleted=False,
        stage="saved",
        replaces=None,
        base_document=None,
    )


class FourStates(unittest.TestCase):
    """Shared by both list types; each says how to arrange a state and what its page says."""

    address: str
    consequence: str
    named_by: str
    admin: Callable[[], Any]

    def arrange(self, state: str) -> None:
        raise NotImplementedError

    def page(self, state: str) -> str:
        busy = jobs.InFlight("Issuing certificate") if state == "busy" else None
        self.arrange(state)
        with mock.patch("haprion_ui.jobs.certificate_in_flight", return_value=busy):
            return str(self.admin().get(self.address).text)

    def confirm(self, state: str) -> Any:
        self.arrange(state)
        client = self.admin()
        return client.post(
            self.address,
            data={
                auth.CSRF_FIELD: auth.csrf_token(client.cookies[auth.SESSION_COOKIE]),
                "idempotency_key": KEY,
                "expected_revision": "1",
            },
            follow_redirects=False,
        )

    def enabled(self, page: str) -> bool:
        found = BUTTON.search(page)
        if found is None:
            raise AssertionError("the page has no Remove button")
        return found.group(1) is None

    def test_a_free_list_says_what_removing_does_and_may_go(self) -> None:
        page = self.page("free")
        self.assertIn(self.consequence, page)
        self.assertNotIn("warning-text", page)
        self.assertTrue(self.enabled(page))
        self.assertEqual(self.confirm("free").status_code, 303)

    def test_a_named_list_says_who_and_nothing_else(self) -> None:
        page = self.page("in_use")
        self.assertIn(self.named_by, page)
        self.assertNotIn(self.consequence, page)
        self.assertFalse(self.enabled(page))
        response = self.confirm("in_use")
        self.assertEqual(response.status_code, 409)
        self.assertIn(self.named_by, response.text)

    def test_an_unknown_usage_is_said_and_holds_the_button(self) -> None:
        page = self.page("unknown")
        self.assertIn("alpha could not be read", page)
        self.assertNotIn(self.consequence, page)
        self.assertFalse(self.enabled(page))
        self.assertEqual(self.confirm("unknown").status_code, 409)

    def test_a_taken_queue_holds_the_button_of_a_free_list(self) -> None:
        page = self.page("busy")
        self.assertIn(self.consequence, page)
        self.assertIn("Wait for it to finish", page)
        self.assertFalse(self.enabled(page))


class APathListsRemovePage(FourStates, PathListRouteTestCase):
    address = "/settings/path-lists/scanners/remove"
    consequence = "No proxy names it, so no version changes."
    named_by = "api on alpha"

    def arrange(self, state: str) -> None:
        self.lists = [list_row()]
        self.object_rows = [objects_reading("alpha", {})]
        self.drafts = []
        if state == "in_use":
            self.drafts = [draft("alpha", "api", site("api", NAMED))]
        elif state == "unknown":
            self.object_rows = [
                replace(objects_reading("alpha", {}), outcome="failed", poll_error="timed out")
            ]


class ABlocklistsRemovePage(FourStates, BlocklistRouteTestCase):
    address = "/settings/blocklists/community/remove"
    consequence = "The list is no longer fetched"
    named_by = "ssh on alpha"

    def arrange(self, state: str) -> None:
        self.blocklists = [blocklist_row()]
        self.object_rows = [objects_reading("alpha", {})]
        self.drafts = []
        if state == "in_use":
            self.drafts = [
                draft(
                    "alpha",
                    "ssh",
                    "name: ssh\nlisten: {protocol: tcp, port: 22}\n"
                    "deny_from: {mode: deny, sources: [community]}\n",
                )
            ]
        elif state == "unknown":
            self.object_rows = [
                replace(objects_reading("alpha", {}), outcome="failed", poll_error="timed out")
            ]


#
# The shared tests run for each list type, not on their own.
#
del FourStates
