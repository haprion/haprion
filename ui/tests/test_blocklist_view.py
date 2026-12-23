"""*Blocklists* in the interface (B496, 13; B500): the poller's reading and where it is said.

Pinned here: the poller asks what the refresh timer last did in the manager's
readings call and writes it whole, and a reading that did not answer leaves
the rows as they were rather than saying nothing was ever fetched. The form
holds a list to the engine's own rule and never draws a secret back; a save
stores the row and queues its apply job together; a removal is refused while
an object names the list; and `haprion-blocklists` plans the same changes the
form would make.
"""

from __future__ import annotations

import contextlib
import json
import os
import stat as stat_module
import subprocess
import tempfile
import unittest
from collections.abc import Mapping
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest import mock
from uuid import UUID, uuid4

from haprion import blocklist_store, blocklists
from haprion.blocklist_check import AddressCheck, CheckError, Listed, Tested
from haprion.dns_profile_keys import generate, render_public_key

from haprion_ui import (
    attention,
    auth,
    blocklist_apply,
    blocklist_form,
    db,
    editor,
    finished_change,
    poller,
    preview,
)
from haprion_ui.templates import STATIC_DIRECTORY
from tests.test_login import LoginTestCase, configuration
from tests.test_poller import document
from tests.test_queue_route import queued

GUARD = "sample-secret-never-echoed"
KEY = str(uuid4())
NOW = datetime(2026, 11, 12, 8, 0, tzinfo=UTC)


def blocklist_row(**overrides: Any) -> db.Blocklist:
    fields: dict[str, Any] = {
        "name": "community",
        "description": "",
        "url": "https://lists.example.com/community.txt",
        "auth": "none",
        "username": "",
        "every_hours": 24,
        "excepts": [],
        "key_id": None,
        "revision": 1,
        "created_at": NOW,
        "updated_at": NOW,
        "updated_by": "admin",
    }
    return db.Blocklist(**{**fields, **overrides})


def state_row(**overrides: Any) -> db.BlocklistState:
    fields: dict[str, Any] = {
        "name": "community",
        "fetched_at": NOW,
        "attempted_at": NOW,
        "failed_at": None,
        "error": "",
        "entries": 14812,
        "skipped": 2,
        "seen_at": NOW,
    }
    return db.BlocklistState(**{**fields, **overrides})


class Pool:
    def connection(self) -> Any:
        return contextlib.nullcontext(mock.Mock())


def manager_readings(states: Any, *, exit_code: int = 0, files: Any = None) -> Any:
    """The readings helper answering the certificates and, as given, the blocklists' state."""

    asked: list[Mapping[str, Any]] = []

    def run(cluster: str | None, request_id: str, reads: Mapping[str, Any]) -> Any:
        asked.append(reads)
        certs = document(
            "cert_list",
            result={"interface_served": None, "registry": {"certificates": [], "receivers": []}},
            cluster=None,
            request_id=request_id,
        )
        answer = (
            document("blocklist_states", result=states, cluster=None, request_id=request_id)
            if states is not None
            else None
        )
        listed = (
            document("list_files", result=files, cluster=None, request_id=request_id)
            if files is not None
            else None
        )
        outer = document(
            "readings",
            result={
                "reads": {
                    "cert_list": {"exit_code": 0, "envelope": certs, "stderr": ""},
                    "blocklist_states": {"exit_code": exit_code, "envelope": answer, "stderr": ""},
                    "list_files": {
                        "exit_code": 0 if files is not None else 74,
                        "envelope": listed,
                        "stderr": "",
                    },
                }
            },
            cluster=None,
            request_id=request_id,
        )
        return subprocess.CompletedProcess([], 0, json.dumps(outer), "")

    run.asked = asked  # type: ignore[attr-defined]
    return run


STATES = {
    "lists": [
        {
            "name": "community",
            "fetched_at": "2026-11-12T06:00:02Z",
            "attempted_at": "2026-11-12T06:00:02Z",
            "failed_at": None,
            "error": "",
            "entries": 14812,
            "skipped": 2,
        },
        {
            "name": "drop",
            "fetched_at": None,
            "attempted_at": "2026-11-12T06:00:01Z",
            "failed_at": "2026-11-12T06:00:01Z",
            "error": "the source answered 503",
            "entries": 0,
            "skipped": 0,
        },
    ]
}


class ThePollerReading(unittest.TestCase):
    def poll(self, run: Any) -> mock.Mock:
        with (
            mock.patch("haprion_ui.db.record_manager_certificates"),
            mock.patch("haprion_ui.db.replace_search_entries"),
            mock.patch("haprion_ui.db.record_blocklist_states") as recorded,
        ):
            self.assertTrue(poller.poll_manager(Pool(), run, blocklists=True))
        return recorded

    def test_is_asked_with_the_certificates_and_written_whole(self) -> None:
        run = manager_readings(STATES)
        recorded = self.poll(run)

        self.assertEqual(
            sorted(run.asked[0]),
            ["blocklist_states", "cert_list", "list_files", "vpatch_state"],
        )
        self.assertEqual(run.asked[0]["blocklist_states"], {})
        (states,) = recorded.call_args.args[1:]
        self.assertEqual([state.name for state in states], ["community", "drop"])
        self.assertEqual(states[0].fetched_at, datetime(2026, 11, 12, 6, 0, 2, tzinfo=UTC))
        self.assertEqual((states[0].entries, states[0].skipped), (14812, 2))
        self.assertIsNone(states[1].fetched_at)
        self.assertEqual(states[1].error, "the source answered 503")

    def test_a_held_version_is_recorded_with_its_time_its_entries_and_its_reach(self) -> None:
        """Review 26-12-12, A3: an older helper's reading, without `held`, is none held."""

        reading = {
            "lists": [
                {
                    **STATES["lists"][0],
                    "held": {
                        "at": "2026-11-12T06:00:02Z",
                        "entries": 9000,
                        "reach": "IPv4 addresses grew from 15 to 120",
                    },
                },
                STATES["lists"][1],
            ]
        }
        (states,) = self.poll(manager_readings(reading)).call_args.args[1:]

        self.assertEqual(
            (states[0].held_at, states[0].held_entries, states[0].held_reach),
            (
                datetime(2026, 11, 12, 6, 0, 2, tzinfo=UTC),
                9000,
                "IPv4 addresses grew from 15 to 120",
            ),
        )
        self.assertIsNone(states[1].held_at)

    def test_a_reading_that_did_not_answer_leaves_the_rows(self) -> None:
        recorded = self.poll(manager_readings(None, exit_code=74))
        recorded.assert_not_called()

    def test_the_files_root_keeps_are_asked_with_the_known_lists_and_written_whole(self) -> None:
        """Review 26-11-24, PW02."""

        files = {
            "path_lists": [
                {"name": "scanners", "revision": 3, "digest": "a" * 64},
                {
                    "name": "taken",
                    "revision": 1,
                    "digest": "b" * 64,
                    "description": "",
                    "paths": ["/.env"],
                },
            ],
            "blocklists": [{"name": "community", "revision": 2, "digest": "c" * 64}],
        }
        run = manager_readings(STATES, files=files)
        with (
            mock.patch("haprion_ui.db.record_manager_certificates"),
            mock.patch("haprion_ui.db.replace_search_entries"),
            mock.patch("haprion_ui.db.record_blocklist_states"),
            mock.patch("haprion_ui.db.path_list_names", return_value=["scanners"]),
            mock.patch("haprion_ui.db.record_list_files") as recorded,
        ):
            self.assertTrue(poller.poll_manager(Pool(), run, blocklists=True))

        self.assertEqual(run.asked[0]["list_files"], {"known_path_lists": ["scanners"]})
        (written,) = recorded.call_args.args[1:]
        self.assertEqual(
            [(f.kind, f.name, f.revision) for f in written],
            [
                ("path_list", "scanners", 3),
                ("path_list", "taken", 1),
                ("blocklist", "community", 2),
            ],
        )
        self.assertEqual(written[1].paths, ["/.env"])
        self.assertIsNone(written[0].paths)

    def test_files_that_were_not_read_leave_the_rows(self) -> None:
        with (
            mock.patch("haprion_ui.db.record_manager_certificates"),
            mock.patch("haprion_ui.db.replace_search_entries"),
            mock.patch("haprion_ui.db.record_blocklist_states"),
            mock.patch("haprion_ui.db.path_list_names", return_value=[]),
            mock.patch("haprion_ui.db.record_list_files") as recorded,
        ):
            poller.poll_manager(Pool(), manager_readings(STATES), blocklists=True)
        recorded.assert_not_called()

    def test_without_the_flag_it_is_not_asked(self) -> None:
        run = manager_readings(STATES)
        with (
            mock.patch("haprion_ui.db.record_manager_certificates"),
            mock.patch("haprion_ui.db.replace_search_entries"),
            mock.patch("haprion_ui.db.record_blocklist_states") as recorded,
        ):
            poller.poll_manager(Pool(), run)

        self.assertEqual(sorted(run.asked[0]), ["cert_list"])
        recorded.assert_not_called()


class TheForm(unittest.TestCase):
    def test_a_list_is_held_to_the_engine_s_rule(self) -> None:
        good = blocklist_form.Form(name="community", url="https://lists.example.com/l.txt")
        self.assertEqual(blocklist_form.checked(good).every_hours, 24)
        cases = (
            (replace(good, name="Community"), "name is lowercase"),
            (replace(good, url="http://lists.example.com/l.txt"), "must start with https://"),
            (replace(good, every_hours="6"), "Fetch every is 1, 2, 4, 8, 12 or 24 hours."),
            (replace(good, every_hours="x"), "Fetch every is 1, 2, 4, 8, 12 or 24 hours."),
            (replace(good, excepts="192.0.2.10\n0.0.0.0/0"), "entire address family"),
            (replace(good, auth="basic"), "Basic authorization needs a username"),
            (
                replace(
                    good, excepts="".join(f"198.51.{n // 256}.{n % 256}\n" for n in range(257))
                ),
                "Except holds at most 256 entries.",
            ),
        )
        for form, said in cases:
            with self.subTest(said=said):
                with self.assertRaises(blocklist_form.FormProblem) as caught:
                    blocklist_form.checked(form)
                self.assertIn(said, str(caught.exception))
                self.assertFalse(str(caught.exception)[0].islower())

    def test_an_empty_secret_keeps_the_stored_one_until_the_source_changes(self) -> None:
        stored = blocklist_row(auth="basic", username="svc-app", key_id="0123456789abcdef")
        basic = blocklist_form.Form(auth="basic", username="svc-app", url=stored.url)
        self.assertEqual(blocklist_form.secret_choice(basic, stored), ("", True))
        with self.assertRaisesRegex(
            blocklist_form.FormProblem, "Password must be typed again when the URL changes"
        ):
            blocklist_form.secret_choice(
                replace(basic, url="https://other.example.net/community.txt"), stored
            )
        with self.assertRaisesRegex(
            blocklist_form.FormProblem, "Password must be typed again when the username changes"
        ):
            blocklist_form.secret_choice(replace(basic, username="someone"), stored)
        self.assertEqual(
            blocklist_form.secret_choice(replace(basic, secret=GUARD), stored), (GUARD, False)
        )
        with self.assertRaisesRegex(blocklist_form.FormProblem, "Token is needed for Bearer"):
            blocklist_form.secret_choice(blocklist_form.Form(auth="bearer", url=stored.url), stored)
        with self.assertRaisesRegex(blocklist_form.FormProblem, "Password is needed"):
            blocklist_form.secret_choice(basic, None)
        self.assertEqual(blocklist_form.secret_choice(blocklist_form.Form(), stored), ("", False))

    def test_the_posted_secret_and_username_follow_the_authorization(self) -> None:
        form = blocklist_form.from_posted(
            {"name": "community", "auth": "none", "username": "x", "secret": GUARD}, None
        )
        self.assertEqual((form.username, form.secret), ("", ""))
        renamed = blocklist_form.from_posted({"name": "other"}, blocklist_row())
        self.assertEqual(renamed.name, "community")
        self.assertNotIn(
            GUARD, repr(blocklist_form.from_posted({"auth": "bearer", "secret": GUARD}, None))
        )


class TheCardRows(unittest.TestCase):
    def rows(self, state: db.BlocklistState | None, **overrides: Any) -> blocklist_form.Row:
        (row,) = blocklist_form.rows(
            [blocklist_row(**overrides)], [state] if state else [], {}, writes=True
        )
        return row

    def test_a_fetched_list_says_its_count_its_excepts_and_when(self) -> None:
        row = self.rows(state_row(), excepts=["192.0.2.10", "partner-sites", "198.51.100.0/24"])
        self.assertEqual(row.source, "lists.example.com")
        self.assertEqual(row.every, "24 h")
        self.assertEqual(row.addresses, "14 812 · 2 skipped · 3 excepted")
        self.assertEqual(row.fetched_tone, "")
        self.assertEqual(row.href, "/settings/blocklists/community/edit")

    def test_a_failed_fetch_says_the_list_kept_and_why_in_its_title(self) -> None:
        failed = NOW + timedelta(hours=12)
        row = self.rows(
            state_row(attempted_at=failed, failed_at=failed, error="the source answered 503")
        )
        self.assertTrue(row.fetched.startswith("Failed · kept "), row.fetched)
        self.assertEqual(row.fetched_tone, "warning")
        self.assertIn("the source answered 503", row.fetched_title)

    def test_a_held_version_says_how_far_it_grew_and_offers_accept(self) -> None:
        """Review 26-12-12, A3: the clusters keep the last one until someone accepts the new."""

        held = state_row(
            held_at=NOW, held_entries=9000, held_reach="IPv4 addresses grew from 15 to 120"
        )
        row = self.rows(held)
        self.assertEqual(
            (row.fetched, row.fetched_tone),
            ("Held: IPv4 addresses grew from 15 to 120; the last one is kept", "warning"),
        )
        self.assertEqual((row.button, row.held_at), ("accept", NOW.isoformat()))
        # A reader is told, and offered nothing.
        (read_only,) = blocklist_form.rows([blocklist_row()], [held], {}, writes=False)
        self.assertEqual(read_only.button, "")

    def test_never_fetched_is_said_and_holds_no_count(self) -> None:
        self.assertEqual(self.rows(None).fetched, "Not fetched yet")
        never = self.rows(state_row(fetched_at=None, failed_at=NOW, entries=0))
        self.assertEqual((never.fetched, never.addresses), ("Failed · never fetched", ""))

    def test_a_failed_apply_of_the_revision_links_to_its_job(self) -> None:
        job = queued(
            id=31,
            operation="blocklist_apply",
            cluster=None,
            payload={"name": "community", "revision": 2},
            state="failed",
        )
        (row,) = blocklist_form.rows(
            [blocklist_row(revision=2)], [state_row()], {"community": job}, writes=True
        )
        self.assertEqual((row.status, row.job_href), ("Apply failed", "/jobs/31"))
        (older,) = blocklist_form.rows(
            [blocklist_row(revision=3)], [state_row()], {"community": job}, writes=True
        )
        self.assertEqual(older.status, "")


def file_row(name: str = "community", **overrides: Any) -> db.ListFile:
    """What the poller read of root's definition of a list: by default the row `blocklist_row()` says."""

    fields: dict[str, Any] = {
        "kind": "blocklist",
        "name": name,
        "revision": 1,
        "digest": blocklist_form.row_digest(blocklist_row()),
        "description": None,
        "paths": None,
        "seen_at": NOW + timedelta(minutes=5),
    }
    return db.ListFile(**{**fields, **overrides})


class TheFilesOnTheManager(unittest.TestCase):
    """Review 26-11-24, PW02: the card says what root's definitions say of the database's rows."""

    def rows(
        self,
        lists: list[db.Blocklist],
        files: list[db.ListFile],
        read_at: datetime | None = NOW + timedelta(minutes=5),
        **jobs: db.Job,
    ) -> list[blocklist_form.Row]:
        return blocklist_form.rows(
            lists,
            [state_row()],
            jobs,
            {entry.name: entry for entry in files},
            writes=True,
            read_at=read_at,
        )

    def test_a_row_the_file_does_not_match_is_not_applied_with_its_button(self) -> None:
        (row,) = self.rows([blocklist_row(revision=3)], [file_row(revision=5)])
        self.assertEqual((row.status, row.button), ("Not applied", "apply_again"))

    def test_other_content_at_the_same_revision_is_not_applied(self) -> None:
        (row,) = self.rows([blocklist_row(every_hours=8)], [file_row()])
        self.assertEqual(row.status, "Not applied")

    def test_a_reading_of_empty_directories_leaves_the_row_not_applied(self) -> None:
        """PW02: a database restored on a new manager has rows and no files at all."""

        (row,) = self.rows([blocklist_row()], [])
        self.assertEqual((row.status, row.button), ("Not applied", "apply_again"))

    def test_before_the_first_reading_nothing_is_said(self) -> None:
        (row,) = self.rows([blocklist_row()], [], read_at=None)
        self.assertEqual((row.status, row.button), ("", ""))

    def test_a_matching_file_says_nothing(self) -> None:
        (row,) = self.rows([blocklist_row()], [file_row()])
        self.assertEqual((row.status, row.button), ("", ""))

    def test_a_file_without_a_row_is_only_on_the_manager_with_no_button(self) -> None:
        row, only = self.rows([blocklist_row()], [file_row(), file_row("kept", revision=2)])
        self.assertEqual(row.status, "")
        self.assertEqual(
            (only.name, only.status, only.button, only.href),
            ("kept", "Only on the manager", "", ""),
        )

    def test_an_apply_that_finished_after_the_reading_is_not_called_not_applied(self) -> None:
        done = queued(
            operation="blocklist_apply",
            cluster=None,
            payload={"name": "community", "revision": 3},
            state="done",
            finished_at=NOW + timedelta(minutes=10),
        )
        (row,) = self.rows([blocklist_row(revision=3)], [file_row(revision=2)], community=done)
        self.assertEqual(row.status, "")


def objects_reading(cluster: str, groups: dict[str, list[str]]) -> db.ClusterObjects:
    return db.ClusterObjects(
        cluster=cluster,
        observed_at=NOW,
        outcome="done",
        result={
            "objects": [
                {"name": name, "document": f"{name}.yaml", "readable": True, "groups": names}
                for name, names in groups.items()
            ]
        },
        warnings=[],
        error=None,
        poll_error=None,
    )


class BlocklistRouteTestCase(LoginTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.private_key, self.public_key = generate()
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.public_path = directory / f"{self.public_key.key_id}.pub"
        self.public_path.write_text(render_public_key(self.public_key))
        self.saved: list[dict[str, Any]] = []
        self.queued: list[dict[str, Any]] = []
        self.object_rows: list[db.ClusterObjects] = []
        self.network_rows: list[db.ClusterNetwork] = []
        self.drafts: list[db.ProxyDraft] = []

        def save(_c: object, **fields: Any) -> db.Blocklist:
            self.saved.append(fields)
            return blocklist_row(name=fields["name"], revision=(fields["previous"] or 0) + 1)

        def queue(_c: object, **fields: Any) -> db.Job:
            self.queued.append(fields)
            return queued(operation="blocklist_apply", cluster=None, payload=fields["payload"])

        for patch in (
            mock.patch("haprion_ui.db.save_blocklist", side_effect=save),
            mock.patch(
                "haprion_ui.db.next_definition_revision",
                side_effect=lambda _c, *, after=0: after + 1,
            ),
            mock.patch("haprion_ui.db.queue_job", side_effect=queue),
            mock.patch("haprion_ui.db.job_for_key", return_value=None),
            mock.patch("haprion_ui.db.job_state", return_value="done"),
            mock.patch(
                "haprion_ui.db.blocklist",
                side_effect=lambda _c, name: next(
                    (row for row in self.blocklists if row.name == name), None
                ),
            ),
            mock.patch(
                "haprion_ui.db.cluster_objects", side_effect=lambda _c: list(self.object_rows)
            ),
            mock.patch(
                "haprion_ui.db.cluster_networks", side_effect=lambda _c: list(self.network_rows)
            ),
            mock.patch("haprion_ui.db.cluster_changes", return_value={}),
            mock.patch("haprion_ui.db.live_drafts", side_effect=lambda _c, _l: list(self.drafts)),
            mock.patch("haprion_ui.pages.blocklists.APPLY_WAIT", 0.3),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def admin(self) -> Any:
        client = self.client(
            replace(
                configuration(), management_writes=True, dns_profiles_public_key=self.public_path
            )
        )
        self.sign_in(client)
        return client

    def post(self, client: Any, path: str = "/settings/blocklists/new", **fields: Any) -> Any:
        data: dict[str, Any] = {
            "name": "community",
            "url": "https://lists.example.com/community.txt",
            "auth": "basic",
            "username": "svc-app",
            "secret": GUARD,
            "every_hours": "24",
            "excepts": "192.0.2.10\npartner-sites\n",
            "action": "save",
            "idempotency_key": KEY,
            "expected_revision": "1",
            auth.CSRF_FIELD: auth.csrf_token(client.cookies[auth.SESSION_COOKIE]),
        }
        data.update(fields)
        return client.post(path, data=data, follow_redirects=False)


class TheSettingsCard(BlocklistRouteTestCase):
    def test_the_card_lists_each_list_and_offers_the_form(self) -> None:
        self.blocklists = [blocklist_row()]
        self.blocklist_states = [state_row()]
        page = self.admin().get("/settings").text

        self.assertIn('id="blocklists"', page)
        self.assertIn('href="/settings/blocklists/new"', page)
        self.assertIn("<code>lists.example.com</code>", page)
        self.assertIn("14 812", page)
        self.assertIn("Check address", page)

    def test_check_address_answers_under_the_heading(self) -> None:
        self.blocklists = [blocklist_row()]
        found = AddressCheck(
            address="203.0.113.7",
            lists=(Listed("community", "203.0.113.0/24", "2026-11-12T06:00:00Z", (), ("alpha",)),),
            unfetched=(),
        )
        with mock.patch(
            "haprion.blocklist_check_socket.check_address", return_value=found
        ) as asked:
            page = self.admin().get("/settings?address=203.0.113.7").text
        asked.assert_called_once_with("203.0.113.7")
        self.assertIn("203.0.113.7 is on community (203.0.113.0/24)", page)

        with mock.patch("haprion.blocklist_check_socket.check_address") as asked:
            page = self.admin().get("/settings?address=not-an-address").text
        asked.assert_not_called()
        self.assertIn("That is not an IPv4 or IPv6 address.", page)
        self.assertNotIn("Not-an-address", page)


class ApplyingABlocklistAgain(BlocklistRouteTestCase):
    def test_the_button_queues_the_stored_revision_and_the_card_offers_it(self) -> None:
        self.blocklists = [blocklist_row(revision=3)]
        self.blocklist_states = [state_row()]
        client = self.admin()
        self.files_read_at = NOW + timedelta(minutes=5)
        with mock.patch(
            "haprion_ui.db.list_files",
            side_effect=lambda _c, _k: [file_row(revision=5)],
        ):
            page = client.get("/settings").text
        self.assertIn("Not applied", page)
        self.assertIn('action="/settings/blocklists/community/apply-again"', page)

        response = client.post(
            "/settings/blocklists/community/apply-again",
            data={auth.CSRF_FIELD: auth.csrf_token(client.cookies[auth.SESSION_COOKIE])},
            follow_redirects=False,
        )
        self.assertEqual(response.status_code, 303)
        (job,) = self.queued
        self.assertEqual(job["payload"], {"name": "community", "revision": 3})
        forged = client.post(
            "/settings/blocklists/community/apply-again",
            data={auth.CSRF_FIELD: "forged"},
            follow_redirects=False,
        )
        self.assertEqual(forged.status_code, 403)


class AcceptingAHeldVersion(BlocklistRouteTestCase):
    def test_the_button_queues_the_held_version_by_its_time(self) -> None:
        """Review 26-12-12, A3."""

        self.blocklists = [blocklist_row(revision=3)]
        self.blocklist_states = [
            state_row(
                held_at=NOW, held_entries=9000, held_reach="IPv4 addresses grew from 15 to 120"
            )
        ]
        client = self.admin()
        page = client.get("/settings").text
        self.assertIn('action="/settings/blocklists/community/accept"', page)
        self.assertIn(f'name="held_at" value="{NOW.isoformat()}"', page)

        token = auth.csrf_token(client.cookies[auth.SESSION_COOKIE])
        response = client.post(
            "/settings/blocklists/community/accept",
            data={auth.CSRF_FIELD: token, "held_at": NOW.isoformat()},
            follow_redirects=False,
        )
        self.assertEqual(response.status_code, 303)
        (job,) = self.queued
        self.assertEqual(
            job["payload"], {"name": "community", "revision": 3, "accept": NOW.isoformat()}
        )
        for data, status in (
            ({auth.CSRF_FIELD: "forged", "held_at": NOW.isoformat()}, 403),
            ({auth.CSRF_FIELD: token, "held_at": "not a time"}, 409),
        ):
            with self.subTest(data=data):
                answer = client.post(
                    "/settings/blocklists/community/accept", data=data, follow_redirects=False
                )
                self.assertEqual(answer.status_code, status)
        self.assertEqual(len(self.queued), 1)


class SavingABlocklist(BlocklistRouteTestCase):
    def test_a_save_seals_the_secret_and_queues_its_apply_job(self) -> None:
        response = self.post(self.admin())

        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["location"], "/settings#blocklists")
        (saved,) = self.saved
        self.assertEqual(
            (saved["name"], saved["previous"], saved["auth"]), ("community", None, "basic")
        )
        self.assertEqual(saved["excepts"], ("192.0.2.10/32", "partner-sites"))
        self.assertEqual(saved["key_id"], self.public_key.key_id)
        self.assertNotIn(GUARD.encode(), saved["ciphertext"])
        secret = blocklist_store.open_secret(
            self.private_key,
            saved["ciphertext"],
            definition=blocklists.definition(
                name="community",
                url="https://lists.example.com/community.txt",
                every_hours=24,
                authorization="basic",
                username="svc-app",
            ),
            revision=1,
        )
        self.assertEqual(secret, GUARD)
        (job,) = self.queued
        self.assertEqual(job["operation"], "blocklist_apply")
        self.assertEqual(job["payload"], {"name": "community", "revision": 1})
        self.assertEqual(job["idempotency_key"], UUID(KEY))
        self.assertIn("queue_job", self.audit)
        self.assertNotIn(GUARD, repr(self.audit))

    def test_an_edit_keeps_the_stored_secret_when_none_is_typed(self) -> None:
        self.blocklists = [
            blocklist_row(auth="basic", username="svc-app", key_id="0" * 16, revision=4)
        ]
        response = self.post(
            self.admin(),
            "/settings/blocklists/community/edit",
            secret="",
            name="renamed",
            expected_revision="4",
        )

        self.assertEqual(response.status_code, 303)
        (saved,) = self.saved
        self.assertEqual(
            (saved["name"], saved["previous"], saved["keep_secret"]), ("community", 4, True)
        )
        self.assertIsNone(saved["ciphertext"])

    def test_a_new_url_needs_the_secret_typed_again_and_nothing_is_saved(self) -> None:
        self.blocklists = [
            blocklist_row(auth="basic", username="svc-app", key_id="0" * 16, revision=4)
        ]
        response = self.post(
            self.admin(),
            "/settings/blocklists/community/edit",
            secret="",
            url="https://other.example.net/community.txt",
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn("Password must be typed again when the URL changes.", response.text)
        self.assertEqual((self.saved, self.queued), ([], []))

    def test_a_new_list_past_the_most_settings_keeps_says_so(self) -> None:
        """Review 26-11-24, PWA03: the database had no limit, and `apply` takes 64."""

        with mock.patch("haprion_ui.db.save_blocklist", side_effect=db.BlocklistsFull(64)):
            response = self.post(self.admin())
        self.assertEqual(response.status_code, 409)
        self.assertIn("Settings keeps at most 64 blocklists. Remove one first.", response.text)
        self.assertEqual(self.queued, [])
        self.assertEqual(blocklist_apply.MAX_LISTS, blocklists.MAX_LISTS)

    def test_a_refusal_redraws_the_form_without_the_secret(self) -> None:
        response = self.post(self.admin(), url="http://lists.example.com/l.txt")

        self.assertEqual(response.status_code, 400)
        self.assertIn("must start with https://", response.text)
        self.assertNotIn(GUARD, response.text)
        self.assertEqual(self.saved, [])

    def test_a_name_a_cluster_has_as_a_group_is_refused_where_it_is_typed(self) -> None:
        self.network_rows = [
            db.ClusterNetwork(
                cluster="alpha",
                observed_at=NOW,
                outcome="done",
                result={"groups": [{"name": "community", "members": ["192.0.2.0/24"]}]},
                warnings=[],
                error=None,
                poll_error=None,
            )
        ]
        response = self.post(self.admin())

        self.assertEqual(response.status_code, 409)
        self.assertIn("the group community exists on alpha", response.text)
        self.assertEqual((self.saved, self.queued), ([], []))

    def test_a_busy_certificate_slot_keeps_nothing(self) -> None:
        with mock.patch("haprion_ui.db.queue_job", side_effect=db.CertificateBusy()):
            response = self.post(self.admin())
        self.assertEqual(response.status_code, 409)
        self.assertNotIn(GUARD, response.text)

    def test_test_fetches_as_the_form_holds_it_and_keeps_nothing(self) -> None:
        tested = Tested("community", "fetched", 14812, 2, ("192.0.2.10/32",), (), None)
        client = self.admin()
        with mock.patch("haprion.blocklist_check_socket.test", return_value=tested) as asked:
            drawn = self.post(client, action="test")
            answered = client.post(
                "/settings/blocklists/new",
                data={
                    "name": "community",
                    "url": "https://lists.example.com/community.txt",
                    "auth": "bearer",
                    "secret": GUARD,
                    "every_hours": "24",
                    "action": "test",
                    auth.CSRF_FIELD: auth.csrf_token(client.cookies[auth.SESSION_COOKIE]),
                },
                headers={"Accept": "application/json"},
            )

        self.assertEqual(asked.call_args_list[0].kwargs["secret"], GUARD)
        self.assertEqual(asked.call_args_list[0].kwargs["authorization"], "basic")
        self.assertEqual(drawn.status_code, 200)
        self.assertIn("14 812 addresses · 2 lines skipped or cut back", drawn.text)
        self.assertNotIn(GUARD, drawn.text)
        self.assertEqual(answered.status_code, 200)
        self.assertEqual(answered.json()["tone"], "healthy")
        self.assertIn("14 812 addresses", answered.json()["answer"])
        self.assertNotIn(GUARD, answered.text)
        self.assertEqual((self.saved, self.queued), ([], []))

    def test_a_test_that_cannot_fetch_says_why(self) -> None:
        with mock.patch(
            "haprion.blocklist_check_socket.test",
            side_effect=CheckError("unavailable", "the helper did not answer"),
        ):
            page = self.post(self.admin(), action="test").text
        self.assertIn("The test could not be run. Try again in a minute.", page)
        self.assertNotIn("helper", page.split("<main", 1)[-1])

    def test_a_failing_exception_text_does_not_reach_the_json_answer(self) -> None:
        client = self.admin()
        for error in (
            CheckError("unavailable", "socket /run/secret.sock: Traceback boom"),
            CheckError("odd_code", "leaky detail from the helper"),
        ):
            with mock.patch("haprion.blocklist_check_socket.test", side_effect=error):
                response = client.post(
                    "/settings/blocklists/new",
                    data={
                        "name": "community",
                        "url": "https://lists.example.com/community.txt",
                        "auth": "none",
                        "every_hours": "24",
                        "action": "test",
                        auth.CSRF_FIELD: auth.csrf_token(client.cookies[auth.SESSION_COOKIE]),
                    },
                    headers={"Accept": "application/json"},
                )
            self.assertEqual(response.json()["tone"], "critical")
            self.assertNotIn("boom", response.text)
            self.assertNotIn("leaky", response.text)
            self.assertNotIn("secret.sock", response.text)

    def test_a_form_problem_sends_the_script_back_to_the_page(self) -> None:
        client = self.admin()
        response = client.post(
            "/settings/blocklists/new",
            data={
                "name": "community",
                "url": "https://lists.example.com/community.txt",
                "auth": "none",
                "every_hours": "7",
                "action": "test",
                auth.CSRF_FIELD: auth.csrf_token(client.cookies[auth.SESSION_COOKIE]),
            },
            headers={"Accept": "application/json"},
        )
        self.assertTrue(response.json()["page"])
        self.assertNotIn("1, 6, 12", response.text)


class AButtonOnARemovedBlocklist(BlocklistRouteTestCase):
    def post_button(self, path: str, **fields: str) -> Any:
        client = self.admin()
        return client.post(
            f"/settings/blocklists/community/{path}",
            data={auth.CSRF_FIELD: auth.csrf_token(client.cookies[auth.SESSION_COOKIE]), **fields},
            follow_redirects=False,
        )

    def assert_gone(self, response: Any) -> None:
        self.assertEqual(response.status_code, 409)
        self.assertIn(
            "The blocklist is not there. It may have been removed while this page was open.",
            response.text,
        )
        self.assertIn('href="/settings#blocklists"', response.text)
        self.assertEqual((self.queued, self.saved), ([], []))

    def test_remove_says_it_was_removed_and_queues_nothing(self) -> None:
        self.blocklists = []
        self.assert_gone(self.post_button("remove", idempotency_key=KEY, expected_revision="1"))

    def test_its_live_pages_say_it_was_removed(self) -> None:
        # The edit and remove pages redraw while a certificate job runs; the
        # redraw reloads into this answer when the list went meanwhile.
        self.blocklists = []
        for page in ("edit", "remove"):
            with self.subTest(page=page):
                self.assert_gone(self.admin().get(f"/settings/blocklists/community/{page}"))

    def test_a_resend_of_a_finished_removal_goes_to_the_card(self) -> None:
        self.blocklists = []
        with mock.patch("haprion_ui.db.job_for_key", return_value=object()):
            response = self.post_button("remove", idempotency_key=KEY, expected_revision="1")
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["location"], "/settings#blocklists")
        self.assertEqual(self.queued, [])

    def test_apply_again_says_it_was_removed_and_queues_nothing(self) -> None:
        self.blocklists = []
        self.assert_gone(self.post_button("apply-again"))


class RemovingABlocklist(BlocklistRouteTestCase):
    def test_a_list_an_object_names_is_not_removed(self) -> None:
        self.blocklists = [blocklist_row()]
        self.object_rows = [objects_reading("alpha", {"web": ["community"], "api": []})]
        client = self.admin()
        page = client.get("/settings/blocklists/community/remove").text
        self.assertIn("community is under Denied in web on alpha", page)

        token = auth.csrf_token(client.cookies[auth.SESSION_COOKIE])
        response = client.post(
            "/settings/blocklists/community/remove",
            data={auth.CSRF_FIELD: token, "idempotency_key": KEY, "expected_revision": "1"},
            follow_redirects=False,
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(self.queued, [])

    def test_a_saved_change_or_draft_that_names_it_blocks_the_removal(self) -> None:
        self.blocklists = [blocklist_row()]
        self.object_rows = [objects_reading("alpha", {"web": []})]
        self.drafts = [
            db.ProxyDraft(
                cluster="alpha",
                object_id="ssh",
                yaml=(
                    "name: ssh\nlisten: {protocol: tcp, port: 22}\n"
                    "deny_from: {mode: deny, sources: [community]}\n"
                ),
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
        ]
        client = self.admin()
        response = client.post(
            "/settings/blocklists/community/remove",
            data={
                auth.CSRF_FIELD: auth.csrf_token(client.cookies[auth.SESSION_COOKIE]),
                "idempotency_key": KEY,
                "expected_revision": "1",
            },
        )
        self.assertEqual(response.status_code, 409)
        self.assertIn("ssh on alpha", response.text)
        self.assertEqual(self.queued, [])

    def test_a_cluster_that_could_not_be_read_keeps_the_list(self) -> None:
        self.blocklists = [blocklist_row()]
        failed = replace(objects_reading("alpha", {}), outcome="failed", poll_error="timed out")
        self.object_rows = [failed]
        client = self.admin()
        response = client.post(
            "/settings/blocklists/community/remove",
            data={
                auth.CSRF_FIELD: auth.csrf_token(client.cookies[auth.SESSION_COOKIE]),
                "idempotency_key": KEY,
                "expected_revision": "1",
            },
        )
        self.assertEqual(response.status_code, 409)
        self.assertIn(
            "alpha could not be read; try again when the poller has read it", response.text
        )
        self.assertEqual(self.queued, [])

    def test_an_unused_list_is_removed_by_its_job(self) -> None:
        self.blocklists = [blocklist_row(revision=3)]
        client = self.admin()
        token = auth.csrf_token(client.cookies[auth.SESSION_COOKIE])
        response = client.post(
            "/settings/blocklists/community/remove",
            data={auth.CSRF_FIELD: token, "idempotency_key": KEY, "expected_revision": "3"},
            follow_redirects=False,
        )
        self.assertEqual(response.status_code, 303)
        (job,) = self.queued
        self.assertEqual(job["payload"], {"name": "community", "revision": 3, "remove": True})


class AnOlderBlocklistPage(BlocklistRouteTestCase):
    """A page drawn from an older revision does not save or remove over a newer one (review 26-12-01, L2)."""

    def remove(self, revision: str) -> Any:
        client = self.admin()
        return client.post(
            "/settings/blocklists/community/remove",
            data={
                auth.CSRF_FIELD: auth.csrf_token(client.cookies[auth.SESSION_COOKIE]),
                "idempotency_key": KEY,
                "expected_revision": revision,
            },
            follow_redirects=False,
        )

    def test_a_second_tab_s_save_is_refused_and_keeps_what_was_typed(self) -> None:
        self.blocklists = [blocklist_row(revision=2)]
        response = self.post(
            self.admin(),
            "/settings/blocklists/community/edit",
            excepts="198.51.100.7\n",
            expected_revision="1",
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual((self.saved, self.queued), ([], []))
        self.assertIn(blocklist_form.CHANGED, response.text)
        self.assertIn("198.51.100.7", response.text)
        self.assertIn('name="expected_revision" value="2"', response.text)
        self.assertIn('href="/settings/blocklists/community/edit" target="_blank"', response.text)
        self.assertNotIn(GUARD, response.text)

    def test_a_form_without_a_revision_is_refused(self) -> None:
        self.blocklists = [blocklist_row()]
        response = self.post(
            self.admin(), "/settings/blocklists/community/edit", expected_revision=""
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(self.saved, [])

    def test_an_older_removal_is_refused(self) -> None:
        self.blocklists = [blocklist_row(revision=2)]
        response = self.remove("1")
        self.assertEqual(response.status_code, 409)
        self.assertEqual(self.queued, [])
        self.assertIn(blocklist_form.CHANGED, response.text)
        self.assertIn('name="expected_revision" value="2"', response.text)

    def test_a_list_removed_while_the_page_was_open_can_be_saved_again(self) -> None:
        self.blocklists = [blocklist_row(revision=1)]

        def gone(_c: object, **fields: Any) -> db.Blocklist:
            self.blocklists = []
            raise db.BlocklistChanged(fields["name"])

        with mock.patch("haprion_ui.db.save_blocklist", side_effect=gone):
            response = self.post(
                self.admin(), "/settings/blocklists/community/edit", excepts="198.51.100.7\n"
            )
        self.assertEqual(response.status_code, 409)
        self.assertIn(blocklist_form.GONE, response.text)
        self.assertIn('action="/settings/blocklists/new"', response.text)
        self.assertIn("198.51.100.7", response.text)

    def test_an_edit_of_a_list_that_is_already_gone_is_drawn_again_with_what_was_typed(
        self,
    ) -> None:
        # Review 26-12-03, L3: another tab, or `haprion-blocklists apply --prune`, removed it first.
        self.blocklists = []
        response = self.post(
            self.admin(), "/settings/blocklists/community/edit", excepts="198.51.100.7\n"
        )
        self.assertEqual(response.status_code, 409)
        self.assertIn(blocklist_form.GONE, response.text)
        self.assertIn('action="/settings/blocklists/new"', response.text)
        self.assertIn("198.51.100.7", response.text)
        self.assertIn('value="community"', response.text)
        self.assertEqual(self.saved, [])

    def test_test_on_a_list_that_is_already_gone_sends_the_form_as_a_page(self) -> None:
        # Review 26-12-03, L3: the Test button's script got the page where it
        # wanted JSON and said "The test got no answer". It is told to send the
        # form as a page, which says the list is gone and keeps what was typed.
        self.blocklists = []
        client = self.admin()
        response = client.post(
            "/settings/blocklists/community/edit",
            data={
                "name": "community",
                "url": "https://lists.example.com/community.txt",
                "auth": "none",
                "every_hours": "24",
                "action": "test",
                auth.CSRF_FIELD: auth.csrf_token(client.cookies[auth.SESSION_COOKIE]),
            },
            headers={"Accept": "application/json"},
            follow_redirects=False,
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(
            response.json(), {"tone": "critical", "answer": blocklist_form.GONE, "page": True}
        )
        self.assertEqual(self.saved, [])


class TheCommand(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def file(self, body: str) -> Path:
        path = self.directory / "blocklists.yaml"
        path.write_text(body)
        os.chmod(path, 0o600)
        return path

    def seen_as_readable_by_others(self, path: Path) -> Any:
        """Stat answers for `path` as a file others may read; the file itself stays 0600."""

        real = Path.stat

        def stat(self_: Path, *args: Any, **kwargs: Any) -> os.stat_result:
            found = real(self_, *args, **kwargs)
            if self_ != path:
                return found
            return os.stat_result((found.st_mode | stat_module.S_IROTH, *tuple(found)[1:]))

        return mock.patch.object(Path, "stat", stat)

    def test_a_file_is_read_by_the_engine_s_rule(self) -> None:
        found = blocklist_apply.read_file(
            self.file(
                "blocklists:\n"
                "  - name: community\n"
                "    url: https://lists.example.com/community.txt\n"
                "    every_hours: 24\n"
                "    authorization: bearer\n"
                f"    secret: {GUARD}\n"
                "    except: [192.0.2.10]\n"
            )
        )
        (wanted,) = found
        self.assertEqual(wanted.definition.excepts, ("192.0.2.10/32",))
        self.assertNotIn(GUARD, repr(wanted))

    def test_more_except_entries_than_the_database_takes_is_a_sentence(self) -> None:
        entries = "".join(f"      - 198.51.{n // 256}.{n % 256}\n" for n in range(257))
        body = (
            "blocklists:\n  - name: community\n    url: https://lists.example.com/l.txt\n"
            f"    every_hours: 24\n    except:\n{entries}"
        )
        with self.assertRaisesRegex(blocklist_apply.ApplyError, "at most 256 entries"):
            blocklist_apply.read_file(self.file(body))

    def test_a_secret_others_may_read_or_a_bad_list_is_refused(self) -> None:
        body = (
            "blocklists:\n  - name: community\n    url: https://lists.example.com/l.txt\n"
            f"    every_hours: 24\n    authorization: bearer\n    secret: {GUARD}\n"
        )
        path = self.file(body)
        with (
            self.seen_as_readable_by_others(path),
            self.assertRaisesRegex(blocklist_apply.ApplyError, "mode 0600"),
        ):
            blocklist_apply.read_file(path)
        self.assertEqual(len(blocklist_apply.read_file(path)), 1)
        with self.assertRaisesRegex(blocklist_apply.ApplyError, "1, 2, 4, 8, 12 or 24"):
            blocklist_apply.read_file(self.file(body.replace("every_hours: 24", "every_hours: 6")))
        with self.assertRaisesRegex(blocklist_apply.ApplyError, "unknown field: color"):
            blocklist_apply.read_file(self.file(body + "    color: red\n"))

    def plan(
        self, body: str, stored: list[db.Blocklist], latest: dict[str, db.Job], **options: Any
    ) -> Any:
        return blocklist_apply.plan(
            blocklist_apply.read_file(self.file(body)),
            {row.name: row for row in stored},
            latest,
            replace_secret=options.get("replace_secret", []),
            prune=options.get("prune", False),
        )

    def test_the_plan_creates_replaces_applies_again_and_prunes(self) -> None:
        body = (
            "blocklists:\n"
            "  - name: community\n    url: https://lists.example.com/community.txt\n    every_hours: 24\n"
            "  - name: drop\n    url: https://lists.example.com/drop.txt\n    every_hours: 12\n"
            "  - name: fresh\n    url: https://lists.example.com/fresh.txt\n    every_hours: 4\n"
        )
        done = queued(
            operation="blocklist_apply",
            cluster=None,
            payload={"name": "community", "revision": 1},
            state="done",
        )
        failed = queued(
            operation="blocklist_apply",
            cluster=None,
            payload={"name": "drop", "revision": 2},
            state="failed",
        )
        stored = [
            blocklist_row(),
            blocklist_row(
                name="drop", url="https://lists.example.com/drop.txt", every_hours=12, revision=2
            ),
            blocklist_row(name="old"),
        ]
        plan = self.plan(body, stored, {"community": done, "drop": failed}, prune=True)
        self.assertEqual(
            [(change.name, change.action) for change in plan.changes],
            [("drop", "apply"), ("fresh", "create"), ("old", "remove")],
        )
        self.assertEqual(plan.unchanged, ("community",))

        # The files, not the job history, say what is applied (review 26-11-24, PW02).
        files = {
            "community": file_row(revision=1),
            "elsewhere": file_row("elsewhere"),
            "drop": file_row("drop", revision=2, digest=blocklist_form.row_digest(stored[1])),
        }
        moved = blocklist_apply.plan(
            blocklist_apply.read_file(self.file(body)),
            {row.name: row for row in stored[:2]},
            {"community": done},
            {**files, "community": file_row(revision=7)},
            NOW + timedelta(minutes=5),
            replace_secret=[],
            prune=False,
        )
        self.assertEqual(
            [(change.name, change.action) for change in moved.changes],
            [("community", "apply"), ("fresh", "create")],
        )
        agreed = blocklist_apply.plan(
            blocklist_apply.read_file(self.file(body)),
            {row.name: row for row in stored[:2]},
            {"community": done},
            files,
            NOW + timedelta(minutes=5),
            replace_secret=[],
            prune=False,
        )
        self.assertEqual(
            [(change.name, change.action) for change in agreed.changes], [("fresh", "create")]
        )
        # Review 26-11-24, PW02: a reading of empty directories is a reading.
        emptied = blocklist_apply.plan(
            blocklist_apply.read_file(self.file(body)),
            {row.name: row for row in stored[:2]},
            {"community": done},
            {},
            NOW + timedelta(minutes=5),
            replace_secret=[],
            prune=False,
        )
        self.assertEqual(
            [(change.name, change.action) for change in emptied.changes],
            [("community", "apply"), ("drop", "apply"), ("fresh", "create")],
        )
        self.assertEqual(agreed.unchanged, ("community", "drop"))

        changed = self.plan(
            body.replace("every_hours: 24", "every_hours: 8"), stored[:1], {"community": done}
        )
        self.assertEqual(changed.changes[0].action, "replace")

    def test_the_stored_secret_is_kept_unless_asked_or_the_source_changes(self) -> None:
        stored = [blocklist_row(auth="bearer", key_id="0" * 16)]
        body = (
            "blocklists:\n  - name: community\n    url: https://lists.example.com/community.txt\n"
            f"    every_hours: 8\n    authorization: bearer\n    secret: {GUARD}\n"
        )
        kept = self.plan(body, stored, {}).changes[0]
        self.assertEqual((kept.action, kept.keep), ("replace", True))
        self.assertEqual(kept.wanted.secret, "")
        asked = self.plan(body, stored, {}, replace_secret=["community"]).changes[0]
        self.assertEqual((asked.keep, asked.wanted.secret), (False, GUARD))
        with self.assertRaisesRegex(blocklist_apply.ApplyError, "Password is needed"):
            self.plan(
                body.replace("bearer\n    secret: " + GUARD, "basic\n    username: svc-app"),
                stored,
                {},
            )
        moved = body.replace("lists.example.com/community", "lists.example.com/other")
        with self.assertRaisesRegex(
            blocklist_apply.ApplyError, "Token must be typed again when the URL changes; put it"
        ):
            self.plan(moved.replace(f"    secret: {GUARD}\n", ""), stored, {})
        sealed = self.plan(moved, stored, {}).changes[0]
        self.assertEqual((sealed.keep, sealed.wanted.secret), (False, GUARD))

    def test_a_changed_except_of_a_bearer_list_keeps_the_secret_the_file_carries(self) -> None:
        # BL01 by the terminal: the file carries `secret`, an Except line is added.
        stored = [blocklist_row(auth="bearer", key_id="0" * 16)]
        body = (
            "blocklists:\n  - name: community\n    url: https://lists.example.com/community.txt\n"
            f"    every_hours: 24\n    authorization: bearer\n    secret: {GUARD}\n"
            "    except: [192.0.2.10]\n"
        )
        change = self.plan(body, stored, {}).changes[0]
        self.assertEqual((change.action, change.keep, change.wanted.secret), ("replace", True, ""))


class TheListAsAGroup(unittest.TestCase):
    """B496, 13: a list is a group an object may name under Denied, and nowhere else."""

    def setUp(self) -> None:
        from tests.test_preview import PREVIEW_EDITOR, form

        self.cluster = replace(PREVIEW_EDITOR, blocklists=("community",))
        self.form = form

    def test_it_is_offered_under_denied_and_checked_by_the_generator(self) -> None:
        choices = editor.choices(self.cluster)
        self.assertEqual(choices["blocklists"], ["community"])
        self.assertEqual(choices["networks"], sorted(self.cluster.networks))
        self.assertIn("community", self.cluster.group_names)

        denied = editor.check(self.form(deny_from=("community",), deny_mode="deny"), self.cluster)
        self.assertIsNone(denied.problem)
        self.assertIn("community", denied.document)

        allowed = editor.check(self.form(allow_from=("community",)), self.cluster)
        self.assertIsNotNone(allowed.problem)

    def test_a_stored_object_naming_it_opens_with_it_chosen(self) -> None:
        written = editor.check(self.form(deny_from=("community",), deny_mode="deny"), self.cluster)
        fields = preview.form_from_document(written.document, networks=self.cluster.group_names)
        self.assertEqual(fields["deny_from"], ("community",))
        self.assertEqual(fields["deny_ranges"], "")

    def test_a_dns_object_never_carries_the_denied_it_did_not_show(self) -> None:
        for protocol in ("dns", "syslog"):
            with self.subTest(protocol=protocol):
                document = preview.build_document(
                    self.form(protocol=protocol, deny_from=("community",), certificate="")
                )
                self.assertNotIn("deny_from", document)
        self.assertIn("deny_from", preview.build_document(self.form(deny_from=("community",))))


class TheNetworkRow(unittest.TestCase):
    def test_says_the_count_and_when_or_that_it_was_not_fetched(self) -> None:
        listed = blocklist_form.network_rows(
            [blocklist_row(name="drop"), blocklist_row()], [state_row()]
        )
        self.assertEqual([row.name for row in listed], ["community", "drop"])
        self.assertTrue(listed[0].summary.startswith("Blocklist · 14 812 addresses · fetched "))
        self.assertEqual(listed[1].summary, "Blocklist · not fetched yet")


def object_document(protocol: str, deny: str = "") -> str:
    listen = {
        "http": "  protocol: http\n",
        "tcp": "  protocol: tcp\n  port: 2222\n",
        "dns": "  protocol: dns\n  port: 53\n",
    }[protocol]
    head = "hostnames: [app.example.com]\n" if protocol == "http" else ""
    routes = "routes:\n- path: /\n  backend: app\n" if protocol == "http" else "backend: app\n"
    return (
        f"schema: 1\nname: app\n{head}listen:\n{listen}{routes}"
        "backends:\n  app:\n    servers:\n    - host: 198.51.100.10\n      port: 8080\n"
        f"{deny}"
    )


class AddingToEveryObject(unittest.TestCase):
    def test_a_site_starts_by_looking_and_a_port_by_refusing(self) -> None:
        site = blocklist_form.with_list("community", "app", object_document("http"))
        self.assertIn("deny_from:\n  mode: log\n  sources:\n  - community", site)
        port = blocklist_form.with_list("community", "app", object_document("tcp"))
        self.assertIn("mode: deny", port)

    def test_a_list_joins_the_sources_once_and_dns_is_left_alone(self) -> None:
        denied = object_document("http", "deny_from:\n  mode: deny\n  sources: [office]\n")
        joined = blocklist_form.with_list("community", "app", denied)
        self.assertIn("- office\n  - community", joined)
        self.assertIn("mode: deny", joined)
        self.assertEqual(blocklist_form.with_list("community", "app", joined), joined)
        dns = object_document("dns")
        self.assertEqual(blocklist_form.with_list("community", "app", dns), dns)


class AChangeTheObjectAlreadyHasSavesNothing(unittest.TestCase):
    def test_apply_says_unchanged_and_writes_nothing(self) -> None:
        stored = mock.Mock(document="name: shop\n")
        stored.name = "shop"
        state = mock.Mock(stored=[stored], commit="abc", cluster="alpha")
        request = mock.MagicMock()
        work = mock.Mock(draft=None, saved=None)
        with (
            mock.patch("haprion_ui.finished_change.settled_work", return_value=work),
            mock.patch("haprion_ui.finished_change.state_reading"),
            mock.patch("haprion_ui.finished_change.load_written"),
            mock.patch("haprion_ui.finished_change.db.save_change") as written,
        ):
            applied = finished_change.apply(
                request,
                mock.Mock(username="admin"),
                state,
                name="shop",
                change=lambda document: document,
                detail={},
            )

        self.assertEqual(applied, finished_change.Applied(None, False))
        written.assert_not_called()


class AddToAllObjectsRoute(BlocklistRouteTestCase):
    def test_a_list_removed_while_the_page_was_open_is_said_and_nothing_is_saved(self) -> None:
        self.blocklists = []
        client = self.admin()
        with mock.patch("haprion_ui.finished_change.apply") as saved:
            response = client.post(
                "/settings/blocklists/community/add-to-proxies",
                data={
                    auth.CSRF_FIELD: auth.csrf_token(client.cookies[auth.SESSION_COOKIE]),
                    "clusters": "alpha",
                },
            )
        self.assertEqual(response.status_code, 409)
        self.assertIn(
            "The blocklist is not there. It may have been removed while this page was open.",
            response.text,
        )
        self.assertIn('href="/settings#blocklists"', response.text)
        saved.assert_not_called()

    def test_each_object_is_a_saved_change_and_a_draft_is_said(self) -> None:
        self.blocklists = [blocklist_row()]
        self.blocklist_states = [state_row()]
        views = [
            mock.Mock(name="v1", protocol="http"),
            mock.Mock(name="v2", protocol="dns"),
            mock.Mock(name="v3", protocol="tcp"),
        ]
        for view, name in zip(views, ("shop", "resolver", "ssh"), strict=True):
            view.name = name
        state = mock.Mock(stored=views, cluster="alpha")
        answers = {
            "shop": finished_change.Applied(None, True),
            "ssh": finished_change.Applied(
                "ssh has a draft. Save or discard it in the editor first.", False
            ),
        }
        client = self.admin()
        with (
            mock.patch("haprion_ui.pages.blocklists.listed_clusters", return_value=("alpha",)),
            mock.patch("haprion_ui.pages.blocklists.editor_state", return_value=state),
            mock.patch(
                "haprion_ui.finished_change.apply",
                side_effect=lambda *_a, name, **_k: answers[name],
            ) as saved,
        ):
            page = client.post(
                "/settings/blocklists/community/add-to-proxies",
                data={
                    auth.CSRF_FIELD: auth.csrf_token(client.cookies[auth.SESSION_COOKIE]),
                    "clusters": "alpha",
                },
            ).text

        self.assertEqual([call.kwargs["name"] for call in saved.call_args_list], ["shop", "ssh"])
        self.assertEqual(saved.call_args_list[0].kwargs["detail"], {"blocklist_added": "community"})
        self.assertIn("Added to 1 proxy, saved for the next publish.", page)
        self.assertIn("ssh has a draft", page)
        self.assertIn('href="/proxies?cluster=alpha"', page)

    def test_an_object_that_already_has_the_list_is_not_counted_as_added(self) -> None:
        """PL03: it said "Added to N proxies" and offered Publish for a change that saved nothing."""

        self.blocklists = [blocklist_row()]
        self.blocklist_states = [state_row()]
        views = [mock.Mock(protocol="http"), mock.Mock(protocol="tcp")]
        for view, name in zip(views, ("shop", "ssh"), strict=True):
            view.name = name
        client = self.admin()
        with (
            mock.patch("haprion_ui.pages.blocklists.listed_clusters", return_value=("alpha",)),
            mock.patch(
                "haprion_ui.pages.blocklists.editor_state",
                return_value=mock.Mock(stored=views, cluster="alpha"),
            ),
            mock.patch(
                "haprion_ui.finished_change.apply",
                return_value=finished_change.Applied(None, False),
            ),
        ):
            page = client.post(
                "/settings/blocklists/community/add-to-proxies",
                data={
                    auth.CSRF_FIELD: auth.csrf_token(client.cookies[auth.SESSION_COOKIE]),
                    "clusters": "alpha",
                },
            ).text

        self.assertIn("Every proxy already has it.", page)
        self.assertNotIn("Added to", page)
        self.assertNotIn("Publish", page)

    def test_a_cluster_without_a_proxy_that_can_hold_it_says_so(self) -> None:
        self.blocklists = [blocklist_row()]
        self.blocklist_states = [state_row()]
        client = self.admin()
        with (
            mock.patch("haprion_ui.pages.blocklists.listed_clusters", return_value=("alpha",)),
            mock.patch(
                "haprion_ui.pages.blocklists.editor_state",
                return_value=mock.Mock(stored=[], cluster="alpha"),
            ),
        ):
            page = client.post(
                "/settings/blocklists/community/add-to-proxies",
                data={
                    auth.CSRF_FIELD: auth.csrf_token(client.cookies[auth.SESSION_COOKIE]),
                    "clusters": "alpha",
                },
            ).text

        self.assertIn("No http, https or tcp proxy.", page)
        self.assertNotIn("Every proxy already has it.", page)

    def test_a_list_never_fetched_is_not_added(self) -> None:
        self.blocklists = [blocklist_row()]
        self.blocklist_states = [state_row(fetched_at=None, attempted_at=None)]
        client = self.admin()
        with (
            mock.patch("haprion_ui.pages.blocklists.listed_clusters", return_value=("alpha",)),
            mock.patch("haprion_ui.finished_change.apply") as saved,
        ):
            response = client.post(
                "/settings/blocklists/community/add-to-proxies",
                data={
                    auth.CSRF_FIELD: auth.csrf_token(client.cookies[auth.SESSION_COOKIE]),
                    "clusters": "alpha",
                },
            )

        self.assertEqual(response.status_code, 409)
        self.assertIn("community has not been fetched yet", response.text)
        saved.assert_not_called()

    def test_only_the_chosen_clusters_are_changed(self) -> None:
        """26-11-14: a list of public addresses is of no use on a cluster of private clients."""

        self.blocklists = [blocklist_row()]
        self.blocklist_states = [state_row()]
        view = mock.Mock(protocol="http")
        view.name = "shop"
        client = self.admin()
        with (
            mock.patch(
                "haprion_ui.pages.blocklists.listed_clusters", return_value=("alpha", "beta")
            ),
            mock.patch(
                "haprion_ui.pages.blocklists.editor_state",
                side_effect=lambda _r, _c, cluster: mock.Mock(stored=[view], cluster=cluster),
            ) as read,
            mock.patch(
                "haprion_ui.finished_change.apply",
                return_value=finished_change.Applied(None, True),
            ) as saved,
        ):
            page = client.post(
                "/settings/blocklists/community/add-to-proxies",
                data={
                    auth.CSRF_FIELD: auth.csrf_token(client.cookies[auth.SESSION_COOKIE]),
                    "clusters": ["beta", "gamma"],
                },
            ).text

        self.assertEqual([call.args[2] for call in read.call_args_list], ["beta"])
        self.assertEqual(saved.call_count, 1)
        self.assertIn('href="/proxies?cluster=beta"', page)
        self.assertNotIn('href="/proxies?cluster=alpha"', page)

    def test_nothing_chosen_changes_nothing_and_asks_again(self) -> None:
        self.blocklists = [blocklist_row()]
        self.blocklist_states = [state_row()]
        client = self.admin()
        with (
            mock.patch("haprion_ui.pages.blocklists.listed_clusters", return_value=("alpha",)),
            mock.patch("haprion_ui.finished_change.apply") as saved,
        ):
            response = client.post(
                "/settings/blocklists/community/add-to-proxies",
                data={auth.CSRF_FIELD: auth.csrf_token(client.cookies[auth.SESSION_COOKIE])},
            )

        self.assertEqual(response.status_code, 400)
        self.assertIn("Choose at least one cluster.", response.text)
        self.assertIn('name="clusters" value="alpha"', response.text)
        saved.assert_not_called()

    def test_a_list_never_fetched_is_refused_when_the_page_opens(self) -> None:
        """PL04: the refusal came only after the clusters were chosen and Add pressed."""

        self.blocklists = [blocklist_row()]
        self.blocklist_states = [state_row(fetched_at=None, attempted_at=None)]
        client = self.admin()
        with mock.patch("haprion_ui.pages.blocklists.listed_clusters", return_value=("alpha",)):
            page = client.get("/settings/blocklists/community/add-to-proxies").text

        self.assertIn("community has not been fetched yet", page)
        self.assertRegex(page, r'<button type="submit"[^>]* disabled>Add</button>')

    def test_the_page_offers_each_cluster_unchosen_with_what_it_holds(self) -> None:
        self.blocklists = [blocklist_row()]
        self.blocklist_states = [state_row()]
        reach = {"alpha": blocklist_form.Reach("alpha", 17, 17)}
        client = self.admin()
        with (
            mock.patch(
                "haprion_ui.pages.blocklists.listed_clusters", return_value=("alpha", "beta")
            ),
            mock.patch("haprion_ui.blocklist_form.reach", return_value=reach),
        ):
            page = client.get("/settings/blocklists/community/add-to-proxies").text

        self.assertIn('<input type="checkbox" name="clusters" value="alpha">', page)
        self.assertIn("<strong>alpha</strong> — 17 proxies, all have it", page)
        self.assertIn("<strong>beta</strong> — no current reading", page)
        self.assertNotIn("checked", page.split('name="clusters"', 1)[1].split("</form>", 1)[0])

    def test_the_settings_row_opens_the_page(self) -> None:
        self.assertIn(
            'href="/settings/blocklists/{{ row.name }}/add-to-proxies">Add to proxies…</a>',
            (STATIC_DIRECTORY.parent / "templates" / "settings.html").read_text(),
        )


class NeedsAttention(unittest.TestCase):
    def test_a_failed_fetch_says_why_and_what_is_kept(self) -> None:
        failed = NOW + timedelta(hours=12)
        states = [
            state_row(attempted_at=failed, failed_at=failed, error="the source answered 503"),
            state_row(
                name="drop", fetched_at=None, attempted_at=NOW, failed_at=NOW, error="no address"
            ),
            state_row(name="fine"),
            state_row(name="gone", attempted_at=failed, failed_at=failed),
        ]
        listed = [blocklist_row(name=name) for name in ("community", "drop", "fine")]
        items = attention.from_blocklists(listed, states, now=NOW + timedelta(hours=49))

        self.assertEqual([item.subject for item in items], ["community", "drop"])
        self.assertIn("the source answered 503; the list fetched ", items[0].message)
        self.assertEqual(items[0].link, "/settings#blocklists")
        self.assertEqual(items[1].message, "blocklist has never been fetched: no address")
        self.assertEqual(items[1].variant, "never")
        self.assertIn("blocklist", attention.KINDS)

    def test_a_good_fetch_after_a_failure_says_nothing(self) -> None:
        recovered = state_row(failed_at=NOW - timedelta(hours=1))
        late = NOW + timedelta(days=30)
        self.assertEqual(attention.from_blocklists([blocklist_row()], [recovered], now=late), [])

    def test_a_failure_is_said_when_the_list_kept_is_two_intervals_old_and_a_day(self) -> None:
        """B619: one failed fetch was a warning, with a list an hour old still in place."""

        for every, quiet in ((1, 24), (4, 24), (12, 24), (24, 48)):
            for hours, said in ((1, 0), (quiet, 0), (quiet + 1, 1)):
                with self.subTest(every=every, hours=hours):
                    now = NOW + timedelta(hours=hours)
                    state = state_row(
                        fetched_at=NOW, attempted_at=now, failed_at=now, error="no answer"
                    )
                    items = attention.from_blocklists(
                        [blocklist_row(every_hours=every)], [state], now=now
                    )
                    self.assertEqual(len(items), said)

    def test_a_held_version_is_said_at_once_and_stays_acknowledged_while_the_list_is_kept(
        self,
    ) -> None:
        """B632: it waits for *Accept*; the next version held over the same list is the same row."""

        reach = "IPv4 addresses grew from 15 000 000 to 120 000 000"
        rows = []
        for hours in (1, 25):
            at = NOW + timedelta(hours=hours)
            state = state_row(attempted_at=at, held_at=at, held_reach=reach)
            (item,) = attention.from_blocklists([blocklist_row()], [state], now=at)
            rows.append(item)
        self.assertEqual(
            rows[0].message,
            f"a new version is held until somebody accepts it: {reach}; the last one is kept",
        )
        self.assertEqual(rows[0].key, rows[1].key)

    def test_a_list_never_fetched_is_said_at_once(self) -> None:
        state = state_row(fetched_at=None, attempted_at=NOW, failed_at=NOW, error="no address")
        self.assertEqual(
            len(attention.from_blocklists([blocklist_row(every_hours=1)], [state], now=NOW)), 1
        )


WRITTEN = NOW - timedelta(hours=2)
FILE = "a" * 64
OLD = "b" * 64


def _readings(
    carried: Any, *, cluster: str = "alpha", seen: datetime = NOW, written: datetime = WRITTEN
) -> tuple[list[db.ClusterCertificates], list[db.ClusterStatus]]:
    """What the poller holds for one cluster: its published lists and what one node reports."""

    listed = [
        {
            "id": "community",
            "fingerprint_sha256": FILE,
            "written_at": written.isoformat().replace("+00:00", "Z"),
        }
    ]
    node: dict[str, Any] = {"name": "node-a", "status_ok": True, "status": {}}
    if carried is not None:
        node["status"]["blocklists"] = carried
    return (
        [
            db.ClusterCertificates(
                cluster, seen, "done", {"certificates": [], "blocklists": listed}, [], None, None
            )
        ],
        [db.ClusterStatus(cluster, seen, "done", {"nodes": [node]}, [], None, None)],
    )


class NeedsAttentionAboutWhatTheNodesCarry(unittest.TestCase):
    """The nodes' own hash of each list against the manager's file (review 2026-11-13, BL06)."""

    def items(self, carried: Any, **kwargs: Any) -> list[attention.Item]:
        certificates, statuses = _readings(carried, **kwargs)
        return attention.from_sent_files(certificates, statuses)

    def test_a_node_with_an_older_list_is_named_with_the_list(self) -> None:
        (item,) = self.items([{"id": "community", "fingerprint_sha256": OLD}])

        self.assertEqual((item.kind, item.cluster, item.subject), ("blocklist", "alpha", "node-a"))
        self.assertEqual(item.link, "/settings#blocklists")
        self.assertIn("node-a does not have the current blocklist community", item.message)

    def test_a_node_without_the_list_is_named_too(self) -> None:
        self.assertEqual(len(self.items([])), 1)

    def test_a_node_with_the_file_says_nothing(self) -> None:
        self.assertEqual(self.items([{"id": "community", "fingerprint_sha256": FILE}]), [])

    def test_a_file_written_within_a_pass_is_not_late_yet(self) -> None:
        self.assertEqual(self.items([], written=NOW - timedelta(minutes=10)), [])

    def test_a_node_package_without_lists_is_the_deploys_to_say(self) -> None:
        self.assertEqual(self.items(None), [])

    def test_two_readings_far_apart_are_not_compared(self) -> None:
        certificates, statuses = _readings([])
        late = [replace(row, observed_at=NOW + timedelta(hours=1)) for row in statuses]
        self.assertEqual(attention.from_sent_files(certificates, late), [])

    def test_a_cluster_whose_reading_is_old_says_nothing(self) -> None:
        certificates, statuses = _readings([])
        self.assertEqual(attention.from_sent_files(certificates, statuses, unread={"alpha"}), [])


class NeedsAttentionWhenTheTimerStands(unittest.TestCase):
    def items(
        self, state: Any, *, read: timedelta = timedelta(0), **kwargs: Any
    ) -> list[attention.Item]:
        """`kwargs` is how long after the list's last try it is now; `read` how long ago the poller read."""

        now = NOW + timedelta(**kwargs)
        rows = [] if state is None else [replace(state, seen_at=now - read)]
        return attention.from_blocklist_timer([blocklist_row()], rows, now=now)

    def test_a_list_not_tried_for_much_longer_than_its_interval_says_so(self) -> None:
        (item,) = self.items(state_row(), hours=26)

        self.assertEqual((item.kind, item.subject), ("blocklist", "community"))
        self.assertIn("has not refreshed", item.message)

    def test_a_list_within_its_interval_and_a_grace_says_nothing(self) -> None:
        self.assertEqual(self.items(state_row(), hours=24, minutes=30), [])

    def test_a_failing_list_is_judged_by_the_hourly_retry(self) -> None:
        failed = state_row(failed_at=NOW, error="no")
        self.assertEqual(len(self.items(failed, hours=3)), 1)
        self.assertEqual(self.items(failed, minutes=90), [])

    def test_a_list_never_tried_is_judged_from_when_it_was_saved(self) -> None:
        self.assertEqual(len(self.items(None, hours=2)), 1)
        self.assertEqual(self.items(None, minutes=20), [])

    def test_a_poller_that_has_not_read_the_state_lately_says_nothing_here(self) -> None:
        self.assertEqual(self.items(state_row(), read=timedelta(hours=3), hours=30), [])


if __name__ == "__main__":
    unittest.main()
