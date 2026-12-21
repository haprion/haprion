"""*Settings → Path lists* (B527, B532): the form, the card, removal, *Add to proxies* and the command.

Pinned here: the form holds a list to the engine's own rule; a save stores
the row and queues its apply job together; a list an object, a saved change
or a draft names is not removed; *Add to proxies* starts a list in `log only`
and adds it once; and `haprion-path-lists` plans the changes the form would
make.
"""

from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest import mock
from uuid import UUID, uuid4

import yaml
from haprion import path_lists

from haprion_ui import auth, db, path_list_apply, path_list_form
from tests.test_login import LoginTestCase, configuration
from tests.test_queue_route import queued

KEY = str(uuid4())
NOW = datetime(2026, 11, 24, 8, 0, tzinfo=UTC)
READ = NOW + timedelta(minutes=5)


def list_row(**overrides: Any) -> db.PathList:
    fields: dict[str, Any] = {
        "name": "scanners",
        "description": "",
        "paths": ["/.env", "/wp-login.php"],
        "revision": 1,
        "created_at": NOW,
        "updated_at": NOW,
        "updated_by": "admin",
    }
    return db.PathList(**{**fields, **overrides})


def site(name: str, extra: str = "", protocol: str = "https") -> str:
    return (
        f"schema: 1\nname: {name}\nhostnames: [{name}.example.com]\n"
        f"listen:\n  protocol: {protocol}\n  certificate: example.com\n{extra}"
        f"routes:\n- path: /\n  backend: web\nbackends:\n  web:\n    balance: roundrobin\n"
        "    health:\n      type: disabled\n    servers:\n    - host: 192.0.2.10\n      port: 8080\n"
    )


def objects_reading(cluster: str, documents: dict[str, str]) -> db.ClusterObjects:
    return db.ClusterObjects(
        cluster=cluster,
        observed_at=NOW,
        outcome="done",
        result={
            "objects": [
                {"name": name, "document": text, "readable": True, "protocol": "https"}
                for name, text in documents.items()
            ]
        },
        warnings=[],
        error=None,
        poll_error=None,
    )


# LF and CRLF separate textarea entries. Empty lines are skipped there.
BAD_FRAGMENTS = (
    "'",
    "#comment",
    " leading",
    "trailing ",
    "x" * 257,
    "\ud800",
    "\x7f",
    "\x85",
    "\u2028",
    "\u2029",
    *(chr(i) for i in range(32) if i != 10),
)

NAMED = "deny_paths:\n  mode: deny\n  lists: [scanners]\n"


class TheForm(unittest.TestCase):
    def test_refused_fragments_keep_their_physical_line(self) -> None:
        for fragment in BAD_FRAGMENTS:
            with (
                self.subTest(fragment=fragment),
                self.assertRaisesRegex(path_list_form.FormProblem, "line 3"),
            ):
                path_list_form.checked(
                    path_list_form.Form(
                        name="test",
                        match="contains",
                        paths="ok\r\n\r\n" + fragment,
                    )
                )

    def test_a_list_is_held_to_the_engine_s_rule(self) -> None:
        item = path_list_form.checked(
            path_list_form.Form(name="scanners", paths="/.env\n\n /.git \n/.env\n")
        )
        self.assertEqual(item.paths, ("/.env", "/.git"))
        for form, said in (
            (path_list_form.Form(name="Bad", paths="/x"), "Name —"),
            (path_list_form.Form(name="a", paths=""), "write at least one path"),
            (path_list_form.Form(name="a", paths="/x\n/"), "line 2 is /"),
            (path_list_form.Form(name="a", paths="/x\nrelative"), "line 2 must be an absolute"),
            (path_list_form.Form(name="a", paths="/a%2e"), "as it reads decoded"),
        ):
            with self.subTest(form=form), self.assertRaisesRegex(path_list_form.FormProblem, said):
                path_list_form.checked(form)

    def test_a_row_of_blanks_is_no_row_in_either_mode(self) -> None:
        for match in ("prefix", "contains"):
            with self.subTest(match=match):
                item = path_list_form.checked(
                    path_list_form.Form(name="a", paths="/a\n   \n/b\n  ", match=match)
                )
                self.assertEqual(item.paths, ("/a", "/b"))
                with self.assertRaisesRegex(path_list_form.FormProblem, "write at least one path"):
                    path_list_form.checked(path_list_form.Form(name="a", paths="   ", match=match))
        # A row with text keeps its ends, to be refused, and is counted among the rows.
        with self.assertRaisesRegex(path_list_form.FormProblem, "line 3 may not start with #"):
            path_list_form.checked(
                path_list_form.Form(name="a", paths="a\n   \n x", match="contains")
            )

    def test_the_line_is_the_form_s_and_a_file_has_entries(self) -> None:
        error = path_lists.PathListError("paths[1] is /")
        self.assertEqual(path_list_form.line_error(error), "entry 2 of paths is /")
        form = path_list_form.Form(name="a", paths="/a\n\n/", match="prefix")
        self.assertEqual(path_list_form.line_error(error, form), "line 3 is /")

    def test_no_entry_refuses_every_path_in_any_mode_or_reader(self) -> None:
        for match in ("prefix", "contains"):
            with (
                self.subTest(match=match, reader="form"),
                self.assertRaisesRegex(
                    path_list_form.FormProblem, "line 2 is /, which would refuse every path"
                ),
            ):
                path_list_form.checked(path_list_form.Form(name="a", paths="/x\n/", match=match))
            with (
                self.subTest(match=match, reader="take in"),
                self.assertRaisesRegex(
                    path_list_form.FormProblem, "entry 2 of paths is /, which would refuse"
                ),
            ):
                path_list_form.take_in(
                    None, file_row(match=match, paths=["/ok", "/"]), actor="admin"
                )

    def test_an_existing_list_keeps_its_name(self) -> None:
        form = path_list_form.from_posted({"name": "other", "paths": "/x"}, list_row())
        self.assertEqual(form.name, "scanners")


class TheCardRows(unittest.TestCase):
    def test_a_list_says_its_paths_and_who_uses_it(self) -> None:
        rows = path_list_form.rows(
            [list_row(), list_row(name="wordpress", paths=["/wp-admin"])],
            {"scanners": {"alpha": ("shop", "web"), "beta": ("api",)}},
            {},
            writes=True,
        )
        self.assertEqual(
            [(row.name, row.paths, row.used_by) for row in rows],
            [("scanners", "2", "3 proxies"), ("wordpress", "1", "")],
        )
        self.assertEqual(rows[0].href, "/settings/path-lists/scanners/edit")

    def test_a_failed_apply_of_the_revision_links_to_its_job(self) -> None:
        job = replace(
            queued(
                operation="path_list_apply",
                cluster=None,
                payload={"name": "scanners", "revision": 1},
            ),
            state="failed",
        )
        (row,) = path_list_form.rows([list_row()], {}, {"scanners": job}, writes=True)
        self.assertEqual((row.status, row.status_tone), ("Apply failed", "critical"))


class AddingToAnObject(unittest.TestCase):
    def test_a_proxy_without_denied_paths_starts_by_looking(self) -> None:
        changed = yaml.safe_load(path_list_form.with_list("scanners", "shop", site("shop")))
        self.assertEqual(changed["deny_paths"], {"mode": "log", "lists": ["scanners"]})

    def test_a_list_joins_the_proxy_s_own_once_and_keeps_its_mode(self) -> None:
        own = site("shop", "deny_paths:\n  mode: block\n  paths: [/server-info]\n  block_for: 1h\n")
        changed = path_list_form.with_list("scanners", "shop", own)
        data = yaml.safe_load(changed)
        self.assertEqual(
            data["deny_paths"],
            {"mode": "block", "paths": ["/server-info"], "block_for": "1h", "lists": ["scanners"]},
        )
        self.assertEqual(path_list_form.with_list("scanners", "shop", changed), changed)

    def test_a_raw_port_is_left_alone(self) -> None:
        document = (
            "schema: 1\nname: db\nlisten:\n  protocol: tcp\n  port: 5432\nbackend: pool\n"
            "backends:\n  pool:\n    balance: leastconn\n    health:\n      type: tcp\n"
            "    servers:\n    - host: 192.0.2.10\n      port: 5432\n"
        )
        self.assertEqual(path_list_form.with_list("scanners", "db", document), document)


class PathListRouteTestCase(LoginTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.lists: list[db.PathList] = []
        self.saved: list[dict[str, Any]] = []
        self.queued: list[dict[str, Any]] = []
        self.object_rows: list[db.ClusterObjects] = []
        self.drafts: list[db.ProxyDraft] = []

        def save(_c: object, **fields: Any) -> db.PathList:
            self.saved.append(fields)
            return list_row(name=fields["name"], revision=(fields["previous"] or 0) + 1)

        def queue(_c: object, **fields: Any) -> db.Job:
            self.queued.append(fields)
            return queued(operation="path_list_apply", cluster=None, payload=fields["payload"])

        for patch in (
            mock.patch("haprion_ui.db.save_path_list", side_effect=save),
            mock.patch("haprion_ui.db.queue_job", side_effect=queue),
            mock.patch("haprion_ui.db.job_for_key", return_value=None),
            mock.patch("haprion_ui.db.job_state", return_value="done"),
            mock.patch("haprion_ui.db.path_lists", side_effect=lambda _c: list(self.lists)),
            mock.patch(
                "haprion_ui.db.path_list",
                side_effect=lambda _c, name: next((r for r in self.lists if r.name == name), None),
            ),
            mock.patch(
                "haprion_ui.db.cluster_objects", side_effect=lambda _c: list(self.object_rows)
            ),
            mock.patch("haprion_ui.db.live_drafts", side_effect=lambda _c, _l: list(self.drafts)),
            mock.patch("haprion_ui.pages.path_lists.APPLY_WAIT", 0.3),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def admin(self) -> Any:
        client = self.client(replace(configuration(), management_writes=True))
        self.sign_in(client)
        return client

    def token(self, client: Any) -> str:
        return auth.csrf_token(client.cookies[auth.SESSION_COOKIE])

    def remove(self, client: Any, revision: int = 1) -> Any:
        return client.post(
            "/settings/path-lists/scanners/remove",
            data={
                auth.CSRF_FIELD: self.token(client),
                "idempotency_key": KEY,
                "expected_revision": str(revision),
            },
            follow_redirects=False,
        )

    def post(self, client: Any, path: str = "/settings/path-lists/new", **fields: Any) -> Any:
        data: dict[str, Any] = {
            "name": "scanners",
            "description": "What scanners ask for",
            "paths": "/.env\n/wp-login.php\n",
            "action": "save",
            "idempotency_key": KEY,
            "expected_revision": "1",
            auth.CSRF_FIELD: self.token(client),
        }
        data.update(fields)
        return client.post(path, data=data, follow_redirects=False)


class TheSettingsCard(PathListRouteTestCase):
    def test_the_card_lists_each_list_and_who_uses_it(self) -> None:
        self.lists = [list_row()]
        self.object_rows = [objects_reading("alpha", {"shop": site("shop", NAMED)})]
        page = self.admin().get("/settings").text
        self.assertIn('id="path-lists"', page)
        self.assertIn('href="/settings/path-lists/new"', page)
        self.assertIn('href="/settings/path-lists/scanners/add-to-proxies"', page)
        self.assertIn("1 proxy", page)

    def test_an_unused_list_says_no_proxy(self) -> None:
        self.lists = [list_row()]
        self.assertIn("No proxy", self.admin().get("/settings").text)


def file_row(name: str = "scanners", **overrides: Any) -> db.ListFile:
    """What the poller read of root's file for a list: by default the row `list_row()` says."""

    fields: dict[str, Any] = {
        "kind": "path_list",
        "name": name,
        "revision": 1,
        "digest": path_lists.content_digest("", ["/.env", "/wp-login.php"]),
        "description": None,
        "paths": None,
        "seen_at": NOW + timedelta(minutes=5),
    }
    return db.ListFile(**{**fields, **overrides})


class TheFilesOnTheManager(PathListRouteTestCase):
    """Review 26-11-24, PW02: the card says what root's files say of the database's rows."""

    def setUp(self) -> None:
        super().setUp()
        self.files_read_at = NOW + timedelta(minutes=5)

    def card(self, rows: list[db.PathList], files: list[db.ListFile]) -> str:
        self.lists = rows
        with mock.patch("haprion_ui.db.list_files", side_effect=lambda _c, _kind: files):
            return str(self.admin().get("/settings").text)

    def test_a_row_the_file_does_not_match_is_not_applied_with_its_button(self) -> None:
        page = self.card([list_row(revision=3)], [file_row(revision=5)])
        self.assertIn("Not applied", page)
        self.assertIn('action="/settings/path-lists/scanners/apply-again"', page)

    def test_a_file_with_other_paths_is_not_applied_even_at_the_same_revision(self) -> None:
        page = self.card([list_row()], [file_row(digest="0" * 64)])
        self.assertIn("Not applied", page)

    def test_a_reading_of_empty_directories_leaves_every_row_not_applied(self) -> None:
        """PW02: a database restored on a new manager has rows and no files at all."""

        page = self.card([list_row()], [])
        self.assertIn("Not applied", page)
        self.assertIn('action="/settings/path-lists/scanners/apply-again"', page)

    def test_before_the_first_reading_nothing_is_said(self) -> None:
        self.files_read_at = None
        page = self.card([list_row()], [])
        self.assertNotIn("Not applied", page)
        self.assertNotIn("apply-again", page)

    def test_a_file_that_matches_says_nothing(self) -> None:
        page = self.card([list_row()], [file_row()])
        self.assertNotIn("Not applied", page)
        self.assertNotIn("apply-again", page)

    def test_a_file_the_row_is_missing_from_says_not_applied_too(self) -> None:
        page = self.card([list_row(), list_row(name="other")], [file_row()])
        self.assertIn("Not applied", page)
        self.assertEqual(page.count("apply-again"), 1)

    def test_an_apply_that_finished_after_the_reading_is_not_called_not_applied(self) -> None:
        self.lists = [list_row(revision=3)]
        done = queued(
            operation="path_list_apply",
            cluster=None,
            payload={"name": "scanners", "revision": 3},
            state="done",
            finished_at=NOW + timedelta(minutes=10),
        )
        with (
            mock.patch(
                "haprion_ui.db.list_files", side_effect=lambda _c, _k: [file_row(revision=2)]
            ),
            mock.patch("haprion_ui.db.latest_path_list_jobs", return_value={"scanners": done}),
        ):
            page = self.admin().get("/settings").text
        self.assertNotIn("Not applied", page)

    def test_a_file_without_a_row_is_only_on_the_manager_and_can_be_taken_in(self) -> None:
        taken = file_row(
            "taken",
            revision=4,
            match="contains",
            description="Kept by hand",
            paths=["winsxs", "/x"],
            digest="a" * 64,
        )
        page = self.card([], [taken])
        self.assertIn("Only on the manager", page)
        self.assertIn('action="/settings/path-lists/taken/take-in"', page)
        self.assertNotIn('href="/settings/path-lists/taken/edit"', page)

    def test_apply_again_queues_the_stored_revision(self) -> None:
        self.lists = [list_row(revision=3)]
        client = self.admin()
        response = client.post(
            "/settings/path-lists/scanners/apply-again",
            data={auth.CSRF_FIELD: self.token(client)},
            follow_redirects=False,
        )
        self.assertEqual(response.status_code, 303)
        (job,) = self.queued
        self.assertEqual(job["payload"], {"name": "scanners", "revision": 3})

    def test_take_in_refuses_a_bad_file_with_its_line(self) -> None:
        for bad in ("/", "", "\n", *BAD_FRAGMENTS):
            match = "prefix" if bad == "/" else "contains"
            with (
                self.subTest(match=match),
                self.assertRaisesRegex(path_list_form.FormProblem, "entry 2 of paths"),
            ):
                path_list_form.take_in(
                    None, file_row(match=match, paths=["/ok", bad]), actor="admin"
                )

    def test_take_in_makes_the_row_the_file_says_and_queues_nothing(self) -> None:
        taken = file_row(
            "taken",
            revision=4,
            match="contains",
            description="Kept by hand",
            paths=["winsxs", "/x"],
            digest="a" * 64,
        )
        made: list[dict[str, Any]] = []

        def take(_c: object, **fields: Any) -> db.PathList:
            made.append(fields)
            return list_row(name=fields["name"], revision=fields["revision"])

        client = self.admin()
        with (
            mock.patch("haprion_ui.db.list_files", side_effect=lambda _c, _k: [taken]),
            mock.patch("haprion_ui.db.take_in_path_list", side_effect=take),
            mock.patch("haprion_ui.db.record_audit_event"),
        ):
            response = client.post(
                "/settings/path-lists/taken/take-in",
                data={auth.CSRF_FIELD: self.token(client)},
                follow_redirects=False,
            )
        self.assertEqual(response.status_code, 303)
        (fields,) = made
        self.assertEqual(fields["match"], "contains")
        self.assertEqual(
            (fields["name"], fields["revision"], fields["paths"], fields["description"]),
            ("taken", 4, ("winsxs", "/x"), "Kept by hand"),
        )
        self.assertEqual(self.queued, [])

    def test_the_two_buttons_need_a_token(self) -> None:
        client = self.admin()
        for name in ("apply-again", "take-in"):
            response = client.post(
                f"/settings/path-lists/scanners/{name}",
                data={auth.CSRF_FIELD: "forged"},
                follow_redirects=False,
            )
            self.assertEqual(response.status_code, 403)
        self.assertEqual(self.queued, [])


class SavingAPathList(PathListRouteTestCase):
    def test_match_survives_a_refusal(self) -> None:
        client = self.admin()
        for match, bad in (("contains", "#x"), ("prefix", "/")):
            with self.subTest(match=match):
                response = self.post(client, match=match, paths="/ok\n" + bad)
                self.assertEqual(response.status_code, 400)
                self.assertIn("line 2", response.text)
                self.assertIn(f"<option selected>{match}</option>", response.text)
        self.assertEqual(self.post(client, match="exact").status_code, 400)
        self.assertFalse(self.saved)

    def test_full_lists_reach_save(self) -> None:
        client = self.admin()
        self.assertIn('enctype="multipart/form-data"', client.get("/settings/path-lists/new").text)
        for match in ("prefix", "contains"):
            with self.subTest(match=match):
                paths = [
                    f"/{i:03d}" + "a" * 252 if match == "prefix" else chr(0x10000 + i) * 256
                    for i in range(500)
                ]
                fields = dict(
                    name="s" * 40,
                    description="🔒" * 200,
                    match=match,
                    paths="\r\n".join(paths),
                    action="save",
                    idempotency_key=str(uuid4()),
                    csrf_token=self.token(client),
                )
                response = client.post(
                    "/settings/path-lists/new",
                    files={k: (None, v) for k, v in fields.items()},
                    follow_redirects=False,
                )
                self.assertLess(len(response.request.content), 1024 * 1024)
                self.assertEqual(response.status_code, 303)
                self.assertEqual(
                    (self.saved[-1]["match"], self.saved[-1]["paths"]), (match, tuple(paths))
                )

    def test_a_save_stores_the_list_and_queues_its_apply_job(self) -> None:
        response = self.post(self.admin())
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["location"], "/settings#path-lists")
        (saved,) = self.saved
        self.assertEqual(
            (saved["name"], saved["previous"], saved["paths"]),
            ("scanners", None, ("/.env", "/wp-login.php")),
        )
        (job,) = self.queued
        self.assertEqual(job["operation"], "path_list_apply")
        self.assertEqual(job["payload"], {"name": "scanners", "revision": 1})
        self.assertEqual(job["idempotency_key"], UUID(KEY))

    def test_an_edit_is_the_next_revision(self) -> None:
        self.lists = [list_row(revision=4)]
        response = self.post(
            self.admin(), "/settings/path-lists/scanners/edit", paths="/.git", expected_revision="4"
        )
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.saved[0]["previous"], 4)
        self.assertEqual(self.saved[0]["paths"], ("/.git",))

    def test_a_refusal_redraws_the_form_with_the_line_and_keeps_nothing(self) -> None:
        response = self.post(self.admin(), paths="/.env\n/\n")
        self.assertEqual(response.status_code, 400)
        self.assertIn("line 2 is /", response.text)
        self.assertIn("/.env", response.text)
        self.assertEqual((self.saved, self.queued), ([], []))

    def test_a_description_with_a_control_character_is_refused_in_the_form(self) -> None:
        """Review 26-11-24, PW03: the job would have refused it after the revision was saved."""

        response = self.post(self.admin(), description="a\tb")
        self.assertEqual(response.status_code, 400)
        self.assertIn("Description —", response.text)
        self.assertEqual((self.saved, self.queued), ([], []))

    def test_the_form_and_the_file_hold_a_description_to_one_rule(self) -> None:
        for description in ("a\tb", "x" * 201, 5):
            with self.subTest(description=description):
                with self.assertRaises(path_list_form.FormProblem):
                    path_list_form.checked(
                        path_list_form.Form(name="scanners", description=description, paths="/x")  # type: ignore[arg-type]
                    )
                with self.assertRaises(path_lists.PathListError):
                    path_lists.path_list("scanners", ["/x"], description)
        padded = "x" * 200 + "   "
        self.assertEqual(path_lists.path_list("scanners", ["/x"], padded).description, "x" * 200)
        self.assertEqual(
            path_list_form.checked(
                path_list_form.Form(name="scanners", description=padded, paths="/x")
            ).description,
            "x" * 200,
        )

    def test_text_over_the_paths_limit_is_refused_not_cut(self) -> None:
        """Review 26-11-24, PW09: 500 paths of 256 characters, indented, are more than fits."""

        long_paths = "".join(f"    /{'a' * 254}\n" for _ in range(500))
        self.assertGreater(len(long_paths), path_list_form.PATHS_MAX)
        response = self.post(self.admin(), paths=long_paths)
        self.assertEqual(response.status_code, 400)
        self.assertIn("Paths — at most 500 paths of 256 characters", response.text)
        self.assertEqual((self.saved, self.queued), ([], []))

    def test_a_new_list_past_the_most_settings_keeps_says_so(self) -> None:
        """Review 26-11-24, PWA03: the database had no limit, and `apply` takes 64."""

        with mock.patch("haprion_ui.db.save_path_list", side_effect=db.PathListsFull(64)):
            response = self.post(self.admin())
        self.assertEqual(response.status_code, 409)
        self.assertIn("Settings keeps at most 64 path lists. Remove one first.", response.text)
        self.assertEqual(self.queued, [])
        self.assertEqual(path_list_apply.MAX_LISTS, path_lists.MAX_LISTS)

    def test_take_in_past_the_most_settings_keeps_says_so(self) -> None:
        taken = file_row("taken", revision=4, description="", paths=["/.git"], digest="a" * 64)
        client = self.admin()
        with (
            mock.patch("haprion_ui.db.list_files", side_effect=lambda _c, _k: [taken]),
            mock.patch("haprion_ui.db.take_in_path_list", side_effect=db.PathListsFull(64)),
        ):
            response = client.post(
                "/settings/path-lists/taken/take-in",
                data={auth.CSRF_FIELD: self.token(client)},
                follow_redirects=False,
            )
        self.assertEqual(response.status_code, 409)
        self.assertIn("Settings keeps at most 64 path lists.", response.text)


class AddingARemovedPathListToProxies(PathListRouteTestCase):
    def test_a_list_removed_while_the_page_was_open_is_said_and_nothing_is_saved(self) -> None:
        self.lists = []
        client = self.admin()
        with mock.patch("haprion_ui.finished_change.apply") as saved:
            response = client.post(
                "/settings/path-lists/scanners/add-to-proxies",
                data={"clusters": "alpha", auth.CSRF_FIELD: self.token(client)},
            )
        self.assertEqual(response.status_code, 409)
        self.assertIn(
            "The path list is not there. It may have been removed while this page was open.",
            response.text,
        )
        self.assertIn('href="/settings#path-lists"', response.text)
        saved.assert_not_called()


class AButtonOnARemovedPathList(PathListRouteTestCase):
    def post_button(self, path: str, name: str = "scanners", **fields: str) -> Any:
        client = self.admin()
        return client.post(
            f"/settings/path-lists/{name}/{path}",
            data={auth.CSRF_FIELD: self.token(client), **fields},
            follow_redirects=False,
        )

    def assert_gone(self, response: Any, sentence: str) -> None:
        self.assertEqual(response.status_code, 409)
        self.assertIn(sentence, response.text)
        self.assertIn('href="/settings#path-lists"', response.text)
        self.assertEqual(self.queued, [])

    def test_its_live_pages_say_it_was_removed(self) -> None:
        # The edit and remove pages redraw while a certificate job runs; the
        # redraw reloads into this answer when the list went meanwhile.
        self.lists = []
        for page in ("edit", "remove"):
            with self.subTest(page=page):
                self.assert_gone(
                    self.admin().get(f"/settings/path-lists/scanners/{page}"),
                    "The path list is not there. It may have been removed while this page was open.",
                )

    def test_remove_says_it_was_removed_and_queues_nothing(self) -> None:
        self.lists = []
        self.assert_gone(
            self.post_button("remove", idempotency_key=KEY, expected_revision="1"),
            "The path list is not there. It may have been removed while this page was open.",
        )

    def test_a_resend_of_a_finished_removal_goes_to_the_card(self) -> None:
        self.lists = []
        with mock.patch("haprion_ui.db.job_for_key", return_value=object()):
            response = self.post_button("remove", idempotency_key=KEY, expected_revision="1")
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["location"], "/settings#path-lists")
        self.assertEqual(self.queued, [])

    def test_apply_again_says_it_was_removed_and_queues_nothing(self) -> None:
        self.lists = []
        self.assert_gone(
            self.post_button("apply-again"),
            "The path list is not there. It may have been removed while this page was open.",
        )

    def test_take_in_of_a_list_no_longer_waiting_says_so_and_saves_nothing(self) -> None:
        with (
            mock.patch("haprion_ui.db.list_files", return_value=[]),
            mock.patch("haprion_ui.db.take_in_path_list") as made,
        ):
            response = self.post_button("take-in", name="taken")
        self.assert_gone(response, "The path list is no longer waiting to be taken in.")
        made.assert_not_called()


class RemovingAPathList(PathListRouteTestCase):
    def test_a_list_an_object_names_is_not_removed(self) -> None:
        self.lists = [list_row()]
        self.object_rows = [objects_reading("alpha", {"shop": site("shop", NAMED)})]
        client = self.admin()
        page = client.get("/settings/path-lists/scanners/remove").text
        self.assertIn("scanners is under Denied paths in shop on alpha", page)
        self.assertEqual(self.remove(client).status_code, 409)
        self.assertEqual(self.queued, [])

    def test_a_draft_that_names_it_blocks_the_removal(self) -> None:
        self.lists = [list_row()]
        self.object_rows = [objects_reading("alpha", {})]
        self.drafts = [
            db.ProxyDraft(
                cluster="alpha",
                object_id="api",
                yaml=site("api", NAMED),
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
        response = self.remove(self.admin())
        self.assertEqual(response.status_code, 409)
        self.assertIn("api on alpha", response.text)

    def test_an_unused_list_is_removed_by_its_job(self) -> None:
        self.lists = [list_row(revision=3)]
        self.object_rows = [objects_reading("alpha", {"shop": site("shop")})]
        self.assertEqual(self.remove(self.admin(), revision=3).status_code, 303)
        (job,) = self.queued
        self.assertEqual(job["payload"], {"name": "scanners", "revision": 3, "remove": True})


class AnOlderPage(PathListRouteTestCase):
    """A page drawn from an older revision does not save or remove over a newer one (review 26-12-01, L2)."""

    def test_a_second_tab_s_save_is_refused_and_keeps_what_was_typed(self) -> None:
        # Both tabs were drawn at revision 1; the first saved, so the row is at 2.
        self.lists = [list_row(revision=2)]
        response = self.post(
            self.admin(),
            "/settings/path-lists/scanners/edit",
            paths="/from-the-second-tab",
            expected_revision="1",
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual((self.saved, self.queued), ([], []))
        self.assertIn(path_list_form.CHANGED, response.text)
        self.assertIn("/from-the-second-tab", response.text)
        # Drawn again at the current revision, so the next Save is a decision.
        self.assertIn('name="expected_revision" value="2"', response.text)
        self.assertIn('href="/settings/path-lists/scanners/edit" target="_blank"', response.text)

    def test_a_form_without_a_revision_is_refused(self) -> None:
        self.lists = [list_row()]
        response = self.post(
            self.admin(), "/settings/path-lists/scanners/edit", expected_revision=""
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(self.saved, [])

    def test_an_older_removal_is_refused(self) -> None:
        self.lists = [list_row(revision=2)]
        self.object_rows = [objects_reading("alpha", {})]
        response = self.remove(self.admin(), revision=1)
        self.assertEqual(response.status_code, 409)
        self.assertEqual(self.queued, [])
        self.assertIn(path_list_form.CHANGED, response.text)
        self.assertIn('name="expected_revision" value="2"', response.text)

    def test_a_change_between_the_check_and_the_save_is_refused_the_same_way(self) -> None:
        self.lists = [list_row(revision=1)]

        def raced(_c: object, **fields: Any) -> db.PathList:
            self.lists = [list_row(revision=2)]
            raise db.PathListChanged(fields["name"])

        with mock.patch("haprion_ui.db.save_path_list", side_effect=raced):
            response = self.post(self.admin(), "/settings/path-lists/scanners/edit", paths="/mine")
        self.assertEqual(response.status_code, 409)
        self.assertIn('name="expected_revision" value="2"', response.text)
        self.assertIn("/mine", response.text)

    def test_a_list_removed_while_the_page_was_open_can_be_saved_again(self) -> None:
        self.lists = [list_row(revision=1)]

        def gone(_c: object, **fields: Any) -> db.PathList:
            self.lists = []
            raise db.PathListChanged(fields["name"])

        with mock.patch("haprion_ui.db.save_path_list", side_effect=gone):
            response = self.post(self.admin(), "/settings/path-lists/scanners/edit", paths="/mine")
        self.assertEqual(response.status_code, 409)
        self.assertIn(path_list_form.GONE, response.text)
        self.assertIn('action="/settings/path-lists/new"', response.text)
        self.assertIn("/mine", response.text)
        self.assertNotIn('name="expected_revision"', response.text)

    def test_an_edit_of_a_list_that_is_already_gone_is_drawn_again_with_what_was_typed(
        self,
    ) -> None:
        # Review 26-12-03, L3: another tab, or `apply --prune`, removed it first.
        self.lists = []
        response = self.post(
            self.admin(), "/settings/path-lists/scanners/edit", paths="/mine\n/his"
        )
        self.assertEqual(response.status_code, 409)
        self.assertIn(path_list_form.GONE, response.text)
        self.assertIn('action="/settings/path-lists/new"', response.text)
        self.assertIn("/mine\n/his", response.text)
        self.assertIn('value="scanners"', response.text)
        self.assertEqual(self.saved, [])

    def test_a_second_click_on_a_save_that_went_through_is_that_save(self) -> None:
        self.lists = [list_row(revision=2)]
        with mock.patch("haprion_ui.db.job_for_key", return_value=object()):
            response = self.post(
                self.admin(), "/settings/path-lists/scanners/edit", expected_revision="1"
            )
        self.assertEqual(response.status_code, 303)


class TheCommand(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def file(self, body: str) -> Path:
        path = self.directory / "path-lists.yaml"
        path.write_text(body)
        return path

    def test_a_file_is_read_by_the_engine_s_rule(self) -> None:
        (item,) = path_list_apply.read_file(
            self.file("path_lists:\n  - name: scanners\n    paths: [/.env, /.env, /.git]\n")
        )
        self.assertEqual((item.name, item.paths), ("scanners", ("/.env", "/.git")))
        for body, said in (
            ("lists: []\n", "one section, path_lists"),
            ("path_lists:\n  - name: a\n    paths: [/]\n", "every path"),
            ("path_lists:\n  - name: a\n    match: contains\n    paths: [/]\n", "every path"),
            ("path_lists:\n  - name: a\n    paths: [/]\n", "entry 1 of paths is /"),
            ("path_lists:\n  - name: a\n    paths: [x\n", "not valid YAML at line"),
            ("path_lists:\n  - name: a\n    paths: [/x]\n    url: x\n", "unknown field: url"),
            ("path_lists:\n  - {name: a, paths: [/x]}\n  - {name: a, paths: [/y]}\n", "twice"),
        ):
            with self.subTest(body=body), self.assertRaisesRegex(path_list_apply.ApplyError, said):
                path_list_apply.read_file(self.file(body))

    def test_only_match_changes(self) -> None:
        for match, other in (("prefix", "contains"), ("contains", "prefix")):
            with self.subTest(match=match):
                row = list_row(match=match)
                file = file_row(match=other, digest=path_lists.content_digest("", row.paths, other))
                card = path_list_form.rows(
                    [row], {}, {}, {row.name: file}, read_at=READ, writes=True
                )
                self.assertEqual(card[0].status, "Not applied")
                for wanted, action in ((match, "apply"), (other, "replace")):
                    item = path_lists.path_list(row.name, row.paths, match=wanted)
                    plan = path_list_apply.plan(
                        [item], {row.name: row}, {}, {row.name: file}, READ, prune=False
                    )
                    self.assertEqual(plan.changes[0].action, action)

    def test_invalid_utf8_reports_the_file_line(self) -> None:
        path = self.file("")
        path.write_bytes(
            b"path_lists:\n  - name: test\n    match: contains\n    paths: [ok, \xff]\n"
        )
        with self.assertRaisesRegex(path_list_apply.ApplyError, "line 4"):
            path_list_apply.read_file(path)

    def test_invalid_entries_in_yaml(self) -> None:
        for bad in ("", "\n", *BAD_FRAGMENTS):
            doc = {"path_lists": [dict(name="test", match="contains", paths=["ok", bad])]}
            with (
                self.subTest(bad=bad),
                self.assertRaisesRegex(
                    path_list_apply.ApplyError,
                    "line 6" if bad == "\ud800" else r"entry 2 of paths\b",
                ),
            ):
                path_list_apply.read_file(self.file(yaml.safe_dump(doc)))

    def test_the_plan_creates_replaces_applies_again_and_prunes(self) -> None:
        found = path_list_apply.read_file(
            self.file(
                "path_lists:\n"
                "  - {name: fresh, paths: [/a]}\n"
                "  - {name: scanners, paths: [/.env, /.git]}\n"
                "  - {name: same, paths: [/b]}\n"
                "  - {name: stuck, paths: [/c]}\n"
            )
        )
        done = queued(
            operation="path_list_apply", cluster=None, payload={"name": "same", "revision": 1}
        )
        stored = {
            "scanners": list_row(),
            "same": list_row(name="same", paths=["/b"]),
            "stuck": list_row(name="stuck", paths=["/c"]),
            "old": list_row(name="old"),
        }
        latest = {"same": replace(done, state="done")}
        plan = path_list_apply.plan(found, stored, latest, prune=True)
        self.assertEqual(
            [(change.name, change.action) for change in plan.changes],
            [("fresh", "create"), ("scanners", "replace"), ("stuck", "apply"), ("old", "remove")],
        )
        self.assertEqual(plan.unchanged, ("same",))

    def test_what_the_export_writes_is_read_back_as_unchanged(self) -> None:
        """Review 26-11-24, PW07: `path-lists.yaml` is the format `apply` takes."""

        stored = [
            list_row(description="What scanners ask for"),
            list_row(name="wordpress", paths=["/wp-admin"]),
            list_row(name="finds", paths=["wp-admin"], match="contains"),
        ]
        done = {
            row.name: replace(
                queued(
                    operation="path_list_apply",
                    cluster=None,
                    payload={"name": row.name, "revision": row.revision},
                ),
                state="done",
            )
            for row in stored
        }
        with mock.patch("haprion_ui.db.path_lists", return_value=stored):
            written = path_list_apply.document(object())
        # `prefix` is left unsaid, as the engine's own files leave it.
        self.assertEqual(
            {entry["name"]: entry.get("match") for entry in written["path_lists"]},
            {"scanners": None, "wordpress": None, "finds": "contains"},
        )
        text = yaml.safe_dump(written, sort_keys=False)
        found = path_list_apply.read_file(self.file(text))
        plan = path_list_apply.plan(found, {row.name: row for row in stored}, done, prune=True)
        self.assertEqual((plan.changes, plan.unchanged), ((), ("scanners", "wordpress", "finds")))

    def test_the_plan_compares_with_the_file_not_with_the_job_history(self) -> None:
        """Review 26-11-24, PW02: a restored database says *done* for a file that is another."""

        found = path_list_apply.read_file(
            self.file("path_lists:\n  - {name: same, paths: [/b]}\n  - {name: lost, paths: [/c]}\n")
        )
        stored = {
            "same": list_row(name="same", paths=["/b"], revision=3),
            "lost": list_row(name="lost", paths=["/c"]),
        }
        old = datetime(2026, 11, 20, tzinfo=UTC)
        latest = {
            name: replace(
                queued(
                    operation="path_list_apply",
                    cluster=None,
                    payload={"name": name, "revision": row.revision},
                ),
                state="done",
                finished_at=old,
            )
            for name, row in stored.items()
        }
        files = {
            "same": file_row("same", revision=5, digest=path_lists.content_digest("", ["/b"])),
            "other": file_row("other"),
        }
        plan = path_list_apply.plan(found, stored, latest, files, READ, prune=False)
        self.assertEqual(
            [(change.name, change.action) for change in plan.changes],
            [("same", "apply"), ("lost", "apply")],
        )
        self.assertEqual(plan.unchanged, ())
        files["same"] = file_row("same", revision=3, digest=path_lists.content_digest("", ["/b"]))
        files["lost"] = file_row("lost", revision=1, digest=path_lists.content_digest("", ["/c"]))
        again = path_list_apply.plan(found, stored, latest, files, READ, prune=False)
        self.assertEqual((again.changes, again.unchanged), ((), ("same", "lost")))
        # A reading of empty directories is a reading; before any, the job history decides.
        emptied = path_list_apply.plan(found, stored, latest, {}, READ, prune=False)
        self.assertEqual([change.action for change in emptied.changes], ["apply", "apply"])
        unread = path_list_apply.plan(found, stored, latest, {}, None, prune=False)
        self.assertEqual((unread.changes, unread.unchanged), ((), ("same", "lost")))


if __name__ == "__main__":
    unittest.main()
