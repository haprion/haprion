"""The page behind a proxy row: who may open it, and what it refuses to invent.

The route is the first place the objects cache reaches a screen, so what is
worth testing here is not the rendering but the two boundaries around it - the
role that may see a document naming certificates and backend addresses, and the
refusal to render a page for a name that does not exist.
"""

from __future__ import annotations

import re
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest import mock
from uuid import UUID, uuid4

from haprion.proxy_model import load_proxy

from haprion_ui import auth, demo, metrics, object_page, objects, search_index
from haprion_ui.db import AuditEvent, Job, ProxyDraft
from tests.test_busy_clusters import held_job, workerless_job
from tests.test_cluster_traffic import measurement
from tests.test_login import LoginTestCase, configuration

CAPTURED = datetime(2026, 9, 2, 9, 0, tzinfo=UTC)


class DraftReading(LoginTestCase):
    """The page reads a draft now, so every case here has to answer that call.

    Defaulted to "no draft" rather than left unpatched: a page whose draft
    lookup fails is a page that does not render at all, which would hide
    whatever the case was actually about.
    """

    draft: ProxyDraft | None = None

    def setUp(self) -> None:
        super().setUp()
        patch = mock.patch("haprion_ui.db.read_draft", side_effect=self._read_draft)
        patch.start()
        self.addCleanup(patch.stop)
        #
        # And the backend traffic the page draws for a readable fixture object,
        # which the recording pool here cannot answer.
        #
        for name, answer in (
            ("read_backend_series", lambda *_a, **_k: []),
            ("read_backend_totals", lambda *_a, **_k: measurement()),
            ("read_backend_aliases", lambda *_a, **_k: {}),
        ):
            patch = mock.patch(f"haprion_ui.db.{name}", side_effect=answer)
            patch.start()
            self.addCleanup(patch.stop)

    def _read_draft(
        self, _c: object, _cluster: str, _object_id: str, stage: str = "draft"
    ) -> ProxyDraft | None:
        #
        # The one row, under its own stage (B257): asked for the other stage,
        # there is none - or every row would be both a draft and saved changes.
        #
        return self.draft if self.draft is not None and self.draft.stage == stage else None


class OpeningAnObject(DraftReading):
    def demo_client(self) -> object:
        client = self.client(replace(configuration(), demo_fixture=True))
        self.sign_in(client)
        return client

    def test_an_admin_sees_the_document_as_it_is_stored(self) -> None:
        page = self.demo_client().get("/proxies/edge-demo/public-web")  # type: ignore[attr-defined]

        self.assertEqual(page.status_code, 200)
        self.assertIn("app.demo.example", page.text)

    def test_the_settings_stand_on_the_page_and_the_frontend_card_does_not(self) -> None:
        """26-12-27: what the proxy listens on was in the source and in a card at the bottom."""

        page = self.demo_client().get("/proxies/edge-demo/public-web")  # type: ignore[attr-defined]

        self.assertIn('class="settings-list"', page.text)
        self.assertIn("HTTPS · port 443 · default VIP public, 192.0.2.20", page.text)
        self.assertNotIn("<h3>Frontend</h3>", page.text)

    def test_a_proxy_not_written_here_keeps_its_frontend_card(self) -> None:
        page = self.demo_client().get("/proxies/edge-demo/metrics")  # type: ignore[attr-defined]

        self.assertNotIn('class="settings-list"', page.text)
        self.assertIn("<h3>Frontend</h3>", page.text)
        self.assertIn('ownership-unmanaged">Manual<', page.text)

    def test_the_card_names_no_file_and_no_commit(self) -> None:
        """Review 2026-10-22, 7-20: the repository's path and hash are not the reader's;
        the publication line says the version."""

        page = self.demo_client().get("/proxies/edge-demo/public-web")  # type: ignore[attr-defined]
        card = page.text.split("<h3>Stored proxy</h3>", 1)[1].split("</header>", 1)[0]

        self.assertNotIn("managed/proxies/", card)
        self.assertNotRegex(card, r"\b[0-9a-f]{12}\b")

    def publication_line(self, *, closed: tuple[str, ...], label: str = "Serving") -> str:
        said = objects.Publication(label, "v7 is the published version", "healthy", "v7")
        with (
            mock.patch("haprion_ui.health.out_of_service", return_value=closed),
            mock.patch("haprion_ui.objects.publication", return_value=said),
        ):
            page = self.demo_client().get("/proxies/edge-demo/public-web")  # type: ignore[attr-defined]
        self.assertEqual(page.status_code, 200)
        line = page.text.split('<p class="publication-line">', 1)[1].split("</p>", 1)[0]
        return str(line)

    def test_a_site_in_maintenance_says_so_where_it_said_serving(self) -> None:
        """26-12-25: the list said Maintenance and the proxy's own page a green Serving."""

        line = self.publication_line(closed=("public-web",))

        self.assertIn('status-badge-warning">Maintenance</span>', line)
        self.assertIn("Visitors get the maintenance page · v7 is the published version", line)
        self.assertNotIn("Serving", line)

    def test_a_site_in_maintenance_keeps_the_state_it_waits_in(self) -> None:
        line = self.publication_line(closed=("public-web",), label="Waiting for deploy")

        self.assertLess(line.index(">Maintenance<"), line.index(">Waiting for deploy<"))
        self.assertEqual(line.count("v7 is the published version"), 1)

    def test_another_site_in_maintenance_changes_nothing_here(self) -> None:
        line = self.publication_line(closed=("shop",))

        self.assertIn(">Serving<", line)
        self.assertNotIn("Maintenance", line)

    def test_the_demo_fixture_finds_the_same_server_in_memory(self) -> None:
        """26-10-18: no database rows in demo mode; the search's builders make them."""

        original = search_index.entries_for

        def with_shop_on_the_same_server(
            source: str, cluster: str, result: Any
        ) -> list[search_index.Entry] | None:
            found = original(source, cluster, result)
            if source == "objects" and cluster == "edge-demo" and found is not None:
                found.append(
                    search_index.Entry(
                        cluster="edge-demo",
                        source="objects",
                        kind="proxy",
                        title="shop",
                        label=search_index.BACKEND_LABEL,
                        value="192.0.2.10:8080",
                        href="/proxies/edge-demo/shop",
                    )
                )
            return found

        with (
            mock.patch.object(search_index, "entries_for", with_shop_on_the_same_server),
            mock.patch("haprion_ui.db.backend_rows", side_effect=AssertionError("no database")),
        ):
            page = self.demo_client().get("/proxies/edge-demo/public-web")  # type: ignore[attr-defined]

        self.assertEqual(page.status_code, 200)
        self.assertIn('Also in <a href="/proxies/edge-demo/shop#servers">shop</a>', page.text)

    def test_an_object_this_version_cannot_read_shows_the_refusal_and_the_file(self) -> None:
        """It is the one somebody has to open, so it must open."""

        page = self.demo_client().get("/proxies/edge-demo/staging")  # type: ignore[attr-defined]

        self.assertEqual(page.status_code, 200)
        self.assertIn("cannot read", page.text)
        self.assertIn("routes is required", page.text)

    def test_an_unmanaged_proxy_opens_and_says_where_it_comes_from(self) -> None:
        page = self.demo_client().get("/proxies/edge-demo/metrics")  # type: ignore[attr-defined]

        self.assertEqual(page.status_code, 200)
        self.assertIn("not written here", page.text)

    def test_a_proxy_with_no_object_never_names_a_file(self) -> None:
        """The card said "managed/proxies/<name>.yaml at <commit>" beside
        "nothing stored", because the path was keyed off the reading's commit
        rather than off this object. It named a file that does not exist."""

        page = self.demo_client().get("/proxies/edge-demo/metrics")  # type: ignore[attr-defined]

        self.assertNotIn("managed/proxies/metrics.yaml", page.text)

    def test_a_name_that_is_neither_stored_nor_served_is_not_a_page(self) -> None:
        """Otherwise every typo looks like a proxy somebody deleted."""

        page = self.demo_client().get("/proxies/edge-demo/nothing-here")  # type: ignore[attr-defined]

        self.assertEqual(page.status_code, 404)

    def test_an_unknown_cluster_is_not_a_page(self) -> None:
        page = self.demo_client().get("/proxies/no-such-cluster/public-web")  # type: ignore[attr-defined]

        self.assertEqual(page.status_code, 404)

    def test_signing_out_is_a_redirect_and_never_the_document(self) -> None:
        client = self.client(replace(configuration(), demo_fixture=True))

        page = client.get("/proxies/edge-demo/public-web", follow_redirects=False)

        self.assertEqual(page.status_code, 303)
        self.assertEqual(page.headers["location"], "/login")


class TheOverviewOrdering(LoginTestCase):
    def test_an_undeployed_object_keeps_its_alphabetical_place(self) -> None:
        """Not a section below the table, and not moved to the top either.

        Waiting rows went first once, so the one that changed was not missed;
        editing an object then moved it, which read as the list reshuffling
        itself. The badge says it is waiting; the position is alphabetical.
        """

        client = self.client(replace(configuration(), demo_fixture=True))
        self.sign_in(client)

        text = client.get("/proxies").text
        rows = re.findall(r'href="/proxies/edge-demo/([a-z-]+)"', text)

        self.assertIn("shop", rows)
        self.assertEqual(rows, sorted(rows))
        self.assertNotIn("Stored, not yet serving", text)

    def test_the_whole_row_opens_the_object(self) -> None:
        """The name is a link, and the rest of the row follows it (proxy-rows.js)."""

        client = self.client(replace(configuration(), demo_fixture=True))
        self.sign_in(client)

        text = client.get("/proxies").text

        self.assertIn("/proxy-rows.js", text)
        self.assertIn('data-href="/proxies/edge-demo/shop"', text)

    def test_published_rows_are_alphabetical_and_not_in_file_order(self) -> None:
        """Section order is an artefact of how the file was assembled."""

        client = self.client(replace(configuration(), demo_fixture=True))
        self.sign_in(client)

        text = client.get("/proxies").text
        rows = re.findall(r'href="/proxies/service-demo/([a-z-]+)"', text)

        self.assertEqual(rows, sorted(rows))

    def test_an_undeployed_row_is_still_an_object_of_ours(self) -> None:
        """It is the object somebody wrote, whether or not a node serves it yet.

        The row used to describe a published frontend, so an undeployed one had
        no backend count and no ownership to state. It describes the object
        now, and an object has backends and is ours from the moment it exists.
        """

        client = self.client(replace(configuration(), demo_fixture=True))
        self.sign_in(client)

        text = client.get("/proxies").text
        row = text.split('class="proxy-waiting"', 1)[1].split("</tr>", 1)[0]
        self.assertIn("shop", row)

        self.assertIn("Inactive · deploy to add", row)
        self.assertIn("ownership-managed", row)

    def test_the_state_takes_the_protocol_cell_and_spares_the_hostnames(self) -> None:
        """A badge beside the hostnames was a second thing in a column sized for
        one, and on a narrow screen it ran into the column after it.

        It moved into hosts / ports and replaced them, which cost more than it
        saved: the longest badge is wider than that column, so it was clipped
        mid-word and drew over the health lamp - and the hostnames it displaced
        are what somebody opened the listing to read. It sits in the protocol
        cell now, which carries one word that is also on the object's own page.
        """

        client = self.client(replace(configuration(), demo_fixture=True))
        self.sign_in(client)

        text = client.get("/proxies").text
        row = text.split('href="/proxies/edge-demo/shop"', 1)[1].split("</tr>", 1)[0]
        protocol = row.split('data-label="Protocol / state"', 1)[1].split("</td>", 1)[0]
        hosts = row.split('data-label="Hosts / ports"', 1)[1].split("</td>", 1)[0]

        self.assertIn("Inactive · deploy to add", protocol)
        self.assertIn("shop.demo.example", hosts)
        self.assertNotIn("Inactive", hosts)

    def test_the_listing_does_not_count_backends_at_all(self) -> None:
        """It counted backends, which the form writes exactly one of.

        So the column was a column of ones, under a heading that reads as the
        servers behind a site - and the health cell beside it already says how
        many of those there are and how many are up.
        """

        client = self.client(replace(configuration(), demo_fixture=True))
        self.sign_in(client)

        text = client.get("/proxies").text

        self.assertNotIn("<th>Backends</th>", text)
        self.assertNotIn('data-label="Backends"', text)

    def test_a_row_with_nothing_to_report_shows_its_hosts(self) -> None:
        client = self.client(replace(configuration(), demo_fixture=True))
        self.sign_in(client)

        text = client.get("/proxies").text
        serving = [
            cell.split("</td>", 1)[0]
            for cell in text.split('data-label="Hosts / ports"')[1:]
            if "waiting-badge" not in cell.split("</td>", 1)[0]
        ]

        self.assertTrue(serving, "every row is reporting something")
        self.assertTrue(any("example" in cell for cell in serving))


class WhoMayRead(DraftReading):
    """A reader reads everything an admin reads and changes nothing."""

    OBJECT = "/proxies/edge-demo/public-web"

    def opened(self, role: str, *, writes: bool = True) -> Any:
        self.account = replace(self.account, role=role)
        client = self.client(replace(configuration(), demo_fixture=True, management_writes=writes))
        self.sign_in(client)
        self.client_in = client
        return client.get(self.OBJECT)

    def test_a_reader_is_given_the_document_as_an_admin_is(self) -> None:
        reader, admin = self.opened("reader"), self.opened("admin")

        self.assertEqual((reader.status_code, admin.status_code), (200, 200))
        # The document names certificates and every backend address behind the site.
        self.assertIn("app.demo.example", reader.text)
        self.assertIn("192.0.2.", reader.text)

    def test_a_reader_is_given_the_advanced_config_as_an_admin_is(self) -> None:
        text = "option http-server-close"
        with mock.patch.object(demo, "PUBLIC_WEB", demo.PUBLIC_WEB + f"advanced: {text}\n"):
            reader, admin = self.opened("reader"), self.opened("admin")

        self.assertIn(text, admin.text)
        self.assertIn(text, reader.text)
        self.assertIn("With advanced config", reader.text)

    def test_a_reader_is_given_no_button_and_no_form_that_changes_anything(self) -> None:
        reader, admin = self.opened("reader"), self.opened("admin")

        self.assertIn(f'action="{self.OBJECT}/servers"', admin.text)
        self.assertIn(f'href="{self.OBJECT}/edit"', admin.text)
        for text in (
            f'action="{self.OBJECT}/',
            f'href="{self.OBJECT}/edit"',
            "Open in the editor",
            "data-advanced-dialog",
            "selectable-rows",
            'name="csrf_token"',
        ):
            with self.subTest(text=text):
                self.assertNotIn(text, reader.text.split("</header>", 1)[1])

    def test_a_reader_changes_nothing_through_the_object_s_forms(self) -> None:
        self.opened("reader")
        client = self.client_in
        token = auth.csrf_token(client.cookies[auth.SESSION_COOKIE])
        for action in ("servers", "unblock", "advanced", "lookup", "remove"):
            with self.subTest(action=action):
                response = client.post(
                    f"{self.OBJECT}/{action}",
                    data={
                        auth.CSRF_FIELD: token,
                        "idempotency_key": str(uuid4()),
                        "state": "drain",
                        "server": "pool/192.0.2.10:8080",
                        "address": "198.51.100.7",
                        "action": "save",
                    },
                    follow_redirects=False,
                )
                self.assertEqual(response.status_code, 403)

    def test_a_reader_may_not_open_the_editor(self) -> None:
        self.opened("reader")

        self.assertEqual(self.client_in.get(f"{self.OBJECT}/edit").status_code, 403)

    def test_the_overview_links_every_role_to_the_object(self) -> None:
        for role in ("reader", "admin"):
            with self.subTest(role=role):
                self.account = replace(self.account, role=role)
                client = self.client(replace(configuration(), demo_fixture=True))
                self.sign_in(client)

                page = client.get("/proxies")

                self.assertEqual(page.status_code, 200)
                self.assertIn(f'href="{self.OBJECT}"', page.text)


class TheFixtureDescribesARealCluster(LoginTestCase):
    def test_it_carries_an_object_that_does_not_parse(self) -> None:
        """Without one, a page could ship that renders only what parses."""

        rows = demo.object_rows()
        entries = [
            entry for row in rows for entry in row.result["objects"] if not entry["readable"]
        ]

        self.assertTrue(entries)
        self.assertTrue(all(entry["document"] for entry in entries))

    def test_unmanaged_proxies_have_no_object(self) -> None:
        """Which is what a cluster part-way through the move looks like."""

        stored = {entry["name"] for row in demo.object_rows() for entry in row.result["objects"]}

        self.assertNotIn("metrics", stored)
        self.assertNotIn("legacy-tcp", stored)


class TheObjectsOwnLogs(DraftReading):
    def test_the_objects_own_requests_are_a_link_away(self) -> None:
        logs = replace(configuration().traffic_logs, enabled=True)
        client = self.client(replace(configuration(), demo_fixture=True, traffic_logs=logs))
        self.sign_in(client)

        page = client.get("/proxies/edge-demo/public-web").text

        self.assertIn(
            '<a href="/logs?cluster=edge-demo&amp;object=public-web">Traffic log</a>', page
        )
        self.assertIn(
            '<a href="/waf?view=requests&amp;cluster=edge-demo&amp;object=public-web">WAF logs</a>',
            page,
        )


class TheDraftOnTheObjectPage(DraftReading):
    """A draft is why this page exists after a save, so it has to be on it.

    It also has to make the page exist at all: an object written here and never
    published is stored nowhere and served nowhere, and without the draft it
    would be a 404 - met immediately after saving the first draft of it.
    """

    def drafted(self, **fields: object) -> ProxyDraft:
        values: dict[str, object] = {
            "cluster": "edge-demo",
            "object_id": "public-web",
            "yaml": "",
            "base_version": 1,
            "base_hash": "abc",
            "revision": 3,
            "updated_by": "operator",
            "updated_at": CAPTURED,
            "deleted": False,
        }
        values.update(fields)
        return ProxyDraft(**values)  # type: ignore[arg-type]

    def page(self, path: str = "/proxies/edge-demo/public-web") -> object:
        client = self.client(replace(configuration(), demo_fixture=True))
        self.sign_in(client)
        return client.get(path)

    def test_the_draft_is_named_with_who_changed_it(self) -> None:
        self.draft = self.drafted()
        body = self.page().text  # type: ignore[attr-defined]

        self.assertIn("<h3>A draft</h3>", body)
        self.assertIn("operator", body)

    def test_a_draft_that_removes_the_object_says_so(self) -> None:
        self.draft = self.drafted(deleted=True)

        self.assertIn("is <strong>removed</strong> with the next publish", self.page().text)  # type: ignore[attr-defined]

    def test_without_one_the_page_says_nothing_about_drafts(self) -> None:
        self.assertNotIn("<h3>A draft</h3>", self.page().text)  # type: ignore[attr-defined]

    def test_the_save_is_confirmed_where_it_landed(self) -> None:
        """A 303 leaves nothing behind, so the page has to carry the answer."""

        self.draft = self.drafted(stage="saved")
        body = self.page("/proxies/edge-demo/public-web?saved=1").text  # type: ignore[attr-defined]

        #
        # The card says it, once (B330).
        #
        self.assertIn("<h3>Saved, not published</h3>", body)
        self.assertNotIn("<strong>Saved.</strong>", body)

    def test_a_discard_is_confirmed_too(self) -> None:
        body = self.page("/proxies/edge-demo/public-web?discarded=1").text  # type: ignore[attr-defined]

        self.assertIn("<strong>Discarded.</strong>", body)


class ADraftInTheListing(DraftReading):
    """A draft is a row of its own, one step before "waiting for deploy".

    Waiting means committed to the cluster repository and not yet deployed. A
    draft has not reached the repository at all, so it is in neither the
    inventory nor the objects cache - and the period when somebody needs to
    find their work is exactly the period before it is anywhere else.
    """

    def listing(self, drafts: list[object]) -> str:
        client = self.client(replace(configuration(), demo_fixture=True))
        self.sign_in(client)
        with mock.patch("haprion_ui.db.cluster_drafts", return_value=drafts):
            return str(client.get("/proxies").text)

    def drafted(
        self,
        name: str,
        *,
        deleted: bool = False,
        stage: str = "draft",
        replaces: str | None = None,
    ) -> ProxyDraft:
        return ProxyDraft(
            cluster="edge-demo",
            object_id=name,
            yaml="",
            base_version=1,
            base_hash="abc",
            revision=1,
            updated_by="operator",
            updated_at=CAPTURED,
            deleted=deleted,
            stage=stage,
            replaces=replaces,
        )

    def test_a_draft_is_listed_and_says_it_is_one(self) -> None:
        body = self.listing([self.drafted("half-done")])

        self.assertIn("half-done", body)
        self.assertIn(">Draft<", body)

    def test_a_draft_that_removes_the_object_says_which_kind_it_is(self) -> None:
        self.assertIn("Draft: removal", self.listing([self.drafted("going", deleted=True)]))

    def test_the_badge_is_not_a_warning(self) -> None:
        """Unfinished work is not a fault, and must not be coloured like one."""

        body = self.listing([self.drafted("half-done")])

        self.assertIn("status-badge-info waiting-badge", body)

    def test_a_draft_of_a_stored_object_keeps_the_rest_of_its_row(self) -> None:
        # 26-10-03: a draft is a badge on the object's row, as a pending deploy is,
        # not a row of dashes - unless the object has never been stored. edge-demo
        # stores public-web; service-demo does not, so its draft there is new.
        body = self.listing([self.drafted("public-web")])
        stored = body.split('class="proxy-draft" data-href="/proxies/edge-demo/public-web"', 1)
        row = stored[1].split("</tr>", 1)[0]
        new = body.split('class="proxy-draft" data-href="/proxies/service-demo/public-web"', 1)
        new_row = new[1].split("</tr>", 1)[0]

        self.assertIn(">Draft<", row)
        self.assertIn("app.demo.example", row)
        self.assertIn("ownership-managed", row)
        self.assertEqual(body.count('href="/proxies/edge-demo/public-web"><strong>'), 1)
        self.assertIn('<td data-label="Hosts / ports"><span class="table-empty">', new_row)

    def test_a_saved_change_says_what_it_does_and_that_it_is_not_published(self) -> None:
        """B257: a saved change goes out with the next publish, and says so."""

        def badge(row: ProxyDraft) -> str:
            body = self.listing([row])
            cell = body.split(f'data-href="/proxies/edge-demo/{row.object_id}"', 1)[1]
            return cell.split('<td data-label="Protocol / state">', 1)[1].split("</td>", 1)[0]

        for row, expected in (
            (self.drafted("public-web", stage="saved"), "Changed · not published"),
            (self.drafted("brand-new", stage="saved"), "New · not published"),
            (self.drafted("public-web", stage="saved", deleted=True), "Removal · not published"),
            (
                self.drafted("front", stage="saved", replaces="public-web"),
                "Renamed · not published",
            ),
        ):
            with self.subTest(expected=expected):
                # The way to the publish, which only Versions makes (review 26-10-24, 12-13).
                self.assertIn(f'waiting-badge" href="/history">{expected}</a>', badge(row))

        self.assertNotIn('href="/history"', badge(self.drafted("public-web")))

    def test_without_drafts_the_listing_says_nothing_about_them(self) -> None:
        self.assertNotIn(">Draft<", self.listing([]))


class ADraftOnItsWay(DraftReading):
    """Between the click and the row, the page has to say the work is moving.

    A publish is a job. There is a stretch where the object is neither a draft
    somebody is still editing nor a published row, and "Draft" through all of
    it reads as though the button did nothing.
    """

    def listing(self, jobs: list[object], *, writes: bool = False) -> str:
        drafts = [
            ProxyDraft(
                cluster="edge-demo",
                object_id="half-done",
                yaml="",
                base_version=1,
                base_hash="abc",
                revision=1,
                updated_by="operator",
                updated_at=CAPTURED,
                deleted=False,
            )
        ]
        client = self.client(replace(configuration(), demo_fixture=True, management_writes=writes))
        self.sign_in(client)
        with (
            mock.patch("haprion_ui.db.cluster_drafts", return_value=drafts),
            mock.patch("haprion_ui.db.recent_jobs", return_value=jobs),
        ):
            return str(client.get("/proxies").text)

    def job(self, state: str, name: str = "half-done") -> Job:
        return Job(
            id=1,
            request_id=uuid4(),
            operation="changes_publish",
            cluster="edge-demo",
            payload={"objects": {name: "schema: 1"}},
            state=state,
            created_at=CAPTURED,
            started_at=None,
            finished_at=None,
            exit_code=None,
            outcome=None,
            result=None,
            stderr_excerpt=None,
            idempotency_key=None,
            attempts=0,
        )

    def test_a_queued_publish_turns_the_badge_into_waiting(self) -> None:
        body = self.listing([self.job("pending")])

        self.assertIn("Waiting for publish", body)
        self.assertIn("badge-spinner", body)

    def test_the_page_carries_what_makes_it_come_back(self) -> None:
        """A publish resolves in seconds, and the reader is looking right then.

        The listing is rendered once and then sits still, so without this the
        spinner turns until somebody leaves the page and returns - which is how
        it was found.
        """

        self.assertIn("waiting.js", self.listing([self.job("pending")]))

    def test_a_publish_that_does_not_finish_by_itself_is_not_waited_for(self) -> None:
        """Review 26-10-29 (rig): a held publish spun "Waiting for publish" until answered."""

        for stuck, drawn in (
            (held_job, 'status-badge-warning waiting-badge">Held<'),
            (workerless_job, 'status-badge-critical waiting-badge">No worker<'),
        ):
            with self.subTest(state=stuck.__name__):
                body = self.listing([stuck(self.job("pending"))], writes=True)
                self.assertNotIn("Waiting for publish", body)
                self.assertIn(drawn, body)

    def test_without_writes_a_job_nobody_takes_is_not_said_to_lack_a_worker(self) -> None:
        """Review 26-10-29 (D2): with writes off the queue stands still on purpose."""

        body = self.listing([workerless_job(self.job("pending"))])

        self.assertNotIn("No worker", body)

    def test_a_running_publish_says_the_same(self) -> None:
        self.assertIn("Waiting for publish", self.listing([self.job("running")]))

    def test_a_refused_publish_says_so_instead_of_spinning_or_going_quiet(self) -> None:
        """Neither still trying nor an ordinary draft. It stopped, and nothing changed.

        Saying only "Draft" was how a refused publish read as the interface
        turning the object back into one by itself - the reason existed, on the
        jobs page, behind a click nobody had a reason to make.
        """

        body = self.listing([self.job("failed")])

        self.assertNotIn("Waiting for publish", body)
        self.assertIn("Publish refused", body)

    def test_the_reason_the_helper_gave_is_what_the_row_names(self) -> None:
        """The code from the envelope, not the word "failed".

        `objects_invalid` sends somebody to the document; a bare "failed" sends
        them nowhere. The jobs page reads the same field, so the two cannot
        come to disagree about why one publish stopped.
        """

        job = replace(
            self.job("failed"),
            result={"error": {"code": "objects_invalid", "message": "unknown field"}},
        )

        self.assertIn("objects_invalid", self.listing([job]))

    def test_a_later_publish_that_worked_clears_the_reason(self) -> None:
        """Jobs arrive newest first, and only the newest verdict counts.

        A failure the next attempt fixed is history. Left on the row it would
        send somebody after a problem that is already gone.
        """

        newer = replace(self.job("done"), id=2)
        older = replace(self.job("failed"), id=1)

        body = self.listing([newer, older])

        self.assertNotIn("Publish refused", body)

    def test_another_object_s_publish_does_not_claim_this_row(self) -> None:
        body = self.listing([self.job("pending", name="something-else")])

        self.assertNotIn("Waiting for publish", body)


def publishes(jobs: list[Job]) -> Any:
    """`db.draft_publishes` over these jobs, asking what the statement asks."""

    def read(_c: object, *, cluster: str, draft_ids: Any) -> list[Job]:
        return [
            job
            for job in jobs
            if job.operation == "changes_publish"
            and job.state == "done"
            and job.cluster == cluster
            and any(entry.get("id") in draft_ids for entry in job.payload.get("drafts", ()))
        ]

    return read


class ADraftThatWasPublished(DraftReading):
    """Published work is not a draft any more, and a stale row is not tidy-up.

    The editor opens a draft in preference to the stored object, so one left
    behind hands somebody their pre-publish copy of a document they already
    published - and the next save writes it back.
    """

    #
    # One draft row, named the way the job names it. Fixed rather than random,
    # because the pairing between the two is the thing under test.
    #
    DRAFT_ID = UUID("11111111-2222-3333-4444-555555555555")

    def drafted(
        self, yaml: str = "schema: 1\n", *, revision: int = 1, name: str = "half-done"
    ) -> ProxyDraft:
        return ProxyDraft(
            cluster="edge-demo",
            object_id=name,
            yaml=yaml,
            base_version=1,
            base_hash="abc",
            revision=revision,
            updated_by="operator",
            updated_at=CAPTURED,
            deleted=False,
            id=self.DRAFT_ID,
        )

    def job(
        self,
        state: str,
        yaml: str = "schema: 1\n",
        *,
        revision: int = 1,
        name: str = "half-done",
        base: str = f"{24:040d}",
    ) -> Job:
        from haprion_ui.pending import publish_key

        #
        # Made against the commit the fixture's cache still shows, unless a
        # test says the cache has moved on since.
        #
        payload = {
            "objects": {name: "schema: 1"},
            "drafts": [{"id": str(self.DRAFT_ID), "revision": revision}],
            "expected_head": base,
        }
        return Job(
            id=1,
            request_id=uuid4(),
            operation="changes_publish",
            cluster="edge-demo",
            payload=payload,
            state=state,
            created_at=CAPTURED,
            started_at=None,
            finished_at=None,
            exit_code=None,
            outcome=None,
            result=None,
            stderr_excerpt=None,
            idempotency_key=publish_key("edge-demo", "changes_publish", payload, drawn=UUID(int=1)),
            attempts=0,
        )

    def listing(self, draft: ProxyDraft, jobs: list[Job]) -> tuple[str, list[dict[str, Any]]]:
        discarded: list[dict[str, Any]] = []
        client = self.client(replace(configuration(), demo_fixture=True))
        self.sign_in(client)

        #
        # Per cluster, because the fixture has more than one and a draft that
        # belonged to all of them would count every deletion twice.
        #
        def drafts(_c: object, cluster: str) -> list[ProxyDraft]:
            return [draft] if cluster == draft.cluster else []

        def only(_c: object, cluster: str) -> list[Job]:
            return jobs if cluster == draft.cluster else []

        with (
            mock.patch("haprion_ui.db.cluster_drafts", side_effect=drafts),
            mock.patch("haprion_ui.db.recent_jobs", side_effect=only),
            mock.patch("haprion_ui.db.draft_publishes", side_effect=publishes(jobs)),
            mock.patch(
                "haprion_ui.db.discard_draft", side_effect=lambda *a, **k: discarded.append(k)
            ),
        ):
            return str(client.get("/proxies").text), discarded

    def test_a_finished_publish_holds_the_draft_until_the_object_is_readable(self) -> None:
        #
        # The publish is done and the poller has not read the repository again,
        # so the object is in no cache yet. Clearing the draft here made the row
        # vanish from every page for that stretch: the spinner said "waiting for
        # publish", the publish finished, and the work was nowhere.
        #
        body, discarded = self.listing(self.drafted(), [self.job("done")])

        self.assertEqual(discarded, [])
        self.assertIn(">Draft<", body)

    def test_the_draft_is_cleared_once_the_object_can_be_read(self) -> None:
        #
        # The publish was made against an earlier commit and the cache has read
        # a later one, so it shows this publish and the draft has nothing left
        # to carry.
        #
        body, discarded = self.listing(
            self.drafted(name="public-web"),
            [self.job("done", name="public-web", base=f"{23:040d}")],
        )

        self.assertEqual(len(discarded), 1)
        self.assertEqual(discarded[0]["object_id"], "public-web")
        self.assertNotIn(">Draft<", body)

    def test_a_draft_edited_after_the_publish_is_left_alone(self) -> None:
        """An edit raises the revision, and the job published the one before it."""

        body, discarded = self.listing(
            self.drafted(yaml="schema: 1\nname: changed\n", revision=2), [self.job("done")]
        )

        self.assertEqual(discarded, [])
        self.assertIn(">Draft<", body)

    def test_a_draft_reverted_to_a_published_text_is_not_thrown_away(self) -> None:
        #
        # The same bytes as a version published earlier, which is somebody
        # deliberately going back - and while the key was derived from the
        # document, that read as work already finished and deleted it.
        #
        body, discarded = self.listing(self.drafted(revision=3), [self.job("done", revision=1)])

        self.assertEqual(discarded, [])
        self.assertIn(">Draft<", body)

    def test_a_publish_that_failed_keeps_the_work_and_names_the_reason(self) -> None:
        body, discarded = self.listing(self.drafted(), [self.job("failed")])

        self.assertEqual(discarded, [])
        self.assertIn("Publish refused", body)


class OneObjectIsOneRow(DraftReading):
    """The name in the document, once, whatever it takes to implement.

    The listing used to show frontends. The generator names those after the
    address and protocol they bind - `mgd-<vip>-<protocol>` - and every object
    on that address shares them, so an https object that redirects plain HTTP
    appeared as two rows, under two names its author never chose, neither of
    which was the name in the document.
    """

    def listing(self) -> str:
        client = self.client(replace(configuration(), demo_fixture=True))
        self.sign_in(client)
        return str(client.get("/proxies").text)

    def test_no_row_is_named_after_a_generated_frontend(self) -> None:
        body = self.listing()

        self.assertNotIn("mgd-main-http", body)
        self.assertNotIn("mgd-main-https", body)

    def test_the_object_is_named_as_its_author_named_it(self) -> None:
        self.assertIn("public-web", self.listing())


class WhichPoolsTheTrafficCardAsksAbout(DraftReading):
    """Both sources, because each answers for a kind the other cannot.

    A managed object is served under the shared VIP frontend's name, so the
    inventory never knows it by its own - `published` is None for every one of
    them. An unmanaged proxy has no stored document, so the generator's naming
    rule has nothing to work from. Keying the card off either alone loses half
    the pages, and losing the managed half is how the card disappeared from
    production after it had been working there.
    """

    DOCUMENT = b"""schema: 1
name: console
listen: {protocol: syslog, port: 514}
backend: receivers
backends:
  receivers:
    balance: roundrobin
    servers: [{host: 192.0.2.71, port: 514}]
    health: {type: udp}
"""

    def asked(self, *, stored: bool, published: tuple[str, ...]) -> tuple[str, ...]:
        request = mock.MagicMock(query_params={})
        proxy = load_proxy("console", self.DOCUMENT) if stored else None
        with mock.patch(
            "haprion_ui.object_page.read_concurrently",
            side_effect=lambda _pool, reads: [read(mock.MagicMock()) for read in reads],
        ):
            traffic = object_page.traffic_of(request, "alpha", "console", proxy, published)
        self.assertEqual(len(traffic.cards), len(traffic.served))
        return traffic.served

    def test_it_reads_both_and_neither_hides_the_other(self) -> None:
        (own,) = self.asked(stored=True, published=())
        for stored, published, served in (
            (False, (), ()),
            (False, ("handwritten",), ("handwritten",)),
            (True, ("handwritten",), ("handwritten", own)),
            (True, (own,), (own,)),
        ):
            with self.subTest(stored=stored, published=published):
                self.assertEqual(self.asked(stored=stored, published=published), served)


class TheWindowAndTheMarkedRange(DraftReading):
    """The drawing keeps the chosen window, and the figures answer for what is marked in it."""

    def test_each_is_read_for_its_own_time(self) -> None:
        drawn: list[dict[str, Any]] = []
        counted: list[dict[str, Any]] = []

        def series(*_a: Any, **asked: Any) -> list[Any]:
            drawn.append(asked)
            return []

        def totals(*_a: Any, **asked: Any) -> metrics.BackendMeasurement:
            counted.append(asked)
            return measurement()

        client = self.client(replace(configuration(), demo_fixture=True))
        self.sign_in(client)
        until = datetime.now(UTC).replace(minute=0, second=0, microsecond=0) - timedelta(hours=2)
        since = until - timedelta(hours=1)
        marks = f"from={int(since.timestamp())}&to={int(until.timestamp())}"
        with (
            mock.patch("haprion_ui.db.read_backend_series", side_effect=series),
            mock.patch("haprion_ui.db.read_backend_totals", side_effect=totals),
        ):
            page = client.get(f"/proxies/edge-demo/public-web?traffic=24h&{marks}")

        self.assertEqual(page.status_code, 200)
        self.assertIn('<a href="?traffic=24h" class="is-current"', page.text)
        self.assertEqual(drawn[0]["until"] - drawn[0]["since"], timedelta(hours=24))
        self.assertEqual(drawn[0]["width"], timedelta(minutes=10))
        self.assertLessEqual(abs(counted[0]["since"] - since), timedelta(minutes=10))
        self.assertLessEqual(abs(counted[0]["until"] - until), timedelta(minutes=10))


class WhoTookAServerOut(DraftReading):
    """B275: a server that is out says who asked for it, and only for the state it is in."""

    def page(self, state: str) -> str:
        # The pool as the fixture has it; its third server is the drained one.
        servers = [f"web/192.0.2.{number}:8080" for number in (10, 11, 12)]
        asked = AuditEvent(
            id=1,
            at=CAPTURED,
            actor="operator",
            action="queue_job",
            cluster="edge-demo",
            request_id=None,
            detail={"operation": "server_state", "state": state, "servers": servers},
        )
        client = self.client(replace(configuration(), demo_fixture=True))
        self.sign_in(client)
        with mock.patch("haprion_ui.db.server_state_events", return_value=[asked]):
            return str(client.get("/proxies/edge-demo/public-web").text)

    def test_the_drained_server_names_who_drained_it(self) -> None:
        text = self.page("drain")
        self.assertEqual(text.count('<span class="server-set-by">Set by operator · '), 1)

    def test_a_request_for_another_state_is_not_the_reason(self) -> None:
        self.assertNotIn("server-set-by", self.page("maint"))


class OneCardPerBackendAcrossTheRename(DraftReading):
    """One card per pool, under the pool's own name."""

    def cards_with_readings_under(self, name: str) -> tuple[int, list[str]]:
        asked: list[str] = []

        def series(*_a: Any, backend: str, earlier: Any = (), **_k: Any) -> list[Any]:
            names = [backend, *(item.name for item in earlier)]
            asked.extend(names)
            if name not in names:
                return []
            moment = datetime.now(UTC)
            return [
                metrics.Interval(
                    started_at=moment - timedelta(minutes=2),
                    ended_at=moment - timedelta(minutes=1),
                    counters={"req_tot": 5},
                    restarted=False,
                )
            ]

        patch = mock.patch("haprion_ui.db.read_backend_series", side_effect=series)
        patch.start()
        self.addCleanup(patch.stop)
        client = self.client(replace(configuration(), demo_fixture=True))
        self.sign_in(client)
        page = client.get("/proxies/edge-demo/public-web")
        self.assertEqual(page.status_code, 200)
        return page.text.count('<div class="traffic-card">'), asked

    def test_the_pools_own_name_is_the_card(self) -> None:
        cards, _asked = self.cards_with_readings_under("web")

        self.assertEqual(cards, 1)


class AMovedServerName(DraftReading):
    """B253: the warning carries the one action that answers it, on the same line."""

    def page(self, **config: Any) -> str:
        patch = mock.patch(
            "haprion_ui.pages.proxies.moved_dns_servers",
            return_value=[
                "ns1.example.com now resolves to 192.0.2.54; look it up again on its object"
            ],
        )
        patch.start()
        self.addCleanup(patch.stop)
        client = self.client(replace(configuration(), demo_fixture=True, **config))
        self.sign_in(client)
        page = client.get("/proxies/edge-demo/public-web")
        self.assertEqual(page.status_code, 200)
        return str(page.text)

    def test_an_administrator_may_publish_again_from_the_warning(self) -> None:
        text = self.page(management_writes=True)
        notice = text.split('class="preview-notice form-problem notice-with-action"', 1)[1]
        notice = notice.split("</div>", 1)[0]
        self.assertIn("now resolves to 192.0.2.54", notice)
        self.assertIn('action="/proxies/edge-demo/public-web/lookup"', notice)
        self.assertIn(">Look up again</button>", notice)

    def test_without_management_writes_only_the_warning_is_shown(self) -> None:
        text = self.page()
        self.assertIn("now resolves to 192.0.2.54", text)
        self.assertNotIn("Look up again", text)


class ASyslogObjectsCard(DraftReading):
    """Fas 19b B3: a syslog object's pool is drawn with messages and bytes, read from IPVS's columns."""

    DOCUMENT = b"""schema: 1
name: public-web
listen: {protocol: syslog, port: 514}
backend: receivers
backends:
  receivers:
    balance: roundrobin
    servers: [{host: 192.0.2.71, port: 514}, {host: 192.0.2.72, port: 514}]
    health: {type: udp}
"""

    def test_the_figures_are_messages_and_bytes(self) -> None:
        totals: list[Any] = []

        def read_totals(*_a: Any, **k: Any) -> metrics.BackendMeasurement:
            totals.append(k.get("counters"))
            return measurement(counters=k.get("counters", metrics.CARD_COUNTERS))

        for name, answer in (
            (
                "haprion_ui.pages.proxies.load_proxy",
                lambda name, _document: load_proxy(name, self.DOCUMENT),
            ),
            ("haprion_ui.db.read_backend_totals", read_totals),
        ):
            patch = mock.patch(name, side_effect=answer)
            patch.start()
            self.addCleanup(patch.stop)
        client = self.client(replace(configuration(), demo_fixture=True))
        self.sign_in(client)
        page = client.get("/proxies/edge-demo/public-web")

        self.assertEqual(page.status_code, 200)
        self.assertEqual(totals, [metrics.SYSLOG_CARD_COUNTERS])
        card = page.text.split('<div class="traffic-card">', 1)[1]
        figures = [part.split("</dt>")[0] for part in card.split("<dt>")[1:]]
        self.assertEqual(figures, ["Messages", "Bytes"])


class ADnsObjectsCard(DraftReading):
    """Fas 19a B4: a dns object's pool is drawn with a resolver's figures and its servers.

    The fixture has no dns object, so the stored document is read as one: the
    view asks the engine's reader, and that reader is what decides the kind.
    """

    DOCUMENT = b"""schema: 1
name: public-web
listen: {protocol: dns, port: 53}
backend: resolver
backends:
  resolver:
    balance: roundrobin
    servers: [{host: 192.0.2.53, port: 53}, {host: 192.0.2.54, port: 53}]
    health: {type: dns}
"""

    def page(self) -> str:
        totals: list[Any] = []

        def read_totals(*_a: Any, **k: Any) -> metrics.BackendMeasurement:
            totals.append(k.get("counters"))
            return measurement(counters=k.get("counters", metrics.CARD_COUNTERS))

        for name, answer in (
            (
                "haprion_ui.pages.proxies.load_proxy",
                lambda name, _document: load_proxy(name, self.DOCUMENT),
            ),
            ("haprion_ui.db.read_backend_totals", read_totals),
        ):
            patch = mock.patch(name, side_effect=answer)
            patch.start()
            self.addCleanup(patch.stop)
        client = self.client(replace(configuration(), demo_fixture=True))
        self.sign_in(client)
        page = client.get("/proxies/edge-demo/public-web")
        self.assertEqual(page.status_code, 200)
        self.assertEqual(totals, [metrics.DNS_SUMMED])
        return str(page.text)

    def test_the_figures_are_a_resolver_s(self) -> None:
        text = self.page()
        card = text.split('<div class="traffic-card">', 1)[1]
        figures = [part.split("</dt>")[0] for part in card.split("<dt>")[1:]]
        self.assertEqual(figures, ["Queries", "Answered", "Refused", "Unanswered", "Over TCP"])
