"""Asking for an operation over HTTP, and the four ways that is refused.

The route is the control, not the template. A page that does not draw a button
is a courtesy to the person using it; what stops a reader, a stale form or a
disabled installation is here.
"""

from __future__ import annotations

import json
import re
import unittest
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest import mock
from uuid import UUID, uuid4

from haprion_ui import auth, db, operations, refusals, views
from tests.test_login import LoginTestCase, configuration

KEY = str(uuid4())


def queued(**overrides: Any) -> db.Job:
    fields: dict[str, Any] = {
        "id": 7,
        "request_id": uuid4(),
        "operation": "deploy",
        "cluster": "alpha",
        "payload": {"allow_vip_unknown": False},
        "state": "pending",
        "created_at": datetime.now(UTC),
        "started_at": None,
        "finished_at": None,
        "exit_code": None,
        "outcome": None,
        "result": None,
        "stderr_excerpt": None,
        "idempotency_key": UUID(KEY),
        "attempts": 0,
    }
    return db.Job(**{**fields, **overrides})


class QueueRouteTestCase(LoginTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.queued: list[dict[str, Any]] = []

        def queue(_c: object, **fields: Any) -> db.Job:
            self.queued.append(fields)
            return queued()

        self.queue_job = mock.patch("haprion_ui.db.queue_job", side_effect=queue)
        self.queue_job.start()
        self.addCleanup(self.queue_job.stop)

    def writing_client(self, *, role: str = "admin") -> Any:
        self.account = replace(self.account, role=role)
        client = self.client(replace(configuration(), management_writes=True))
        self.sign_in(client)
        return client

    def post(self, client: Any, **fields: Any) -> Any:
        token = auth.csrf_token(client.cookies[auth.SESSION_COOKIE])
        form = {
            "operation": "deploy",
            "cluster": "alpha",
            "expected_version": "12",
            "idempotency_key": KEY,
            auth.CSRF_FIELD: token,
        }
        form.update(fields)
        return client.post("/operations", data=form, follow_redirects=False)


class AskingForAnOperation(QueueRouteTestCase):
    def test_a_queued_job_redirects_rather_than_rendering(self) -> None:
        #
        # A refresh of a rendered page would ask again. The key would catch it,
        # but not relying on the key is cheaper than explaining why it held.
        #
        response = self.post(self.writing_client())

        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["location"], "/jobs")
        self.assertEqual(len(self.queued), 1)

    def test_a_deploy_is_queued_with_the_version_on_the_page(self) -> None:
        self.post(self.writing_client(), expected_version="12")

        self.assertEqual(
            self.queued[0]["payload"], {"allow_vip_unknown": False, "expected_version": 12}
        )

    def test_a_version_that_is_not_a_number_is_refused_before_the_queue(self) -> None:
        """Nor is a form without one, whoever wrote it (review 26-12-23, A2)."""

        for value in ("12abc", "", "0"):
            with self.subTest(value=value):
                response = self.post(self.writing_client(), expected_version=value)

                self.assertEqual(response.status_code, 400)
                self.assertIn("did not say which version to deploy", response.text)
                self.assertEqual(self.queued, [])

    def test_the_form_key_is_what_reaches_the_database(self) -> None:
        self.post(self.writing_client())

        self.assertEqual(self.queued[0]["idempotency_key"], UUID(KEY))

    def test_queueing_is_recorded_in_the_audit(self) -> None:
        self.post(self.writing_client())

        self.assertIn("queue_job", self.audit)


class RefusedBeforeAnythingIsWritten(QueueRouteTestCase):
    def test_the_route_does_not_exist_when_writes_are_disabled(self) -> None:
        #
        # Turning management writes off is the documented rollback for the write
        # path, so the route has to be dead rather than merely unlinked - and 404
        # rather than 403, because "forbidden" would say an endpoint is there to
        # be enabled.
        #
        client = self.client(configuration())
        self.sign_in(client)
        response = self.post(client)

        self.assertEqual(response.status_code, 404)
        self.assertEqual(self.queued, [])

    def test_a_reader_is_refused_by_the_route_and_not_only_by_the_page(self) -> None:
        response = self.post(self.writing_client(role="reader"))

        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.queued, [])

    def test_a_post_without_a_csrf_token_queues_nothing(self) -> None:
        client = self.writing_client()
        response = client.post(
            "/operations",
            data={"operation": "deploy", "cluster": "alpha", "idempotency_key": KEY},
            follow_redirects=False,
        )

        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.queued, [])

    def test_signing_out_is_not_a_way_to_queue_anonymously(self) -> None:
        client = self.client(replace(configuration(), management_writes=True))
        response = client.post(
            "/operations",
            data={"operation": "deploy", "cluster": "alpha", "idempotency_key": KEY},
            follow_redirects=False,
        )

        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["location"], "/login")
        self.assertEqual(self.queued, [])

    def test_an_unknown_operation_never_becomes_a_row(self) -> None:
        response = self.post(self.writing_client(), operation="publish")

        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.queued, [])

    def test_a_missing_request_key_is_refused(self) -> None:
        #
        # Making one up here would be the same as having none: every submission
        # would be a new attempt, and the second click a second operation.
        #
        response = self.post(self.writing_client(), idempotency_key="")

        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.queued, [])

    def test_a_revert_without_a_version_is_refused_before_the_insert(self) -> None:
        response = self.post(
            self.writing_client(), operation="revert", expected_commit="a" * 40, version=""
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.queued, [])

    def network_form(self, **overrides: Any) -> dict[str, Any]:
        """One filled-in network editor, spare rows and all.

        The spare rows are in the fixture deliberately. They are what the
        browser actually sends, and a route tested only against tidy input
        would not have caught them becoming empty VIPs.
        """

        form: dict[str, Any] = {
            "operation": "network_save",
            "cluster": "alpha",
            "expected_head": "a" * 40,
            "comment": "Test",
            "vip_name": ["public", ""],
            "vip_address": ["192.0.2.20", ""],
            "vip_source": ["192.0.2.25", ""],
            "default_vip_row": "0",
            "source_name": ["egress", ""],
            "source_address": ["192.0.2.35", ""],
            "group_name": ["partners", ""],
            "group_members": ["198.51.100.0/24\n203.0.113.10", ""],
        }
        form.update(overrides)
        return form

    def test_a_network_save_needs_the_default_vip_confirmation(self) -> None:
        response = self.post(self.writing_client(), **self.network_form())

        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.queued, [])

    def test_a_confirmed_network_save_writes_the_document_its_rows_describe(self) -> None:
        response = self.post(
            self.writing_client(), **self.network_form(default_vip_confirmation="on")
        )

        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.queued, [])
        (change,) = self.saved_changes
        self.assertEqual(change["base_hash"], "a" * 40)
        self.assertEqual(
            json.loads(change["document"]),
            {
                "vips": {"public": {"address": "192.0.2.20", "source": "192.0.2.25"}},
                "default_vip": "public",
                "sources": {"egress": "192.0.2.35"},
                "networks": {"partners": ["198.51.100.0/24", "203.0.113.10"]},
            },
        )

    def test_a_ticked_strict_sni_box_is_saved_in_the_document(self) -> None:
        response = self.post(
            self.writing_client(),
            **self.network_form(default_vip_confirmation="on", vip_strict_sni=["0"]),
        )

        self.assertEqual(response.status_code, 303)
        document = json.loads(self.saved_changes[0]["document"])
        self.assertEqual(
            document["vips"]["public"],
            {"address": "192.0.2.20", "source": "192.0.2.25", "strict_sni": True},
        )

    def test_a_hand_written_document_cannot_reach_the_helper_through_this_route(self) -> None:
        #
        # The field the first version of this form posted. A browser that still
        # sends it - a stale page, or somebody curling the route - must not be
        # able to put a document of its own choosing into what is saved.
        #
        response = self.post(
            self.writing_client(),
            **self.network_form(default_vip_confirmation="on", network="vips: {}\n"),
        )

        self.assertEqual(response.status_code, 303)
        self.assertNotIn("vips: {}", self.saved_changes[0]["document"])

    def test_an_operation_the_form_does_not_name_saves_nothing(self) -> None:
        """Review 26-10-24, 07-09: saving a network has its own name, not a job's."""

        response = self.post(
            self.writing_client(),
            **self.network_form(operation="publish", default_vip_confirmation="on"),
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual((self.queued, self.saved_changes), ([], []))

    def test_a_network_publish_from_the_form_is_no_action(self) -> None:
        """B257: published from Versions, with everything else saved."""

        response = self.post(
            self.writing_client(),
            **self.network_form(default_vip_confirmation="on", network_action="publish"),
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual((self.queued, self.saved_changes), ([], []))

    def test_a_half_filled_row_is_refused_without_naming_what_was_typed(self) -> None:
        response = self.post(
            self.writing_client(),
            **self.network_form(
                default_vip_confirmation="on",
                vip_name=["public", "secret-name"],
                vip_address=["192.0.2.20", ""],
                vip_source=["192.0.2.25", ""],
            ),
        )

        self.assertEqual(response.status_code, 400)
        # Rendered in the interface's own chrome now, so the assertion is that
        # the message is on the page and what was typed is not.
        self.assertIn("VIP row 2 needs an address.", response.text)
        self.assertNotIn("secret-name", response.text)
        self.assertEqual(self.queued, [])

    def test_a_refused_form_is_answered_in_the_interface_rather_than_as_bare_text(self) -> None:
        #
        # The message was right and the page around it was missing: a person
        # mid-edit got a white page with one sentence and no way back that did
        # not read as "start over".
        #
        response = self.post(
            self.writing_client(),
            **self.network_form(
                default_vip_confirmation="on", vip_name=["", ""], vip_address=["", ""]
            ),
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn("A cluster needs at least one VIP.", response.text)
        self.assertIn('href="/network"', response.text)
        self.assertIn("<h1>Not done</h1>", response.text)
        self.assertIn("Nothing was written", response.text)
        # The menu's name for the page, and the menu marks it (review 26-10-24, 12-07).
        self.assertIn("Open Network fresh", response.text)
        self.assertIn('href="/network" aria-current="page"', response.text)

    def test_a_default_pointing_at_a_row_that_lost_its_name_is_refused(self) -> None:
        #
        # Clearing a name is how a row is removed, and the radio does not move
        # when it happens. Falling back to the first VIP would move every object
        # that did not name one - silently, under a confirmation that was ticked
        # for a different change.
        #
        response = self.post(
            self.writing_client(),
            **self.network_form(
                default_vip_confirmation="on",
                vip_name=["", "partner"],
                vip_address=["", "192.0.2.21"],
                vip_source=["", ""],
                default_vip_row="0",
            ),
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn("Choose which VIP is the default.", response.text)
        self.assertEqual(self.queued, [])

    def test_a_payload_refusal_does_not_echo_request_detail(self) -> None:
        with mock.patch(
            "haprion_ui.operations.prepare",
            side_effect=operations.BadPayload("request-derived detail"),
        ):
            response = self.post(self.writing_client(), operation="cert_deploy")

        self.assertEqual(response.status_code, 400)
        self.assertNotIn("request-derived detail", response.text)
        # Inside the interface's own page, not bare text (review 26-10-24, 07-01).
        self.assertIn("<h1>Not done</h1>", response.text)
        self.assertIn("The form was not accepted. Go back and check its fields.", response.text)
        self.assertEqual(self.queued, [])


class TheWayBackIsNamedAsTheMenuNamesIt(unittest.TestCase):
    #
    # The button read the raw path - "Open certificates?view=registry&open=x
    # fresh", "Open proxies/edge/www/edit fresh" - and the menu marked nothing
    # (review 26-10-24, 12-07).
    #
    def test_a_query_or_a_deeper_path_names_the_page_it_belongs_to(self) -> None:
        self.assertEqual(
            refusals.back_place("/certificates?view=registry&open=x"),
            ("certificates", "Certificates"),
        )
        self.assertEqual(refusals.back_place("/proxies/edge/www/edit"), ("proxies", "Proxies"))
        self.assertEqual(refusals.back_place("/settings#nodes"), ("settings", "Settings"))
        self.assertEqual(refusals.back_place("/history"), ("history", "Versions"))
        self.assertEqual(refusals.back_place("/"), ("dashboard", "the dashboard"))

    def test_every_page_has_a_name_to_go_back_to(self) -> None:
        """Review 26-10-25, 12-07: four pages read as "the page", with no menu marked."""

        source = Path(views.__file__).parent
        pages = set()
        for path in [*sorted(source.glob("*.py")), *sorted((source / "pages").glob("*.py"))]:
            pages.update(
                re.findall(
                    r'@router\.get\("/([^/"?{]*)[^"]*", response_class=HTMLResponse',
                    path.read_text(encoding="utf-8"),
                )
            )
        # Signing in is before any page, so nothing goes back to it.
        self.assertEqual(sorted(pages - set(refusals.BACK_PLACES) - {"login"}), [])

    def test_every_page_an_operation_returns_to_has_a_name(self) -> None:
        for name, path in views.RETURN_PATHS.items():
            with self.subTest(name):
                self.assertIn(path.split("?")[0].lstrip("/").split("/")[0], refusals.BACK_PLACES)


class ConflictsAreToldApart(QueueRouteTestCase):
    def test_a_busy_cluster_answers_409(self) -> None:
        self.queue_job.stop()
        with mock.patch("haprion_ui.db.queue_job", side_effect=db.ClusterBusy("alpha")):
            response = self.post(self.writing_client())
        self.queue_job.start()

        self.assertEqual(response.status_code, 409)
        self.assertIn("already running a job", response.text)
        self.assertIn("<h1>Not done</h1>", response.text)

    def test_a_key_that_asked_for_something_else_answers_409(self) -> None:
        self.queue_job.stop()
        with mock.patch("haprion_ui.db.queue_job", side_effect=db.RequestConflict(KEY)):
            response = self.post(self.writing_client())
        self.queue_job.start()

        self.assertEqual(response.status_code, 409)
        self.assertIn("<h1>Not done</h1>", response.text)


if __name__ == "__main__":
    unittest.main()
