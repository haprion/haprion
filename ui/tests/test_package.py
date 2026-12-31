"""What is saved is published from Versions, together, as one version (B257)."""

from __future__ import annotations

import re
import unittest
from dataclasses import replace
from types import SimpleNamespace
from typing import Any
from unittest import mock
from uuid import UUID, uuid4

from haprion.cli import changes_publish

from haprion_ui import auth, db
from tests.test_editor_page import COMMIT, NETWORK, OBSERVED, SHOP, EditorTestCase
from tests.test_saved_changes import WIDER, saved

LATER = "b" * 40


def row(object_id: str = "shop", **overrides: Any) -> db.ProxyDraft:
    values: dict[str, Any] = {
        "cluster": "alpha",
        "object_id": object_id,
        "yaml": SHOP.replace("shop", object_id),
        "base_version": 12,
        "base_hash": COMMIT,
        "revision": 3,
        "updated_by": "operator",
        "updated_at": OBSERVED,
        "deleted": False,
        "id": UUID("11111111-1111-4111-8111-111111111111"),
        "stage": "saved",
    }
    values.update(overrides)
    return db.ProxyDraft(**values)


class VersionsPublishesWhatIsSaved(EditorTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.rows: list[db.ProxyDraft] = []
        self.cluster_changes: dict[str, Any] = {}
        self.queued: list[dict[str, Any]] = []
        for target, effect in (
            ("cluster_drafts", lambda _c, _cluster: list(self.rows)),
            ("cluster_changes", lambda _c, _cluster: dict(self.cluster_changes)),
            ("queue_job", self._queue),
        ):
            patch = mock.patch(f"haprion_ui.db.{target}", side_effect=effect)
            patch.start()
            self.addCleanup(patch.stop)

    def _queue(self, _c: object, **values: Any) -> Any:
        self.queued.append(values)
        return SimpleNamespace(id=9, request_id=uuid4())

    def page(self, client: Any) -> str:
        return str(client.get("/history").text)

    def shown(self, client: Any) -> str:
        """The list Versions draws now, as its publish form carries it back."""

        found = re.search(r'name="package" value="([0-9a-f]{64})"', self.page(client))
        return found.group(1) if found else ""

    def drawn(self, client: Any) -> str:
        """The key the Versions form was drawn with this time."""

        found = re.search(r'name="idempotency_key" value="([0-9a-f-]{36})"', self.page(client))
        return found.group(1) if found else ""

    def publish(self, client: Any, **fields: Any) -> Any:
        data = {
            auth.CSRF_FIELD: self.token(client),
            "expected_head": COMMIT,
            "comment": "Move the shop",
        }
        if "package" not in fields:
            data["package"] = self.shown(client)
        if "idempotency_key" not in fields:
            data["idempotency_key"] = self.drawn(client)
        data.update(fields)
        return client.post("/history/alpha/publish", data=data, follow_redirects=False)

    def test_what_is_published_is_the_list_that_was_shown(self) -> None:
        # R1 (2026-10-08): a row saved in another tab, saved again or taken
        # away between reading the list and confirming it stops the publish.
        self.rows = [row()]
        client = self.editor()
        before = self.shown(client)
        for changed in (
            [row(), row("console", id=uuid4())],
            [row(revision=4)],
            [],
        ):
            with self.subTest(rows=[(r.object_id, r.revision) for r in changed]):
                self.rows = changed
                answer = self.publish(client, package=before, then="deploy")
                self.assertEqual(answer.status_code, 400)
                self.assertEqual(self.queued, [])
        self.rows = [row()]
        answer = self.publish(client, package=before)
        self.assertEqual(answer.status_code, 303)
        self.assertEqual(sorted(self.queued[0]["payload"]["objects"]), ["shop"])

    def test_the_refusal_says_the_list_changed(self) -> None:
        self.rows = [row()]
        client = self.editor()
        before = self.shown(client)
        self.rows = [row(), row("console", id=uuid4())]

        answer = self.publish(client, package=before)

        self.assertIn("The saved changes changed after this page was opened", answer.text)

    def test_the_same_list_twice_is_the_same_request(self) -> None:
        self.rows = [row()]
        client = self.editor()
        key = self.drawn(client)

        self.publish(client, idempotency_key=key)
        self.publish(client, idempotency_key=key)

        self.assertEqual(len(self.queued), 2)
        self.assertEqual(self.queued[0]["idempotency_key"], self.queued[1]["idempotency_key"])

    def test_the_same_list_from_a_page_drawn_again_is_a_new_request(self) -> None:
        """Review 26-10-22, 1B-1: a publish that failed kept its key, and sending the
        same list again from a fresh page was answered with the old job."""

        self.rows = [row()]
        client = self.editor()

        self.publish(client)
        self.publish(client)

        self.assertEqual(len(self.queued), 2)
        self.assertNotEqual(self.queued[0]["idempotency_key"], self.queued[1]["idempotency_key"])

    def test_saved_changes_are_listed_and_drafts_are_not(self) -> None:
        self.rows = [row(), row("console", stage="draft")]
        self.cluster_changes = {"network": saved("network", WIDER, cluster="alpha")}

        text = self.page(self.editor())

        self.assertIn("Pending changes", text)
        self.assertIn("<strong>shop</strong>", text)
        self.assertIn("Network description", text)
        self.assertNotIn("<strong>console</strong>", text)
        self.assertIn(">Publish 2 changes</button>", text)

    def test_a_network_change_says_what_it_touches(self) -> None:
        """B277: a line per VIP, source and group the saved description changes."""

        self.cluster_changes = {"network": saved("network", WIDER, cluster="alpha")}

        text = self.page(self.editor())

        self.assertIn('<span class="publish-detail-name">VIP main</span> <span>removed', text)
        self.assertIn('<span class="publish-detail-name">VIP public</span> <span>added', text)
        self.assertIn('<span class="publish-detail-name">Group office</span>', text)

    def test_the_settings_row_says_it_reaches_every_object(self) -> None:
        self.cluster_changes = {
            "settings": saved("settings", "metrics: null\n", cluster="alpha", revision=4)
        }

        text = self.page(self.editor())

        self.assertIn("applies to every proxy on the cluster", text)

    def test_nothing_saved_draws_no_list(self) -> None:
        self.assertNotIn("Pending changes", self.page(self.editor()))

    def test_the_publishing_line_names_a_cluster_and_no_text_of_the_address(self) -> None:
        client = self.editor()
        self.assertIn(
            "<strong>Publishing alpha.</strong>", str(client.get("/history?published=alpha").text)
        )
        for forged in ("%3Cb%3Eforged%3C%2Fb%3E", "nosuch", ""):
            with self.subTest(published=forged):
                #
                # The page itself: the button to the other view leads to the same address.
                #
                text = str(client.get(f"/history?published={forged}").text).partition("<main")[2]
                self.assertNotIn("<strong>Publishing", text)
                self.assertNotIn("forged", text)

    def test_one_publish_carries_objects_network_and_settings(self) -> None:
        self.rows = [row(), row("staging", deleted=True, yaml=SHOP, id=uuid4(), revision=1)]
        self.cluster_changes = {
            "network": saved("network", WIDER, cluster="alpha"),
            "settings": saved("settings", "metrics: null\n", cluster="alpha", revision=4),
        }
        client = self.editor()

        answer = self.publish(client)

        self.assertEqual(
            (answer.status_code, answer.headers["location"]), (303, "/history?published=alpha")
        )
        (job,) = self.queued
        self.assertEqual((job["operation"], job["cluster"]), ("changes_publish", "alpha"))
        payload = job["payload"]
        self.assertEqual(sorted(payload["objects"]), ["shop", "staging"])
        self.assertIsNone(payload["objects"]["staging"])
        self.assertEqual(payload["network"], WIDER)
        self.assertEqual(payload["settings"], "metrics: null\n")
        self.assertEqual(payload["comment"], "Move the shop")
        self.assertEqual(payload["expected_head"], COMMIT)
        self.assertEqual(payload["requested_by"], "operator")
        self.assertEqual(len(payload["drafts"]), 2)
        self.assertEqual([entry["revision"] for entry in payload["changes"]], [2, 4])

    def test_a_saved_rename_removes_the_name_it_replaces(self) -> None:
        self.rows = [row("bazaar", replaces="shop")]

        self.publish(self.editor())

        objects = self.queued[0]["payload"]["objects"]
        self.assertEqual(sorted(objects), ["bazaar", "shop"])
        self.assertIsNone(objects["shop"])

    def test_a_rename_of_a_name_that_is_gone_publishes_the_new_one_alone(self) -> None:
        """Review 26-11-05, XX06: `gone: None` was refused by the engine every time."""

        self.rows = [row("bazaar", replaces="gone", base_document="")]
        client = self.editor()

        text = self.page(client)
        answer = self.publish(client)

        self.assertNotIn("Renamed from gone", text)
        self.assertEqual(answer.status_code, 303)
        self.assertEqual(sorted(self.queued[0]["payload"]["objects"]), ["bazaar"])

    def test_a_rename_and_a_change_of_the_old_name_are_not_published_together(self) -> None:
        """Review 26-11-05, XX05: the removal of the old name was lost, and both went out."""

        self.rows = [
            row("bazaar", replaces="shop"),
            row("shop", id=UUID("22222222-2222-4222-8222-222222222222")),
        ]
        client = self.editor()

        text = self.page(client)
        answer = self.publish(client)

        self.assertIn("shop is renamed to bazaar and also has saved changes of its own", text)
        self.assertEqual(answer.status_code, 400)
        self.assertEqual(self.queued, [])

    def test_two_renames_of_one_name_are_not_published_together(self) -> None:
        self.rows = [
            row("bazaar", replaces="shop"),
            row("emporium", replaces="shop", id=UUID("22222222-2222-4222-8222-222222222222")),
        ]
        client = self.editor()

        text = self.page(client)
        answer = self.publish(client)

        self.assertIn("shop is renamed to both bazaar and emporium", text)
        self.assertEqual(answer.status_code, 400)
        self.assertEqual(self.queued, [])

    def test_a_renamed_pool_travels_with_the_publish(self) -> None:
        """B250/B253: the card under the new name keeps the old one's history."""

        self.rows = [
            row(
                yaml=SHOP.replace("  web:", "  shop-front:").replace(
                    "backend: web", "backend: shop-front"
                )
            )
        ]

        self.publish(self.editor())

        renames = self.queued[0]["payload"]["backend_renames"]
        self.assertIn("shop-front", renames["introduced"])

    def test_a_row_saved_against_an_older_version_holds_the_package(self) -> None:
        self.rows = [row(base_hash=LATER)]
        client = self.editor()

        text = self.page(client)
        answer = self.publish(client)

        self.assertIn("Saved against an older version", text)
        self.assertIn("shop was saved against an older version", text)
        # The way there, where the notice is, not only the row's name.
        self.assertIn(
            '<a class="secondary-button" href="/proxies/alpha/shop/edit">Open shop</a>', text
        )
        self.assertNotIn(">Publish 1 change</button>", text)
        self.assertEqual(answer.status_code, 400)
        self.assertEqual(self.queued, [])

    def test_a_row_whose_object_did_not_move_publishes_over_a_newer_version(self) -> None:
        # 0080: the cluster moved past the row - another object, the network,
        # core/ - and this object is as the row was written against. Nothing
        # of anybody's is put back, so nothing waits (26-10-20).
        self.rows = [row(base_hash=LATER, base_document=SHOP)]
        client = self.editor()

        text = self.page(client)
        answer = self.publish(client)

        self.assertNotIn("Saved against an older version", text)
        self.assertIn(">Publish 1 change</button>", text)
        self.assertEqual(answer.status_code, 303)
        self.assertEqual(sorted(self.queued[0]["payload"]["objects"]), ["shop"])

    def test_a_row_whose_object_moved_holds_the_package_and_says_so(self) -> None:
        # Even at the newest version: what decides is the object, not the tree.
        self.rows = [row(base_document=SHOP.replace("8080", "9090"))]
        client = self.editor()

        text = self.page(client)
        answer = self.publish(client)

        self.assertIn("Changed since it was saved", text)
        self.assertIn("shop was changed by a publish after the changes were saved", text)
        self.assertIn(
            '<a class="secondary-button" href="/proxies/alpha/shop/edit">Open shop</a>', text
        )
        self.assertEqual(answer.status_code, 400)
        self.assertEqual(self.queued, [])

    def test_a_network_reading_behind_the_objects_waits_rather_than_calls_it_stale(self) -> None:
        # The network is read by its own helper run; saved over a page that
        # still stands at an older version, it cannot be told stale from
        # current until the reading catches up (review 26-10-08, F3).
        older = "c" * 40
        self.cluster_changes = {
            "network": replace(saved("network", WIDER, cluster="alpha"), base_hash=older)
        }
        lagging = replace(NETWORK, result={**NETWORK.result, "head": older})
        client = self.editor()
        with mock.patch("haprion_ui.db.cluster_networks", return_value=[lagging]):
            text = self.page(client)
            answer = self.publish(client)

        self.assertIn("Network description is still being read at the newest version", text)
        self.assertNotIn("Saved against an older version", text)
        self.assertEqual(answer.status_code, 400)
        self.assertEqual(self.queued, [])
        #
        # The page has no publish button while it waits, so it does not tell
        # anybody to publish again; it asks for itself again until the reading
        # has caught up (review 26-10-24, 12-14).
        #
        self.assertNotIn("Publish again", text)
        self.assertIn('<meta name="haproxy-live" content="5">', text)

    def test_files_changed_by_hand_hold_the_package_and_lead_to_their_page(self) -> None:
        """B529: the engine refuses the publish while they wait; said here, not by a failed job."""

        from tests.test_handwritten_page import handwritten_row

        self.rows = [row()]
        client = self.editor()
        with mock.patch("haprion_ui.db.cluster_handwritten", return_value=[handwritten_row()]):
            text = self.page(client)
            answer = self.publish(client)

        self.assertIn(
            "Changed by hand and not published: core/haproxy.cfg. Publish it first.", text
        )
        self.assertIn('<a class="secondary-button" href="/history/alpha/handwritten">', text)
        self.assertNotIn('action="/history/alpha/publish"', text)
        self.assertEqual(answer.status_code, 400)
        self.assertEqual(self.queued, [])

    def test_a_package_that_waits_for_nothing_leaves_the_page_still(self) -> None:
        self.rows = [row()]

        self.assertNotIn("haproxy-live", self.page(self.editor()))

    def test_more_than_one_publish_carries_is_refused(self) -> None:
        """B483: the request's size, not a count; a hundred objects are one publish."""

        self.rows = [row(f"site-{index}", id=uuid4()) for index in range(100)]
        room = changes_publish.REQUEST_RESERVE + 2048

        with mock.patch.object(changes_publish, "MAX_REQUEST_BYTES", room):
            answer = self.publish(self.editor())

        self.assertEqual(answer.status_code, 400)
        self.assertIn("KiB go in one publish", answer.text)
        self.assertIn("at most 2 KiB", answer.text)

    def test_a_package_one_byte_over_does_not_read_as_fitting(self) -> None:
        """The sizes were both rounded to the nearest KiB: "992 KiB; at most 992 KiB"."""

        self.rows = [row("site-1")]
        spent = changes_publish.parts_bytes({"site-1": self.rows[0].yaml})
        room = changes_publish.REQUEST_RESERVE + spent - 1

        with mock.patch.object(changes_publish, "MAX_REQUEST_BYTES", room):
            answer = self.publish(self.editor())

        self.assertEqual(answer.status_code, 400)
        self.assertIn("take 1 KiB; at most 0 KiB", answer.text)
        self.assertIn("Discard some, publish the rest", answer.text)
        self.assertNotIn("terminal", answer.text)

    def test_a_comment_is_needed(self) -> None:
        self.rows = [row()]

        answer = self.publish(self.editor(), comment="  ")

        self.assertEqual(answer.status_code, 400)
        self.assertIn("A comment is needed", answer.text)
        self.assertEqual(self.queued, [])

    def test_a_comment_with_a_line_separator_is_refused_before_a_job(self) -> None:
        """1A-4: the helper refuses it; the form says so before anything is queued."""

        self.rows = [row()]

        answer = self.publish(self.editor(), comment="Move the shop\u2028and its pool")

        self.assertEqual(answer.status_code, 400)
        self.assertIn("line separators", answer.text)
        self.assertEqual(self.queued, [])

    def test_a_comment_longer_in_bytes_than_the_helper_takes_is_refused_before_a_job(self) -> None:
        """The form counts characters; two-byte letters are twice as long to the helper."""

        self.rows = [row()]

        answer = self.publish(self.editor(), comment="\u00e4" * 2100)

        self.assertEqual(answer.status_code, 400)
        self.assertIn("longer than 4096 bytes", answer.text)
        self.assertEqual(self.queued, [])

    def test_a_page_drawn_at_an_older_version_is_read_again(self) -> None:
        self.rows = [row()]

        answer = self.publish(self.editor(), expected_head=LATER)

        self.assertEqual(answer.status_code, 400)
        self.assertIn("A newer version was recorded", answer.text)

    def test_the_same_publish_asked_twice_carries_one_key(self) -> None:
        self.rows = [row()]
        client = self.editor()
        key = self.drawn(client)

        self.publish(client, idempotency_key=key)
        self.publish(client, idempotency_key=key)

        self.assertEqual(self.queued[0]["idempotency_key"], self.queued[1]["idempotency_key"])

    def test_a_busy_cluster_says_so_and_queues_nothing_else(self) -> None:
        self.rows = [row()]

        def busy(_c: object, **_values: Any) -> Any:
            raise db.ClusterBusy("alpha")

        with mock.patch("haprion_ui.db.queue_job", side_effect=busy):
            answer = self.publish(self.editor())

        self.assertIn("already running a job", answer.text)

    def test_nothing_saved_is_nothing_to_publish(self) -> None:
        answer = self.publish(self.editor())

        self.assertEqual(answer.status_code, 400)
        self.assertIn("Nothing is saved to publish", answer.text)

    def test_a_reader_sees_the_list_and_may_not_publish(self) -> None:
        self.rows = [row()]
        self.account = replace(self.account, role="reader")
        client = self.editor()

        page = self.page(client)

        self.assertIn("Pending changes", page)
        self.assertIn('href="/proxies/alpha/shop"', page)
        self.assertNotIn("/proxies/alpha/shop/edit", page)
        self.assertNotIn("/settings/clusters/alpha", page)
        self.assertNotIn('action="/history/alpha/publish"', page)
        self.assertNotIn('name="comment"', page)
        self.assertEqual(self.publish(client).status_code, 403)
        self.assertEqual(self.queued, [])

    #
    # Publish & deploy: from the dashboard's dialog, one job that publishes what
    # is saved and deploys it (B257). Versions publishes only.
    #

    def test_versions_offers_publish_alone(self) -> None:
        self.rows = [row()]

        text = self.page(self.editor())

        self.assertIn(">Publish 1 change</button>", text)
        self.assertNotIn("Publish &amp; deploy", text)
        self.assertNotIn('name="then"', text)

    def test_the_dialog_asks_for_the_deploy_and_goes_back_to_the_dashboard(self) -> None:
        self.rows = [row()]

        answer = self.publish(self.editor(), then="deploy")

        self.assertIs(self.queued[0]["payload"]["deploy"], True)
        self.assertEqual((answer.status_code, answer.headers["location"]), (303, "/"))

    def test_a_refusal_from_the_dialog_leads_back_to_the_dashboard(self) -> None:
        self.rows = [row()]

        answer = self.publish(self.editor(), then="deploy", comment=" ")

        self.assertEqual(answer.status_code, 400)
        self.assertIn('href="/"', answer.text)
        self.assertEqual(self.queued, [])

    def test_publish_alone_asks_for_no_deploy(self) -> None:
        self.rows = [row()]

        self.publish(self.editor())

        self.assertNotIn("deploy", self.queued[0]["payload"])

    def dashboard(self) -> tuple[str, str]:
        client = self.editor()
        with mock.patch("haprion_ui.db.cluster_statuses", return_value=list(demo_statuses())):
            empty = client.get("/").text
            self.rows = [row(), row("console", id=uuid4(), stage="saved")]
            waiting = client.get("/").text
        return empty, waiting

    def test_the_dashboard_offers_it_only_while_something_is_saved(self) -> None:
        empty, waiting = self.dashboard()

        self.assertNotIn("Publish &amp; deploy", empty)
        self.assertIn(">Deploy configuration</button>", empty)
        self.assertIn(
            'data-open-dialog="publish-alpha">Publish &amp; deploy 2 changes</button>', waiting
        )
        self.assertNotIn(">Deploy configuration</button>", waiting)

    def test_a_saved_change_with_a_newer_draft_says_the_draft_stays(self) -> None:
        """Review 26-12-23, F2: nothing said which of an object's two layers goes out."""

        self.rows = [
            row(),
            row(id=uuid4(), stage="draft", revision=4),
            row("console", id=uuid4()),
            row("wiki", id=uuid4(), stage="draft"),
        ]
        client = self.editor()
        with mock.patch("haprion_ui.db.cluster_statuses", return_value=list(demo_statuses())):
            dashboard = client.get("/").text
        versions = self.page(self.editor())

        for name, page, end in (("/", dashboard, "</li>"), ("/history", versions, "</tr>")):
            with self.subTest(page=name):
                said = {
                    line.split("</strong>", 1)[0]: "newer draft not included" in line
                    for part in page.split("<strong>")[1:]
                    if (line := part.split(end, 1)[0]).startswith(("shop<", "console<", "wiki<"))
                }
                self.assertEqual(said, {"shop": True, "console": False})
        self.assertIn(">Publish &amp; deploy 2 changes</button>", dashboard)

    def test_the_dialog_names_a_published_version_the_deploy_takes_along(self) -> None:
        # A deploy rolls out the newest published version, so one published and
        # not deployed goes out with the saved changes (review 26-10-24, 12-06).
        from haprion_ui import demo

        def dialog(status: Any) -> str:
            client = self.editor()
            self.rows = [row()]
            with mock.patch("haprion_ui.db.cluster_statuses", return_value=[status]):
                page = str(client.get("/").text)
            body = page.split('<dialog class="publish-dialog" id="publish-alpha"', 1)[1]
            return body.split("</dialog>", 1)[0]

        rows = {row.result["summary"]["release_state"]: row for row in demo.status_rows()}
        behind = replace(rows["behind"], cluster="alpha")
        converged = replace(rows["converged"], cluster="alpha")
        version = behind.result["summary"]["target"]["version"]

        self.assertIn(
            f"<li><strong>v{version}</strong><span>Published, not deployed yet</span></li>",
            dialog(behind),
        )
        self.assertNotIn("Published, not deployed yet", dialog(converged))

    def test_the_dialog_lists_what_goes_out_and_takes_the_comment(self) -> None:
        _empty, waiting = self.dashboard()
        dialog = waiting.split('<dialog class="publish-dialog" id="publish-alpha"', 1)[1]
        dialog = dialog.split("</dialog>", 1)[0]

        self.assertIn("<strong>shop</strong>", dialog)
        self.assertIn("<strong>console</strong>", dialog)
        self.assertIn('action="/history/alpha/publish"', dialog)
        self.assertIn('name="then" value="deploy"', dialog)
        self.assertIn(f'name="expected_head" value="{COMMIT}"', dialog)
        self.assertIn('name="comment"', dialog)

    def test_what_cannot_go_out_yet_is_reviewed_on_versions(self) -> None:
        # One button that says what is due (2026-10-08): a package held by
        # a stale row is reviewed on Versions, which also deploys what is
        # published; no dialog that can only be closed, no second button.
        self.rows = [row(base_hash=LATER), row("console", id=uuid4())]
        client = self.editor()
        with mock.patch("haprion_ui.db.cluster_statuses", return_value=list(demo_statuses())):
            text = client.get("/").text

        self.assertIn(
            '<a class="secondary-button" href="/history">Review 2 saved changes</a>', text
        )
        self.assertNotIn("Publish &amp; deploy", text)
        self.assertNotIn('<dialog class="publish-dialog"', text)
        self.assertNotIn(">Deploy configuration</button>", text)

    def test_a_published_object_is_changed_and_an_unpublished_one_is_new(self) -> None:
        self.rows = [row(), row("console", id=uuid4())]

        text = self.page(self.editor())

        self.assertIn('data-label="What">Changed</td>', text)
        self.assertIn('data-label="What">New</td>', text)


def demo_statuses() -> Any:
    from haprion_ui import demo

    return [replace(status, cluster="alpha") for status in demo.status_rows()[:1]]


class TheMenuPutsVersionsSecond(EditorTestCase):
    def test_dashboard_then_versions_then_proxies(self) -> None:
        nav = self.editor().get("/").text.split('class="primary-nav"', 1)[1].split("</nav>", 1)[0]

        self.assertEqual(re.findall(r'href="(/[a-z]*)"', nav)[:3], ["/", "/history", "/proxies"])


if __name__ == "__main__":
    unittest.main()
