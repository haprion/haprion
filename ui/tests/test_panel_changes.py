"""*Changes* reviews, publishes and deploys, and leads back to where it was asked from (B642)."""

from __future__ import annotations

import re
from typing import Any
from unittest import mock

from haprion_ui import auth, db, view_choice
from tests.panel_world import commit_of, document
from tests.test_panel import LIMITED, PanelTestCase, words
from tests.test_panel_frame import Frame


def field(html: str, name: str) -> str:
    found = re.search(rf'name="{name}" value="([^"]*)"', html)
    return found.group(1) if found else ""


class ChangesCase(PanelTestCase):
    chosen = Frame.chosen

    def setUp(self) -> None:
        super().setUp()
        self.queued: list[dict[str, Any]] = []

        def queue(_connection: Any, **values: Any) -> db.Job:
            self.queued.append(values)
            self.alpha.job("pending", values["operation"])
            return self.alpha.jobs[0]

        for name, value in {
            "queue_job": mock.Mock(side_effect=queue),
            "record_audit_event": mock.Mock(),
        }.items():
            patch = mock.patch.object(db, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def main(self, client: Any, path: str = "/changes") -> str:
        answer = client.get(path)
        self.assertEqual(answer.status_code, 200)
        return str(answer.text).partition("<main")[2].partition("</main>")[0]

    def token(self, client: Any) -> str:
        return auth.csrf_token(client.cookies.get(auth.SESSION_COOKIE, ""))

    def publish(self, client: Any, **fields: Any) -> Any:
        html = self.main(client)
        data = {
            auth.CSRF_FIELD: self.token(client),
            **{key: field(html, key) for key in ("expected_head", "package", "idempotency_key")},
            "comment": "Open the shop",
            "return_to": "/panel/alpha/shop?time=next",
            **fields,
        }
        return client.post("/history/alpha/publish", data=data, follow_redirects=False)

    def deploy(self, client: Any, return_to: str) -> Any:
        html = self.main(client)
        return client.post(
            "/operations",
            data={
                auth.CSRF_FIELD: self.token(client),
                "operation": "deploy",
                "cluster": "alpha",
                "expected_version": field(html, "expected_version"),
                "idempotency_key": field(html, "idempotency_key"),
                "return_to": return_to,
            },
            follow_redirects=False,
        )


class WhatIsShown(ChangesCase):
    def test_a_saved_change_says_what_differs_and_the_draft_after_it_too(self) -> None:
        self.alpha.save("shop", document("shop", servers=2, extra=LIMITED.replace("200", "300")))
        self.alpha.save(
            "shop",
            document("shop", servers=2, extra=LIMITED.replace("200", "400")),
            stage=db.DRAFT,
        )
        html = self.main(self.chosen())
        text = words(html)
        self.assertIn("1 saved · 1 draft", text)
        saved, draft = re.findall(r"<tr>.*?</tr>", html, re.DOTALL)[1:]
        self.assertRegex(words(saved), r"200[^;]*→ 300")
        self.assertIn("newer draft not included", saved)
        self.assertRegex(words(draft), r"Draft .*300[^;]*→ 400")
        self.assertIn("Publish 1 change<", html)

    def test_one_cluster(self) -> None:
        client = self.chosen()
        self.assertIn("Nothing waits", self.main(client, "/changes?cluster=alpha"))
        self.assertEqual(client.get("/changes?cluster=gamma").status_code, 404)
        self.alpha.save("docs", None)
        self.assertIn("docs", self.main(client, "/changes?cluster=alpha"))
        self.assertIn(
            'href="/changes?cluster=alpha" data-drawer>Review 1<',
            client.get("/panel?time=next").text,
        )

    def test_a_reader_and_no_writes_have_no_forms(self) -> None:
        self.alpha.save("docs", None)
        self.alpha.nodes["node-a"] = (5, True)
        for how in ({"role": "reader"}, {"writes": False}):
            html = self.main(self.chosen(**how))
            self.assertIn("docs", html)
            self.assertIn("v6 published, not deployed everywhere", html)
            self.assertNotIn("<form", html)
            self.assertNotIn("/edit", html)

    def test_a_package_that_cannot_go_says_why_and_has_no_publish(self) -> None:
        self.alpha.save("docs", document("docs"))
        self.alpha.publish("another", docs=document("docs", port=9090))
        html = self.main(self.chosen())
        self.assertIn("Changed since it was saved", html)
        self.assertIn("Open docs", html)
        self.assertNotIn("Publish", html)

    def test_a_running_job_is_said_instead_of_offering_another(self) -> None:
        self.alpha.save("docs", None)
        self.alpha.nodes["node-a"] = (5, True)
        client = self.chosen()
        self.assertIn("Deploy v6", self.main(client))
        self.alpha.job("running")
        html = self.main(client)
        self.assertIn("badge-spinner", html)
        self.assertNotIn("<form", html)
        self.assertIn('name="haproxy-live"', client.get("/changes").text)


class WhereItLeads(ChangesCase):
    def test_publish_and_deploy_lead_back(self) -> None:
        client = self.chosen()
        for then in ("", "deploy"):
            with self.subTest(then=then):
                self.alpha.jobs = []
                self.alpha.save("docs", None)
                answer = self.publish(client, then=then)
                self.assertEqual(answer.headers["location"], "/panel/alpha/shop?time=next")
                self.assertEqual(self.queued[-1]["payload"].get("deploy", False), bool(then))
        self.alpha.jobs, self.alpha.layers = [], []
        self.alpha.nodes["node-a"] = (5, True)
        answer = self.deploy(client, "/logs?cluster=alpha")
        self.assertEqual(answer.headers["location"], "/logs?cluster=alpha")
        self.assertEqual(self.queued[-1]["operation"], "deploy")
        self.assertEqual(self.queued[-1]["payload"]["expected_version"], 6)

    def test_an_address_that_is_not_ours_is_never_followed(self) -> None:
        client = self.chosen()
        self.alpha.nodes["node-a"] = (5, True)
        for hostile in (
            "https://example.net/",
            "//example.net/",
            "/\\example.net/",
            "/panel\n//example.net",
            "/%2F/example.net",
            "/nosuch",
            "/logout",
            "javascript:alert(1)",
        ):
            with self.subTest(hostile):
                self.alpha.jobs = []
                self.assertEqual(self.deploy(client, hostile).headers["location"], "/jobs")
                self.alpha.jobs = []
                self.alpha.save("docs", None)
                answer = self.publish(client, return_to=hostile)
                self.assertEqual(answer.headers["location"], "/history?published=alpha")
                self.alpha.layers = []

    def test_the_classic_view_answers_as_it_did(self) -> None:
        client = self.chosen()
        self.alpha.save("docs", None)
        html = self.main(client)
        client.cookies.set(view_choice.COOKIE, "classic", domain="manager.example.com")
        data = {
            auth.CSRF_FIELD: self.token(client),
            "expected_head": commit_of(6),
            "package": field(html, "package"),
            "idempotency_key": field(html, "idempotency_key"),
            "comment": "Close docs",
            "return_to": "/panel",
        }
        answer = client.post("/history/alpha/publish", data=data, follow_redirects=False)
        self.assertEqual(answer.headers["location"], "/history?published=alpha")

    def test_a_refusal_leads_back_too(self) -> None:
        self.alpha.save("docs", None)
        client = self.chosen()
        answer = self.publish(client, package="0" * 64)
        self.assertEqual(answer.status_code, 400)
        self.assertIn("The saved changes changed after this page was opened", answer.text)
        self.assertIn('href="/panel/alpha/shop?time=next">Open Panel fresh', answer.text)
        with mock.patch.object(db, "queue_job", side_effect=db.ClusterBusy("alpha")):
            html = self.main(client)
            answer = client.post(
                "/history/alpha/publish",
                data={
                    auth.CSRF_FIELD: self.token(client),
                    "expected_head": commit_of(6),
                    "package": field(html, "package"),
                    "idempotency_key": field(html, "idempotency_key"),
                    "comment": "Close docs",
                    "return_to": "/panel?q=docs",
                },
                headers={"referer": "https://manager.example.com/panel?q=docs"},
            )
        self.assertEqual(answer.status_code, 409)
        self.assertIn('href="/panel?q=docs">Open Panel fresh', answer.text)
