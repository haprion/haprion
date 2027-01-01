"""A whole piece of work, done in each of the two views, comes to the same (B642).

One test body walks the pages twice, as somebody with the classic view and as
somebody with the panel. It follows the links and sends the forms the pages
themselves draw, with nothing in a post that is not on the page. What then
reached the database and the queue must be equal, but for keys that are drawn
at random, the second an exception was made and the page the answer leads back to.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from unittest import mock
from urllib.parse import urljoin, urlsplit

from haprion_ui import db, view_choice
from tests.panel_world import Cluster, World, document
from tests.test_cluster_state import SILENT
from tests.test_panel import PanelTestCase, words
from tests.test_panel_logs import logged
from tests.test_panel_proxy_browser import ENGINE

VIEWS = (view_choice.CLASSIC, view_choice.PANEL)
#
# When a WAF exception was made: the two views are walked one after the other.
#
MADE = re.compile(r"(?m)^( +at: )'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ'$")
START = {view_choice.CLASSIC: "/proxies", view_choice.PANEL: "/panel?time=next"}


@dataclass
class Form:
    action: str
    method: str
    fields: list[tuple[str, str]] = field(default_factory=list)
    buttons: list[tuple[str, str]] = field(default_factory=list)
    choices: dict[str, set[str]] = field(default_factory=dict)


class Drawn(HTMLParser):
    """The links and the forms of a page's main part, as a browser without script has them."""

    def __init__(self, url: str, html: str) -> None:
        super().__init__()
        self.url = url
        self.links: list[str] = []
        self.forms: dict[str, Form] = {}
        self._inside = ""
        self._template = 0
        self._select: list[Any] | None = None
        self._text: tuple[str, str] | None = None
        self.feed(html.partition("<main")[2].partition("</main>")[0])

    def _form(self, values: dict[str, str]) -> Form:
        return self.forms.setdefault(values.get("form", self._inside), Form("", "get"))

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key: value or "" for key, value in attrs}
        #
        # What a script copies from is no part of the form until it does.
        #
        self._template += tag == "template"
        if self._template:
            return
        if tag == "a" and "href" in values:
            self.links.append(urljoin(self.url, values["href"]))
        if tag == "form":
            self._inside = values.get("id") or f"#{len(self.forms)}"
            form = self.forms.setdefault(self._inside, Form("", "get"))
            form.action = urljoin(self.url, values.get("action") or self.url)
            form.method = values.get("method", "get").lower()
        if tag == "option" and self._select is not None:
            form, name, chosen, _off = self._select
            form.choices.setdefault(name, set()).add(values.get("value", ""))
            if "selected" in values or chosen is None:
                self._select[2] = values.get("value", "")
        name = values.get("name", "")
        if not name:
            return
        off = "disabled" in values
        if tag == "select":
            self._select = [self._form(values), name, None, off]
        elif tag == "textarea" and not off:
            self._form(values).fields.append((name, ""))
            self._text = (values.get("form", self._inside), name)
        elif tag == "button" and not off:
            self._form(values).buttons.append((name, values.get("value", "")))
        elif tag == "input" and not off:
            if values.get("type") in ("checkbox", "radio") and "checked" not in values:
                return
            self._form(values).fields.append((name, values.get("value", "")))

    def handle_data(self, data: str) -> None:
        if self._text:
            form, name = self._text
            self.forms[form].fields[-1] = (name, self.forms[form].fields[-1][1] + data)

    def handle_endtag(self, tag: str) -> None:
        self._template -= tag == "template"
        if tag == "form":
            self._inside = ""
        if tag == "textarea":
            self._text = None
        if tag == "select" and self._select is not None:
            form, name, chosen, off = self._select
            if not off:
                form.fields.append((name, chosen or ""))
            self._select = None


class Somebody:
    """One reader with one view: the page before them, and the ways it gives them on."""

    def __init__(self, test: SameWork, client: Any, view: str) -> None:
        self.test = test
        self.client = client
        self.view = view
        self.html = ""
        client.cookies.set(view_choice.COOKIE, view, domain="manager.example.com", path="/")
        self.go(START[view])

    @property
    def page(self) -> Drawn:
        return Drawn(self.url, self.html)

    @property
    def said(self) -> str:
        return words(self.html.partition("<main")[2].partition("</main>")[0])

    def _shown(self, answer: Any) -> None:
        self.test.assertEqual(answer.status_code, 200, f"{answer.url}: {words(answer.text)[-600:]}")
        self.url, self.html = str(answer.url), answer.text

    def go(self, path: str) -> None:
        self._shown(self.client.get(path))

    def follow(self, path: str) -> None:
        """The first link of the page that leads to `path`."""

        there = next((one for one in self.page.links if urlsplit(one).path == path), "")
        self.test.assertTrue(there, f"{self.view}: {self.url} has no link to {path}")
        self.go(there)

    def send(self, action: str, button: tuple[str, str] | None = None, **filled: str) -> None:
        """The page's form to `action`, as it is drawn, with these fields filled in."""

        forms = [
            form
            for form in self.page.forms.values()
            if urlsplit(form.action).path == action and form.method == "post"
        ]
        self.test.assertTrue(forms, f"{self.view}: {self.url} has no form to {action}")
        self._send(forms[0], button, filled)

    def send_where(self, action: str, **has: str) -> None:
        """The page's form to `action` that already has these fields, sent as it is."""

        for form in self.page.forms.values():
            if urlsplit(form.action).path == action and has.items() <= dict(form.fields).items():
                self._send(form, None, {})
                return
        self.test.fail(f"{self.view}: {self.url} has no form to {action} with {has}")

    def _send(self, form: Form, button: tuple[str, str] | None, filled: dict[str, str]) -> None:
        names = {name for name, _value in form.fields}
        self.test.assertLessEqual(filled.keys(), names, f"{self.view}: {form.action}")
        for name in filled.keys() & form.choices.keys():
            self.test.assertIn(filled[name], form.choices[name])
        if button:
            self.test.assertIn(button, form.buttons, f"{self.view}: {form.action}")
        data: dict[str, list[str]] = {}
        for name, value in [*form.fields, *([button] if button else [])]:
            data.setdefault(name, []).append(filled.get(name, value))
        self._shown(self.client.post(form.action, data=data, headers={"referer": self.url}))


class SameWork(PanelTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.queued: list[dict[str, Any]] = []
        self.audited: list[Any] = []

        def queue(_connection: Any, **values: Any) -> db.Job:
            self.queued.append(values)
            self.alpha.job("pending", values["operation"])
            return self.alpha.jobs[0]

        for name, act in {
            "queue_job": queue,
            "record_audit_event": lambda _connection, **values: self.audited.append(values),
        }.items():
            patch = mock.patch.object(db, name, side_effect=act)
            patch.start()
            self.addCleanup(patch.stop)

    def begin(self) -> None:
        """The cluster as it is before the work: every view starts from the same."""

        first = {name: document(name) for name in ("docs", "old", "shop")}
        second = {**first, "shop": document("shop", servers=2)}
        self.world.clusters = World(
            Cluster("alpha", 6, {5: first, 6: second}, {"node-a": (6, True), "node-b": (6, False)})
        ).clusters
        self.alpha = self.world.clusters["alpha"]
        self.queued.clear()
        self.audited.clear()

    def came_to(self) -> dict[str, Any]:
        drawn = {"idempotency_key", "request_id"}
        for one in self.queued:
            for saved in one["payload"].get("drafts", ()):
                del saved["id"]
        return {
            "kept": [
                (
                    row.object_id,
                    row.stage,
                    MADE.sub(r"\1then", row.yaml),
                    row.deleted,
                    row.base_version,
                    row.updated_by,
                )
                for row in self.alpha.layers
            ],
            "queued": [
                {key: value for key, value in one.items() if key not in drawn}
                for one in self.queued
            ],
            "audited": [
                {key: value for key, value in one.items() if key not in drawn}
                for one in self.audited
            ],
        }

    def in_both(
        self,
        work: Callable[[Somebody], object],
        *,
        before: Callable[[], object] = lambda: None,
        client: Any = None,
    ) -> dict[str, Any]:
        """`work` done in each view from the same start; what it came to, which is one thing."""

        came: dict[str, dict[str, Any]] = {}
        for view in VIEWS:
            with self.subTest(view=view):
                self.begin()
                before()
                work(Somebody(self, client or self.open(), view))
                came[view] = self.came_to()
        self.assertEqual(came.keys(), set(VIEWS))
        self.maxDiff = None
        self.assertEqual(*came.values())
        return came[view_choice.PANEL]

    # - The flows -----------------------------------------------------------

    def test_a_new_proxy(self) -> None:
        def work(who: Somebody) -> None:
            who.follow("/proxies/alpha/new")
            who.send(
                "/proxies/alpha/new",
                ("action", "save"),
                name="wiki",
                hostnames="wiki.example.com",
                servers="192.0.2.30:8080",
                certificate="wildcard",
            )
            self.assertIn("wiki", who.said)

        kept = self.in_both(work)["kept"]
        self.assertEqual([(name, stage) for name, stage, *_ in kept], [("wiki", db.SAVED)])
        self.assertIn("wiki.example.com", kept[0][2])

    def test_another_tls_profile(self) -> None:
        def work(who: Somebody) -> None:
            self.to_the_form(who, "shop")
            who.send("/proxies/alpha/shop/edit", ("action", "save"), listen_tls_policy="modern")

        kept = self.in_both(work)["kept"]
        self.assertEqual([row[0] for row in kept], ["shop"])
        self.assertIn("tls: modern", kept[0][2])

    def test_a_finding_that_is_allowed(self) -> None:
        def work(who: Somebody) -> None:
            who.go("/waf?view=findings")
            who.follow("/waf/allow")
            who.send("/waf/allow", reason="Search")

        self.begin()
        client = logged(self)

        def in_the_log() -> None:
            self.alpha.versions[6]["shop"] = document("shop", extra="waf:\n  mode: log\n")
            self.alpha.waf = ENGINE

        kept = self.in_both(work, before=in_the_log, client=client)["kept"]
        self.assertEqual([(name, stage) for name, stage, *_ in kept], [("shop", db.SAVED)])
        self.assertIn("reason: Search", kept[0][2])
        self.assertIn("at: then", kept[0][2])

    def test_back_to_an_older_version(self) -> None:
        def work(who: Somebody) -> None:
            who.go("/history")
            who.send_where("/operations", operation="revert", version="5")

        (job,) = self.in_both(work)["queued"]
        self.assertEqual(job["operation"], "revert")

    def test_a_deploy_while_a_node_is_silent(self) -> None:
        def silent() -> None:
            self.alpha.nodes = {"node-a": (5, True), "node-b": (5, SILENT)}

        def work(who: Somebody) -> None:
            who.go("/")
            self.assertIn("node-b · Unreachable", who.said)
            who.go("/history")
            who.send_where("/operations", operation="deploy")

        (job,) = self.in_both(work, before=silent)["queued"]
        self.assertEqual(job["operation"], "deploy")

    def test_publish_with_a_comment_and_then_deploy(self) -> None:
        def saved() -> None:
            self.alpha.save("shop", document("shop", port=9090))

        def work(who: Somebody) -> None:
            who.go("/history")
            if who.view == view_choice.PANEL:
                who.follow("/changes")
            who.send("/history/alpha/publish", comment="Open the shop")
            self.alpha.publish("operator", shop=document("shop", port=9090))
            self.alpha.layers = []
            self.alpha.job("done", "objects_publish")
            who.go("/history")
            who.send_where("/operations", operation="deploy", expected_version="7")

        publish, deploy = self.in_both(work, before=saved)["queued"]
        self.assertEqual(publish["payload"]["comment"], "Open the shop")
        self.assertEqual(deploy["operation"], "deploy")

    def to_the_form(self, who: Somebody, name: str) -> None:
        who.follow(f"/{'panel' if who.view == view_choice.PANEL else 'proxies'}/alpha/{name}")
        who.follow(f"/proxies/alpha/{name}/edit")

    # - Saved work under an older version -----------------------------------

    def test_going_back_keeps_what_is_saved_and_marks_what_both_changed(self) -> None:
        def saved() -> None:
            self.alpha.save("shop", document("shop", port=9090))
            self.alpha.save("docs", document("docs", port=9191))
            self.alpha.save("old", document("old", port=9292), stage=db.DRAFT)

        def work(who: Somebody) -> None:
            who.go("/history")
            who.send_where("/operations", operation="revert", version="5")
            # The engine makes the old version the newest; the shop is what it changes.
            self.alpha.publish("operator", shop=self.alpha.versions[5]["shop"])
            self.alpha.job("done", "revert")
            who.go("/history")
            if who.view == view_choice.PANEL:
                who.follow("/changes")
            self.assertEqual(who.said.count("Changed since it was saved"), 1)

        kept = self.in_both(work, before=saved)["kept"]
        self.assertEqual(
            [(name, stage) for name, stage, *_ in kept],
            [("shop", db.SAVED), ("docs", db.SAVED), ("old", db.DRAFT)],
        )
