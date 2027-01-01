"""Both views submit the same proxy, including the fields nobody can see."""

from __future__ import annotations

import re
from unittest import mock

from haprion_ui import auth, db, preview, view_choice
from haprion_ui.editor import ObjectForm
from tests.panel_world import document
from tests.test_panel import LIMITED, PanelTestCase, words
from tests.test_setting_changes import FULL, RESOLVER

EDIT = "/proxies/alpha/shop/edit"
NEW = "/proxies/alpha/new"
TCP = """schema: 1
name: stream
listen: {protocol: tcp, port: 9000}
backend: stream
backends:
  stream:
    balance: roundrobin
    health: {type: tcp}
    servers: [{host: 192.0.2.10, port: 9000}]
"""


def controls(page: str) -> list[str]:
    # Compare complete selects, including which of their choices were selected.
    form = re.search(r'<form [^>]*id="object-form".*?</form>', page, re.S)
    if not form:
        raise ValueError("Missing proxy form")
    found = re.findall(
        r"<input\b[^>]*>|<select\b.*?</select>|<textarea\b.*?</textarea>|<button\b.*?</button>",
        form[0],
        re.S,
    )
    # *Accept* stands among the fields and is of a form of its own.
    return [one for one in found if 'form="review-form"' not in one]


class PanelEditor(PanelTestCase):
    def compare(self, path: str, *notices: str, **fields: str) -> str:
        client = self.open()

        def page(view: str) -> str:
            client.cookies.set(view_choice.COOKIE, view)
            if fields:
                fields["csrf_token"] = auth.csrf_token(client.cookies[auth.SESSION_COOKIE])
                result = client.post(path, data=fields, follow_redirects=False)
            else:
                result = client.get(path)
            self.assertEqual(result.status_code, 200)
            return str(result.text)

        classic, panel = page("classic"), page("panel")
        self.assertNotIn("panel-editor.js", classic)
        self.assertIn('data-place="Panel"', panel)
        self.assertEqual(panel.count('id="object-form"'), 1)
        self.assertCountEqual(controls(classic), controls(panel))
        for notice in notices:
            self.assertIn(notice, words(classic))
            self.assertIn(notice, words(panel))
        return panel

    def test_protocols(self) -> None:
        http = (
            FULL.replace(
                "protocol: https, certificate: example.com, tls: modern, redirect_http: true",
                "protocol: http",
            ).replace("  - {path: /old", "  - {path: /api, backend: api}\n  - {path: /old")
            + """  api:
    balance: roundrobin
    health: {type: tcp}
    servers: [{host: 192.0.2.31, port: 8080}]
"""
        )
        self.alpha.versions[6].update(full=http, stream=TCP, resolver=RESOLVER)
        for name, protocol in (("full", "http"), ("stream", "tcp"), ("resolver", "dns")):
            with self.subTest(protocol):
                page = self.compare(f"/proxies/alpha/{name}/edit")
                self.assertIn(f'value="{protocol}" selected', page)
                self.assertIn('class="panel-open ', page)
                self.assertNotIn("cannot be opened in the form", page)
                if name == "full":
                    self.assertIn('data-target="pool-1-backend"', page)
                    self.assertIn('name="pool-1-servers"', page)
                    self.assertIn('name="rule_name" value="writes"', page)
                    self.assertIn('name="maintenance" checked', page)

    def test_new_and_duplicate(self) -> None:
        for path in (NEW, NEW + "?from=shop"):
            page = self.compare(path)
            self.assertIn('data-start="frontend"', page)
            self.assertIn('data-target="backend"', page)
            self.assertNotIn('class="panel-open ', page)
            if "from=" in path:
                self.assertIn("from=shop", page)
                self.assertIn("Copied from shop as it is stored.", words(page))

    def test_next_and_the_return_address(self) -> None:
        self.alpha.save(
            "shop", document("shop", extra=LIMITED.replace("200", "300")), stage=db.DRAFT
        )
        page = self.compare(EDIT + "?open=limits&back=%2Fpanel", "A draft")
        self.assertRegex(page, r'data-panel-part="limits"[^>]*is-draft[^>]*aria-current="true"')
        self.assertIn('class="back-button" href="/panel"', page)
        self.alpha.publish("operator", shop=document("shop", port=9000))
        page = self.compare(EDIT, "Save over them", "Discard the draft")
        self.assertIn('class="moved-arrow"', page)
        self.assertEqual(page.count('form="object-form"'), 2)

    def test_check_and_refusal(self) -> None:
        fields = dict(
            action="check",
            name="shop",
            protocol="http",
            hostnames="shop.example.com",
            balance="roundrobin",
            health_type="disabled",
        )
        self.compare(EDIT, "lines of YAML", servers="192.0.2.10:8080", **fields)
        self.compare(EDIT, "This proxy was refused", servers="", **fields)

        page = self.compare(
            EDIT,
            "shop.max_request_body",
            max_request_body="bad",
            servers="192.0.2.10:8080",
            **fields,
        )
        self.assertIn('data-start="limits"', page)
        page = self.compare(EDIT + "?open=access&focus=health_interval")
        self.assertIn('data-start="backend"', page)

    def test_what_is_drawn_again_says_whether_it_is_saved(self) -> None:
        """Both views ask before such a page is left; only a page with something to lose."""

        fields = dict(
            action="check",
            name="shop",
            protocol="http",
            hostnames="shop.example.com",
            balance="roundrobin",
            health_type="disabled",
            servers="192.0.2.10:8080",
        )
        client = self.open()
        fields["csrf_token"] = auth.csrf_token(client.cookies[auth.SESSION_COOKIE])
        for view in ("classic", "panel"):
            client.cookies.set(view_choice.COOKIE, view)
            self.assertNotIn("data-changed", client.get(EDIT).text)
            for servers in ("192.0.2.10:8080", ""):
                with self.subTest(view, servers=servers):
                    page = client.post(EDIT, data={**fields, "servers": servers}).text
                    self.assertIn("data-changed", page)
                    self.assertEqual('id="stored-form"' in page, view == "panel")
        #
        # Saved as a draft meanwhile, the same form has nothing to lose.
        #
        form = ObjectForm.model_validate(fields)
        self.alpha.save("shop", preview.saved_document(form.fields()), stage=db.DRAFT)
        self.assertNotIn("data-changed", client.post(EDIT, data=fields).text)

    def test_notices(self) -> None:
        with mock.patch(
            "haprion_ui.editor_flow.unresolved_servers", return_value=["Missing server"]
        ):
            self.compare(EDIT, "Missing server.")
        with mock.patch(
            "haprion_ui.preview.form_from_document", side_effect=preview.Unexpressible("field")
        ):
            self.compare(EDIT, "cannot be opened in the form")
        self.alpha.objects_error = "No reading"
        self.compare(EDIT, "The stored proxies could not be read.")

    def test_saving_the_same_work(self) -> None:
        saved = []
        for view in view_choice.VIEWS:
            client = self.open()
            client.cookies.set(view_choice.COOKIE, view)
            result = client.post(
                NEW,
                data=dict(
                    action="save",
                    name="api",
                    hostnames="api.example.com",
                    protocol="http",
                    servers="192.0.2.18:8080",
                    balance="roundrobin",
                    health_type="disabled",
                    csrf_token=auth.csrf_token(client.cookies[auth.SESSION_COOKIE]),
                ),
                follow_redirects=False,
            )
            self.assertEqual(result.status_code, 303)
            self.assertEqual(
                result.headers["location"],
                "/panel/alpha/api?time=next" if view == "panel" else "/proxies",
            )
            saved.append(self.alpha.layers.pop().yaml)
        self.assertEqual(saved[0], saved[1])

    def test_reading_failure_leaves_the_form(self) -> None:
        with (
            mock.patch("haprion_ui.pages.panel._readings", side_effect=RuntimeError),
            self.assertLogs("haprion_ui.editor_flow"),
        ):
            page = self.compare(EDIT)
        self.assertIn('data-target="access"', page)
        self.assertNotIn('class="panel-open ', page)

    def test_reader(self) -> None:
        for options, status in ((dict(role="reader"), 403), (dict(writes=False), 404)):
            client = self.open(**options)
            for view in view_choice.VIEWS:
                client.cookies.set(view_choice.COOKIE, view)
                for path in (NEW, EDIT):
                    self.assertEqual(client.get(path).status_code, status)
                    self.assertEqual(
                        client.post(
                            path,
                            data={
                                "csrf_token": auth.csrf_token(client.cookies[auth.SESSION_COOKIE])
                            },
                        ).status_code,
                        status,
                    )
