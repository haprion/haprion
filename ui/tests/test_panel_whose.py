"""Which settings each page beside the racks is of, and whether its button waits for a publish."""

from __future__ import annotations

from haprion_ui import db
from tests import test_view_coverage
from tests.panel_world import document
from tests.test_panel import LIMITED, PanelTestCase, words
from tests.test_panel_editor import TCP

EDIT = "/proxies/alpha/shop/edit"
HEADERS = "headers: {request: {add: {X-Trace: '1'}}}\n"
READ = "/panel/alpha/shop/settings?part=limits"
PAGE = "/proxies/alpha/shop"


class WhichSettingsTheseAre(PanelTestCase):
    def read(self, path: str, **how: str) -> str:
        answer = self.chosen(**how).get(path)
        self.assertEqual(answer.status_code, 200, path)
        return str(answer.text).partition("<main")[2]

    def source(self, html: str) -> str:
        return words(
            html.partition('class="panel-source"')[2].partition(">")[2].split("</span>")[0]
        )

    def frames(self, html: str) -> list[str]:
        """What is said of the frames, between the cable and the form or the sections."""

        under = html.partition('class="panel-open ')[2].partition("</article>")[2]
        said = under.partition('class="panel-legend">')
        self.assertNotIn("<form", said[0] if said[1] else "")
        return [words(one) for one in said[2].partition("</div>")[0].split("</span>") if words(one)]

    def test_what_is_read_in_the_drawer_has_its_time_in_the_heading(self) -> None:
        for query, said in (("", "Now"), ("&time=next", "Next"), ("&time=-1", "v5")):
            html = self.read(READ + query, role="reader")
            self.assertIn(f"<h1>shop · {said}</h1>", html)

    def test_the_form_is_of_next_also_from_now(self) -> None:
        self.assertEqual(self.source(self.read(EDIT + "?back=%2Fpanel")), "Next · Same as v6")
        self.alpha.save("shop", document("shop", servers=2, extra=LIMITED.replace("200", "300")))
        self.assertEqual(self.source(self.read(EDIT + "?back=%2Fpanel")), "Next · v6 + 1 saved")

    def test_the_proxy_s_page_says_which_cable_it_has(self) -> None:
        self.assertEqual(self.source(self.read(PAGE)), "Now · v6 · node-a · VIP owner")
        coming = self.read(PAGE + "?back=%2Fpanel%3Ftime%3Dnext")
        self.assertEqual(self.source(coming), "Next · Same as v6")

    def test_a_frame_is_explained_where_it_is_drawn_and_no_other_is(self) -> None:
        self.assertEqual(self.frames(self.read(EDIT)), [])
        self.alpha.save("shop", document("shop", servers=2, extra=LIMITED.replace("200", "300")))
        self.assertEqual(self.frames(self.read(EDIT)), ["not running yet"])
        self.assertEqual(self.frames(self.read(PAGE)), [], "its cable is of Now")
        coming = self.read(PAGE + "?back=%2Fpanel%3Ftime%3Dnext")
        self.assertEqual(self.frames(coming), ["not running yet"])
        self.alpha.save(
            "shop", document("shop", servers=2, extra=LIMITED.replace("200", "400")), stage=db.DRAFT
        )
        self.assertEqual(self.frames(self.read(EDIT)), ["draft"])

    def test_a_box_that_is_not_drawn_has_no_frame_to_explain(self) -> None:
        """The saved change took the headers away, and the draft is a tcp proxy, which has none."""

        self.alpha.versions[6]["shop"] = document("shop", extra=HEADERS)
        self.alpha.save("shop", document("shop"))
        draft = TCP.replace("name: stream", "name: shop")
        self.alpha.save("shop", draft, stage=db.DRAFT)
        html = self.read(PAGE + "?back=%2Fpanel%3Ftime%3Dnext")
        drawn = html.partition('class="panel-open ')[2].partition("</article>")[0]
        self.assertNotIn("is-changed", drawn)
        self.assertIn("is-draft", drawn)
        self.assertEqual(self.frames(html), ["draft"])

    def test_what_is_published_and_not_deployed_is_framed_too(self) -> None:
        """No card over the form says it: nothing of the proxy is saved."""

        self.alpha.publish(
            "anna", shop=document("shop", servers=2, extra=LIMITED.replace("200", "300"))
        )
        html = self.read(EDIT)
        self.assertNotIn("Saved, not published", html)
        self.assertEqual(self.frames(html), ["not running yet"])


class WhenItTakesEffect(PanelTestCase):
    def test_a_button_says_when_it_waits_for_no_publish(self) -> None:
        fixture, client = test_view_coverage.everything(self.addCleanup, self.enterContext)
        self.assertEqual(fixture.sign_in(client).status_code, 303)
        for path, said in (
            ("blocklists/new", "Save and apply"),
            ("blocklists/alpha/edit", "Save and apply"),
            ("virtual-patching/new", "Save and apply"),
            ("virtual-patching/cves/edit", "Save and apply"),
            # These go out with a publish, as a proxy does.
            ("path-lists/new", "Save"),
            ("tls-profiles/new", "Save"),
            ("clusters/edge-demo", "Save"),
        ):
            with self.subTest(path):
                html = client.get(f"/settings/{path}").text.partition("<main")[2]
                buttons = [words(one.split(">", 1)[1]) for one in html.split("<button")[1:]]
                self.assertEqual(
                    [one.split(" ")[0:3] for one in buttons if one.startswith("Save")],
                    [said.split(" ")],
                )
