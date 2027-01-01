"""The panel, one to three versions before the one that runs (B643).

The steps are counted in each cluster, from the version visitors are served.
What is shown is that version as it was read and never another one in its
place, it is only read, and nothing of the moment is said of it.
"""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace
from typing import Any
from unittest import mock

from haprion_ui import db, objects, panel, view_choice
from tests.panel_world import RESTRICTED, Cluster, World, document
from tests.test_cluster_state import SILENT
from tests.test_login import LoginTestCase, configuration
from tests.test_panel import PanelTestCase, words

LIMITED = "rate_limit:\n  max_requests: 100\n  window: 10s\n"


def earlier() -> World:
    """`alpha` runs v5 of six; `beta` has one version before the one it runs."""

    shop, docs = document("shop"), document("docs")
    limited = document("shop", extra=LIMITED)
    alpha: dict[int, dict[str, str]] = {
        1: {"shop": shop},
        2: {"shop": shop, "docs": docs, "survey": document("survey")},
        3: {"shop": limited, "docs": docs, "survey": document("survey")},
        4: {"shop": limited, "docs": docs, "photos": document("photos")},
        5: {
            "shop": document("shop", extra=RESTRICTED + LIMITED),
            "docs": docs,
            "photos": document("photos"),
        },
    }
    alpha[6] = {**alpha[5], "docs": document("docs", servers=2)}
    beta = {1: {"wiki": document("wiki")}, 2: {"wiki": document("wiki", extra=RESTRICTED)}}
    return World(
        Cluster(
            "alpha",
            6,
            alpha,
            {"node-a": (5, True), "node-b": (5, False)},
            published_by={4: "operator"},
        ),
        Cluster("beta", 2, beta, {"node-c": (2, True), "node-d": (2, False)}),
    )


class EarlierCase(PanelTestCase):
    def setUp(self) -> None:
        LoginTestCase.setUp(self)
        self.world = earlier()
        for patch in self.world.patches():
            patch.start()
            self.addCleanup(patch.stop)
        self.alpha = self.world.clusters["alpha"]
        self.beta = self.world.clusters["beta"]

    def rack(self, html: str, cluster: str = "alpha") -> str:
        return html.partition(f'id="cluster-{cluster}"')[2].partition("</section>")[0]

    def head(self, html: str, cluster: str = "alpha") -> str:
        return self.region(self.rack(html, cluster), "head")

    def proxy(self, name: str, steps: int, **how: Any) -> str:
        answer = self.open(**how).get(f"/panel/alpha/{name}?time=-{steps}")
        self.assertEqual(answer.status_code, 200)
        return str(answer.text)


class WhichVersionItIs(EarlierCase):
    def test_each_cluster_counts_from_the_version_it_runs(self) -> None:
        for steps, alpha, beta in ((1, "v4", "v1"), (2, "v3", ""), (3, "v2", "")):
            with self.subTest(steps):
                html = self.page(f"?time=-{steps}")
                self.assertIn(alpha, self.head(html))
                if beta:
                    self.assertIn(beta, self.head(html, "beta"))
                else:
                    self.assertIn("No earlier version", self.rack(html, "beta"))
                    self.assertNotIn("Publish this version", self.rack(html, "beta"))

    def test_by_the_place_in_the_history_and_not_by_the_number(self) -> None:
        """A history that was started over counts from one again."""

        rows = self.alpha.history().result["versions"]
        numbers = {5: 1, 4: 9, 3: 8}
        for row in rows:
            row["version"] = numbers.get(row["version"], row["version"])
        result = {**self.alpha.history().result, "versions": rows}
        kept = replace(self.alpha.history(), result=result)
        self.alpha.history = lambda: kept  # type: ignore[method-assign]
        self.assertIn("v9", self.head(self.page("?time=-1")))
        self.assertIn("v8", self.head(self.page("?time=-2")))

    def test_who_runs_it_now_decides_and_a_deploy_moves_the_steps(self) -> None:
        self.alpha.nodes = {"node-a": (5, False), "node-b": (6, True)}
        self.assertIn("v5", self.head(self.page("?time=-1")))

    def test_what_is_not_known_is_said_and_nothing_is_guessed(self) -> None:
        def nobody() -> None:
            self.alpha.nodes = {"node-a": (None, SILENT), "node-b": (None, SILENT)}

        def gone() -> None:
            self.alpha.nodes = {"node-a": (5, True), "node-b": (5, False)}
            history = self.alpha.history()
            rows = [row for row in history.result["versions"] if row["version"] != 5]
            kept = replace(history, result={**history.result, "versions": rows})
            self.alpha.history = lambda: kept  # type: ignore[method-assign]

        def unread() -> None:
            history = replace(self.alpha.history(), outcome="unavailable", result={})
            self.alpha.history = lambda: history  # type: ignore[method-assign]

        for happens, said in (
            (nobody, panel.NOBODY_SAID),
            (gone, "v5, which runs, is not in the version history."),
            (unread, "The version history has not been read yet."),
        ):
            with self.subTest(said):
                happens()
                rack = self.rack(self.page("?time=-1"))
                self.assertIn(said, rack)
                self.assertNotIn("data-panel-row=", rack)
                self.assertNotIn("Publish this version", rack)

    def test_a_version_that_was_not_read_is_never_replaced_by_another(self) -> None:
        self.alpha.unread[4] = "the engine refused it"
        rack = self.rack(self.page("?time=-1"))
        self.assertIn("v4 could not be read: the engine refused it.", rack)
        self.assertNotIn("data-panel-row=", rack)
        #
        # It can still be published: what it is called is known.
        #
        self.assertIn("Publish this version", rack)

    def test_anything_else_in_the_address_is_now(self) -> None:
        for time in ("-4", "-0", "1", "-", "--1", "-1.0"):
            with self.subTest(time):
                self.assertIn("v5", self.head(self.page(f"?time={time}")))


class WhatItShows(EarlierCase):
    def test_what_now_has_otherwise_is_marked_and_said(self) -> None:
        html = self.page("?time=-1")
        rows = self.rows(self.rack(html))
        self.assertEqual(list(rows), ["docs", "photos", "shop"])
        self.assertIn("is-since", rows["shop"])
        self.assertIn("Since then: Reachable from", rows["shop"])
        self.assertNotIn("is-since", rows["docs"])
        self.assertNotIn("is-changed", html.partition("panel-legend")[0])

    def test_a_proxy_that_came_later_and_one_that_has_gone(self) -> None:
        rows = self.rows(self.rack(self.page("?time=-2")))
        self.assertIn("Not in v3, added later", rows["photos"])
        self.assertIn("is-dead", rows["photos"])
        self.assertIn("removed since", rows["survey"])
        self.assertNotIn("removed since", rows["photos"])

    def test_nothing_of_the_moment_is_said_of_it(self) -> None:
        self.alpha.down.add("shop")
        self.assertIn("is-down", self.rows(self.rack(self.page()))["shop"])
        html = self.page("?time=-1")
        self.assertEqual(self.lamps(self.rack(html)), [])
        self.assertNotIn("is-faded", html)
        self.assertEqual(self.region(self.rack(html), "deploy"), "")
        self.assertEqual(self.region(self.rack(html, "beta"), "deploy"), "")

    def test_when_now_was_not_read_no_row_is_said_to_differ(self) -> None:
        self.alpha.unread[5] = "the engine refused it"
        html = self.page("?time=-1")
        self.assertIn("What differs is not known", self.head(html))
        rows = self.rows(self.rack(html))
        self.assertEqual(list(rows), ["docs", "photos", "shop"])
        self.assertNotIn("is-since", "".join(rows.values()))
        self.assertNotIn("The same as in Now", self.proxy("docs", 1))

    def test_what_is_written_by_hand_is_said_to_be_left_out(self) -> None:
        """It is read of the newest version only."""

        with mock.patch.object(
            objects, "unmanaged_only", return_value=(SimpleNamespace(name="legacy"),)
        ):
            html = self.page("?time=-1")
        self.assertIn("1 written by hand not shown", self.head(html))
        self.assertNotIn("legacy", "".join(self.rows(self.rack(html))))

    def test_the_filter_finds_what_differs_and_what_is_of_now_is_off(self) -> None:
        html = self.page("?time=-1&with=waiting&with=trouble")
        self.assertEqual(list(self.rows(html)), ["shop", "wiki"])
        self.assertIn(">Differs from Now<", html)
        self.assertRegex(html, r'value="trouble" data-now-only disabled')
        self.assertEqual(
            sorted(self.rows(self.rack(self.page("?time=-2&with=waiting")))),
            ["photos", "shop", "survey"],
        )
        self.assertIn(">Not running yet<", self.page())

    def test_a_proxy_open_says_what_has_happened_since(self) -> None:
        self.assertIn("Since then: Reachable from", self.proxy("shop", 1))
        self.assertIn("The same as in Now.", self.proxy("docs", 1))
        self.assertIn("Since then: removed", self.proxy("survey", 2))
        later = self.proxy("photos", 2)
        self.assertIn("Not in v3. It was added later.", later)
        self.assertNotIn(">YAML<", later)
        nowhere = self.proxy("nowhere", 2)
        self.assertIn("Not in v3.", nowhere)
        self.assertNotIn("added later", nowhere)

    def test_a_path_is_tested_on_the_version_that_is_shown(self) -> None:
        html = self.open().get("/panel/alpha/survey?time=-2&path=/x").text
        self.assertIn('<input type="hidden" name="time" value="-2">', html)
        answer = html.partition('data-panel-live="answer"')[2].partition("</p>")[0]
        self.assertIn("survey", answer)


class WhatCanBeDone(EarlierCase):
    def test_it_is_only_read_and_led_to_no_form(self) -> None:
        self.alpha.save("shop", document("shop", servers=2))
        for path in ("/panel?time=-1", "/panel/alpha/shop?time=-1"):
            html = self.open().get(path).text
            shown = html.partition("data-panel-racks")[2].partition("panel-legend")[0]
            self.assertNotIn("/edit", shown)
            self.assertNotIn("New proxy", shown)
            self.assertNotIn("draft", shown)
        self.assertNotIn(">Remove<", self.proxy("shop", 1))

    def test_a_version_is_published_as_from_versions_and_leads_to_next(self) -> None:
        rack = self.rack(self.page("?time=-1&q=shop"))
        self.assertIn('data-confirm-version="Publish v4?"', rack)
        self.assertIn(f'name="expected_commit" value="{"4" * 40}"', rack)
        self.assertIn('name="return_to" value="/panel?time=next&amp;q=shop"', rack)
        self.assertIn(f"/history/alpha/versions/{'4' * 40}", rack)
        #
        # A reader sees what the version changed, and publishes nothing.
        #
        for how in ({"role": "reader"}, {"writes": False}):
            rack = self.rack(self.page("?time=-1", **how))
            self.assertIn(">Diff<", rack)
            self.assertNotIn("Publish this version", rack)

    def test_one_job_at_a_time(self) -> None:
        self.alpha.job("running")
        rack = self.rack(self.page("?time=-1"))
        self.assertRegex(rack, r"disabled title=\"[^\"]*one job per cluster")
        self.assertNotIn('action="/operations"', rack)

    def test_its_yaml_is_that_version_s(self) -> None:
        html = self.proxy("shop", 1)
        self.assertIn('href="/panel/alpha/shop/yaml?time=-1" data-drawer', html)
        client = self.open()
        text = words(client.get("/panel/alpha/shop/yaml?time=-1").text)
        self.assertIn("max_requests: 100", text)
        self.assertNotIn("allow_from", text)
        self.assertIn("v4", text)
        self.assertIn("Not in v3.", client.get("/panel/alpha/photos/yaml?time=-2").text)
        self.alpha.unread[4] = "the engine refused it"
        self.assertIn(
            "v4 could not be read: the engine refused it.",
            client.get("/panel/alpha/shop/yaml?time=-1").text,
        )

    def test_there_is_no_yaml_page_but_of_an_earlier_version(self) -> None:
        """Of what is stored the proxy's own page has it."""

        client = self.open()
        for path in (
            "/panel/alpha/shop/yaml",
            "/panel/alpha/shop/yaml?time=next",
            "/panel/gamma/shop/yaml?time=-1",
            "/panel/alpha/.shop/yaml?time=-1",
        ):
            self.assertEqual(client.get(path, follow_redirects=False).status_code, 404)
        self.client().cookies.clear()
        stranger = self.client(replace(configuration(), clusters=self.world.names))
        answer = stranger.get("/panel/alpha/shop/yaml?time=-1", follow_redirects=False)
        self.assertEqual(answer.headers["location"], "/login")


class TheWayThroughIt(EarlierCase):
    def test_the_step_holds_to_a_proxy_and_back(self) -> None:
        html = self.page("?time=-2&q=shop")
        self.assertIn("/panel/alpha/shop?time=-2&amp;q=shop", html)
        back = panel.back_to("/panel?time=-2&q=shop") or self.fail("not the panel's")
        self.assertEqual(back.address, "/panel?time=-2&q=shop")
        self.assertRegex(html, r'value="-2" aria-pressed="true"')

    def test_the_editor_s_cable_is_now_s_when_the_way_back_is_to_an_earlier_version(self) -> None:
        client = self.chosen()
        page = client.get("/proxies/alpha/shop/edit?back=/panel/alpha/shop%3Ftime%3D-1")
        self.assertEqual(page.status_code, 200)
        cable = page.text.partition("data-panel-racks")[2].partition("</article>")[0]
        self.assertNotIn("is-since", cable)

    def test_the_classic_view_is_told_nothing_of_it(self) -> None:
        asked = panel.asked([("time", "-1")], ("alpha", "shop"))
        self.assertEqual(view_choice.classic_of(asked), "/proxies/alpha/shop")
        self.assertEqual(len(panel.BACK), db.VERSIONS_BACK)
