"""Which of the two ways of working the reader has chosen, and the way between them (B641).

The choice is remembered as the theme is, in a cookie anybody can write: it is
matched against the views that exist. The address a change leads to comes in
the request, so it is read as the panel reads its own and written anew.
"""

from __future__ import annotations

import re
from html import unescape
from typing import Any

from haprion_ui import view_choice
from tests.test_login import PASSWORD
from tests.test_panel import PanelTestCase, words


class TheChoice(PanelTestCase):
    def chose(self, view: str, **how: Any) -> Any:
        client = self.open(**how)
        client.cookies.set(view_choice.COOKIE, view, domain="manager.example.com", path="/")
        return client

    def menu(self, html: str) -> list[tuple[str, str]]:
        nav = html.partition('class="primary-nav"')[2].partition("</nav>")[0]
        return [
            (href, words(rest))
            for href, rest in re.findall(r'<a class="[^"]*" href="([^"]+)"[^>]*>(.*?)</a>', nav)
        ]

    def button(self, html: str) -> tuple[str, str]:
        found = re.search(r'<a class="[^"]*view-button[^"]*" href="([^"]+)"[^>]*>(.*?)</a>', html)
        self.assertIsNotNone(found)
        return (unescape(found.group(1)), words(found.group(2))) if found else ("", "")

    def test_the_choice_is_made_by_the_button_and_kept(self) -> None:
        client = self.open()
        answer = client.get("/view/panel?to=/panel/alpha/shop?time=next", follow_redirects=False)
        self.assertEqual(
            (answer.status_code, answer.headers["location"]), (303, "/panel/alpha/shop?time=next")
        )
        said = answer.headers["set-cookie"]
        for part in (f"{view_choice.COOKIE}=panel", "Max-Age=31536000", "Path=/", "SameSite=lax"):
            self.assertIn(part, said)
        answer = client.get("/view/classic?to=/panel/alpha/shop", follow_redirects=False)
        self.assertEqual(answer.headers["location"], "/proxies/alpha/shop")
        self.assertIn(f"{view_choice.COOKIE}=classic", answer.headers["set-cookie"])
        self.assertEqual(
            client.get("/view/classic?to=/panel", follow_redirects=False).headers["location"], "/"
        )

    def test_a_change_leads_nowhere_but_to_a_page_there_is(self) -> None:
        client = self.open()
        for to in (
            "",
            "https://example.net/",
            "//example.net",
            "/\\example.net",
            "/%5cexample.net",
            "/history%0d%0aSet-Cookie:%20a=b",
            "/history\r\nSet-Cookie: a=b",
            "/history//example.net",
            "/view/panel?to=/history",
            "/logout",
            "/login",
            "/clusters/busy",
            "/logs/warning",
            "/static/app.css",
            "/nothing",
            "/panel/a/b/c",
            "/history?" + "a" * 9000,
        ):
            for view, home in (("panel", "/panel"), ("classic", "/")):
                answer = client.get(f"/view/{view}", params={"to": to}, follow_redirects=False)
                self.assertEqual((answer.status_code, answer.headers["location"]), (303, home), to)
        for to in ("/settings", "/history/alpha/versions/abc?x=%2F%2Fexample.net&y=a+b#top"):
            for view in ("panel", "classic"):
                answer = client.get(f"/view/{view}", params={"to": to}, follow_redirects=False)
                self.assertEqual(answer.headers["location"], to)
        self.assertEqual(client.get("/view/other").status_code, 404)
        for view in ("panel", "other"):
            answer = self.client().get(f"/view/{view}", follow_redirects=False)
            self.assertEqual(answer.headers["location"], "/login")
            self.assertNotIn(view_choice.COOKIE, answer.headers.get("set-cookie", ""))

    def test_the_menu_begins_with_the_view_that_is_chosen(self) -> None:
        classic = self.open().get("/").text
        self.assertEqual(self.menu(classic)[0], ("/", "Dashboard"))
        self.assertIn('class="brand" href="/"', classic)
        chosen = self.chose("panel").get("/history").text
        self.assertEqual(self.menu(chosen)[0], ("/panel", "Panel"))
        self.assertIn('class="brand" href="/panel"', chosen)
        self.assertEqual(
            self.menu(chosen)[1:],
            [
                ("/history", "Versions"),
                ("/certificates", "Certificates"),
                ("/logs", "Logs"),
                ("/network", "Settings"),
            ],
        )
        #
        # The panel opened by its address, by somebody who has not chosen it.
        #
        page = self.page()
        self.assertEqual(self.menu(page)[0], ("/panel", "Panel"))
        self.assertIn('href="/panel" aria-current="page"', page)

    def test_a_value_that_is_no_view_is_the_classic_one(self) -> None:
        for value in ("PANEL", "other", "panel2", "%22%3E%3Cb%3E"):
            html = self.chose(value).get("/").text
            self.assertEqual(self.menu(html)[0], ("/", "Dashboard"), value)

    def test_the_button_leads_to_the_same_page_in_the_other_view(self) -> None:
        editor = "/proxies/alpha/shop/edit?back=%2Fpanel%2Falpha%2Fshop%3Ftime%3Dnext"
        for path, to in (
            ("/proxies/alpha/shop", "/panel/alpha/shop"),
            ("/history", "/history"),
            ("/history?narrow=1", "/history"),
            ("/proxies/review", "/proxies/review"),
            ("/proxies/alpha/new", "/proxies/alpha/new"),
            ("/proxies/alpha/shop/remove", "/proxies/alpha/shop/remove"),
            (editor, editor),
        ):
            for chosen, label in (("classic", "Panel view"), ("panel", "Classic view")):
                client = self.chose(chosen)
                href, said = self.button(client.get(path).text)
                self.assertEqual(said, label, path)
                there = client.get(href, follow_redirects=False).headers["location"]
                if chosen == "classic":
                    self.assertEqual(there, to, path)
                else:
                    self.assertEqual(there, path.removesuffix("?narrow=1"))
        for path in ("/", "/proxies"):
            client = self.open()
            href, _said = self.button(client.get(path).text)
            answer = client.get(href, follow_redirects=False)
            self.assertEqual(answer.headers["location"], "/panel", path)
        client = self.open()
        for path, to in (
            ("/panel?time=next&q=a", "/"),
            ("/panel/alpha/shop", "/proxies/alpha/shop"),
        ):
            href, label = self.button(client.get(path).text)
            self.assertEqual(label, "Classic view", path)
            self.assertEqual(client.get(href, follow_redirects=False).headers["location"], to, path)
        self.assertEqual(self.button(self.page(role="reader"))[1], "Classic view")

    def test_an_address_that_is_typed_opens_the_view_that_is_chosen(self) -> None:
        def location(client: Any, path: str, site: str | None) -> str:
            headers = {} if site is None else {"sec-fetch-site": site}
            answer = client.get(path, headers=headers, follow_redirects=False)
            return str(answer.headers.get("location", answer.status_code))

        client = self.chose("panel")
        self.assertEqual(location(client, "/", "none"), "/panel")
        #
        # And so does a link: the panel is what the dashboard and the list are (B642).
        #
        self.assertEqual(location(client, "/", "same-origin"), "/panel")
        self.assertEqual(location(client, "/", None), "/panel")
        self.assertEqual(location(client, "/proxies", None), "/panel")
        self.assertEqual(
            location(client, "/proxies?cluster=alpha&vip=main", None),
            "/panel?time=next&q=cluster%3Aalpha+vip%3Amain",
        )
        self.assertEqual(location(client, "/proxies?cluster=beta&vip=main", None), "/panel")
        self.assertEqual(location(client, "/?narrow=1", "none"), "200")
        self.assertEqual(location(self.open(), "/", "none"), "200")

    def test_the_button_has_a_name_where_its_words_are_hidden(self) -> None:
        for html, label in (
            (self.open().get("/").text, "Panel view"),
            (self.page(), "Classic view"),
        ):
            button = re.search(r'<a class="[^"]*view-button[^>]*>', html)
            self.assertIn(f'aria-label="{label}"', button.group(0) if button else "")

    def test_a_panel_without_clusters_leads_to_the_first_one(self) -> None:
        self.world.clusters.clear()
        html = self.chose("panel").get("/panel").text
        self.assertIn("No clusters configured", html)
        self.assertIn('href="/first-cluster"', html)
        self.assertNotIn('href="/first-cluster"', self.page(role="reader"))

    def test_a_sign_in_leads_to_the_view_that_is_chosen(self) -> None:
        for view, home in (("panel", "/panel"), ("classic", "/"), ("other", "/")):
            client = self.client()
            client.cookies.set(view_choice.COOKIE, view, domain="manager.example.com", path="/")
            answer = self.sign_in(client, password=PASSWORD)
            self.assertEqual(answer.headers["location"], home)
            answer = client.get("/login", follow_redirects=False)
            self.assertEqual(answer.headers["location"], home)

    def test_the_narrow_window_is_told_why_and_how_to_see_the_panel_anyway(self) -> None:
        client = self.open()
        self.assertNotIn("1200 pixels", client.get("/").text)
        html = client.get("/?narrow=1").text
        self.assertIn("1200 pixels", html)
        self.assertIn("Show the panel anyway", html)
        self.assertIn('name="haprion-classic" content="/"', self.page())
        page = client.get("/panel/alpha/shop").text
        self.assertIn('name="haprion-classic" content="/proxies/alpha/shop"', page)
