"""live.js carries typed values to the same form across a redraw (review 2026-09-28 F04)."""

from __future__ import annotations

import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, ClassVar

from haprion_ui.templates import STATIC_DIRECTORY

if not os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
    raise RuntimeError(
        "set PLAYWRIGHT_BROWSERS_PATH to the directory holding the Playwright browsers"
    )

from playwright.sync_api import sync_playwright

ORIGIN = "https://manager.example.com"


def schedule_form(cluster: str, retention: int, token: str) -> str:
    return (
        '<form method="post" action="/operations">'
        f'<input type="hidden" name="csrf_token" value="{token}">'
        f'<input type="hidden" name="idempotency_key" value="{token}-{cluster}">'
        '<input type="hidden" name="operation" value="backup_schedule">'
        f'<input type="hidden" name="cluster" value="{cluster}">'
        f'<input name="backup_retention" value="{retention}">'
        "</form>"
    )


def page(*forms: str) -> str:
    return "<!doctype html><title>Node backups</title><main>" + "".join(forms) + "</main>"


class TypedValuesStayWithTheirForm(unittest.TestCase):
    playwright: ClassVar[Any]
    browser: ClassVar[Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.playwright = sync_playwright().start()
        cls.browser = cls.playwright.chromium.launch()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.browser.close()
        cls.playwright.stop()

    def redrawn(self, first: str, second: str, typing: dict[str, str]) -> dict[str, str]:
        """Each cluster's retention after typing into `first` and redrawing into `second`."""

        context = self.browser.new_context()
        self.addCleanup(context.close)
        tab = context.new_page()
        served = iter((first, second))
        tab.route(
            f"{ORIGIN}/backups",
            lambda route: route.fulfill(content_type="text/html", body=next(served)),
        )
        tab.goto(f"{ORIGIN}/backups")
        tab.add_script_tag(path=str(STATIC_DIRECTORY / "ask.js"))
        tab.add_script_tag(path=str(STATIC_DIRECTORY / "live.js"))
        for cluster, value in typing.items():
            field = tab.locator(
                f'form:has(input[name=cluster][value="{cluster}"]) input[name=backup_retention]'
            )
            field.fill(value)
        tab.evaluate("document.activeElement && document.activeElement.blur()")
        tab.evaluate("() => { window.haproxyUi.redraw(); }")
        tab.wait_for_function(
            f"document.querySelectorAll('main form').length === {second.count('<form')}"
        )
        values: dict[str, str] = tab.evaluate(
            """() => Object.fromEntries(Array.from(document.querySelectorAll('main form'), (form) => [
                form.querySelector('input[name=cluster]').value,
                form.querySelector('input[name=backup_retention]').value,
            ]))"""
        )
        return values

    def test_a_form_that_returns_ahead_of_it_does_not_take_the_value(self) -> None:
        """The review's reproduction: alpha's job finishes while beta is being edited."""

        values = self.redrawn(
            page(schedule_form("beta", 14, "t1"), schedule_form("gamma", 14, "t1")),
            page(
                schedule_form("alpha", 14, "t2"),
                schedule_form("beta", 14, "t2"),
                schedule_form("gamma", 14, "t2"),
            ),
            {"beta": "42"},
        )

        self.assertEqual(values, {"alpha": "14", "beta": "42", "gamma": "14"})

    def test_a_form_that_leaves_takes_its_value_with_it(self) -> None:
        values = self.redrawn(
            page(schedule_form("alpha", 14, "t1"), schedule_form("beta", 14, "t1")),
            page(schedule_form("beta", 14, "t2")),
            {"alpha": "42"},
        )

        self.assertEqual(values, {"beta": "14"})

    def test_forms_that_change_order_keep_their_own_values(self) -> None:
        values = self.redrawn(
            page(schedule_form("alpha", 14, "t1"), schedule_form("beta", 14, "t1")),
            page(schedule_form("beta", 14, "t2"), schedule_form("alpha", 14, "t2")),
            {"alpha": "30", "beta": "7"},
        )

        self.assertEqual(values, {"alpha": "30", "beta": "7"})


def ticks_page(*addresses: str) -> str:
    boxes = "".join(
        f'<input type="checkbox" name="address" value="{address}">' for address in addresses
    )
    return page(f'<form method="post" action="/lists/remove">{boxes}</form>')


class ATickStaysWithItsRow(unittest.TestCase):
    """Review 26-12-23, R51: a tick was carried by its place among the boxes."""

    def test_a_row_gone_from_above_does_not_move_the_tick(self) -> None:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            tab = browser.new_page()
            served = iter(
                (
                    ticks_page("192.0.2.1", "192.0.2.2", "192.0.2.3"),
                    ticks_page("192.0.2.2", "192.0.2.3"),
                    ticks_page("192.0.2.3"),
                )
            )
            tab.route(
                f"{ORIGIN}/lists",
                lambda route: route.fulfill(content_type="text/html", body=next(served)),
            )
            tab.goto(f"{ORIGIN}/lists")
            tab.add_script_tag(path=str(STATIC_DIRECTORY / "ask.js"))
            tab.add_script_tag(path=str(STATIC_DIRECTORY / "live.js"))
            tab.locator('input[value="192.0.2.2"]').check()
            for left, ticked in ((2, ["192.0.2.2"]), (1, [])):
                tab.evaluate("document.activeElement && document.activeElement.blur()")
                tab.evaluate("() => { window.haproxyUi.redraw(); }")
                tab.wait_for_function(f"document.querySelectorAll('main input').length === {left}")
                self.assertEqual(
                    tab.evaluate(
                        "() => Array.from(document.querySelectorAll('main input:checked'),"
                        " (box) => box.value)"
                    ),
                    ticked,
                )
            browser.close()


def dialog_page(drawn: str) -> str:
    return (
        "<!doctype html><title>Dashboard</title><main>"
        f'<p id="drawn">{drawn}</p>'
        '<button type="button" data-open-dialog="publish-alpha">Publish &amp; deploy</button>'
        '<dialog id="publish-alpha"><form method="post" action="/history/alpha/publish">'
        '<input name="comment"><button type="button" data-close-dialog>Close</button>'
        "</form></dialog></main>"
    )


class AnOpenDialogHoldsTheRedraw(unittest.TestCase):
    """The dashboard's Publish & deploy dialog survives the page keeping itself current (B257)."""

    playwright: ClassVar[Any]
    browser: ClassVar[Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.playwright = sync_playwright().start()
        cls.browser = cls.playwright.chromium.launch()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.browser.close()
        cls.playwright.stop()

    def test_the_swap_waits_until_the_dialog_is_closed(self) -> None:
        context = self.browser.new_context()
        self.addCleanup(context.close)
        tab = context.new_page()
        served = iter((dialog_page("first"), dialog_page("second"), dialog_page("third")))
        tab.route(
            f"{ORIGIN}/",
            lambda route: route.fulfill(content_type="text/html", body=next(served)),
        )
        tab.goto(f"{ORIGIN}/")
        tab.add_script_tag(path=str(STATIC_DIRECTORY / "ask.js"))
        tab.add_script_tag(path=str(STATIC_DIRECTORY / "live.js"))
        tab.add_script_tag(path=str(STATIC_DIRECTORY / "dialogs.js"))

        tab.click("[data-open-dialog]")
        self.assertTrue(tab.evaluate("document.getElementById('publish-alpha').open"))
        tab.fill("input[name=comment]", "Move the shop")
        tab.evaluate("document.activeElement.blur()")
        tab.evaluate("() => { window.haproxyUi.redraw(); }")
        tab.wait_for_timeout(2500)

        self.assertEqual(tab.text_content("#drawn"), "first")
        self.assertTrue(tab.evaluate("document.getElementById('publish-alpha').open"))
        self.assertEqual(tab.input_value("input[name=comment]"), "Move the shop")

        tab.click("[data-close-dialog]")
        tab.wait_for_function("document.getElementById('drawn').textContent === 'second'")
        #
        # The buttons drawn by the swap are new ones, and open their dialog too.
        #
        tab.click("[data-open-dialog]")
        self.assertTrue(tab.evaluate("document.getElementById('publish-alpha').open"))

    def test_an_answer_that_arrives_after_the_reader_began_is_not_swapped_in(self) -> None:
        """Review 2026-10-20, U1: settled before the request, typing when it answered."""

        context = self.browser.new_context()
        self.addCleanup(context.close)
        tab = context.new_page()
        held: list[Any] = []
        served = iter((dialog_page("first"), dialog_page("third")))
        asking = False

        def answer(route: Any) -> None:
            if asking and not held:
                held.append(route)
                return
            route.fulfill(content_type="text/html", body=next(served))

        tab.route(f"{ORIGIN}/", answer)
        tab.goto(f"{ORIGIN}/")
        tab.add_script_tag(path=str(STATIC_DIRECTORY / "ask.js"))
        tab.add_script_tag(path=str(STATIC_DIRECTORY / "live.js"))
        tab.add_script_tag(path=str(STATIC_DIRECTORY / "dialogs.js"))

        asking = True
        tab.evaluate("() => { window.haproxyUi.redraw(); }")
        for _ in range(500):
            if held:
                break
            tab.wait_for_timeout(20)
        self.assertTrue(held, "the page did not ask")
        tab.click("[data-open-dialog]")
        tab.fill("input[name=comment]", "Move the shop")
        held[0].fulfill(content_type="text/html", body=dialog_page("second"))
        tab.wait_for_timeout(1500)

        self.assertEqual(tab.text_content("#drawn"), "first")
        self.assertTrue(tab.evaluate("document.getElementById('publish-alpha').open"))
        self.assertEqual(tab.evaluate("document.activeElement.name"), "comment")

        tab.click("[data-close-dialog]")
        tab.evaluate("document.activeElement.blur()")
        tab.wait_for_function("document.getElementById('drawn').textContent === 'third'")


class APageThatAnswersAFormKeepsStill(unittest.TestCase):
    """26-10-14: a receiver's password page, answered at the form's address, asked for
    itself again; the GET was refused, the reload sent the form a second time."""

    playwright: ClassVar[Any]
    browser: ClassVar[Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.playwright = sync_playwright().start()
        cls.browser = cls.playwright.chromium.launch()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.browser.close()
        cls.playwright.stop()

    def asked(self, answered: bool) -> int:
        """How often the page's address was asked for within three live intervals."""

        context = self.browser.new_context()
        self.addCleanup(context.close)
        tab = context.new_page()
        marker = " data-answered" if answered else ""
        body = (
            f"<!doctype html><html{marker}><head><title>Receivers</title>"
            '<meta name="haproxy-live" content="1">'
            '<script src="/static/ask.js"></script><script src="/static/live.js"></script></head>'
            "<body><main><p>Password for 192.0.2.9</p></main></body></html>"
        )
        requests: list[str] = []

        def answer(route: Any) -> None:
            requests.append(route.request.method)
            route.fulfill(content_type="text/html", body=body)

        tab.route(f"{ORIGIN}/certificates/receivers/secret", answer)
        tab.route(
            f"{ORIGIN}/static/*.js",
            lambda route: route.fulfill(
                content_type="text/javascript",
                body=(STATIC_DIRECTORY / route.request.url.rsplit("/", 1)[1]).read_text(),
            ),
        )
        tab.goto(f"{ORIGIN}/certificates/receivers/secret")
        tab.wait_for_timeout(3500)
        return len(requests)

    def test_an_answer_to_a_form_is_not_asked_for_again(self) -> None:
        self.assertEqual(self.asked(answered=True), 1)

    def test_a_page_that_was_asked_for_keeps_itself_current(self) -> None:
        self.assertGreater(self.asked(answered=False), 1)


class AnUnreachableManagerKeepsThePage(unittest.TestCase):
    """Review 26-12-01, U1: a 503 or no answer while the web restarted reloaded
    the page into the browser's error page, and the last reading went with it.
    Now the page stays, says how old it is, and is drawn again once the manager
    answers; a sign-in that ended still reloads.

    Served by a small HTTP server on loopback, not by Playwright's routes: a
    redirect a page's fetch follows does not reach those (measured 26-12-01).
    """

    playwright: ClassVar[Any]
    browser: ClassVar[Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.playwright = sync_playwright().start()
        cls.browser = cls.playwright.chromium.launch()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.browser.close()
        cls.playwright.stop()

    #
    # The header as layout.html draws it, as far as the note's place in it goes.
    #
    HEADER = (
        '<header class="app-header"><div class="app-topbar"><div class="chrome-inner">'
        '<a class="brand" href="/"><svg class="brand-mark" viewBox="0 0 24 24"></svg>'
        '<span><strong>Haprion</strong> <small class="brand-version">v1.3.7</small></span></a>'
        '<form class="header-search"><input type="search" aria-label="Search"></form>'
        '<div class="header-actions"><button class="icon-button" type="button">Light</button></div>'
        "</div></div></header>"
    )

    @classmethod
    def body(cls, text: str, asset: str = "one") -> str:
        return (
            f'<!doctype html><html data-asset="{asset}"><head><title>Dashboard</title>'
            '<link rel="stylesheet" href="/static/app.css">'
            '<script src="/static/ask.js"></script><script src="/static/live.js"></script></head>'
            f"<body>{cls.HEADER}<main><p id=reading>{text}</p></main></body></html>"
        )

    def tab(self, answers: list[Any]) -> Any:
        """A tab on the dashboard; each later request for it is answered by the next of `answers`."""

        queue = [self.body("first reading"), *answers]
        over = threading.Event()
        self.addCleanup(over.set)
        scripts = {
            f"/static/{name}": (STATIC_DIRECTORY / name).read_bytes()
            for name in ("ask.js", "live.js")
        }
        sheet = (STATIC_DIRECTORY / "app.css").read_bytes()

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                pass

            def send(self, status: int, body: bytes, kind: str = "text/html") -> None:
                self.send_response(status)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                if self.path in scripts:
                    self.send(200, scripts[self.path], "text/javascript")
                    return
                if self.path.startswith("/static/app.css"):
                    self.send(200, sheet, "text/css")
                    return
                if self.path.startswith("/static/") or self.path == "/favicon.ico":
                    # The stylesheet's font, asked for later than the page: it
                    # took the answer meant for the redraw (measured 26-12-03).
                    self.send(404, b"")
                    return
                if self.path == "/login":
                    self.send(200, b"<!doctype html><title>Sign in</title>")
                    return
                given = queue.pop(0) if len(queue) > 1 else queue[0]
                if given == "abort":
                    self.close_connection = True
                elif given == "cut":
                    # The head and a part of the body, then the connection goes: a
                    # web process restarted in the middle of an answer.
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", "5000")
                    self.end_headers()
                    self.wfile.write(b"<!doctype html><title>Dash")
                    self.wfile.flush()
                    self.close_connection = True
                elif given == "hang":
                    # The head and a part of the body, and then nothing: a manager
                    # whose network went away with the connection open.
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", "5000")
                    self.end_headers()
                    self.wfile.write(b"<!doctype html><title>Dash")
                    self.wfile.flush()
                    over.wait(20)
                    self.close_connection = True
                elif isinstance(given, int):
                    self.send(given, b"Bad gateway")
                elif given.startswith("/"):
                    self.send_response(303)
                    self.send_header("Location", given)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                else:
                    self.send(200, given.encode())

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        context = self.browser.new_context()
        self.addCleanup(context.close)
        tab = context.new_page()
        tab.goto(f"http://127.0.0.1:{server.server_port}/")
        tab.evaluate("window.keptSinceLoad = true")
        return tab

    def test_a_503_or_no_answer_keeps_the_page_and_the_next_answer_draws_it(self) -> None:
        for outage in (503, "abort"):
            with self.subTest(outage=outage):
                tab = self.tab([outage, self.body("second reading")])
                tab.evaluate("() => { window.haproxyUi.redraw(); }")
                tab.wait_for_selector("[data-live-stale] small")
                self.assertEqual(tab.text_content("#reading"), "first reading")
                self.assertRegex(
                    tab.text_content("[data-live-stale]") or "",
                    r"^Not updated since \d\d:\d\d:\d\d$",
                )
                tab.wait_for_function(
                    "document.querySelector('#reading').textContent === 'second reading'",
                    timeout=8000,
                )
                self.assertEqual(tab.locator("[data-live-stale]").count(), 0)
                self.assertTrue(tab.evaluate("window.keptSinceLoad === true"))

    def test_the_note_stands_beside_the_brand_and_covers_nothing(self) -> None:
        # In a fixed corner it covered the page's last row of content; a note
        # of no width beside the brand covered the search at 1024 px (26-12-03).
        box = "(selector) => { const r = document.querySelector(selector).getBoundingClientRect(); return [r.left, r.top, r.right, r.bottom]; }"
        for width in (1280, 1024, 700):
            with self.subTest(width=width):
                tab = self.tab([503])
                tab.set_viewport_size({"width": width, "height": 800})
                tab.evaluate("() => { window.haproxyUi.redraw(); }")
                tab.wait_for_selector("[data-live-stale] small")
                self.assertTrue(
                    tab.evaluate(
                        "document.querySelector('[data-live-stale]').previousElementSibling.matches('.brand')"
                    )
                )
                note = tab.evaluate(box, "[data-live-stale] small")
                search = tab.evaluate(box, ".header-search")
                header = tab.evaluate(box, ".app-topbar")
                self.assertLess(note[2], search[0])
                self.assertGreaterEqual(note[1], header[1])
                self.assertLessEqual(note[3], header[3])

    def test_on_a_narrow_screen_the_note_waits_in_a_corner(self) -> None:
        # The brand's words are hidden there, and the search starts beside the mark.
        tab = self.tab([503])
        tab.set_viewport_size({"width": 600, "height": 800})
        tab.evaluate("() => { window.haproxyUi.redraw(); }")
        tab.wait_for_selector("[data-live-stale] small")
        self.assertEqual(
            tab.evaluate("getComputedStyle(document.querySelector('[data-live-stale]')).position"),
            "fixed",
        )

    def test_a_body_that_breaks_while_it_is_read_is_an_unreachable_manager(self) -> None:
        # Review 26-12-03, U7: the head came, the body did not; that is a TypeError
        # from the read, and the page reloaded into the browser's error page.
        tab = self.tab(["cut", self.body("second reading")])
        tab.evaluate("() => { window.haproxyUi.redraw(); }")
        tab.wait_for_selector("[data-live-stale] small")
        self.assertEqual(tab.text_content("#reading"), "first reading")
        self.assertTrue(tab.evaluate("window.keptSinceLoad === true"))
        tab.wait_for_function(
            "document.querySelector('#reading').textContent === 'second reading'", timeout=8000
        )
        self.assertEqual(tab.locator("[data-live-stale]").count(), 0)
        self.assertTrue(tab.evaluate("window.keptSinceLoad === true"))

    def test_an_answer_that_never_ends_is_an_unreachable_manager(self) -> None:
        # Review 26-12-23, U3: the page waited for it as long as it was open, saying nothing.
        tab = self.tab(["hang", self.body("second reading")])
        tab.evaluate("() => { window.haproxyUi.BACKGROUND = 400; window.haproxyUi.redraw(); }")
        tab.wait_for_selector("[data-live-stale] small", timeout=8000)
        self.assertEqual(tab.text_content("#reading"), "first reading")
        tab.wait_for_function(
            "document.querySelector('#reading').textContent === 'second reading'", timeout=8000
        )
        self.assertEqual(tab.locator("[data-live-stale]").count(), 0)
        self.assertTrue(tab.evaluate("window.keptSinceLoad === true"))

    def test_an_answer_from_another_release_reloads_the_page(self) -> None:
        # Review 26-12-03, U7: its markup would sit under this release's styles and scripts.
        tab = self.tab([self.body("new release", asset="two")])
        tab.evaluate("() => { window.haproxyUi.redraw(); }")
        tab.wait_for_function("document.documentElement.dataset.asset === 'two'", timeout=8000)
        self.assertEqual(tab.text_content("#reading"), "new release")
        self.assertFalse(tab.evaluate("window.keptSinceLoad === true"))

    def test_an_answer_from_the_same_release_is_swapped_in_place(self) -> None:
        tab = self.tab([self.body("same release")])
        tab.evaluate("() => { window.haproxyUi.redraw(); }")
        tab.wait_for_function(
            "document.querySelector('#reading').textContent === 'same release'", timeout=8000
        )
        self.assertTrue(tab.evaluate("window.keptSinceLoad === true"))

    def test_a_sign_in_that_ended_still_reloads(self) -> None:
        tab = self.tab(["/login"])
        tab.evaluate("() => { window.haproxyUi.redraw(); }")
        tab.wait_for_function("document.title === 'Sign in'", timeout=8000)
        self.assertFalse(tab.evaluate("window.keptSinceLoad === true"))


def job_rows(*jobs: int, held: tuple[int, ...] = ()) -> str:
    """The Jobs page as `jobs.html` draws it: a job's diagnostics, its cluster's link, its form."""

    rows = "".join(
        f'<tr><td><a href="/jobs/{job}">Job {job}</a> <a href="/history">alpha</a></td>'
        f'<td><details data-keep="job-{job}"><summary>Diagnostics</summary><pre>x</pre></details>'
        + (
            f'<form method="post" action="/jobs/{job}/held"><input type="hidden" '
            f'name="csrf_token" value="t{len(jobs)}"><button name="decision" value="run">Run'
            "</button></form>"
            if job in held
            else ""
        )
        + "</td></tr>"
        for job in jobs
    )
    return f"<!doctype html><title>Events</title><main><table>{rows}</table></main>"


class TheKeyboardStaysWhereItWas(unittest.TestCase):
    """Review 26-12-23, U2: every redraw of a page with a job at work put the focus at its top."""

    playwright: ClassVar[Any]
    browser: ClassVar[Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.playwright = sync_playwright().start()
        cls.browser = cls.playwright.chromium.launch()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.browser.close()
        cls.playwright.stop()

    WHERE = (
        "() => { const on = document.activeElement; const row = on.closest('tr');"
        " return row ? [on.textContent, row.querySelector('a').textContent] : on.tagName; }"
    )

    def focused_after(self, before: str, after: str, on: str) -> Any:
        context = self.browser.new_context()
        self.addCleanup(context.close)
        tab = context.new_page()
        served = iter((before, after))
        tab.route(
            f"{ORIGIN}/jobs",
            lambda route: route.fulfill(content_type="text/html", body=next(served)),
        )
        tab.goto(f"{ORIGIN}/jobs")
        tab.add_script_tag(path=str(STATIC_DIRECTORY / "ask.js"))
        tab.add_script_tag(path=str(STATIC_DIRECTORY / "live.js"))
        tab.focus(on)
        tab.evaluate("() => window.haproxyUi.redraw().then(() => true)")
        return tab.evaluate(self.WHERE)

    def test_a_job_above_it_moves_the_row_and_not_the_focus(self) -> None:
        before, after = job_rows(7, 6, held=(7, 6)), job_rows(8, 7, 6, held=(8, 7, 6))
        for on, text in (
            ('[data-keep="job-6"] > summary', "Diagnostics"),
            ('a[href="/jobs/6"]', "Job 6"),
            ('form[action="/jobs/6/held"] button', "Run"),
        ):
            with self.subTest(on=on):
                self.assertEqual(self.focused_after(before, after, on), [text, "Job 6"])

    def test_it_never_lands_on_another_job(self) -> None:
        """Its own is gone, or what it was on is said by several rows alike."""

        for name, before, after, on in (
            ("gone", job_rows(7, 6), job_rows(8, 7), '[data-keep="job-6"] > summary'),
            ("answered", job_rows(7, held=(7,)), job_rows(8, 7, held=(8,)), "form button"),
            ("alike", job_rows(7, 6), job_rows(8, 7, 6), 'a[href="/history"]'),
        ):
            with self.subTest(name):
                self.assertEqual(self.focused_after(before, after, on), "BODY")


if __name__ == "__main__":
    unittest.main()
