"""Nothing in the panel view can be pressed without anything happening (B642).

Every link, button and disclosure of the panel's places is pressed, one of each
kind, in a real browser. What counts is that something came of it: another
page, a request, a question, a change on the page, or the keyboard put in a
field. A page asked for is not shown, only answered for, so that the next
control is pressed on the page as it was.
"""

from __future__ import annotations

import re
from typing import Any
from unittest import mock

from playwright.sync_api import Error

from haprion_ui import db, panel, view_choice
from tests import test_view_coverage
from tests.test_panel_browser import SITE, PanelBrowserCase
from tests.test_waf_page import finding

PAGES = (
    "/panel",
    "/panel?time=next",
    "/panel/edge-demo/public-web",
    "/panel/edge-demo/public-web?time=next",
    "/proxies/edge-demo/public-web/edit",
    "/proxies/edge-demo/new",
    "/proxies/review",
    "/history",
    "/changes",
    "/certificates",
    "/certificates?view=registry",
    "/logs",
    "/waf",
    "/waf?view=findings",
    "/waf?view=requests",
    "/waf?view=exceptions",
    "/metrics",
    "/jobs",
    "/jobs?view=nodes",
    "/jobs?view=audit",
    *(f"/settings?place={place}" for place in view_choice.PLACES),
    "/network",
    "/backups",
)
#
# One of each kind: the same words in the same dress do the same thing on every row.
#
CONTROLS = """() => { const seen = new Set(), found = [];
  const all = document.querySelectorAll(['header', 'main'].flatMap((part) =>
    ['a[href]', 'button', 'summary', '[role=button]'].map((one) => part + ' ' + one)).join());
  [...all].forEach((one, at) => {
    if (one.disabled || one.ariaDisabled === 'true' || !one.checkVisibility({visibilityProperty: true})) return;
    const said = (one.textContent.trim() || one.ariaLabel || one.getAttribute('title') || one.getAttribute('href') || '').replace(/\\s+/g, ' ');
    const kind = [one.tagName, one.getAttribute('class'), said.replace(/\\d+/g, '0')].join('|');
    if (seen.has(kind)) return;
    seen.add(kind); one.dataset.pressed = at; found.push([String(at), one.tagName.toLowerCase() + ' "' + said.slice(0, 60) + '"']);
  }); return found; }"""
#
# What a press can come to without asking the server for anything.
#
WATCH = """() => { window.came = [];
  const say = (what) => window.came.push(what);
  new MutationObserver((all) => all.forEach((one) => say('changed ' + (one.attributeName || one.type))))
    .observe(document, {attributes: true, childList: true, characterData: true, subtree: true});
  document.addEventListener('focusin', (event) => { if (event.target.matches('input, select, textarea')) say('field'); });
  addEventListener('hashchange', () => say('place'));
  addEventListener('scroll', () => say('scrolled'));
  if (navigator.clipboard) navigator.clipboard.writeText = async () => say('copied'); }"""


class EveryControlDoesSomething(PanelBrowserCase):
    def setUp(self) -> None:
        fixture, self.app = test_view_coverage.everything(self.addCleanup, self.enterContext)
        self.enterContext(mock.patch.object(db, "waf_findings", return_value=[finding()]))
        self.assertEqual(fixture.sign_in(self.app).status_code, 303)
        self.answering = lambda _path: None
        self.asked, self.gone = [], []
        self.pressing = self.stays = False
        self.heard: list[str] = []
        self.failed: list[str] = []

    def _answer(self, route: Any) -> None:
        asked = route.request
        if not self.pressing:
            #
            # What a press sends may be told of only when the test has gone on:
            # nothing is ever saved here, so it goes no further then either.
            #
            if asked.method == "GET":
                super()._answer(route)
            else:
                route.abort("aborted")
            return
        path = asked.url.removeprefix(SITE)
        self.heard.append(f"{asked.method} {path}")
        self.stays &= asked.is_navigation_request()
        if asked.method == "GET":
            answer = self.app.get(path, follow_redirects=False)
            if answer.status_code >= 400:
                self.failed.append(f"{path} answered {answer.status_code}")
            if not asked.is_navigation_request():
                super()._answer(route)
                return
        route.abort("aborted")

    def test_every_control(self) -> None:
        dead: list[str] = []
        page = self.window()
        page.on("dialog", self._asked)
        for path in PAGES:
            found = self.fresh(page, path)
            for at, (number, name) in enumerate(found):
                self.heard, self.failed, self.pressing, self.stays = [], [], True, True
                control = page.locator(f'[data-pressed="{number}"]')
                if not control.count() or not control.is_visible():
                    dead.append(f"{path}: {name} is gone")
                    continue
                control.dispatch_event("click")
                page.wait_for_timeout(30)
                came = page.evaluate("window.came")
                if not came and not self.heard:
                    page.wait_for_timeout(300)
                    came = page.evaluate("window.came")
                if not came and not self.heard:
                    dead.append(f"{path}: {name}")
                dead.extend(f"{path}: {name} leads to {one}" for one in self.failed)
                if (came or not self.stays) and at + 1 < len(found):
                    self.fresh(page, path)
        self.assertFalse(dead, "\n" + "\n".join(dead))

    def test_what_a_change_reaches_stands_under_it(self) -> None:
        page = self.window()
        self.fresh(page, "/changes")
        rows = page.locator(".pending-detail td")
        self.assertGreater(rows.count(), 0)
        self.assertEqual(
            set(rows.evaluate_all("(all) => all.map((one) => getComputedStyle(one).textAlign)")),
            {"left"},
        )

    def _asked(self, dialog: Any) -> None:
        self.heard.append("question")
        dialog.dismiss()

    def leave(self, page: Any, path: str) -> None:
        """To `path`, from a page whose last press may still be on its way to another.

        A page whose request is cut short goes to its address by itself, and of
        two ways out at once the browser drops one. The next try has no rival.
        """

        for left in (2, 1, 0):
            try:
                page.evaluate("window.stop()")
                page.goto(SITE + path)
                return
            except Error as error:
                if not left or not re.search("ERR_ABORTED|interrupted|context was", str(error)):
                    raise

    def fresh(self, page: Any, path: str) -> list[list[str]]:
        self.pressing = False
        # One of the controls is the way to the classic view, and the server remembers it.
        self.app.cookies.set(
            view_choice.COOKIE, view_choice.PANEL, domain="manager.example.com", path="/"
        )
        # And the headings of a rack are, whose rows would then stand in another order.
        self.app.cookies.set(
            panel.SORTS.cookie, panel.SORTS.default, domain="manager.example.com", path="/panel"
        )
        self.leave(page, path)
        page.wait_for_selector('html[data-view="panel"] main', state="attached")
        found: list[list[str]] = page.evaluate(CONTROLS)
        page.evaluate(WATCH)
        return found
