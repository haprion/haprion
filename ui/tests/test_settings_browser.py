"""A cluster's logs & metrics form in a real browser.

The page suite reads the HTML; this measures what the browser drew from it. The
TLS choice was a select too narrow for "Yes" - cut to "Ye" at 1280 px, seen
2026-10-05 - which no HTML assertion can see.

The server is the application itself on a loopback port, as the traffic and
certificate browser suites run it, with the page suite's substituted readings.
"""

from __future__ import annotations

import contextlib
import unittest
from collections.abc import Iterator
from dataclasses import replace
from typing import Any, ClassVar
from unittest import mock

from playwright.sync_api import Browser, Playwright

from haprion_ui import demo, features
from haprion_ui.app import create_app
from tests import browser_policy, live_server
from tests.test_feature_switches import switch
from tests.test_login import PASSWORD, configuration
from tests.test_queue_route import QueueRouteTestCase
from tests.test_settings_cluster import NOW
from tests.test_traffic_browser import sync_playwright

#
# What a select's own arrow takes beside its text. Measured in Chromium: at the
# old column width the room left for "Yes" came out 3 px short with this
# allowance and the text was visibly cut.
#
ARROW = 16

#
# For every select in the form: the room its widest option has left, in pixels.
# Negative is an option the closed select cannot show whole.
#
ROOM_LEFT = """selects => selects.map(select => {
  const style = getComputedStyle(select);
  const probe = document.createElement('span');
  probe.style.font = style.font;
  probe.style.position = 'absolute';
  probe.style.visibility = 'hidden';
  probe.style.whiteSpace = 'pre';
  document.body.append(probe);
  let widest = 0;
  for (const option of select.options) {
    probe.textContent = option.text;
    widest = Math.max(widest, probe.getBoundingClientRect().width);
  }
  probe.remove();
  return Math.floor(
    select.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight)
    - ARROW - widest
  );
})""".replace("ARROW", str(ARROW))

#
# The first switch the selector finds and a copy of it in the other state,
# beside it: both widths, in pixels. Inter draws On and Off equally wide in
# Chromium, other fonts do not; in monospace Off is surely the wider, so the
# rule is measured and not the font.
#
FLIPPED_TWIN = """selector => {
  const shown = document.querySelector(selector);
  shown.style.fontFamily = 'monospace';
  const twin = shown.cloneNode(true);
  const on = shown.getAttribute('aria-checked') === 'true';
  twin.setAttribute('aria-checked', on ? 'false' : 'true');
  twin.lastChild.textContent = on ? 'Off' : 'On';
  shown.after(twin);
  return [shown.getBoundingClientRect().width, twin.getBoundingClientRect().width];
}"""


class TheLogsAndMetricsForm(QueueRouteTestCase):
    _playwright: ClassVar[Playwright]
    _browser: ClassVar[Browser]

    @classmethod
    def setUpClass(cls) -> None:
        cls._playwright = sync_playwright().start()
        cls._browser = cls._playwright.chromium.launch()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._browser.close()
        cls._playwright.stop()

    def setUp(self) -> None:
        super().setUp()
        patch = mock.patch(
            "haprion_ui.db.cluster_settings", return_value=list(demo.settings_rows(NOW))
        )
        patch.start()
        self.addCleanup(patch.stop)
        self.account = replace(self.account, role="admin")
        config = replace(
            configuration(cookie_secure=False),
            management_writes=True,
            clusters=("edge-demo", "service-demo"),
        )
        self.port = live_server.serve(self, create_app(config))

    @contextlib.contextmanager
    def signed_in(self, width: int) -> Iterator[Any]:
        page = self._browser.new_page(viewport={"width": width, "height": 900})
        browser_policy.watch(self, page)
        try:
            page.goto(f"http://127.0.0.1:{self.port}/login")
            page.fill("input[name=username]", "operator")
            page.fill("input[name=password]", PASSWORD)
            page.click("button[type=submit]")
            page.wait_for_url(f"http://127.0.0.1:{self.port}/")
            page.goto(f"http://127.0.0.1:{self.port}/settings/clusters/edge-demo")
            page.wait_for_selector(".log-target-table")
            yield page
        finally:
            page.close()

    def test_path_list_columns_fit(self) -> None:
        from tests.test_path_list_view import list_row

        with (
            mock.patch(
                "haprion_ui.db.path_lists", return_value=[list_row(name="w" * 40, match="contains")]
            ),
            mock.patch("haprion_ui.db.list_files_read_at", return_value=NOW),
            mock.patch("haprion_ui.db.live_drafts", return_value=[]),
            self.signed_in(1280) as page,
        ):
            page.goto(f"http://127.0.0.1:{self.port}/settings")
            table = page.locator("#path-lists")
            self.assertEqual(
                table.locator("th").all_text_contents(),
                ["Name", "Paths", "Used by", "Match", "Action"],
            )
            self.assertEqual(table.locator("td").nth(3).inner_text(), "contains")
            self.assertTrue(
                table.locator(".table-scroll").evaluate("el => el.scrollWidth <= el.clientWidth")
            )
            self.assertTrue(
                page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
            )

    def test_every_choice_shows_whole_in_its_select(self) -> None:
        for width in (1280, 760):
            with self.subTest(width=width), self.signed_in(width) as page:
                room = page.eval_on_selector_all("form select", ROOM_LEFT)
                self.assertTrue(room, "the form has no selects to measure")
                self.assertTrue(all(left >= 0 for left in room), room)
                self.assertTrue(
                    page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                )

    def test_a_settings_row_opens_its_page_wherever_it_is_clicked(self) -> None:
        #
        # The rows wore the pointer of a link and only their name and button
        # went anywhere (26-10-12). External monitoring is such a row now too.
        #
        with self.signed_in(1280) as page:
            for row, cell, address in (
                ("#logs-metrics tr[data-href]", "td[data-label='Metrics']", "/settings/clusters/"),
                (
                    "#external-monitoring tr[data-href]",
                    "td[data-label='Allowed from']",
                    "/settings/status-access",
                ),
            ):
                with self.subTest(row=row):
                    page.goto(f"http://127.0.0.1:{self.port}/settings")
                    page.locator(row).first.locator(cell).click()
                    page.wait_for_url(f"**{address}*")

    def test_a_switch_keeps_its_width_when_it_flips(self) -> None:
        #
        # On and Off were different widths, so the switch and the text beside
        # it moved when it flipped (26-11-19). Its twin in the other state is
        # measured beside it, whatever the demo's switches are set to.
        #
        shown = {features.CERT_RECEIVERS: switch(features.CERT_RECEIVERS, enabled=True)}
        with (
            mock.patch("haprion_ui.db.feature_switches", return_value=shown),
            self.signed_in(1280) as page,
        ):
            page.goto(f"http://127.0.0.1:{self.port}/settings")
            widths = page.evaluate(FLIPPED_TWIN, "#features .toggle-switch")
            self.assertEqual(widths[0], widths[1], widths)


if __name__ == "__main__":
    unittest.main()
