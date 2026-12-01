"""A page that says a certificate job holds the queue follows that job (review 26-12-01, U2).

The path list and blocklist forms said "Saving waits for it to finish" with
*Save* drawn disabled, and never looked again: whoever had filled the form in
waited for nothing, and a reload lost what they typed. So did twelve other
pages with the same notice. `base.html` now marks every page whose job is in
progress as live, and `live.js` draws it again with the fields kept.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path
from unittest import mock

from haprion_ui import jobs
from tests.test_path_list_view import PathListRouteTestCase

TEMPLATES = Path(__file__).resolve().parents[1] / "src" / "haprion_ui" / "templates"
EXTENDS = re.compile(r"""\{%-?\s*extends\s+["']([^"']+)["']""")
LIVE = '<meta name="haproxy-live" content="3">'


def reaches_base(name: str) -> bool:
    seen: set[str] = set()
    while name not in seen:
        seen.add(name)
        if name == "base.html":
            return True
        found = EXTENDS.search((TEMPLATES / name).read_text())
        if found is None:
            return False
        name = found.group(1)
    return False


class EveryPageWithTheNoticeFollowsTheJob(unittest.TestCase):
    def test_every_template_with_the_notice_is_drawn_from_the_base(self) -> None:
        with_notice = sorted(
            path.name
            for path in TEMPLATES.glob("*.html")
            if "certificate_job_notice(" in path.read_text() and not path.name.startswith("_")
        )
        self.assertGreater(len(with_notice), 10)
        for name in with_notice:
            with self.subTest(template=name):
                self.assertTrue(reaches_base(name), f"{name} does not extend base.html")


class TheFormIsReadyWhenTheJobEnds(PathListRouteTestCase):
    def page(self, working: jobs.InFlight | None) -> str:
        with mock.patch("haprion_ui.jobs.certificate_in_flight", return_value=working):
            return str(self.admin().get("/settings/path-lists/new").text)

    def test_a_job_in_progress_makes_the_page_live_and_save_waits(self) -> None:
        page = self.page(jobs.InFlight("Issuing certificate"))
        self.assertIn(LIVE, page)
        self.assertRegex(page, r'value="save" disabled>Save</button>')

    def test_when_it_has_ended_the_page_is_still_and_save_is_ready(self) -> None:
        page = self.page(None)
        self.assertNotIn("haproxy-live", page)
        self.assertRegex(page, r'value="save">Save</button>')

    def test_a_job_that_does_not_end_by_itself_is_not_followed(self) -> None:
        page = self.page(
            jobs.InFlight("Issuing certificate", not_finishing="Held after a restore.")
        )
        self.assertNotIn("haproxy-live", page)


if __name__ == "__main__":
    unittest.main()
