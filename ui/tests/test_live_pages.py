"""A page that can redraw itself only loads scripts that cope with the redraw (review 26-12-03, U5).

`live.js` swaps in everything inside <main> while something on the page
moves, so a script that wired itself to elements once, on load, is dead after
the first redraw. Which pages can become live is read from the templates:
those that say `haproxy-live` themselves and those that show the certificate
job's notice, which `base.html` follows. Each script such a page loads must listen for the
redraw, or be named below with the reason it need not.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

from haprion_ui.templates import STATIC_DIRECTORY

TEMPLATES = Path(__file__).parent.parent / "src" / "haprion_ui" / "templates"

# Scripts that need no listener on a live page, and why.
NEED_NO_LISTENER = {
    # Asks for the scripts, and touches no element.
    "ask.js": "wires nothing",
    # The redraw itself.
    "live.js": "is the redraw",
    "drawer.js": "wires the drawer, which is not in <main>",
    # Run once for the document, before the page is drawn; touch nothing in <main>.
    "theme.js": "wires the document's own toggle, which is not in <main>",
    "zone.js": "sets a cookie, wires nothing",
    "view.js": "delegated from the document",
    # One listener on the document, so elements drawn later answer without being wired.
    "proxy-rows.js": "delegated from the document",
    "dialogs.js": "delegated from the document",
    "servers.js": "delegated from the document",
    "date-picker.js": "delegated from the document",
    "page-size.js": "delegated from the document",
    # Wires nothing to elements: its polling asks the document afresh each time.
    "waiting.js": "reads the document on every turn",
}

LISTENS = re.compile(r"""addEventListener\(\s*(?:"haprion:redrawn"|REDRAWN)""")

SCRIPT = re.compile(r"""path=['"]/([a-z0-9-]+\.js)['"]""")
EXTENDS = re.compile(r'{%\s*extends\s+"([^"]+)"')
INCLUDE = re.compile(r'{%\s*include\s+"([^"]+)"')


def source(name: str) -> str:
    return (TEMPLATES / name).read_text(encoding="utf-8")


def loaded_by(name: str) -> set[str]:
    """The scripts a page loads: its own, its layouts' and its includes'."""

    text = source(name)
    found = set(SCRIPT.findall(text))
    for parent in EXTENDS.findall(text) + INCLUDE.findall(text):
        found |= loaded_by(parent)
    return found


def can_be_live() -> list[str]:
    pages = []
    for path in sorted(TEMPLATES.glob("*.html")):
        if path.name.startswith("_") or path.name == "base.html":
            continue
        text = path.read_text(encoding="utf-8")
        # base.html draws the marker for a page that shows the certificate job.
        if "haproxy-live" in text or "certificate_job_notice(certificate_job" in text:
            pages.append(path.name)
    return pages


class LivePagesLoadOnlyScriptsThatRewire(unittest.TestCase):
    def test_a_script_loaded_with_either_quote_is_found(self) -> None:
        # Review 26-12-03, N3: a template that wrote path="/x.js" was invisible to this gate.
        found = SCRIPT.findall("""<script src="{{ url_for('static', path="/a-b.js") }}">""")
        found += SCRIPT.findall("""<script src="{{ url_for('static', path='/c.js') }}">""")
        self.assertEqual(found, ["a-b.js", "c.js"])

    def test_there_are_live_pages_to_look_at(self) -> None:
        self.assertGreater(len(can_be_live()), 10)

    def test_every_script_listens_for_the_redraw_or_says_why_not(self) -> None:
        loose = []
        for page in can_be_live():
            for script in sorted(loaded_by(page)):
                text = (STATIC_DIRECTORY / script).read_text(encoding="utf-8")
                if LISTENS.search(text):
                    continue
                if script not in NEED_NO_LISTENER:
                    loose.append(f"{page} loads {script}")
        self.assertEqual(loose, [])

    def test_the_allow_list_names_scripts_that_exist_and_are_used(self) -> None:
        used = {script for page in can_be_live() for script in loaded_by(page)}
        for script in NEED_NO_LISTENER:
            self.assertTrue((STATIC_DIRECTORY / script).is_file(), script)
            self.assertIn(script, used, f"{script} is on the list but no live page loads it")

    def test_the_certificate_job_marker_is_drawn_only_for_pages_that_say_so(self) -> None:
        base = source("base.html")
        self.assertIn("follows_certificate_job", base)
        for path in sorted(TEMPLATES.glob("*.html")):
            if path.name.startswith("_") or path.name == "base.html":
                continue
            text = path.read_text(encoding="utf-8")
            shows = "certificate_job_notice(certificate_job" in text
            follows = "follows_certificate_job" in text
            if shows:
                self.assertTrue(
                    follows, f"{path.name} shows the notice but does not follow the job"
                )


if __name__ == "__main__":
    unittest.main()
