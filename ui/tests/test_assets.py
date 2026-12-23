"""The version token on local asset URLs.

A stylesheet change that a browser does not fetch is worse than no change: the
new markup arrives against the old CSS, and the page looks broken in a way that
points at the new code rather than at the cache. The token is what makes a
release's assets a different URL from the previous release's.
"""

from __future__ import annotations

import importlib.metadata
import re
import tempfile
import unittest
from pathlib import Path

from haprion_ui.templates import STATIC_DIRECTORY, asset_token, release_label
from tests.test_login import LoginTestCase, configuration


class AssetTokenTests(unittest.TestCase):
    def test_the_token_changes_when_an_asset_does(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            static = Path(directory)
            stylesheet = static / "app.css"
            stylesheet.write_text("body { color: red }", encoding="utf-8")
            before = asset_token(static)

            stylesheet.write_text("body { color: blue and wider }", encoding="utf-8")
            after = asset_token(static)

        self.assertNotEqual(before, after)
        self.assertTrue(before.isalnum())

    def test_the_token_is_stable_for_an_unchanged_directory(self) -> None:
        # A release directory does not change under a running process, so two
        # reads of it must not produce two URLs.
        with tempfile.TemporaryDirectory() as directory:
            static = Path(directory)
            (static / "app.css").write_text("body {}", encoding="utf-8")

            self.assertEqual(asset_token(static), asset_token(static))

    def test_a_missing_directory_still_renders_a_page(self) -> None:
        #
        # A static mount that is not there is a deployment fault, and the mount
        # reports it. It must not be the reason a page cannot render the
        # diagnosis.
        #
        self.assertEqual(asset_token(Path("/nonexistent-static-directory")), "0")


if __name__ == "__main__":
    unittest.main()


class ShapesTheIconRuleReaches(unittest.TestCase):
    """Every SVG shape in the app inherits the icon dressing, whether it wants it.

    `svg { fill: none; stroke: currentcolor; stroke-width: 1.8 }` is written for
    the icon set and reaches every shape in every SVG on the page. A hover
    target added to the traffic sparkline cleared its fill and not its stroke,
    and shipped as sixty vertical bars drawn over the line - a picket fence
    where an invisible rectangle was intended.

    So: a shape meant to be invisible says so about both properties. Checked as
    text because that is where the mistake lives; no test can render CSS here,
    but this one names the rule that will catch the next shape.
    """

    def stylesheet(self) -> str:
        return (STATIC_DIRECTORY / "app.css").read_text(encoding="utf-8")

    def test_the_icon_rule_still_strokes_everything(self) -> None:
        """If this fails the rule below may no longer be needed - check, do not delete."""

        self.assertIn("svg { fill: none; stroke: currentcolor;", self.stylesheet())

    def test_an_invisible_shape_clears_its_stroke_too(self) -> None:
        rule = next(
            line for line in self.stylesheet().splitlines() if line.startswith(".traffic-hit {")
        )
        self.assertIn("stroke: none", rule)
        self.assertIn("fill: transparent", rule)

    def test_a_reading_is_not_shown_in_a_floating_box(self) -> None:
        """There is nowhere on a card this size to float one.

        A box wide enough for seven figures covers either the scale beside the
        line or the line itself, and clamping it to the card put it half
        outside on every bucket wider than the card. The figure row beneath the
        line has room, holds still, and was already there.
        """

        self.assertNotIn(".traffic-tip", self.stylesheet())
        script = (STATIC_DIRECTORY / "traffic.js").read_text(encoding="utf-8")
        self.assertNotIn("traffic-tip", script)
        self.assertIn(".traffic-figures", script)

    def test_the_page_range_switch_stays_below_the_sticky_header(self) -> None:
        stylesheet = self.stylesheet()
        rule = stylesheet.split(".page-ranges-sticky {", 1)[1].split("}", 1)[0]

        self.assertIn("position: sticky", rule)
        self.assertIn("top: 97px", rule)
        self.assertIn("width: 100%", rule)
        self.assertIn("padding: 6px 0", rule)


class EveryScriptAsksOneWay(unittest.TestCase):
    """Review 26-12-23, F1, U3: a `fetch` of a script's own had no end and no order."""

    def test_only_ask_js_calls_fetch(self) -> None:
        own = [
            path.name
            for path in sorted(STATIC_DIRECTORY.glob("*.js"))
            if re.search(
                r"\bfetch\s*\(|XMLHttpRequest|sendBeacon", path.read_text(encoding="utf-8")
            )
        ]
        self.assertEqual(own, ["ask.js"])

    def test_it_is_loaded_before_every_script_that_uses_it(self) -> None:
        base = (STATIC_DIRECTORY.parent / "templates" / "base.html").read_text(encoding="utf-8")
        loaded = re.findall(r"path='/([a-z-]+\.js)'", base)
        self.assertEqual(loaded[:3], ["theme.js", "ask.js", "live.js"])
        self.assertLess(base.index("/ask.js"), base.index("{% block head_extra %}"))


class ASelectionIsNotAWarning(unittest.TestCase):
    """A row's checkbox chooses; the button says what happens (2026-10-31).

    `.select-box` was coloured as a danger for deleting certificates, and the
    same box then chose servers to drain and addresses to unblock - red ticks
    for nothing dangerous. The warning belongs on the button.
    """

    def test_the_row_checkbox_is_neutral(self) -> None:
        stylesheet = (STATIC_DIRECTORY / "app.css").read_text(encoding="utf-8")
        rule = stylesheet.split(".select-box input {", 1)[1].split("}", 1)[0]
        self.assertIn("accent-color: var(--text-strong)", rule)


class ReleaseLabelTests(unittest.TestCase):
    """The version beside the name in the header, and the release as its tooltip."""

    def test_a_release_names_itself_through_current(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            venv = root / "releases" / "0.1.0-abcdef123456" / "venv"
            venv.mkdir(parents=True)
            (root / "current").symlink_to(root / "releases" / "0.1.0-abcdef123456")

            version, release = release_label(str(root / "current" / "venv"))

        self.assertEqual(version, f"v{importlib.metadata.version('haprion-ui')}")
        self.assertEqual(release, "0.1.0-abcdef123456")

    def test_outside_a_release_the_version_is_all_there_is(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            version, release = release_label(directory)

        self.assertEqual(release, version)

    def test_the_header_carries_it(self) -> None:
        layout = (STATIC_DIRECTORY.parent / "templates" / "layout.html").read_text()

        self.assertIn('class="brand-version" title="Release {{ release_id }}"', layout)


class ThePageSaysWhichReleaseItIs(LoginTestCase):
    """live.js compares this with the page it fetches, and reloads when they differ (review 26-12-03, U7)."""

    def test_the_page_carries_the_token_its_assets_are_asked_for_with(self) -> None:
        page = self.client(configuration()).get("/login").text

        found = re.search(r'<html [^>]*data-asset="([^"]+)"', page)
        self.assertIsNotNone(found)
        token = found.group(1) if found else ""
        self.assertIn(f"/app.css?v={token}", page)
