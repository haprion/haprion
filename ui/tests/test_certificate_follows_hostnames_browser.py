"""In Chromium: the form's certificate follows the hostnames, by the engine's own rule."""

from __future__ import annotations

import os
import unittest
from html import escape
from typing import Any, ClassVar

from haprion.generate import covers
from haprion.proxy_model import ascii_hostname

from haprion_ui.templates import STATIC_DIRECTORY

if not os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
    raise RuntimeError(
        "set PLAYWRIGHT_BROWSERS_PATH to the directory holding the Playwright browsers"
    )

from playwright.sync_api import sync_playwright

ORIGIN = "https://manager.example.com"
CERTIFICATES = {
    "both": "shop.example.com wiki.example.com",
    "other": "example.net",
    "shop": "shop.example.com",
    "wild": "*.example.com example.com",
}
NAMES = ("example.com", "*.example.com", "Shop.Example.com", "a.b.example.com", "*.b.example.com")


def drawn(chosen: str = "", hostnames: str = "", certificates: dict[str, str] | None = None) -> str:
    found = CERTIFICATES if certificates is None else certificates
    options = "".join(
        f'<option value="{name}" data-names="{escape(names)}"'
        f"{' selected' if name == chosen else ''}>{name}</option>"
        for name, names in found.items()
    )
    return f"""<!doctype html><script src="/object-form.js"></script>
<form method="post" class="preview-form"><input name="hostnames" value="{escape(hostnames)}">
<select name="protocol"><option value="https">HTTPS</option><option value="http">HTTP</option></select>
<select name="certificate"><option value="">Choose a certificate</option>{options}</select>
<small data-certificate-note hidden></small><button>Save</button></form>"""


class TheCertificateFollowsTheHostnames(unittest.TestCase):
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

    def page(self, body: str) -> Any:
        page = self.browser.new_page()
        self.addCleanup(page.close)
        page.route(f"{ORIGIN}/", lambda route: route.fulfill(content_type="text/html", body=body))
        page.route(
            f"{ORIGIN}/object-form.js",
            lambda route: route.fulfill(
                content_type="text/javascript",
                body=(STATIC_DIRECTORY / "object-form.js").read_text(),
            ),
        )
        page.goto(f"{ORIGIN}/")
        return page

    def write(self, page: Any, hostnames: str) -> str:
        page.fill("[name=hostnames]", hostnames)
        return str(page.input_value("[name=certificate]"))

    def note(self, page: Any) -> str:
        page.locator("[name=hostnames]").dispatch_event("change")
        found = page.locator("[data-certificate-note]")
        return str(found.text_content()) if found.is_visible() else ""

    def test_the_script_and_the_engine_answer_alike(self) -> None:
        page = self.page(drawn())
        for san in NAMES:
            for hostname in (*NAMES, "shop.example.com", "xexample.com", ".example.com"):
                with self.subTest(san=san, hostname=hostname):
                    page.set_content("")
                    page = self.page(drawn(certificates={"one": san}))
                    self.assertEqual(self.write(page, hostname) == "one", covers(san, hostname))

    def test_the_best_fit_is_chosen(self) -> None:
        page = self.page(drawn())
        for hostnames, expected in (
            ("shop.example.com", "both"),
            ("shop.example.com, wiki.example.com", "both"),
            ("blog.example.com", "wild"),
            ("shop.example.com, blog.example.com", "wild"),
            ("shop.example.com, example.net", ""),
            ("", ""),
        ):
            with self.subTest(hostnames=hostnames):
                self.assertEqual(self.write(page, hostnames), expected)

    def test_an_international_name_is_compared_as_it_is_stored(self) -> None:
        page = self.page(
            drawn(certificates={"a": f"*.{ascii_hostname('bücher.example')}", "b": "example.net"})
        )
        for typed in ("shop.bücher.example", "Shop.BÜCHER.example", "*.bücher.example"):
            with self.subTest(typed):
                self.assertEqual(self.write(page, typed), "a")
                self.assertEqual(self.note(page), "")
        self.write(page, "räksmörgås.example")
        self.assertEqual(self.note(page), "No certificate covers räksmörgås.example.")

    def test_an_exact_name_goes_before_a_wildcard(self) -> None:
        page = self.page(drawn(certificates={"a-wild": "*.example.com", "b": "shop.example.com"}))
        self.assertEqual(self.write(page, "shop.example.com"), "b")

    def test_those_that_cover_are_listed_first(self) -> None:
        page = self.page(drawn())
        self.write(page, "blog.example.com")
        groups = page.eval_on_selector_all(
            "optgroup", "all => all.map(g => [g.label, ...Array.from(g.children, o => o.value)])"
        )
        self.assertEqual(
            groups, [["Covers the hostnames", "wild"], ["Does not", "both", "other", "shop"]]
        )
        self.write(page, "")
        self.assertEqual(page.locator("optgroup").count(), 0)
        self.assertEqual(page.locator("[name=certificate] option").count(), 5)

    def test_a_choice_somebody_made_is_kept(self) -> None:
        page = self.page(drawn())
        page.select_option("[name=certificate]", "other")
        self.assertEqual(self.write(page, "shop.example.com"), "other")

    def test_the_certificate_the_page_was_drawn_with_is_kept(self) -> None:
        page = self.page(drawn("wild", "shop.example.com"))
        self.assertEqual(page.input_value("[name=certificate]"), "wild")
        self.assertEqual(self.write(page, "example.net"), "wild")

    def test_what_nothing_covers_is_said_when_the_field_is_left(self) -> None:
        page = self.page(drawn())
        self.write(page, "shop.example.com, app.example.org")
        self.assertFalse(page.locator("[data-certificate-note]").is_visible())
        self.assertEqual(self.note(page), "No certificate covers app.example.org.")
        self.write(page, "shop.example.com, example.net")
        self.assertEqual(self.note(page), "No certificate covers all of these hostnames.")
        self.write(page, "shop.example.com")
        self.assertEqual(self.note(page), "")

    def test_nothing_is_said_of_certificates_nobody_has_read(self) -> None:
        for certificates in ({}, {"unread": ""}):
            with self.subTest(certificates=certificates):
                page = self.page(drawn(certificates=certificates))
                self.write(page, "shop.example.com")
                self.assertEqual(self.note(page), "")

    def test_only_an_https_proxy_is_given_one(self) -> None:
        page = self.page(drawn())
        page.select_option("[name=protocol]", "http")
        self.assertEqual(self.write(page, "shop.example.com"), "")
        self.assertEqual(self.note(page), "")
        page.select_option("[name=protocol]", "https")
        self.assertEqual(page.input_value("[name=certificate]"), "both")


if __name__ == "__main__":
    unittest.main()
