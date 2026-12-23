"""A redirect that comes back to its route through other objects is refused (review 26-12-12, L2).

The model refuses a loop within one object and sees only that one; the
generator has every object in view and follows the redirect across them.
"""

from __future__ import annotations

import dataclasses
import unittest
from typing import Any

from haprion import exit_codes
from haprion.generate import GeneratorError, generate
from haprion.golden import GOLDEN, arguments
from haprion.proxy_model import REDIRECT_STATUS, ModelError, Proxy, Redirect, load_proxy

CASE = GOLDEN / "minimal"


def proxy(name: str, hostnames: str, routes: str) -> Proxy:
    return load_proxy(
        name,
        (
            f"schema: 1\nname: {name}\nhostnames: {hostnames}\nlisten:\n  protocol: http\n"
            f"routes:\n  - path: /\n    backend: {name}-web\n{routes}"
            f"backends:\n  {name}-web:\n    balance: roundrobin\n"
            "    servers:\n      - host: 198.51.100.10\n        port: 8080\n"
        ).encode(),
    )


def redirect(
    path: str, location: str, match: str = "prefix", keep: bool = False, status: int = 301
) -> str:
    return (
        f"  - path: {path}\n    match: {match}\n    redirect:\n      location: {location}\n"
        f"      status: {status}\n" + ("      keep_path: true\n" if keep else "")
    )


def moved(name: str, hostnames: str, routes: str) -> Proxy:
    """An object whose every route redirects, as a site that has moved is."""

    return load_proxy(
        name,
        f"schema: 1\nname: {name}\nhostnames: {hostnames}\nlisten:\n  protocol: http\nroutes:\n{routes}".encode(),
    )


class ALoopThroughOtherObjectsIsRefused(unittest.TestCase):
    def options(self) -> dict[str, Any]:
        return arguments(CASE)

    def refusal(self, proxies: list[Proxy]) -> str:
        with self.assertRaises(GeneratorError) as raised:
            generate(proxies, **self.options())
        return str(raised.exception)

    def test_two_objects_sending_to_each_other_are_refused(self) -> None:
        message = self.refusal(
            [
                proxy(
                    "old", "[old.example.com]", redirect("/shop", "https://new.example.com/shop")
                ),
                proxy(
                    "new", "[new.example.com]", redirect("/shop", "https://old.example.com/shop")
                ),
            ]
        )

        self.assertIn("redirect loop", message)
        self.assertRegex(message, r"^(new|old)\.routes\[1\]\.redirect\.location leads back")

    def test_a_loop_through_a_wildcard_is_refused(self) -> None:
        message = self.refusal(
            [
                proxy("old", "[old.example.com]", redirect("/a", "https://x.example.net/a")),
                proxy("any", "['*.example.net']", redirect("/a", "https://old.example.com/a")),
            ]
        )

        self.assertIn("redirect loop", message)

    def test_an_exact_name_wins_over_the_wildcard_and_breaks_the_loop(self) -> None:
        generate(
            [
                proxy("old", "[old.example.com]", redirect("/a", "https://x.example.net/a")),
                proxy("any", "['*.example.net']", redirect("/a", "https://old.example.com/a")),
                proxy("x", "[x.example.net]", ""),
            ],
            **self.options(),
        )

    def test_a_path_is_followed_as_the_browser_resolves_it(self) -> None:
        """Review 26-12-23, R40: `/other/../b` is `/b` to a browser, and was `/other` to the check."""

        for written in ("/other/../b", "/./b", "/other/%2E%2e/b", "/../b"):
            with self.subTest(written=written):
                message = self.refusal(
                    [
                        proxy(
                            "old",
                            "[old.example.com]",
                            redirect("/a", f"https://new.example.com{written}"),
                        ),
                        proxy(
                            "new", "[new.example.com]", redirect("/b", "https://old.example.com/a")
                        ),
                    ]
                )
                self.assertIn("redirect loop", message)

    def test_a_chain_that_leaves_the_cluster_is_no_loop(self) -> None:
        generate(
            [
                proxy("old", "[old.example.com]", redirect("/a", "https://new.example.com/a")),
                proxy("new", "[new.example.com]", redirect("/a", "https://example.org/a")),
            ],
            **self.options(),
        )

    def test_a_port_of_its_own_is_not_followed(self) -> None:
        generate(
            [
                proxy("old", "[old.example.com]", redirect("/a", "https://new.example.com:8443/a")),
                proxy("new", "[new.example.com]", redirect("/a", "https://old.example.com/a")),
            ],
            **self.options(),
        )

    def test_a_route_that_wins_the_path_without_redirecting_ends_the_chain(self) -> None:
        generate(
            [
                proxy("old", "[old.example.com]", redirect("/a", "https://new.example.com/a/b")),
                proxy(
                    "new",
                    "[new.example.com]",
                    redirect("/a", "https://old.example.com/a")
                    + "  - path: /a/b\n    backend: new-web\n",
                ),
            ],
            **self.options(),
        )


class ALoopThatKeepsThePathIsFollowedAsHaproxyAnswers(unittest.TestCase):
    """Review 26-12-13, GA-01: the check reads a hop the way the redirect is written."""

    def options(self) -> dict[str, Any]:
        return arguments(CASE)

    def refusal(self, proxies: list[Proxy]) -> str:
        with self.assertRaises(GeneratorError) as raised:
            generate(proxies, **self.options())
        return str(raised.exception)

    def flight(self, keep: bool = True, status: int = 301) -> list[Proxy]:
        """The site moved to `b`, which still sends `/legacy` back to `a`."""

        return [
            moved(
                "a",
                "[a.example.com]",
                redirect("/", "https://b.example.com/", keep=keep, status=status),
            ),
            proxy("b", "[b.example.com]", redirect("/legacy", "https://a.example.com/legacy")),
        ]

    def test_a_moved_site_that_sends_a_path_back_is_refused(self) -> None:
        self.assertIn("redirect loop", self.refusal(self.flight()))

    def test_the_same_redirect_that_does_not_keep_the_path_is_no_loop(self) -> None:
        generate(self.flight(keep=False), **self.options())

    def test_a_moved_site_whose_new_root_answers_is_no_loop(self) -> None:
        generate(
            [
                moved(
                    "a", "[a.example.com]", redirect("/old", "https://b.example.com/", keep=True)
                ),
                proxy("b", "[b.example.com]", ""),
            ],
            **self.options(),
        )

    def test_every_field_of_a_redirect_is_tried_against_the_loop_check(self) -> None:
        def location() -> None:
            self.assertIn("redirect loop", self.refusal(self.flight()))
            generate(
                [
                    moved(
                        "a", "[a.example.com]", redirect("/", "https://c.example.com/", keep=True)
                    ),
                    proxy(
                        "b", "[b.example.com]", redirect("/legacy", "https://a.example.com/legacy")
                    ),
                ],
                **self.options(),
            )

        def status() -> None:
            for code in REDIRECT_STATUS:
                with self.subTest(status=code):
                    self.assertIn("redirect loop", self.refusal(self.flight(status=code)))

        def keep_path() -> None:
            self.assertIn("redirect loop", self.refusal(self.flight(keep=True)))
            generate(self.flight(keep=False), **self.options())

        tried = {"location": location, "status": status, "keep_path": keep_path}
        self.assertEqual({field.name for field in dataclasses.fields(Redirect)}, set(tried))
        for name, case in tried.items():
            with self.subTest(name):
                case()


class ARefusalSaysWhichRoutesItIsAbout(unittest.TestCase):
    """Review 26-12-12, K2: the cards a refusal is about, beside the sentence the CLI prints."""

    def model_refusal(self, routes: str) -> ModelError:
        with self.assertRaises(ModelError) as raised:
            proxy("shop", "[shop.example.com]", routes)
        return raised.exception

    def test_a_path_chosen_twice_names_both_routes(self) -> None:
        refusal = self.model_refusal(
            "  - path: /api\n    backend: shop-web\n  - path: /api\n    backend: shop-web\n"
        )
        self.assertEqual(str(refusal), "shop.routes matches the same path twice")
        self.assertEqual((refusal.subject, refusal.routes), ("shop", (1, 2)))
        self.assertEqual(refusal.exit_code, exit_codes.REFUSED)

    def test_a_route_that_cannot_be_read_names_itself(self) -> None:
        refusal = self.model_refusal("  - match: exact\n    backend: shop-web\n")
        self.assertTrue(str(refusal).startswith("shop.routes[1]"), str(refusal))
        self.assertEqual((refusal.subject, refusal.routes), ("shop", (1,)))

    def test_a_loop_within_the_object_names_its_route(self) -> None:
        refusal = self.model_refusal(
            redirect("/docs", "https://shop.example.com/docs/", match="exact")
        )
        self.assertEqual((refusal.subject, refusal.routes), ("shop", (1,)))

    def test_a_loop_through_another_object_names_the_object_it_starts_in(self) -> None:
        with self.assertRaises(GeneratorError) as raised:
            generate(
                [
                    proxy("old", "[old.example.com]", redirect("/x", "https://old.example.com/y")
                          + redirect("/y", "https://new.example.com/shop")),
                    proxy("new", "[new.example.com]", redirect("/shop", "https://old.example.com/x")),
                ],
                **arguments(CASE),
            )  # fmt: skip
        refusal = raised.exception
        self.assertTrue(str(refusal).startswith(f"{refusal.subject}.routes["), str(refusal))
        self.assertEqual(refusal.routes, (int(str(refusal).split("[", 1)[1].split("]", 1)[0]),))


if __name__ == "__main__":
    unittest.main()
