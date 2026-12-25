"""What one WAF exception covers of another and of a finding (B597, B601)."""

from __future__ import annotations

import itertools
import unittest

from haprion import crs
from haprion.proxy_model import (
    WAF_KEYED_FIELDS,
    WAF_KEYLESS_FIELDS,
    PatchException,
    WafException,
    waf_field,
)
from haprion.waf_scope import (
    coverage_warnings,
    covering_exceptions,
    covers,
    covers_exception,
    field_words,
    shown_field,
    unread_field,
    unread_warnings,
    where,
)


def read_targets(variables: str) -> list[tuple[str, str | None]]:
    """The targets a first link reads, as plainly as can be: split on `|` outside a `/.../`.

    Left out are the ones it excludes (`!`) and the ones it counts (`&`); the rest as
    collection and key, the key None where there is none.
    """

    parts: list[str] = []
    current = ""
    in_pattern = escaped = False
    for character in variables:
        if character == "|" and not in_pattern:
            parts.append(current)
            current = ""
            continue
        if in_pattern:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == "/":
                in_pattern = False
        elif character == "/" and current.endswith(":"):
            in_pattern = True
        current += character
    parts.append(current)
    found = []
    for part in parts:
        if part.startswith(("!", "&")):
            continue
        name, separator, key = part.partition(":")
        found.append((name, key if separator else None))
    return found


def exception(rule: int = 920230, field: str = "", *paths: str) -> WafException:
    return WafException(rule=rule, field=field, paths=paths)


class ACoveringExceptionLetsThroughWhatTheOtherDoes(unittest.TestCase):
    def test_a_finding_is_covered_by_the_rule_the_field_and_the_paths(self) -> None:
        for covering, rule, field, paths, wanted in (
            # The rule.
            (exception(), 920230, "ARGS:q", ["/a"], True),
            (exception(), 920231, "ARGS:q", ["/a"], False),
            # No field covers every field; a field covers itself and no other, nor no field.
            (exception(), 920230, "", ["/a"], True),
            (exception(field="ARGS:q"), 920230, "ARGS:q", ["/a"], True),
            (exception(field="ARGS:q"), 920230, "ARGS:r", ["/a"], False),
            (exception(field="ARGS:q"), 920230, "", ["/a"], False),
            # No paths cover every path; paths cover a finding that every path of is covered.
            (exception(field="ARGS:q"), 920230, "ARGS:q", ["/a", "/b"], True),
            (exception(rule=920230), 920230, "ARGS:q", ["/anything"], True),
            (exception(920230, "", "/a", "/b"), 920230, "ARGS:q", ["/a"], True),
            (exception(920230, "", "/a", "/b"), 920230, "ARGS:q", ["/a", "/b"], True),
            (exception(920230, "", "/a", "/b"), 920230, "ARGS:q", ["/a", "/c"], False),
            # `*` stands for one whole segment.
            (exception(920230, "", "/api/*/thumb"), 920230, "", ["/api/1/thumb"], True),
            (exception(920230, "", "/api/*/thumb"), 920230, "", ["/api/1/2/thumb"], False),
            (exception(920230, "", "/api/*/thumb"), 920230, "", ["/api//thumb"], False),
        ):
            with self.subTest(covering=covering, rule=rule, field=field, paths=paths):
                self.assertEqual(covers(covering, rule, field, paths), wanted)

    def test_an_exception_is_covered_as_a_finding_is_but_no_paths_are_every_path(self) -> None:
        wide, field, paths = exception(), exception(field="ARGS:q"), exception(920230, "", "/a")
        both = exception(920230, "ARGS:q", "/a", "/b")
        star = exception(920230, "", "/a/*")
        for covering, covered, wanted in (
            (wide, field, True),
            (wide, paths, True),
            (wide, both, True),
            (field, wide, False),
            (field, both, True),
            (field, paths, False),
            (paths, wide, False),  # every path is more than /a
            (paths, field, False),
            (paths, both, False),
            (both, paths, False),
            (exception(920230, "", "/a", "/b"), paths, True),
            (paths, exception(920230, "", "/a", "/b"), False),
            (star, exception(920230, "ARGS:q", "/a/x", "/a/y"), True),
            (star, exception(920230, "", "/a/x/y"), False),
            (exception(920231), field, False),
            # Itself: the model refuses the same scope twice, so this is never a pair of two.
            (field, field, True),
        ):
            with self.subTest(covering=covering, covered=covered):
                self.assertEqual(covers_exception(covering, covered), wanted)

    def test_an_exception_names_the_first_that_covers_it_and_never_itself(self) -> None:
        listed = [
            exception(920230, "ARGS:q", "/a"),
            exception(920230, "ARGS:q"),
            exception(920230),
            exception(942100, "ARGS:c", "/b"),
        ]
        self.assertEqual(covering_exceptions(listed), {0: 1, 1: 2})
        self.assertEqual(covering_exceptions([]), {})
        self.assertEqual(covering_exceptions([exception()]), {})


class ACollectionKeyIsTheSameInEveryCase(unittest.TestCase):
    """B602: the engine takes `ARGS:MyParam` and `ARGS:myparam` as one field; the collection is as written."""

    def test_every_keyed_collection(self) -> None:
        for collection in WAF_KEYED_FIELDS:
            with self.subTest(collection=collection):
                held = exception(920230, f"{collection}:MyParam", "/a")
                self.assertTrue(covers(held, 920230, f"{collection}:myparam", ["/a"]))
                self.assertTrue(covers(held, 920230, f"{collection}:MYPARAM", ["/a"]))
                self.assertFalse(covers(held, 920230, f"{collection}:other", ["/a"]))
                self.assertTrue(
                    covers_exception(held, exception(920230, f"{collection}:myparam", "/a"))
                )

    def test_a_keyless_field_and_a_collection_are_what_they_are(self) -> None:
        self.assertFalse(covers(exception(920230, "ARGS:q"), 920230, "ARGS_GET:q", []))
        self.assertFalse(covers(exception(920230, "REQUEST_URI"), 920230, "REQUEST_URI_RAW", []))


class FollowingEveryWarningLetsThroughTheSame(unittest.TestCase):
    """Removing each exception that is named covered leaves an object that lets through what it did (B602)."""

    SCOPES = [
        exception(rule, field, *paths)
        for rule in (920230, 942100)
        for field in ("", "ARGS:q")
        for paths in ((), ("/a",), ("/a/*",), ("/a/*", "/a/x"), ("/a/x", "/a/*"), ("/b",))
    ]
    FINDINGS = [
        (rule, field, path)
        for rule in (920230, 942100)
        for field in ("", "ARGS:q", "ARGS:r")
        for path in ("/a", "/a/x", "/a/y", "/a/x/y", "/b")
    ]

    def let_through(self, listed: list[WafException]) -> set[tuple[int, str, str]]:
        return {
            (rule, field, path)
            for rule, field, path in self.FINDINGS
            if any(covers(e, rule, field, [path]) for e in listed)
        }

    def check(self, listed: list[WafException]) -> None:
        covered = covering_exceptions(listed)
        kept = [e for place, e in enumerate(listed) if place not in covered]
        self.assertEqual(self.let_through(kept), self.let_through(listed), listed)
        for place, other in covered.items():
            self.assertNotEqual(place, other)
            self.assertTrue(covers_exception(listed[other], listed[place]), listed)

    def test_every_pair_and_every_triple_of_a_small_universe(self) -> None:
        for size in (1, 2):
            for listed in itertools.product(self.SCOPES, repeat=size):
                self.check(list(listed))
        for listed in itertools.product(self.SCOPES[:12], repeat=3):
            self.check(list(listed))

    def test_two_that_cover_each_other_mark_only_the_later(self) -> None:
        wide, wider = exception(942100, "", "/a/*"), exception(942100, "", "/a/*", "/a/x")
        self.assertEqual(covering_exceptions([wide, wider]), {1: 0})
        self.assertEqual(covering_exceptions([wider, wide]), {1: 0})
        same = exception(942100, "", "/a/x", "/a/y"), exception(942100, "", "/a/y", "/a/x")
        self.assertEqual(covering_exceptions(list(same)), {1: 0})
        self.assertEqual(len(coverage_warnings("shop", [wide, wider])), 1)


class TheWarningSaysWhichIsCoveredAndByWhich(unittest.TestCase):
    def test_a_covered_exception_is_one_sentence(self) -> None:
        self.assertEqual(
            coverage_warnings(
                "shop",
                [exception(920230, "ARGS:q", "/a", "/b"), exception(920230, "ARGS:q")],
            ),
            [
                "shop: the exception for 920230 (parameter q on /a, /b) is covered by the one "
                "on parameter q, every path; it lets nothing more through and can be removed."
            ],
        )

    def test_an_exception_on_everything_is_said_as_everything(self) -> None:
        [sentence] = coverage_warnings("shop", [exception(920230, "", "/a"), exception(920230)])
        self.assertEqual(
            sentence,
            "shop: the exception for 920230 (/a) is covered by the one on everything; "
            "it lets nothing more through and can be removed.",
        )

    def test_virtual_patches_are_compared_by_name_and_apart_from_the_rules(self) -> None:
        """B628: a patch on every path covers the same patch on one, and no other."""

        patches = [
            PatchException("vpatch-CVE-2099-0001", ("/search",)),
            PatchException("vpatch-CVE-2099-0001"),
            PatchException("vpatch-CVE-2099-0002", ("/search",)),
        ]
        self.assertEqual(
            coverage_warnings("shop", [exception(920230)], patches),
            [
                "shop: the exception for vpatch-CVE-2099-0001 (/search) is covered by the one on "
                "everything; it lets nothing more through and can be removed."
            ],
        )

    def test_no_covered_exception_is_no_sentence(self) -> None:
        self.assertEqual(
            coverage_warnings("shop", [exception(920230, "ARGS:q"), exception(920230, "ARGS:r")]),
            [],
        )


class TheWordsAreThePagesAndTheEngine(unittest.TestCase):
    def test_a_field_is_named_as_a_person_names_it(self) -> None:
        for field, words, shown in (
            ("ARGS:q", ("parameter", "q"), "q"),
            ("ARGS_NAMES:q", ("parameter name", "q"), "field name q"),
            ("REQUEST_COOKIES:session", ("cookie", "session"), "cookie session"),
            ("REQUEST_HEADERS:User-Agent", ("header", "User-Agent"), "User-Agent"),
            ("FILES:avatar", ("upload field", "avatar"), "upload avatar"),
            ("FILES_NAMES:avatar", ("upload field name", "avatar"), "upload field name avatar"),
            ("REQUEST_FILENAME", ("", "path"), "path"),
            ("REQUEST_BODY", ("", "body"), "body"),
        ):
            with self.subTest(field=field):
                self.assertEqual(field_words(field), words)
                self.assertEqual(shown_field(field), shown)

    def test_where_an_exception_applies_in_words(self) -> None:
        self.assertEqual(where("ARGS:q", ["/a", "/b"], "shop"), "parameter q on /a, /b")
        self.assertEqual(where("ARGS:q", [], "shop"), "parameter q, every path")
        self.assertEqual(where("", ["/a"], "shop"), "/a")
        self.assertEqual(where("", [], "shop"), "Everywhere on shop")


class AnExceptionNeedsARuleThatReadsItsCollection(unittest.TestCase):
    """B605: the engine takes a field out of what the rule reads, so the rule's first link names the collection."""

    @unittest.skipIf(crs.installed_reads() is None, "the rule set is not installed here")
    def test_every_rule_of_the_installed_rule_set_against_every_collection_an_exception_names(
        self,
    ) -> None:
        installed = crs.installed()
        assert installed is not None
        reads = crs.installed_reads()
        assert reads is not None
        definitions = crs.definitions(installed)
        self.assertEqual(set(reads), set(definitions))
        refused = allowed = by_key = 0
        for rule, definition in sorted(definitions.items()):
            targets = read_targets(definition.links[0].variables)
            for collection in WAF_KEYED_FIELDS:
                named = sorted(
                    key for name, key in targets if name == collection and key and key[0] != "/"
                )
                for key in dict.fromkeys([*named[:1], "q", "no-such-key"]):
                    field = f"{collection}:{key}"
                    with self.subTest(rule=rule, field=field):
                        said = unread_field(rule, field, reads)
                        wanted = any(
                            name == collection
                            and (
                                known is None
                                or known[0] == "/"
                                or "%{" in known
                                or known.lower() == key.lower()
                            )
                            for name, known in targets
                        )
                        self.assertEqual(said == "", wanted, said)
                        refused += said != ""
                        allowed += said == ""
                        by_key += said != "" and any(name == collection for name, _ in targets)
        self.assertGreater(refused, 1000)
        self.assertGreater(allowed, 300)
        # Rules read a header only by its name (942100, 920280) and some count one (920320): 61
        # and 18 of the 392 rules of 4.25.2, so the keys do refuse something.
        self.assertGreater(by_key, 50)
        # ARGS_POST is read by no rule of the installed set (4.25.2), and so is refused for all.
        self.assertTrue(all("ARGS_POST" not in names for names in reads.values()))
        for rule in (942100, 921151, 920230):
            self.assertNotEqual(unread_field(rule, "ARGS_POST:q", reads), "")

    def test_what_the_sentence_says(self) -> None:
        reads = {
            942100: {"ARGS": None, "ARGS_NAMES": None, "XML": None},
            920100: {"REQUEST_LINE": None},
            920200: {"XML": None},
        }
        self.assertEqual(unread_field(942100, "ARGS:q", reads), "")
        self.assertEqual(
            unread_field(942100, "ARGS_GET:q", reads),
            "rule 942100 reads ARGS, ARGS_NAMES, not ARGS_GET, so an exception for ARGS_GET:q "
            "would change nothing",
        )
        self.assertIn("reads no named part of the request", unread_field(920200, "ARGS:q", reads))
        self.assertIn(
            "reads no named part of the request", unread_field(920200, "REQUEST_URI", reads)
        )
        self.assertEqual(unread_field(920100, "REQUEST_LINE", reads), "")
        self.assertEqual(
            unread_field(920100, "REQUEST_URI", reads),
            "rule 920100 reads REQUEST_LINE, not REQUEST_URI, so an exception for REQUEST_URI "
            "would change nothing",
        )
        # No check where nothing can be said: no rule set, a rule it does not define, a field
        # without a key or a collection no exception names.
        self.assertEqual(unread_field(942100, "ARGS_GET:q", None), "")
        self.assertEqual(unread_field(999999, "ARGS_GET:q", reads), "")
        self.assertEqual(unread_field(942100, "", reads), "")
        self.assertEqual(unread_field(942100, "XML:x", reads), "")

    def test_one_sentence_for_each_exception_that_lets_nothing_through(self) -> None:
        """B605: the one sentence every reader of an object's exceptions says, in the order they stand."""

        reads = {942100: {"ARGS": None, "REQUEST_HEADERS": frozenset({"User-Agent"})}}
        listed = [
            exception(942100, "ARGS_GET:q", "/a"),
            exception(942100, "ARGS:q"),
            exception(942100, "REQUEST_HEADERS:X-Token"),
            exception(942100),
            exception(999999, "ARGS_GET:q"),
        ]
        self.assertEqual(
            unread_warnings("shop", listed, reads),
            [
                "shop: the exception for 942100 (parameter q on /a) lets nothing through: rule "
                "942100 reads ARGS, REQUEST_HEADERS, not ARGS_GET, so an exception for ARGS_GET:q "
                "would change nothing.",
                "shop: the exception for 942100 (header X-Token, every path) lets nothing "
                "through: rule 942100 reads REQUEST_HEADERS only as User-Agent, not X-Token, so "
                "an exception for REQUEST_HEADERS:X-Token would change nothing.",
            ],
        )
        self.assertEqual(unread_warnings("shop", listed, None), [])

    def test_a_keyed_field_is_read_where_the_rule_reads_all_its_keys_or_this_one(self) -> None:
        """B608: the key counts, without regard to case; a count reads nothing."""

        reads = {
            942100: {"REQUEST_HEADERS": frozenset({"User-Agent", "Referer"}), "ARGS": None},
            920320: {},
        }
        self.assertEqual(unread_field(942100, "REQUEST_HEADERS:User-Agent", reads), "")
        self.assertEqual(unread_field(942100, "REQUEST_HEADERS:user-AGENT", reads), "")
        self.assertEqual(unread_field(942100, "REQUEST_HEADERS:Referer", reads), "")
        self.assertEqual(
            unread_field(942100, "REQUEST_HEADERS:X-Token", reads),
            "rule 942100 reads REQUEST_HEADERS only as Referer, User-Agent, not X-Token, so an "
            "exception for REQUEST_HEADERS:X-Token would change nothing",
        )
        self.assertEqual(unread_field(942100, "ARGS:anything", reads), "")
        self.assertIn(
            "reads no named part", unread_field(920320, "REQUEST_HEADERS:User-Agent", reads)
        )

    def test_how_a_target_of_the_first_link_is_read(self) -> None:
        """B608: one row for each form a target takes."""

        link = crs.Link(variables="", operator="", actions=())
        for variables, wanted in (
            ("ARGS", {"ARGS": None}),
            ("REQUEST_HEADERS:User-Agent", {"REQUEST_HEADERS": {"User-Agent"}}),
            ("REQUEST_HEADERS:/^x-/", {"REQUEST_HEADERS": None}),
            ("REQUEST_HEADERS:/^a|b$/|ARGS", {"REQUEST_HEADERS": None, "ARGS": None}),
            ("REQUEST_HEADERS:%{tx.name}", {"REQUEST_HEADERS": None}),
            ("REQUEST_HEADERS:'a b'", {"REQUEST_HEADERS": None}),
            ("&REQUEST_HEADERS", {}),
            ("&REQUEST_HEADERS:Host", {}),
            ("!ARGS:z", {}),
            ("ARGS|!ARGS:z", {"ARGS": None}),
            ("REQUEST_HEADERS:Host|!REQUEST_HEADERS:Host", {"REQUEST_HEADERS": {"Host"}}),
            ("&ARGS|ARGS:q", {"ARGS": {"q"}}),
            ("REQUEST_HEADERS:A|REQUEST_HEADERS", {"REQUEST_HEADERS": None}),
            ("REQUEST_HEADERS|REQUEST_HEADERS:A", {"REQUEST_HEADERS": None}),
            ("REQUEST_HEADERS:A|REQUEST_HEADERS:B", {"REQUEST_HEADERS": {"A", "B"}}),
            ("REQUEST_FILENAME|QUERY_STRING", {"REQUEST_FILENAME": None, "QUERY_STRING": None}),
        ):
            with self.subTest(variables=variables):
                definition = crs.Definition(
                    id=1, links=(crs.Link(variables=variables, operator="", actions=()), link)
                )
                got = crs.first_link_reads(definition)
                self.assertEqual(
                    got, {k: None if v is None else frozenset(v) for k, v in wanted.items()}
                )

    def test_every_field_the_model_accepts_is_checked_against_what_the_rule_reads(self) -> None:
        """B605: with a key or without, a field works where the rule's first link reads its collection."""

        fields = [f"{collection}:q" for collection in WAF_KEYED_FIELDS] + list(WAF_KEYLESS_FIELDS)
        self.assertEqual(len(fields), len(set(fields)))
        for field in fields:
            self.assertTrue(waf_field(field), field)
        collections = [field.partition(":")[0] for field in fields]
        for field, collection in zip(fields, collections, strict=True):
            reads = {
                1: dict.fromkeys([collection]),
                2: dict.fromkeys(set(collections) - {collection}),
            }
            with self.subTest(field=field):
                self.assertEqual(unread_field(1, field, reads), "")
                self.assertNotEqual(unread_field(2, field, reads), "")
                self.assertNotEqual(unread_field(3, field, {3: {"XML": None}}), "")

    @unittest.skipIf(crs.installed_reads() is None, "the rule set is not installed here")
    def test_a_keyless_field_is_read_by_the_rules_that_name_it(self) -> None:
        reads = crs.installed_reads()
        assert reads is not None
        for field in WAF_KEYLESS_FIELDS:
            readers = {rule for rule, read in reads.items() if field in read}
            with self.subTest(field=field):
                for rule in reads:
                    self.assertEqual(unread_field(rule, field, reads) == "", rule in readers)
        self.assertNotEqual(unread_field(942100, "QUERY_STRING", reads), "")
        self.assertEqual(unread_field(931110, "QUERY_STRING", reads), "")


if __name__ == "__main__":
    unittest.main()
