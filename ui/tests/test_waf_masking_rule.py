"""The rule 0136 masks stored WAF matches by is the rule the collector masks new ones by (review 26-12-13, GC-02).

A migration is frozen and cannot import code that changes later, so it carries
a copy of the rule. This holds the copy to the collector's on every secret name,
every collection the collector knows and every form of the text, and holds the
migration's filter on the rows to cover every case the rule changes.
"""

from __future__ import annotations

import importlib.util
import random
import re
import time
import unittest
from collections.abc import Callable
from pathlib import Path
from types import ModuleType

from haprion import traffic_collector
from haprion.traffic_collector import (
    WAF_RAW_FIELDS,
    _waf_data,
)

MIGRATION = (
    Path(__file__).resolve().parents[1]
    / "migrations"
    / "versions"
    / "0136_mask_stored_waf_matches.py"
)
MARKER = "SYNTHETIC-VALUE-26-12-13"
NAMES = (
    "password",
    "passwd",
    "passphrase",
    "access_token",
    "client_secret",
    "api_key",
    "api-key",
    "apikey",
    "pwd",
    "pass",
    "user_pass",
    "PASSWORD",
    "pass%77ord",
    "%70assword",
    "p%2561ssword",
    "passage",
    "bypass",
    "user",
    "q",
)
FORMS = (
    "{name}={marker}",
    "q=1&{name}={marker}&r=2",
    "a=1;{name}={marker};b=2",
    "https://e.example/p?{name}={marker}&x=1",
    "POST /p?{name}={marker} HTTP/1.1",
    "q=1&{name}%3D{marker}&r=2",
    "q=1%26{name}={marker}",
    "next=/a?{name}={marker}&x=1",
    '{{"user":"a","{name}": "{marker}"}}',
    '{{"{name}":"{marker}',
    "{name}=",
    "{marker}",
)
OTHER_FIELDS = (
    "",
    "REQUEST_HEADERS:Authorization",
    "REQUEST_HEADERS:Proxy-Authorization",
    "REQUEST_HEADERS:Cookie",
    "REQUEST_HEADERS:Set-Cookie",
    "REQUEST_HEADERS:X-Auth-Token",
    "REQUEST_COOKIES:session",
    "REQUEST_COOKIES_NAMES:session",
    "ARGS:password",
    "ARGS:json.user.password",
    "ARGS_NAMES:password",
    "ARGS_POST:pwd",
    "ARGS:pass",
    "ARGS:passage",
    "ARGS:q",
)


def migration() -> ModuleType:
    spec = importlib.util.spec_from_file_location("migration_0136", MIGRATION)
    if spec is None or spec.loader is None:
        raise RuntimeError("the migration cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def cases() -> list[tuple[str, str]]:
    found = [(field, MARKER) for field in OTHER_FIELDS]
    for field in WAF_RAW_FIELDS:
        for name in NAMES:
            for form in FORMS:
                found.append((field, form.format(name=name, marker=MARKER)))
    return found


class TheMigrationMasksAsTheCollectorDoes(unittest.TestCase):
    def test_on_every_name_collection_and_form(self) -> None:
        masks = migration().mask_value
        changed = 0
        for field, value in cases():
            with self.subTest(field=field, value=value):
                if field:
                    wanted = _waf_data(f"Matched Data: x found within {field}: {value}")[1]
                else:
                    wanted = _waf_data(value)[1]
                self.assertEqual(masks(field, value), wanted)
                changed += wanted != value
        self.assertGreater(changed, 1000)

    def test_a_long_value_stays_within_the_columns_bound(self) -> None:
        masks = migration().mask_value
        long = "a=" + "x" * 1000 + "&password=" + MARKER + "&token=" + MARKER
        for field in ("QUERY_STRING", "REQUEST_BODY"):
            with self.subTest(field=field):
                value = masks(field, long)
                self.assertLessEqual(len(value), 1024)
                self.assertNotIn(MARKER, value)

    def test_the_filter_on_the_rows_covers_every_case_the_rule_changes(self) -> None:
        module = migration()
        hint = re.compile(module.HINT, re.IGNORECASE)
        for field, value in cases():
            if module.mask_value(field, value) != value:
                with self.subTest(field=field, value=value):
                    self.assertIsNotNone(hint.search(f"{field}\n{value}"))


#
# The rule as one regular expression tried at every start (what both copies were until 26-12-15).
# Its cost was up to 1024 characters of work per character of a long name, so the copies find the
# same assignments in one pass; this holds them to the expression on everything it can be given.
#
_DELIMITER = r"(?:25)*(?:26|3[Bb]|3[Dd]|3[Ff]|2[Ff]|23|20|22|27)"
_REFERENCE = re.compile(
    rf"(?<!%)(?<!%[0-9A-Fa-f])(?P<name>(?:[A-Za-z0-9_.\-\[\]+]|%(?!{_DELIMITER})[0-9A-Fa-f]{{2}}){{1,1024}})"
    r"(?:=|%(?:25)*3[Dd])"
    r"(?=(?P<value>(?:[^&;\s%]|%(?!(?:25)*(?:26|3[Bb]|20)))+))"
)
ALPHABET = (
    "a",
    "b",
    "z",
    "0",
    "1",
    "3",
    "4",
    "5",
    "9",
    "D",
    "d",
    "F",
    "2",
    "6",
    "%",
    "%",
    "=",
    "=",
    "&",
    ";",
    " ",
    "-",
    "[",
    "/",
    "?",
)


def reference(text: str) -> list[tuple[str, int, int]]:
    return [(m["name"], *m.span("value")) for m in _REFERENCE.finditer(text)]


def found(module: ModuleType, text: str) -> list[tuple[str, int, int]]:
    out = []
    for name, start in module._assignments(text):
        value = module._WAF_VALUE.match(text, start)
        out.append((name, start, value.end() if value else start))
    return out


def random_texts() -> list[str]:
    chooser = random.Random(260112015)  # noqa: S311 - a fixed seed for a repeatable test
    texts = [
        "",
        "%",
        "%%41=x",
        "%4g=x",
        "%zz=x",
        "%zab=x",
        "x%3Dy",
        "%3D%3Dx",
        "a%253Db",
        "a=&b=c",
        "a%3D&b",
        "a" * 1024 + "=x",
        "a" * 1025 + "=x",
        "a" * 3000 + "=x",
        "%41" * 1024 + "=x",
        "%41" * 1025 + "=x",
        "%41" * 1100 + "a" * 30 + "=x",
        "a%41" * 900 + "=x",
        "%a" + "b" * 1030 + "=x",
        "%4" + "b" * 1030 + "=x",
        "%zz" + "b" * 1030 + "=x",
        ("pass" * 300) + "=" + ("k=v&" * 50),
        "a=" * 300,
    ]
    for _ in range(4000):
        length = chooser.choice((3, 6, 12, 30, 80))
        texts.append("".join(chooser.choice(ALPHABET) for _ in range(length)))
    for _ in range(60):
        parts = []
        for _ in range(chooser.randint(1, 5)):
            parts.append(chooser.choice(("a", "%41", "%zz", "%4", "x-")) * chooser.randint(1, 1500))
            parts.append(chooser.choice(("=", "%3D", "%253d", "&", "=&", "=v&", "%")))
        texts.append("".join(parts))
    return texts


class TheRuleIsOnePassAndFindsWhatTheExpressionFinds(unittest.TestCase):
    def test_both_copies_find_the_assignments_the_expression_finds(self) -> None:
        for module in (traffic_collector, migration()):
            for text in random_texts():
                wanted = reference(text)
                if found(module, text) != wanted:
                    self.fail(f"{module.__name__}: {text[:80]!r} ({len(text)} characters)")

    def test_a_long_post_is_masked_in_time_that_grows_with_its_size(self) -> None:
        """Review 26-12-15, N-4: the ratio between two sizes, not a time that depends on the machine.

        Four times the text may take about four times as long; a rule that rereads the text
        from every start takes sixteen times as long. The processor's time, not the clock's: a
        runner that shares its cores takes the time of the larger text from it, not the smaller's,
        and the best of several runs leaves out a run it interrupted (review 26-12-15, N-7).
        """

        masks = (traffic_collector.mask_assignments, migration().mask_assignments)
        texts: tuple[Callable[[int], str], ...] = (
            lambda size: "a" * size,
            lambda size: "a%41" * (size // 4),
            lambda size: "a=" * (size // 2),
            lambda size: "token=" * (size // 6),
            lambda size: ("a" * 1500 + "=") * (size // 1501),
            lambda size: "%41" * (size // 3) + "=x",
        )

        def best(mask: Callable[[str], object], text: str) -> float:
            times = []
            for _ in range(5):
                started = time.thread_time()
                mask(text)
                times.append(time.thread_time() - started)
            return min(times)

        for mask in masks:
            for build in texts:
                small, large = best(mask, build(8000)), best(mask, build(32000))
                with self.subTest(text=build(24)):
                    self.assertLess(large, 10 * max(small, 0.0005))


if __name__ == "__main__":
    unittest.main()
