"""The rule 0136 masks stored WAF matches by is the rule the collector masks new ones by (review 26-12-13, GC-02).

A migration is frozen and cannot import code that changes later, so it carries
a copy of the rule. This holds the copy to the collector's on every secret name,
every collection the collector knows and every form of the text, and holds the
migration's filter on the rows to cover every case the rule changes.
"""

from __future__ import annotations

import importlib.util
import re
import unittest
from pathlib import Path
from types import ModuleType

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


if __name__ == "__main__":
    unittest.main()
