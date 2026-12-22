"""haprion-vpatch-apply-helper and the `vpatch_state` reading (B628).

What Settings says of the virtual patches goes one way and what became of it
comes the other: the helper writes the file the refresh timer reads and starts
a pass, and the reading answers with that file, the timer's state and what each
patch in force is. Both are held to their contracts, and the two meet: what the
helper wrote is what the reading says.
"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from typing import Any

from haprion import exit_codes, vpatch_store
from haprion.cli import readings_helper, vpatch_apply_helper, vpatch_state_helper
from haprion.vpatch_store import Patch, Rules, Settings, State
from tests.contract_schema import assert_contract

REQUEST_ID = "ffffffff-ffff-4fff-8fff-ffffffffffff"
TAKEN = "2026-12-22T06:00:02+00:00"
RULES = Rules(
    version="17.8",
    conf="SecRule REQUEST_URI \"@contains /x\" \"id:7,deny\"\n",
    patches=(
        Patch("vpatch-CVE-2026-0001", "Detects one thing", "Shop - RCE", ("CVE-2026-0001",), (7,)),
        Patch("vpatch-env-access", "Detect access to .env files", "Environment File - Exposure", (), (8,)),
    ),
)  # fmt: skip


class Fixture(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.settings = self.directory / "settings.json"
        self.started = 0
        self.starts = True

    def starter(self) -> bool:
        self.started += 1
        return self.starts

    def apply(self, body: str) -> tuple[int, Any]:
        output = io.StringIO()
        code = vpatch_apply_helper.main(
            [],
            input_stream=io.BytesIO(body.encode()),
            output_stream=output,
            error_stream=io.StringIO(),
            require_root=False,
            settings_path=self.settings,
            state=self.directory,
            starter=self.starter,
        )
        assert_contract("haprion-vpatch-apply", output.getvalue())
        return code, json.loads(output.getvalue())

    def read(self, *, cluster: str | None = None, **parameters: Any) -> tuple[int, Any]:
        output = io.StringIO()
        code = vpatch_state_helper.main(
            [],
            input_stream=io.BytesIO(
                json.dumps(
                    {
                        "schema_version": 1,
                        "operation": "vpatch_state",
                        "cluster": cluster,
                        "request_id": REQUEST_ID,
                        "parameters": parameters,
                    }
                ).encode()
            ),
            output_stream=output,
            error_stream=io.StringIO(),
            require_root=False,
            settings_path=self.settings,
            state_directory=self.directory,
        )
        if not output.getvalue():
            return code, None
        assert_contract("haprion-vpatch-state", output.getvalue())
        return code, json.loads(output.getvalue())

    def taken(self, **state: Any) -> None:
        kept = vpatch_store.keep(RULES, State(attempted_at=TAKEN), TAKEN, self.directory)
        vpatch_store.write_state(replace(kept, fetched_at=TAKEN, **state), self.directory)


class Applying(Fixture):
    def raw(self, **parameters: Any) -> str:
        return json.dumps(
            {
                "schema_version": 1,
                "operation": "vpatch_apply",
                "cluster": None,
                "request_id": REQUEST_ID,
                "parameters": parameters,
            }
        )

    def test_the_settings_are_what_the_timer_reads_and_a_pass_starts(self) -> None:
        wanted = Settings(enabled=True, every_hours=8)

        code, document = self.apply(vpatch_apply_helper.build_request(REQUEST_ID, settings=wanted))

        self.assertEqual((code, self.started), (0, 1))
        self.assertEqual(vpatch_store.read_settings(self.settings), wanted)
        self.assertEqual(self.settings.stat().st_mode & 0o777, 0o600)
        self.assertEqual(
            document["result"], {"enabled": True, "every_hours": 8, "refresh_started": True}
        )

    def test_a_pass_that_did_not_start_is_a_warning(self) -> None:
        self.starts = False

        code, document = self.apply(self.raw(enabled=False, every_hours=4))

        self.assertEqual(code, 0)
        self.assertIs(document["result"]["refresh_started"], False)
        self.assertEqual([entry["code"] for entry in document["warnings"]], ["refresh_not_started"])

    def test_accept_leaves_its_request_and_the_settings_as_they_are(self) -> None:
        code, document = self.apply(vpatch_apply_helper.build_request(REQUEST_ID, accept=TAKEN))

        self.assertEqual((code, self.started), (0, 1))
        self.assertEqual(document["result"], {"accepted": True, "refresh_started": True})
        self.assertEqual((self.directory / vpatch_store.ACCEPT_FILE).read_text(), TAKEN)
        self.assertFalse(self.settings.exists())

    def test_what_is_not_a_setting_is_refused_and_nothing_is_written(self) -> None:
        for parameters in (
            {},
            {"enabled": True},
            {"enabled": "yes", "every_hours": 4},
            {"enabled": True, "every_hours": 6},
            {"enabled": True, "every_hours": True},
            {"accept": "yesterday"},
            {"accept": ""},
            {"accept": None},
            {"accept": TAKEN, "enabled": True, "every_hours": 4},
        ):
            with self.subTest(parameters=parameters):
                code, document = self.apply(self.raw(**parameters))
                self.assertEqual(code, exit_codes.REFUSED)
                self.assertEqual(document["error"]["code"], "bad_input")
        self.assertEqual(self.started, 0)
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_a_directory_that_cannot_be_written_is_an_answer(self) -> None:
        self.settings = self.directory / "missing" / "settings.json"

        code, document = self.apply(self.raw(enabled=True, every_hours=4))

        self.assertEqual((code, self.started), (exit_codes.CONFIG, 0))
        self.assertEqual(document["error"]["code"], "dependency_unavailable")

    def test_a_request_is_the_settings_or_a_version_never_both(self) -> None:
        with self.assertRaises(ValueError):
            vpatch_apply_helper.build_request(REQUEST_ID)
        with self.assertRaises(ValueError):
            vpatch_apply_helper.build_request(REQUEST_ID, settings=Settings(), accept=TAKEN)


class Reading(Fixture):
    def test_nothing_written_is_the_feature_never_turned_on(self) -> None:
        code, document = self.read()

        self.assertEqual(code, 0)
        result = document["result"]
        self.assertEqual((result["enabled"], result["every_hours"]), (False, 4))
        self.assertEqual((result["version"], result["taken_at"], result["listed"]), ("", None, []))

    def test_it_says_the_settings_the_state_and_every_patch(self) -> None:
        self.apply(vpatch_apply_helper.build_request(REQUEST_ID, settings=Settings(True, 12)))
        self.taken(failed_at=TAKEN, failure="source", error="x" * 600)

        _, document = self.read()

        result = document["result"]
        self.assertEqual((result["enabled"], result["every_hours"]), (True, 12))
        self.assertEqual((result["version"], result["patches"], result["rules"]), ("17.8", 2, 2))
        self.assertEqual((result["failure"], len(result["error"])), ("source", 500))
        self.assertEqual(
            result["listed"][0],
            {
                "name": "vpatch-CVE-2026-0001",
                "label": "Shop - RCE",
                "description": "Detects one thing",
                "cves": ["CVE-2026-0001"],
                "changed_at": None,
            },
        )
        self.assertNotIn("SecRule", json.dumps(document))

    def test_the_patches_the_caller_has_are_left_out(self) -> None:
        self.taken()

        for known, listed in (("2026-12-22T07:00:02+01:00", False), ("", True), (TAKEN, False)):
            with self.subTest(known=known):
                _, document = self.read(known_taken_at=known)
                self.assertEqual(document["result"]["listed"] is not None, listed)

    def test_a_held_version_is_said(self) -> None:
        self.taken(held_at=TAKEN, held_version="17.9", held_patches=1)

        _, document = self.read()

        self.assertEqual(
            document["result"]["held"],
            {"at": "2026-12-22T06:00:02Z", "version": "17.9", "patches": 1},
        )

    def test_rules_of_another_version_than_the_state_s_fail_the_reading(self) -> None:
        # Read between the two files of a pass that is writing.
        self.taken()
        vpatch_store.keep(replace(RULES, version="17.9"), State(), TAKEN, self.directory)

        code, document = self.read()

        self.assertEqual(code, exit_codes.IO_ERROR)
        self.assertEqual(document["error"]["code"], "state_unreadable")

    def test_what_cannot_be_read_or_is_not_asked_for_is_refused(self) -> None:
        self.assertEqual(self.read(cluster="alpha")[0], exit_codes.USAGE)
        self.assertEqual(self.read(known_taken_at=7)[0], exit_codes.USAGE)
        self.assertEqual(self.read(since="x")[0], exit_codes.REFUSED)
        self.settings.write_text("{not json")
        code, document = self.read()
        self.assertEqual(
            (code, document["error"]["code"]), (exit_codes.IO_ERROR, "state_unreadable")
        )

    def test_it_is_one_of_the_manager_s_readings(self) -> None:
        self.assertIs(readings_helper.READINGS["vpatch_state"], vpatch_state_helper.main)
        self.assertIn("vpatch_state", readings_helper.MANAGER_READINGS)


if __name__ == "__main__":
    unittest.main()
