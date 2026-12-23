"""One strict reading of a helper's answer (review 26-12-23, K2, A1, K1)."""

from __future__ import annotations

import json
import unittest

from haprion_ui import answers

REQUEST = "7f8d3a52-6f5c-4a57-9a3c-6a1f6f6a0c11"


class WhatIsNoAnswer(unittest.TestCase):
    def accepted(self, stdout: str) -> object:
        return answers.accepted(
            stdout,
            operation="deploy",
            cluster="alpha",
            request_id=REQUEST,
            outcomes=("done",),
        )

    def document(self, result: str) -> str:
        head = json.dumps(
            {
                "schema_version": 1,
                "ok": True,
                "outcome": "done",
                "operation": "deploy",
                "cluster": "alpha",
                "request_id": REQUEST,
                "warnings": [],
                "error": None,
            }
        )
        return f'{head[:-1]}, "result": {result}}}'

    def test_a_document_the_parser_cannot_take_is_no_answer_and_no_exception(self) -> None:
        self.assertIsNotNone(self.accepted(self.document('{"version": 7}')))
        for name, result in (
            ("more digits than Python converts", '{"version": ' + "9" * 5000 + "}"),
            ("nested past the parser", "[" * 200_000),
            ("not a number", '{"version": NaN}'),
            ("a field twice", '{"version": 1, "version": 2}'),
            ("cut short", '{"version": '),
        ):
            with self.subTest(name):
                self.assertIsNone(self.accepted(self.document(result)))

    def test_a_version_is_a_positive_whole_number(self) -> None:
        self.assertEqual(answers.version_number(7), 7)
        for value in (None, True, False, 0, -1, 7.0, "7", [7], {"version": 7}):
            with self.subTest(value=value):
                self.assertIsNone(answers.version_number(value))
