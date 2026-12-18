"""The contract check's own checks: a fixture check that finds nothing to check fails (S-3, S-4)."""

from __future__ import annotations

import importlib.util
import json
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def contract_checks() -> Any:
    path = ROOT / "contract-tests" / "validate_contracts.py"
    spec = importlib.util.spec_from_file_location("validate_contracts_under_test", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("validate_contracts.py cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def node_schema() -> dict[str, Any]:
    schema: dict[str, Any] = json.loads(
        (ROOT / "schemas/v1/haprion-cluster-node.schema.json").read_text()
    )
    return schema


class AnOutcomeCheckThatFindsNothingFails(unittest.TestCase):
    def test_a_renamed_definition_is_an_error_not_an_empty_list(self) -> None:
        checks = contract_checks()
        schemas = checks.build_registry()[1]
        schema = node_schema()
        paths = sorted((ROOT / "fixtures/haprion-cluster-node/valid").glob("*.json"))
        self.assertEqual(
            checks.actions_without_a_fixture(schema, "haprion-cluster-node", paths, schemas), []
        )
        renamed = json.loads(json.dumps(schema).replace("node_result", "node_outcome"))

        with self.assertRaises(AssertionError) as caught:
            checks.actions_without_a_fixture(renamed, "haprion-cluster-node", paths, schemas)

        self.assertIn("no action enum under node_result", str(caught.exception))


class EveryActionTheSchemasListHasAFixture(unittest.TestCase):
    """B598 review, S-4: found by walking each schema, not by a table of the ones known."""

    def setUp(self) -> None:
        self.checks = contract_checks()
        _, self.schemas = self.checks.build_registry()

    def paths(self, command: str) -> list[Path]:
        return sorted((ROOT / "fixtures" / command / "valid").glob("*.json"))

    def commands(self) -> list[tuple[str, Any]]:
        return [
            (schema_id.rsplit("/", 1)[1].removesuffix(".schema.json"), schema)
            for schema_id, schema in sorted(self.schemas.items())
            if not schema_id.endswith("/common.schema.json")
        ]

    def test_no_schema_lists_an_action_without_a_valid_fixture(self) -> None:
        found = 0
        for command, schema in self.commands():
            with self.subTest(command):
                found += len(self.checks.action_enums(schema, self.schemas))
                self.assertEqual(
                    self.checks.actions_without_a_fixture(
                        schema, command, self.paths(command), self.schemas
                    ),
                    [],
                )
        self.assertGreaterEqual(found, 10)

    def test_the_walk_finds_each_way_an_action_is_listed(self) -> None:
        schema = {
            "$id": "https://example.com/haprion/schemas/v1/haprion-new.schema.json",
            "$defs": {
                "verbs": {"enum": ["one", "two"]},
                "result": {
                    "oneOf": [
                        {"properties": {"action": {"const": "alone"}}},
                        {"properties": {"action": {"$ref": "#/$defs/verbs"}}},
                        {
                            "properties": {
                                "items": {
                                    "items": {
                                        "properties": {
                                            "action": {"type": "string", "enum": ["deep"]}
                                        }
                                    }
                                }
                            }
                        },
                    ]
                },
                "shared": {"$ref": "common.schema.json#/$defs/node_reconcile_result"},
            },
        }
        schemas = {**self.schemas, schema["$id"]: schema}

        listed = set().union(*self.checks.action_enums(schema, schemas).values())

        self.assertEqual(listed, {"alone", "one", "two", "deep", "skip", "deploy", "none"})
        self.assertEqual(
            self.checks.actions_without_a_fixture(schema, "haprion-new", [], schemas),
            sorted(listed),
        )

    def test_a_missing_fixture_is_named(self) -> None:
        for command, value in (
            ("haprion-user-action", "unlock"),
            ("haprion-cert-receiver", "secret"),
            ("haprion-profiles-apply", "remove"),
            ("haprion-deploy", "skip"),
            ("haprion-cert-deploy", "none"),
            ("haprion-cluster-node", "keys_updated"),
        ):
            with self.subTest(command=command, value=value):
                schema = next(item for name, item in self.commands() if name == command)
                kept = [
                    path
                    for path in self.paths(command)
                    if value not in self.checks._actions_carried(json.loads(path.read_text()))
                ]
                self.assertLess(len(kept), len(self.paths(command)))

                self.assertIn(
                    value,
                    self.checks.actions_without_a_fixture(schema, command, kept, self.schemas),
                )


if __name__ == "__main__":
    unittest.main()
