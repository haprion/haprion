"""The contract check's own checks: a fixture check that finds nothing to check fails (S-3, S-4)."""

from __future__ import annotations

import copy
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
    return json.loads((ROOT / "schemas/v1/haprion-cluster-node.schema.json").read_text())


class AnOutcomeCheckThatFindsNothingFails(unittest.TestCase):
    def test_a_renamed_definition_is_an_error_not_an_empty_list(self) -> None:
        checks = contract_checks()
        schema = node_schema()
        paths = sorted((ROOT / "fixtures/haprion-cluster-node/valid").glob("*.json"))
        self.assertEqual(checks.actions_without_a_fixture(schema, "haprion-cluster-node", paths), [])
        renamed = copy.deepcopy(schema)
        renamed["$defs"]["node_outcome"] = renamed["$defs"].pop("node_result")

        with self.assertRaises(AssertionError) as caught:
            checks.actions_without_a_fixture(renamed, "haprion-cluster-node", paths)

        self.assertIn("no action enum under node_result", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
