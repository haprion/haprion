"""A cap on HAProxy's variables is refused where the generated rules keep theirs in them."""

from __future__ import annotations

import unittest

from haprion import release_checks, variable_limits

GENERATED = b"frontend mgd\n    http-request set-var(txn.access_path) path\n"


def problem(
    core: str, *, generated: bytes = GENERATED, more: dict[str, bytes] | None = None
) -> str | None:
    return variable_limits.problem(
        {
            "core/haproxy.cfg": core.encode(),
            "managed/generated/1000-frontends.cfg": generated,
            **(more or {}),
        },
        cluster="alpha",
        config_path="/srv/alpha",
    )


class ACapOnTheRulesVariables(unittest.TestCase):
    def test_each_that_counts_a_requests_variables_is_refused_with_its_line(self) -> None:
        for scope in ("global", "proc", "sess", "txn"):
            with self.subTest(scope=scope):
                said = problem(f"global\n    tune.vars.{scope}-max-size 4096  # small\n")
                assert said is not None
                self.assertIn(f"      tune.vars.{scope}-max-size 4096\n", said)
                self.assertIn("/srv/alpha/core/haproxy.cfg", said)
                # A revert carries it as a warning, which holds 1024 characters.
                self.assertLess(len(said), 1024)

    def test_what_limits_nothing_of_theirs_is_accepted(self) -> None:
        for core in (
            "global\n    daemon\n",
            "global\n    tune.vars.txn-max-size 0\n",
            "global\n    tune.vars.reqres-max-size 4096\n",
            "global\n    # tune.vars.txn-max-size 4096\n",
        ):
            with self.subTest(core=core):
                self.assertIsNone(problem(core))

    def test_a_cluster_without_generated_rules_is_its_owners(self) -> None:
        core = "global\n    tune.vars.txn-max-size 4096\n"
        self.assertIsNone(problem(core, generated=b"frontend mgd\n    mode tcp\n"))
        self.assertIsNone(
            variable_limits.problem(
                {"core/haproxy.cfg": core.encode()}, cluster="alpha", config_path="/srv/alpha"
            )
        )

    def test_a_global_section_in_a_later_file_counts(self) -> None:
        said = problem(
            "global\n    daemon\n",
            more={"manual/conf.d/2000-own.cfg": b"global\n    tune.vars.sess-max-size 1m\n"},
        )
        assert said is not None
        self.assertIn("tune.vars.sess-max-size 1m", said)

    def test_a_publish_asks_before_the_sandbox(self) -> None:
        found = release_checks.before_the_sandbox(
            {
                "core/haproxy.cfg": b"global\n    tune.vars.txn-max-size 4096\n",
                "managed/generated/1000-frontends.cfg": GENERATED,
            },
            cluster="alpha",
            config_path="/srv/alpha",
        )
        assert found is not None
        self.assertEqual(found.code, "variables_limited")


if __name__ == "__main__":
    unittest.main()
