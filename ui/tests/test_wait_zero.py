"""`--wait 0` queues and says where the job stands; it is not a failure (review 26-12-03, K4).

`job_wait.finished` read the job once, saw it pending with the deadline already
past, and answered "still pending; is the worker running?" - which the tools
made an `ERROR:` and exit 1, and `--json` a failed outcome. A script that
queues with `--wait 0` saw a failure, and was asked about a worker that may be
running. A run of several changes cannot queue the second before the first has
run, so `--wait 0` is refused for it, before anything is queued.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import unittest
from collections.abc import Callable, Iterator
from typing import Any
from unittest import mock

from haprion import exit_codes, path_lists
from haprion.blocklists import Definition

from haprion_ui import blocklist_apply, job_wait, path_list_apply, profile_apply


class TheWait(unittest.TestCase):
    def finished(self, state: str, wait: float) -> tuple[str, str]:
        with mock.patch("haprion_ui.db.job_state", return_value=state):
            return job_wait.finished(mock.MagicMock(), 7, wait=wait, sleep=lambda _s: None)

    def test_zero_leaves_a_queued_job_as_it_is(self) -> None:
        for state in ("pending", "running"):
            with self.subTest(state=state):
                self.assertEqual(self.finished(state, 0), (state, ""))

    def test_zero_still_reports_a_job_that_had_already_ended_badly(self) -> None:
        with mock.patch("haprion_ui.db.job_state", return_value="failed"):
            connection = mock.MagicMock()
            connection.cursor.return_value.__enter__.return_value.fetchone.return_value = ("boom",)
            state, problem = job_wait.finished(connection, 7, wait=0, sleep=lambda _s: None)
        self.assertEqual((state, problem), ("failed", "job 7 ended failed: boom"))

    def test_a_wait_that_runs_out_is_still_a_problem(self) -> None:
        state, problem = self.finished("pending", 0.01)
        self.assertEqual(state, "pending")
        self.assertIn("still pending", problem)

    def test_only_a_run_of_several_changes_refuses_zero(self) -> None:
        self.assertIsNone(job_wait.in_turn(0, 0))
        self.assertIsNone(job_wait.in_turn(0, 1))
        self.assertIn("--wait 0", job_wait.in_turn(0, 2) or "")
        self.assertIsNone(job_wait.in_turn(1, 5))


class Tool:
    """One tool's run over `n` changes, with the queue and the database stood in for."""

    def __init__(self, name: str, run: Callable[[int, argparse.Namespace], int]) -> None:
        self.name, self.run = name, run


def _path_list(count: int, args: argparse.Namespace) -> int:
    module = path_list_apply
    changes = tuple(
        module.Change(f"list{i}", "create", path_lists.path_list(f"list{i}", ["/.env"]))
        for i in range(count)
    )
    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.object(module, "connect", _connect))
        stack.enter_context(mock.patch.object(module, "load_environment", return_value=None))
        stack.enter_context(mock.patch.object(module, "actor_name", return_value="admin"))
        stack.enter_context(mock.patch.object(module, "_queue", side_effect=_queued))
        return int(module._run(args, lambda _c: module.Plan(changes, ()), sleep=lambda _s: None))


def _blocklist(count: int, args: argparse.Namespace) -> int:
    module = blocklist_apply
    changes = tuple(
        module.Change(
            f"list{i}",
            "create",
            module.Wanted(
                Definition(name=f"list{i}", url="https://lists.example.com/l.txt", every_hours=24)
            ),
        )
        for i in range(count)
    )
    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.object(module, "connect", _connect))
        stack.enter_context(mock.patch.object(module, "load_environment", return_value=None))
        stack.enter_context(mock.patch.object(module, "actor_name", return_value="admin"))
        stack.enter_context(mock.patch.object(module, "_public_key", return_value=object()))
        stack.enter_context(mock.patch.object(module, "_queue", side_effect=_queued))
        return int(module._run(args, lambda _c: module.Plan(changes, ()), sleep=lambda _s: None))


def _profile(count: int, args: argparse.Namespace) -> int:
    module = profile_apply
    changes = tuple(module.Change(module.DNS, f"profile{i}", "apply", 1) for i in range(count))
    settings = mock.Mock(dns_profiles_public_key="key", management_writes=True)
    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.object(module, "connect", _connect))
        stack.enter_context(mock.patch.object(module, "load_environment", return_value=None))
        stack.enter_context(mock.patch.object(module, "actor_name", return_value="admin"))
        stack.enter_context(mock.patch.object(module, "read_file", return_value={}))
        stack.enter_context(mock.patch.object(module.config, "load", return_value=settings))
        stack.enter_context(mock.patch.object(module, "read_public_key", return_value=object()))
        stack.enter_context(mock.patch.object(module, "KINDS", ()))
        stack.enter_context(mock.patch.object(module, "standing_of", return_value={}))
        stack.enter_context(mock.patch.object(module, "confirmed_servers", return_value=[]))
        stack.enter_context(
            mock.patch.object(module, "plan", return_value=module.Plan(changes, ()))
        )
        stack.enter_context(mock.patch.object(module, "_queue", side_effect=_queued))
        args.file, args.replace, args.prune = "profiles.yaml", [], False
        return int(module.command_apply(args, sleep=lambda _s: None))


@contextlib.contextmanager
def _connect(_environment: object) -> Iterator[Any]:
    yield mock.MagicMock()


QUEUED: list[Any] = []


def _queued(*_args: Any, **_kwargs: Any) -> Any:
    QUEUED.append(1)
    return mock.Mock(id=7)


TOOLS = (
    Tool("haprion-path-lists", _path_list),
    Tool("haprion-blocklists", _blocklist),
    Tool("haprion-profiles", _profile),
)


class ARunThatDoesNotWait(unittest.TestCase):
    def run_tool(
        self, tool: Tool, count: int, *, wait: float, json_output: bool = False, check: bool = False
    ) -> tuple[int, str, str]:
        QUEUED.clear()
        args = argparse.Namespace(json=json_output, check=check, wait=wait)
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch("haprion_ui.db.job_state", return_value="pending"),
            mock.patch("haprion_ui.db.profile_jobs", return_value=[]),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            code = tool.run(count, args)
        return code, out.getvalue(), err.getvalue()

    def test_a_queued_job_is_exit_zero_with_its_id_and_state_and_no_error(self) -> None:
        for tool in TOOLS:
            with self.subTest(tool=tool.name):
                code, out, err = self.run_tool(tool, 1, wait=0)
                self.assertEqual(code, exit_codes.OK, err)
                self.assertEqual(err, "")
                self.assertIn("queued", out)
                self.assertIn("job 7, pending", out)
                self.assertEqual(len(QUEUED), 1)

    def test_in_json_it_is_done_with_the_job_and_its_state(self) -> None:
        for tool in TOOLS:
            with self.subTest(tool=tool.name):
                code, out, err = self.run_tool(tool, 1, wait=0, json_output=True)
                self.assertEqual(code, exit_codes.OK, err)
                document = json.loads(out)
                self.assertEqual(document["outcome"], "done")
                (entry,) = document["result"]["jobs"]
                self.assertEqual((entry["job"], entry["state"]), (7, "pending"))

    def test_several_changes_are_refused_before_anything_is_queued(self) -> None:
        for tool in TOOLS:
            for json_output in (False, True):
                with self.subTest(tool=tool.name, json=json_output):
                    code, out, err = self.run_tool(tool, 2, wait=0, json_output=json_output)
                    self.assertEqual(code, exit_codes.USAGE)
                    self.assertEqual(QUEUED, [])
                    self.assertIn("--wait 0", err)
                    if json_output:
                        document = json.loads(out)
                        self.assertEqual(document["outcome"], "failed")
                        self.assertEqual(document["error"]["code"], "bad_input")

    def test_a_check_queues_nothing_and_is_not_refused(self) -> None:
        for tool in TOOLS:
            with self.subTest(tool=tool.name):
                code, _out, err = self.run_tool(tool, 2, wait=0, check=True)
                self.assertEqual(code, exit_codes.OK, err)
                self.assertEqual(QUEUED, [])

    def test_a_wait_that_runs_out_is_still_a_failure(self) -> None:
        for tool in TOOLS:
            with self.subTest(tool=tool.name):
                code, _out, err = self.run_tool(tool, 1, wait=0.01)
                self.assertEqual(code, exit_codes.FAILED)
                self.assertIn("still pending", err)


if __name__ == "__main__":
    unittest.main()
