"""A run over several lists does what it printed, or stops (review 26-12-01, A3).

`haprion-path-lists apply` and `haprion-blocklists apply` plan every list,
then queue one job at a time and wait for it. A list another hand created,
changed or removed during that wait was taken as it then was: a planned
`create` updated someone else's list, a `replace` created one that had been
removed, a `remove` took a revision nobody had looked at. Each step now
carries the revision it was planned from and stops on any other.
"""

from __future__ import annotations

import argparse
import contextlib
import functools
import io
import unittest
from collections.abc import Callable, Iterator
from dataclasses import replace
from types import ModuleType
from typing import Any
from unittest import mock

from haprion import exit_codes, path_lists
from haprion.blocklists import Definition

from haprion_ui import blocklist_apply, db, path_list_apply
from tests.test_blocklist_view import blocklist_row
from tests.test_path_list_view import list_row


class Kind:
    """One list type's command, rows and form functions, as the harness drives them."""

    def __init__(self, module: ModuleType, form: str, read: str, row: Callable[..., Any]):
        self.module, self.form, self.read, self.row = module, form, read, row

    def change(self, name: str, action: str, revision: int | None) -> Any:
        wanted: Any = None
        if action in ("create", "replace"):
            if self.module is path_list_apply:
                wanted = path_lists.path_list(name, ["/.env"])
            else:
                wanted = blocklist_apply.Wanted(
                    Definition(name=name, url="https://lists.example.com/l.txt", every_hours=24)
                )
        return self.module.Change(name, action, wanted, revision=revision)


KINDS = (
    Kind(path_list_apply, "haprion_ui.path_list_form", "haprion_ui.db.path_list", list_row),
    Kind(blocklist_apply, "haprion_ui.blocklist_form", "haprion_ui.db.blocklist", blocklist_row),
)


class ThePlanHolds(unittest.TestCase):
    def run_plan(
        self,
        kind: Kind,
        changes: list[Any],
        rows: dict[str, Any],
        during_first_job: Callable[[dict[str, Any]], None] | None = None,
        *,
        remove: str = "",
    ) -> tuple[int, str, list[tuple[str, str]]]:
        """Run `changes` against `rows`; `during_first_job` edits the rows while job 1 waits.

        `remove` runs the command itself for that name, which makes its own plan.
        """

        called: list[tuple[str, str]] = []
        jobs = iter(range(1, 100))

        def queued(action: str) -> Callable[..., db.Job]:
            def queue(_connection: object, item: Any, *args: Any, **kwargs: Any) -> Any:
                name = item.name if hasattr(item, "name") else item.definition.name
                called.append((action, name))
                return mock.Mock(id=next(jobs))

            return queue

        waited: list[int] = []

        def finished(_connection: object, job_id: int, **kwargs: Any) -> tuple[str, str]:
            waited.append(job_id)
            if len(waited) == 1 and during_first_job is not None:
                during_first_job(rows)
            return "done", ""

        @contextlib.contextmanager
        def connect(_environment: object) -> Iterator[Any]:
            yield mock.MagicMock()

        the_plan = kind.module.Plan(tuple(changes), ())
        args = argparse.Namespace(json=False, check=False, wait=1.0, name=remove)
        out = io.StringIO()
        with contextlib.ExitStack() as stack:
            for target, value in (
                (f"{kind.module.__name__}.connect", connect),
                (f"{kind.module.__name__}.load_environment", lambda: None),
                (f"{kind.module.__name__}.actor_name", lambda: "admin"),
                (kind.read, lambda _c, name: rows.get(name)),
                ("haprion_ui.job_wait.finished", finished),
            ):
                stack.enter_context(mock.patch(target, side_effect=value))
            for action, function in (
                ("save", "save"),
                ("remove", "remove"),
                ("apply", "apply_again"),
            ):
                stack.enter_context(
                    mock.patch(f"{kind.form}.{function}", side_effect=queued(action))
                )
            if kind.module is blocklist_apply:
                stack.enter_context(
                    mock.patch.object(blocklist_apply, "_public_key", return_value=object())
                )
            stack.enter_context(contextlib.redirect_stdout(out))
            stack.enter_context(contextlib.redirect_stderr(out))
            if remove:
                code = kind.module.command_remove(args, sleep=lambda _s: None)
            else:
                code = kind.module._run(args, lambda _c: the_plan, sleep=lambda _s: None)
        return code, out.getvalue(), called

    def test_an_undisturbed_run_does_every_step(self) -> None:
        for kind in KINDS:
            with self.subTest(kind=kind.module.__name__):
                rows = {"b": kind.row(name="b", revision=1)}
                code, _, called = self.run_plan(
                    kind, [kind.change("a", "create", None), kind.change("b", "replace", 1)], rows
                )
                self.assertEqual(code, exit_codes.OK)
                self.assertEqual(called, [("save", "a"), ("save", "b")])

    def test_a_list_that_moved_during_the_wait_stops_the_run(self) -> None:
        def created(rows: dict[str, Any], kind: Kind) -> None:
            rows["b"] = kind.row(name="b", revision=4)

        def changed(rows: dict[str, Any], kind: Kind) -> None:
            rows["b"] = replace(rows["b"], revision=2)

        def removed(rows: dict[str, Any], kind: Kind) -> None:
            del rows["b"]

        for kind in KINDS:
            for action, planned, before, move, said in (
                ("create", None, False, created, "b was created after the plan was made"),
                ("replace", 1, True, removed, "b was removed after the plan was made"),
                (
                    "replace",
                    1,
                    True,
                    changed,
                    "b changed after the plan was made (revision 1, now 2)",
                ),
                (
                    "remove",
                    1,
                    True,
                    changed,
                    "b changed after the plan was made (revision 1, now 2)",
                ),
                (
                    "apply",
                    1,
                    True,
                    changed,
                    "b changed after the plan was made (revision 1, now 2)",
                ),
            ):
                with self.subTest(kind=kind.module.__name__, action=action, move=move.__name__):
                    rows = {"b": kind.row(name="b", revision=1)} if before else {}
                    code, out, called = self.run_plan(
                        kind,
                        [
                            kind.change("a", "create", None),
                            kind.change("b", action, planned),
                            kind.change("c", "create", None),
                        ],
                        rows,
                        functools.partial(move, kind=kind),
                    )
                    self.assertEqual(code, exit_codes.PARTIAL)
                    self.assertEqual(called, [("save", "a")])
                    self.assertIn(said, out)
                    self.assertIn("a: job 1 done", out)
                    self.assertIn("not started: b, c", out)

    def test_a_first_step_that_moved_changes_nothing(self) -> None:
        for kind in KINDS:
            with self.subTest(kind=kind.module.__name__):
                rows = {"b": kind.row(name="b", revision=3)}
                code, out, called = self.run_plan(kind, [kind.change("b", "remove", 2)], rows)
                self.assertEqual(code, exit_codes.BLOCKED)
                self.assertEqual(called, [])
                self.assertIn("revision 2, now 3", out)

    def test_remove_takes_the_list_it_read_and_one_already_gone_is_no_change(self) -> None:
        """Both commands planned the step without its revision, and refused every list there was."""

        for kind in KINDS:
            with self.subTest(kind=kind.module.__name__):
                rows = {"b": kind.row(name="b", revision=3)}
                code, out, called = self.run_plan(kind, [], rows, remove="b")
                self.assertEqual(code, exit_codes.OK, out)
                self.assertEqual(called, [("remove", "b")])
                code, out, called = self.run_plan(kind, [], rows, remove="gone")
                self.assertEqual((code, called), (exit_codes.OK, []), out)

    def test_a_step_on_a_stored_list_cannot_be_planned_without_its_revision(self) -> None:
        for kind in KINDS:
            for action in ("replace", "apply", "remove"):
                with (
                    self.subTest(kind=kind.module.__name__, action=action),
                    self.assertRaises(ValueError),
                ):
                    kind.change("b", action, None)
            with self.assertRaises(ValueError):
                kind.change("b", "create", 1)

    def test_the_plan_records_the_revision_it_read(self) -> None:
        stored = {"b": list_row(name="b", revision=7), "gone": list_row(name="gone", revision=2)}
        found = [path_lists.path_list("a", ["/.env"]), path_lists.path_list("b", ["/.git"])]
        planned = path_list_apply.plan(found, stored, {}, prune=True)
        self.assertEqual(
            [(change.name, change.action, change.revision) for change in planned.changes],
            [("a", "create", None), ("b", "replace", 7), ("gone", "remove", 2)],
        )


if __name__ == "__main__":
    unittest.main()
