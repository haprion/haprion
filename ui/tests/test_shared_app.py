"""The application tests share comes back as it was, or the test that changed it fails."""

from __future__ import annotations

import unittest
from dataclasses import replace
from typing import Any
from unittest import mock

from fastapi import FastAPI

from haprion_ui import access, api
from haprion_ui.api import clusters
from tests import shared_app
from tests.test_login import LoginTestCase, configuration


class Borrowing(unittest.TestCase):
    def setUp(self) -> None:
        idle = mock.patch.object(shared_app, "_idle", type(shared_app._idle)())
        idle.start()
        self.addCleanup(idle.stop)

    def one_test(self, body: Any) -> unittest.TestResult:
        """`body` run as a test of its own, its cleanups with it."""

        class One(unittest.TestCase):
            def runTest(self) -> None:
                body(self)

        result = unittest.TestResult()
        One().run(result)
        return result

    def borrowed(self, change: Any = lambda _app: None, **config: Any) -> tuple[Any, Any]:
        """The application a test borrowed, and that test's result once it changed it."""

        found: list[Any] = []

        def body(test: unittest.TestCase) -> None:
            found.append(shared_app.borrow(test, replace(configuration(), **config)))
            change(found[0])

        result = self.one_test(body)
        return found[0], result

    def assert_refused(self, result: unittest.TestResult, words: str) -> None:
        self.assertEqual((len(result.failures), result.errors), (1, []), result.failures)
        self.assertIn(words, result.failures[0][1])

    def test_the_next_test_with_the_same_configuration_has_the_same_application(self) -> None:
        first, result = self.borrowed()
        self.assertTrue(result.wasSuccessful())
        self.assertIs(self.borrowed()[0], first)

    def test_another_configuration_is_another_application(self) -> None:
        first, _ = self.borrowed()
        second, _ = self.borrowed(management_writes=True)
        self.assertIsNot(second, first)
        self.assertTrue(second.state.config.management_writes)

    def test_one_test_has_the_same_application_each_time_it_asks(self) -> None:
        def body(test: unittest.TestCase) -> None:
            one = shared_app.borrow(test, configuration())
            test.assertIs(shared_app.borrow(test, configuration()), one)

        self.assertTrue(self.one_test(body).wasSuccessful())
        self.assertEqual((len(shared_app._idle), shared_app._lent), (1, {}))

    def test_nobody_else_has_it_until_it_is_given_back(self) -> None:
        def body(test: unittest.TestCase) -> None:
            one = shared_app.borrow(test, configuration())
            other, result = self.borrowed()
            test.assertTrue(result.wasSuccessful())
            test.assertIsNot(other, one)

        self.assertTrue(self.one_test(body).wasSuccessful())

    def test_a_directory_has_the_same_path_and_is_empty_for_each_test(self) -> None:
        found: list[Any] = []

        def body(test: unittest.TestCase) -> None:
            found.append(shared_app.directory(test))
            test.assertEqual(list(found[-1].iterdir()), [])
            (found[-1] / "left").write_text("")
            with test.assertRaises(FileExistsError):
                shared_app.directory(test)

        for _ in range(2):
            self.assertTrue(self.one_test(body).wasSuccessful())
        self.assertEqual(found[0], found[1])
        self.assertFalse(found[0].exists())

    def test_whatever_a_test_leaves_changed_fails_that_test_and_goes_no_further(self) -> None:
        changes: dict[str, Any] = {
            "app.state.config": lambda a: setattr(a.state, "config", None),
            "app.state.extra": lambda a: setattr(a.state, "extra", 1),
            "api.state.slots": lambda a: shared_app._api_of(a).state.slots.acquire(),
            "api.state.helper_calls": lambda a: shared_app._api_of(a).state.helper_calls.acquire(),
            "app.dependency_overrides": lambda a: a.dependency_overrides.update({print: print}),
            "app.exception_handlers": lambda a: a.add_exception_handler(KeyError, print),
            "app.user_middleware": lambda a: a.add_middleware(mock.Mock),
            "app.routes": lambda a: a.add_api_route("/extra", lambda: None),
        }
        for name, change in changes.items():
            with self.subTest(name):
                changed, result = self.borrowed(change)
                self.assert_refused(result, name)
                self.assertIsNot(self.borrowed()[0], changed)

    def test_the_pool_does_not_come_back_with_it(self) -> None:
        def opened(found: Any) -> None:
            found.state.pool = shared_app._api_of(found).state.pool = object()

        found, result = self.borrowed(opened)
        self.assertTrue(result.wasSuccessful())
        self.assertFalse(hasattr(found.state, "pool"))
        self.assertFalse(hasattr(shared_app._api_of(found).state, "pool"))

    def test_an_application_built_under_a_patch_of_what_it_holds_is_refused(self) -> None:
        with mock.patch.object(clusters, "cluster_list"):
            _, result = self.borrowed_or_refused()
        self.assert_refused(result, "cluster_list")

    def test_and_so_is_one_built_before_the_patch(self) -> None:
        self.borrowed()
        for module, name in (
            (clusters, "cluster_list"),
            (access, "hidden_by_a_switch"),
        ):
            with self.subTest(name), mock.patch.object(module, name):
                _, result = self.borrowed_or_refused()
                self.assert_refused(result, name)

    def borrowed_or_refused(self) -> tuple[None, unittest.TestResult]:
        return None, self.one_test(lambda test: shared_app.borrow(test, configuration()))

    def test_the_oldest_go_when_too_many_are_kept(self) -> None:
        with mock.patch.object(shared_app, "create_app", side_effect=self.small):
            for number in range(shared_app.KEPT + 2):
                self.borrowed(clusters=(f"c{number}",))
        kept = [config.clusters for config, _ in shared_app._idle.values()]
        self.assertEqual(kept, [(f"c{number}",) for number in range(2, shared_app.KEPT + 2)])

    @staticmethod
    def small(config: Any) -> Any:
        """The mounted API alone: what `borrow` reads of an application, built in a moment."""

        built = FastAPI()
        built.mount(api.PREFIX, FastAPI())
        return built


class APageAfterAnother(LoginTestCase):
    def test_a_second_client_of_the_same_application_reads_its_own_pool(self) -> None:
        first = self.client()
        self.assertIs(first.app.state.pool, self.pool)  # type: ignore[attr-defined]
        self.assertEqual(self.sign_in(first).status_code, 303)
        self.assertEqual(self.client().get("/", follow_redirects=False).status_code, 303)


if __name__ == "__main__":
    unittest.main()
