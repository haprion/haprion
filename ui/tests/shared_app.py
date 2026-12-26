"""One application for the tests that ask for the same configuration.

Building it - some two hundred routes, and the framework's analysis of each -
took about 0.6 s, and nearly every page test built its own: most of the
interface suite's time (measured 26-12-26). A test borrows one here and gives
it back when it ends.

What makes that safe is that the application keeps next to nothing between two
requests: its configuration is frozen and its route builders hold no state.
What it does keep is checked when it comes back - `app.state`, the API's state
and its two semaphores - and a test that left any of it changed fails, by name,
rather than the test that borrows it next. It is nobody else's until then; the
same test, opening one client after another, has the same one each time.

An application holds the functions its routes were built with. One built under
a `mock.patch` of such a function would carry that mock into the next test, and
one built before the patch would never call the mock. Both are refused when the
application is borrowed; that test builds its own with `create_app`.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import threading
import unittest
from collections import OrderedDict
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest import mock

from haprion_ui import api
from haprion_ui.app import create_app
from haprion_ui.config import Config

#
# Applications nobody has at the moment, the latest given back last. A
# configuration only one test names is never asked for again, so the oldest go
# rather than every one being kept.
#
KEPT = 6
_idle: OrderedDict[int, tuple[Config, Any]] = OrderedDict()
#
# And those a test has, by the test itself: two tests of one name compare equal.
#
_lent: dict[tuple[int, Config], Any] = {}


def directory(test: unittest.TestCase, name: str = "test") -> Path:
    """An empty directory for a configuration to name, this test's until it ends.

    The same path every time in one process: a random name in a configuration
    makes it one no other test has, and its application one nobody borrows
    again. One that needs two names them apart; the same name twice is refused,
    as the first is still there.
    """

    path = Path(tempfile.gettempdir()) / f"haprion-{name}-{os.getpid()}"
    path.mkdir(mode=0o700)
    test.addCleanup(shutil.rmtree, path)
    return path


def _api_of(app: Any) -> Any:
    return next(route.app for route in app.routes if getattr(route, "path", "") == api.PREFIX)


def _kept(app: Any) -> dict[str, Any]:
    """What the application holds between requests, as a value two moments can be compared by.

    The pool is not among it: the lifespan opens one at each start.
    """

    found: dict[str, Any] = {}
    for name, part in (("app", app), ("api", _api_of(app))):
        for key, value in part.state._state.items():
            if key == "pool":
                continue
            free = value._value if isinstance(value, threading.Semaphore) else None
            found[f"{name}.state.{key}"] = (id(value), free)
        found[f"{name}.dependency_overrides"] = dict(part.dependency_overrides)
        found[f"{name}.exception_handlers"] = dict(part.exception_handlers)
        found[f"{name}.user_middleware"] = list(part.user_middleware)
        found[f"{name}.routes"] = [id(route) for route in part.routes]
    return found


def _routes(routes: Any) -> Iterator[Any]:
    """Every route, through the routers included and the applications mounted."""

    for route in routes:
        yield route
        included = getattr(route, "original_router", None)
        if included is not None:
            yield from _routes(included.routes)
        elif not hasattr(route, "methods"):
            yield from _routes(getattr(getattr(route, "app", None), "routes", ()))


def _functions(app: Any) -> Iterator[Any]:
    """Every function the routes were built with: the handlers, and what they depend on."""

    for route in _routes(app.routes):
        waiting = [found for found in (getattr(route, "dependant", None),) if found is not None]
        while waiting:
            dependant = waiting.pop()
            waiting.extend(dependant.dependencies)
            if dependant.call is not None:
                yield dependant.call
        for holder in (
            route,
            getattr(route, "original_router", None),
            getattr(route, "include_context", None),
        ):
            for dependency in getattr(holder, "dependencies", None) or ():
                yield dependency.dependency


def _patched(app: Any) -> str | None:
    """A function the application was built with and a test has replaced, or None."""

    for function in _functions(app):
        if isinstance(function, mock.NonCallableMock):
            return repr(function)
        name = getattr(function, "__qualname__", "")
        module = sys.modules.get(getattr(function, "__module__", None) or "")
        if module is None or not name or "." in name:
            continue
        if getattr(module, name, function) is not function:
            return f"{module.__name__}.{name}"
    return None


def _taken(config: Config) -> Any:
    for key in reversed(_idle):
        if _idle[key][0] == config:
            return _idle.pop(key)[1]
    return create_app(config)


def borrow(test: unittest.TestCase, config: Config) -> Any:
    """An application for `config`, this test's until it ends."""

    mine = (id(test), config)
    lent = _lent.get(mine)
    app = _taken(config) if lent is None else lent
    replaced = _patched(app)
    if replaced is not None:
        raise AssertionError(
            f"{replaced} is patched, and the application's routes were built with it: "
            "build this test's own with create_app"
        )
    if lent is not None:
        return app
    before = _kept(app)
    _lent[mine] = app

    def give_back() -> None:
        del _lent[mine]
        after = _kept(app)
        changed = sorted(
            key for key in before.keys() | after.keys() if before.get(key) != after.get(key)
        )
        if changed:
            raise AssertionError(
                f"the test left {', '.join(changed)} changed in the application the next test borrows"
            )
        #
        # A request that outlives its test finds no pool here, rather than the next test's.
        #
        for part in (app, _api_of(app)):
            part.state._state.pop("pool", None)
        _idle[id(app)] = (config, app)
        while len(_idle) > KEPT:
            _idle.popitem(last=False)

    test.addCleanup(give_back)
    return app
