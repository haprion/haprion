"""Nothing a page says of the system is text out of the address (P3-11, O1-P3-4).

An address is anybody's to write, so a page that says "the draft for X was
discarded" from `?discarded=X` says what the sender wants. A value from the
address is looked up (the page says its own), compared, or drawn only where it
is the person's own filter or form input. Every query parameter the pages read
is listed here with which of those it is; a new one fails the count until it is
sorted.
"""

from __future__ import annotations

import re
import unittest
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast
from unittest import mock

from fastapi.testclient import TestClient

from haprion_ui import auth, db, features
from haprion_ui.db import AuditEvent
from tests import shared_app
from tests.test_bmc_page import BmcPageTestCase
from tests.test_editor_page import EditorTestCase
from tests.test_login import ForwardedClient, LoginTestCase, configuration
from tests.test_route_roles import concrete, form, routes

SOURCE = Path(__file__).resolve().parents[1] / "src" / "haprion_ui"

#
# How each parameter reaches the page. `looked up`: said only as the page's own
# data has it (a cluster, an ID, a table of texts, a record of what was done).
# `choice`: compared with a fixed set; the answer is the page's own wording.
# `number`: digits only. `flag`: equals one value, and a fixed text follows.
# `filter`: the person's own filter or form value, drawn back into the field or
# the label of the filter that is applied, and never as a statement about the
# system. `state`: a sign-in's own state, answered only to the browser that
# started it.
#
HOW: dict[tuple[str, str], str] = {
    ("object_page.py", "from"): "filter",
    ("object_page.py", "to"): "filter",
    ("object_page.py", "traffic"): "choice",
    ("pages/certificate_bmc.py", "do"): "choice",
    ("pages/certificates.py", "bmc"): "filter",
    ("pages/certificates.py", "domain"): "filter",
    ("pages/certificates.py", "dns_profile"): "filter",
    ("pages/certificates.py", "for"): "choice",
    ("pages/certificates.py", "kind"): "choice",
    ("pages/certificates.py", "key_type"): "filter",
    ("pages/certificates.py", "method"): "filter",
    ("pages/certificates.py", "name"): "filter",
    ("pages/certificates.py", "names"): "filter",
    ("pages/certificates.py", "ndes_profile"): "filter",
    ("pages/certificates.py", "open"): "looked up",
    ("pages/certificates.py", "receiver"): "looked up",
    ("pages/certificates.py", "view"): "choice",
    ("pages/dashboard.py", "base"): "looked up",
    ("pages/dashboard.py", "cluster"): "looked up",
    ("pages/dashboard.py", "diagnostics"): "flag",
    ("pages/dashboard.py", "from"): "filter",
    ("pages/dashboard.py", "job"): "number",
    ("pages/dashboard.py", "narrow"): "flag",
    ("pages/dashboard.py", "not_held"): "number",
    ("pages/dashboard.py", "open"): "number",
    ("pages/dashboard.py", "page"): "number",
    ("pages/dashboard.py", "proxy"): "looked up",
    ("pages/dashboard.py", "published"): "looked up",
    ("pages/dashboard.py", "q"): "filter",
    ("pages/dashboard.py", "size"): "choice",
    ("pages/dashboard.py", "to"): "filter",
    ("pages/dashboard.py", "view"): "choice",
    ("pages/dashboard.py", "who"): "filter",
    ("pages/panel.py", "cluster"): "looked up",
    ("pages/panel.py", "of"): "flag",
    ("pages/panel.py", "part"): "looked up",
    ("pages/panel.py", "to"): "looked up",
    ("pages/profiles.py", "removed"): "looked up",
    ("pages/proxies.py", "blocked"): "looked up",
    ("pages/proxies.py", "discarded"): "looked up",
    ("pages/proxies.py", "focus"): "looked up",
    ("pages/proxies.py", "from"): "looked up",
    ("pages/proxies.py", "open"): "looked up",
    ("pages/proxies.py", "path"): "filter",
    ("pages/proxies.py", "saved"): "flag",
    ("pages/proxies.py", "servers"): "looked up",
    ("pages/proxies.py", "variant"): "choice",
    ("pages/settings.py", "address"): "filter",
    ("pages/settings.py", "creating"): "looked up",
    ("pages/settings.py", "done"): "looked up",
    ("pages/settings.py", "ended"): "number",
    ("pages/settings.py", "joined"): "flag",
    ("pages/sign_in.py", "changed"): "flag",
    ("pages/proxies.py", "server"): "looked up",
    ("pages/sign_in.py", "code"): "state",
    ("pages/sign_in.py", "error"): "state",
    ("pages/sign_in.py", "error_description"): "state",
    ("pages/sign_in.py", "state"): "state",
    ("pages/tls_profiles.py", "from"): "looked up",
    ("pages/traffic.py", "cluster"): "looked up",
    ("pages/traffic.py", "from"): "filter",
    ("pages/traffic.py", "judged"): "flag",
    ("pages/traffic.py", "q"): "filter",
    ("pages/traffic.py", "show"): "choice",
    ("pages/traffic.py", "status"): "filter",
    ("pages/traffic.py", "to"): "filter",
    ("pages/traffic.py", "traffic"): "choice",
    ("pages/traffic.py", "view"): "choice",
    ("pages/traffic.py", "waf"): "choice",
    ("pages/virtual_patching.py", "find"): "filter",
    ("sorting.py", "sort"): "choice",
    ("traffic_log_scope.py", "object"): "looked up",
    ("waf_work.py", "cluster"): "looked up",
    ("waf_work.py", "covered_field"): "looked up",
    ("waf_work.py", "covered_path"): "looked up",
    ("waf_work.py", "covered_rule"): "looked up",
    ("waf_work.py", "in"): "looked up",
    ("waf_work.py", "only"): "flag",
    ("waf_work.py", "saved"): "looked up",
    ("waf_work.py", "show"): "choice",
}
# Modules beside `pages/` that read the address on a page's behalf.
WITH_THE_PAGES = {"object_page.py", "sorting.py", "traffic_log_scope.py", "waf_work.py"}
KINDS = {"looked up", "choice", "number", "flag", "filter", "state"}

READ = re.compile(
    r"""(?:(?<![.\w])(?:query|values)|request\.query_params)"""
    r"""\s*\.\s*(?:get|getlist)\(\s*["']([A-Za-z_-]+)["']"""
)


def read_by_the_pages() -> set[tuple[str, str]]:
    found = set()
    for path in sorted(SOURCE.rglob("*.py")):
        relative = path.relative_to(SOURCE).as_posix()
        if not (relative.startswith("pages/") or relative in WITH_THE_PAGES):
            continue
        for name in READ.findall(path.read_text()):
            found.add((relative, name))
    return found


class EveryQueryParameterIsSorted(unittest.TestCase):
    def test_the_pages_read_exactly_the_parameters_listed(self) -> None:
        read = read_by_the_pages()
        # `values` is the Allow and Edit dialogs' own form or address; both are checked as input.
        read.discard(("waf_work.py", "csrf_token"))
        form_only = {
            ("waf_work.py", name)
            for name in (
                "object",
                "rule",
                "patch",
                "field",
                "path",
                "reason",
                "scope",
                "chosen_path",
            )
        }
        read -= form_only
        self.assertEqual(sorted(read - set(HOW)), [], "a parameter nobody has sorted")
        self.assertEqual(sorted(set(HOW) - read), [], "a listed parameter nothing reads")
        self.assertEqual(set(HOW.values()) - KINDS, set())


class WhatTheAddressSays(LoginTestCase):
    def demo_client(self) -> TestClient:
        client = self.client(replace(configuration(), demo_fixture=True))
        self.sign_in(client)
        return client

    def event(self, actor: str, name: str) -> AuditEvent:
        return AuditEvent(
            id=1,
            at=datetime(2026, 12, 18, 12, 0, tzinfo=UTC),
            actor=actor,
            action="discard_draft",
            cluster="alpha",
            request_id=None,
            detail={"object": name, "stage": "draft"},
        )

    def test_a_discard_is_said_only_for_the_one_the_record_shows(self) -> None:
        said = "The draft for {} was discarded."
        for link, rows, name in (
            ("/proxies?discarded=console", [self.event("operator", "console")], "console"),
            ("/proxies?discarded=forged-one", [], "forged-one"),
            ("/proxies?discarded=forged-two", [self.event("operator", "other")], "forged-two"),
            ("/proxies?discarded=%3Cb%3Ex%3C%2Fb%3E", [], "<b>x</b>"),
        ):
            with (
                self.subTest(link=link),
                mock.patch("haprion_ui.db.audit_events", return_value=rows),
            ):
                text = self.demo_client().get(link).text
                self.assertEqual(said.format(name) in text, name == "console")
                self.assertNotIn("forged", text if name != "console" else "")
        # What is asked of the record: this person, a moment ago, this name.
        with mock.patch("haprion_ui.db.audit_events", return_value=[]) as asked:
            self.demo_client().get("/proxies?discarded=console")
        self.assertEqual(asked.call_args.kwargs["actor"], "operator")
        self.assertEqual(asked.call_args.kwargs["search"], "console")
        self.assertIsNotNone(asked.call_args.kwargs["since"])
        # Nothing is asked of the record without one.
        with mock.patch("haprion_ui.db.audit_events") as untouched:
            self.demo_client().get("/proxies")
        untouched.assert_not_called()


MARK = "ZzMarkQ9Text"
INPUT_VALUE = re.compile(r'\bvalue="[^"]*ZzMarkQ9Text[^"]*"')
#
# The way back to the panel's rack has the person's own filter in its address (B641).
# That is a link and not a sentence, and it leads to that one page only.
#
OWN_FILTER = re.compile(r'\bhref="/panel\?q=ZzMarkQ9Text(?:&amp;[^"]*)?"')
#
# So have the header's button to the same page in the other view, and the links
# from the panel that lead back to it (B642).
#
SAME_PAGE = re.compile(
    r'\bhref="(?:/view/(?:panel|classic)\?to=%2F|/proxies/[a-z]+/new\?back=%2Fpanel%3F)[^"]*"'
)


def marked(route: Any, which: str) -> str:
    """The route's path with the marker in the parameter `which`, and a plausible value in the others."""

    numbers = {
        parameter.name
        for parameter in route.dependant.path_params
        if parameter.field_info.annotation is int
    }
    return re.sub(
        r"\{([^}]+)\}",
        lambda found: MARK if found[1] == which else "1" if found[1] in numbers else "alpha",
        route.path,
    )


def text_parameters(route: Any) -> list[str]:
    """The path parameters that take text, as the walk asks each in turn."""

    return [
        parameter.name
        for parameter in route.dependant.path_params
        if parameter.field_info.annotation is not int
    ]


class NoRoutePutsTextOutOfTheAddressInTheSystemsMouth(BmcPageTestCase, EditorTestCase):
    """O2-P3-1: every route, asked with a marker in each path parameter that takes text, answers
    without it: a page says what it has looked up, not what the address says."""

    def walking_client(self) -> ForwardedClient:
        # An unmocked corner of the fixture answers 500 and says nothing: the walk goes on.
        self.writing_client()
        self.switches = {
            features.VIRTUAL_PATCHING: db.FeatureSwitch(
                features.VIRTUAL_PATCHING, True, {}, datetime.now(UTC), None
            )
        }
        config = replace(
            configuration(),
            management_writes=True,
            clusters=("alpha", "beta"),
            dns_profiles_public_key=self.public_path,
        )
        client = ForwardedClient(
            shared_app.borrow(self, config),
            base_url="https://manager.example.com",
            raise_server_exceptions=False,
        )
        client.__enter__()
        self.addCleanup(client.__exit__, None, None, None)
        self.sign_in(client)
        #
        # What each of these reads is a lookup by the name in the address; with none to find the
        # walk reaches the page's own answer for a name it does not have.
        #
        for lookup in (
            "blocklist",
            "path_list",
            "account_row",
            "dns_profile",
            "ndes_profile",
            "job_for_key",
        ):
            patch = mock.patch(f"haprion_ui.db.{lookup}", return_value=None)
            patch.start()
            self.addCleanup(patch.stop)
        return client

    def test_no_answer_repeats_a_query_parameter(self) -> None:
        """O3-F1: every GET route, asked with the marker in every query parameter the pages read,
        answers without it outside the person's own input fields."""

        client = self.walking_client()
        names = sorted({name for _, name in read_by_the_pages()})
        # Some name is read by the Allow and Edit dialogs' own form only; asking is harmless.
        self.assertGreater(len(names), 40)
        query = "&".join(f"{name}={MARK}" for name in names)
        said: dict[str, int] = {}
        tried = 0
        for route in routes(cast(Any, client.app).routes, []):
            if "GET" not in route.methods:
                continue
            path = concrete(route)
            answer = client.get(f"{path}?{query}", follow_redirects=False)
            tried += 1
            spoken = SAME_PAGE.sub("", OWN_FILTER.sub("", INPUT_VALUE.sub("", answer.text)))
            if MARK in spoken or MARK in answer.headers.get("location", ""):
                said[f"GET {route.path}"] = answer.status_code
        self.assertGreater(tried, 40)
        self.assertEqual(said, {})

    def test_no_answer_repeats_a_path_parameter(self) -> None:
        client = self.walking_client()
        token = auth.csrf_token(client.cookies[auth.SESSION_COOKIE])
        tried: dict[str, set[str]] = {}
        said: dict[str, str] = {}
        failed: dict[str, int] = {}
        for route in routes(cast(Any, client.app).routes, []):
            for which in text_parameters(route):
                for method in sorted(route.methods - {"HEAD", "OPTIONS"}):
                    data, files = form(route, token)
                    answer = client.request(
                        method,
                        marked(route, which),
                        data=data if method != "GET" else None,
                        files=files or None if method != "GET" else None,
                        follow_redirects=False,
                    )
                    tried.setdefault(route.path, set()).add(method)
                    # A route the fixture cannot answer says nothing and proves nothing (O3-F3).
                    failed[f"{method} {route.path} {which}"] = answer.status_code
                    # The form drawn again for a name that is gone keeps it as the value of its own
                    # field; the page does not say it.
                    spoken = SAME_PAGE.sub("", INPUT_VALUE.sub("", answer.text))
                    if MARK in spoken or MARK in answer.headers.get("location", ""):
                        said[f"{method} {route.path} {which}"] = str(answer.status_code)
        self.assertGreater(len(tried), 40)
        self.assertEqual({key: code for key, code in failed.items() if code >= 500}, {})
        self.assertEqual(said, {})


if __name__ == "__main__":
    unittest.main()
