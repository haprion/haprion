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
from unittest import mock

from fastapi.testclient import TestClient

from haprion_ui.db import AuditEvent
from tests.test_login import LoginTestCase, configuration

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
    ("pages/dashboard.py", "cluster"): "looked up",
    ("pages/dashboard.py", "from"): "filter",
    ("pages/dashboard.py", "job"): "number",
    ("pages/dashboard.py", "not_held"): "number",
    ("pages/dashboard.py", "open"): "number",
    ("pages/dashboard.py", "page"): "number",
    ("pages/dashboard.py", "published"): "looked up",
    ("pages/dashboard.py", "q"): "filter",
    ("pages/dashboard.py", "size"): "choice",
    ("pages/dashboard.py", "to"): "filter",
    ("pages/dashboard.py", "view"): "choice",
    ("pages/dashboard.py", "who"): "filter",
    ("pages/profiles.py", "removed"): "looked up",
    ("pages/proxies.py", "blocked"): "looked up",
    ("pages/proxies.py", "discarded"): "looked up",
    ("pages/proxies.py", "focus"): "looked up",
    ("pages/proxies.py", "from"): "looked up",
    ("pages/proxies.py", "open"): "looked up",
    ("pages/proxies.py", "path"): "filter",
    ("pages/proxies.py", "saved"): "flag",
    ("pages/proxies.py", "servers"): "looked up",
    ("pages/proxies.py", "to"): "filter",
    ("pages/proxies.py", "traffic"): "choice",
    ("pages/proxies.py", "variant"): "choice",
    ("pages/settings.py", "address"): "filter",
    ("pages/settings.py", "creating"): "looked up",
    ("pages/settings.py", "done"): "looked up",
    ("pages/settings.py", "ended"): "number",
    ("pages/settings.py", "joined"): "flag",
    ("pages/settings.py", "switched"): "looked up",
    ("pages/sign_in.py", "changed"): "flag",
    ("pages/sign_in.py", "code"): "state",
    ("pages/sign_in.py", "error"): "state",
    ("pages/sign_in.py", "error_description"): "state",
    ("pages/sign_in.py", "state"): "state",
    ("pages/tls_profiles.py", "from"): "looked up",
    ("pages/traffic.py", "cluster"): "looked up",
    ("pages/traffic.py", "from"): "filter",
    ("pages/traffic.py", "object"): "looked up",
    ("pages/traffic.py", "q"): "filter",
    ("pages/traffic.py", "show"): "choice",
    ("pages/traffic.py", "status"): "filter",
    ("pages/traffic.py", "to"): "filter",
    ("pages/traffic.py", "traffic"): "choice",
    ("pages/traffic.py", "view"): "choice",
    ("pages/traffic.py", "waf"): "choice",
    ("sorting.py", "sort"): "choice",
    ("waf_work.py", "cluster"): "looked up",
    ("waf_work.py", "covered_field"): "looked up",
    ("waf_work.py", "covered_path"): "looked up",
    ("waf_work.py", "covered_rule"): "looked up",
    ("waf_work.py", "in"): "looked up",
    ("waf_work.py", "saved"): "looked up",
    ("waf_work.py", "show"): "choice",
}
KINDS = {"looked up", "choice", "number", "flag", "filter", "state"}

READ = re.compile(
    r"""(?:(?<![.\w])(?:query|values)|request\.query_params)"""
    r"""\s*\.\s*(?:get|getlist)\(\s*["']([A-Za-z_-]+)["']"""
)


def read_by_the_pages() -> set[tuple[str, str]]:
    found = set()
    for path in sorted(SOURCE.rglob("*.py")):
        relative = path.relative_to(SOURCE).as_posix()
        if not (relative.startswith("pages/") or relative in ("sorting.py", "waf_work.py")):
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
            for name in ("object", "rule", "field", "path", "reason", "scope", "chosen_path")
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


if __name__ == "__main__":
    unittest.main()
