"""The same log readings in both views, and the paths through the panel."""

from __future__ import annotations

import re
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from html import unescape
from typing import Any
from unittest import mock
from urllib.parse import parse_qs, urlencode, urlsplit

from haprion_ui import auth, db, metrics, moments, traffic_logs, view_choice
from haprion_ui.config import TrafficLogs
from tests import shared_app
from tests.panel_world import document
from tests.test_login import configuration
from tests.test_panel import PanelTestCase, words
from tests.test_panel_frame import nav
from tests.test_panel_proxy_browser import ENGINE
from tests.test_waf_exceptions import part
from tests.test_waf_page import CATALOG, finding


def logged(test: Any, *, writes: bool = True) -> Any:
    test.alpha.versions[test.alpha.newest]["shop"] = document("shop", extra="waf:\n  mode: log\n")
    test.alpha.waf = ENGINE
    entry = traffic_logs.Entry(
        "alpha",
        "node-a",
        datetime.now(UTC),
        1,
        "192.0.2.1",
        "GET",
        "shop.example.com",
        "/search",
        "front",
        "shop",
        "192.0.2.10:8080",
        200,
        1,
        2,
        3,
        10,
        20,
        100,
        rule="crs:log",
        proxy="shop",
        request_id="sample",
        http="2.0",
        tls="TLSv1.3",
    )
    reading = traffic_logs.Reading((entry, replace(entry, rule="", total_time=100)), (), 0, False)
    test.enterContext(mock.patch.object(traffic_logs, "read_database", return_value=reading))
    test.enterContext(mock.patch("haprion.crs.installed_catalog", return_value=CATALOG))
    for name, result in {
        "read_cluster_frontends": [],
        "read_cluster_backends": [],
        "waf_verdicts": {},
        "waf_observed": {},
        "waf_request_count": 1,
        "waf_counted": {},
        "waf_findings": [finding()],
        "waf_finding_matched": "sample",
    }.items():
        test.enterContext(mock.patch.object(db, name, return_value=result))
    client = test.client(
        replace(
            configuration(),
            management_writes=writes,
            clusters=test.world.names,
            traffic_logs=TrafficLogs(True, shared_app.directory(test), 500),
        )
    )
    test.sign_in(client)
    return client


def link(html: str, prefix: str) -> str:
    return prefix + unescape(html.split('href="' + prefix, 1)[1].split('"', 1)[0])


class PanelLogs(PanelTestCase):
    def test_one_step_is_the_slowest_and_none_of_a_request_that_took_no_time(self) -> None:
        client = logged(self)
        client.cookies.set(view_choice.COOKIE, view_choice.PANEL, domain="manager.example.com")
        first = traffic_logs.read_database.return_value.entries[0]  # type: ignore[attr-defined]
        for times, slowest in (((0, 0, 0, 0, 0), 0), ((5, 0, 5, 0, 10), 1)):
            names = ("request_time", "queue_time", "connect_time", "response_time", "total_time")
            entry = replace(first, **dict(zip(names, times, strict=True)))
            reading = traffic_logs.Reading((entry,), (), 0, False)
            with (
                self.subTest(times=times),
                mock.patch.object(traffic_logs, "read_database", return_value=reading),
            ):
                self.assertEqual(client.get("/logs").text.count("· Slowest"), slowest)

    def test_requests(self) -> None:
        client = logged(self)
        classic = client.get("/logs").text
        client.get("/panel")
        page = client.get("/logs").text
        for pattern in (r"<thead>.*?</thead>", r"<tr data-log-row.*?</tr>"):
            self.assertEqual(
                [words(row) for row in re.findall(pattern, classic, re.S)],
                [words(row) for row in re.findall(pattern, page, re.S)],
            )
        self.assertNotIn("request-cable", classic)
        self.assertEqual(page.count('class="request-cable"'), 2)
        self.assertIn('href="#request-1" data-drawer', page)
        self.assertIn('class="slowest">Server response <b>10 ms', page)
        self.assertIn('class="slowest">Transfer <b>84 ms', page)
        self.assertIn("sample", page)

    def test_filter(self) -> None:
        client = logged(self)
        client.get("/panel")
        start = moments.picked(metrics.shown(datetime.now(UTC) - timedelta(minutes=30)))
        end = moments.picked(metrics.shown(datetime.now(UTC) - timedelta(minutes=5)))
        fields = {
            "cluster": "alpha",
            "object": "shop",
            "from": start,
            "to": end,
            "back": "/panel/alpha/shop?time=next",
        }
        page = client.get("/logs?q=lost&status=4xx&" + urlencode(fields)).text
        tabs = nav(page, "frame-tabs")
        waf = link(tabs, "/waf")
        self.assertEqual(
            parse_qs(urlsplit(waf).query),
            {k: [v] for k, v in dict(fields, view="requests").items()},
        )
        self.assertIn('name="back" value="/panel/alpha/shop?time=next"', client.get(waf).text)
        events = link(tabs, "/jobs")
        self.assertNotIn("object=", events)
        self.assertIn('name="from" value="' + start + '"', client.get(events).text)
        chart = link(tabs, "/clusters/alpha/metrics")
        self.assertTrue(parse_qs(urlsplit(chart).query)["from"][0].isdigit())
        chart_tabs = nav(client.get(chart).text, "frame-tabs")
        returned = parse_qs(urlsplit(link(chart_tabs, "/logs")).query)
        self.assertEqual(returned, {k: [v] for k, v in fields.items()})

    def test_the_proxy_s_button_stands_exactly_while_only_its_logs_are_shown(self) -> None:
        """26-12-31: the button named one proxy over another's requests."""

        client = logged(self)
        button = 'class="back-button" href="/panel/alpha/shop"'
        start = link(client.get("/panel/alpha/shop").text, "/waf?")

        def narrowed(html: str) -> bool:
            only = 'log-object-filter">Only <strong>shop</strong>' in html
            self.assertEqual(only, button in html)
            return only

        def leads(html: str, prefix: str, place: str) -> str:
            return link(html.partition(place)[2], prefix)

        tabs, views, shows = "frame-tabs", 'aria-label="WAF views"', 'aria-label="Show"'
        first = client.get(start).text
        self.assertTrue(narrowed(first))
        for place, prefix in (
            (views, "/waf?view=findings"),
            (views, "/waf?view=exceptions"),
            (views, "/waf?view=requests"),
            (shows, "/waf?view=requests"),
            (tabs, "/logs?"),
            (tabs, "/waf?"),
        ):
            with self.subTest(prefix=prefix):
                page = client.get(leads(first, prefix, place)).text
                self.assertTrue(narrowed(page))
                if "data-log-clear-filters" in page:
                    clear = page.split("data-log-clear-filters")[0].rpartition('href="')[2]
                    self.assertTrue(narrowed(client.get(unescape(clear.split('"')[0])).text))
                    self.assertRegex(page, r'<select name="cluster"[^>]* disabled')
                    self.assertIn('type="hidden" name="cluster" value="alpha"', page)
                everything = page.partition("log-object-filter")[2]
                away = client.get(
                    link(everything, "/logs?" if prefix == "/logs?" else "/waf?")
                ).text
                self.assertFalse(narrowed(away))
                if prefix == "/logs?":  # the WAF page's is also off where there is one cluster
                    self.assertNotRegex(away, r'<select name="cluster"[^>]* disabled')
        # Metrics and Events are of the cluster; the logs are the proxy's again after them.
        for prefix in ("/clusters/alpha/metrics?", "/jobs?"):
            page = client.get(leads(first, prefix, tabs)).text
            self.assertIn(button, page)
            for logs in ("/logs?", "/waf?"):
                self.assertTrue(narrowed(client.get(leads(page, logs, tabs)).text))

    def test_back(self) -> None:
        client = logged(self)
        client.get("/panel")
        for bad in (
            "//example.com",
            "https://example.com",
            "/logs\\x",
            "/logs\n",
            "/missing",
            "/logs?" + "a" * 507,
        ):
            page = client.get("/logs?cluster=alpha&object=shop&" + urlencode({"back": bad})).text
            self.assertNotIn('name="back"', page)
            self.assertIn('class="back-button" href="/panel/alpha/shop"', page)

    def test_allow_and_review(self) -> None:
        client = logged(self)
        proxy = client.get("/panel/alpha/shop").text
        requests = client.get(link(proxy, "/waf?")).text
        findings = client.get(link(requests, "/waf?view=findings")).text
        allow = link(findings, "/waf/allow?")
        self.assertIn("data-drawer", findings.split('href="/waf/allow?', 1)[1].split(">", 1)[0])
        form = client.get(allow).text
        action = unescape(form.split('method="post" action="/waf/allow', 1)[1].split('"', 1)[0])
        saved = client.post(
            "/waf/allow" + action,
            data={
                "csrf_token": auth.csrf_token(client.cookies[auth.SESSION_COOKIE]),
                "cluster": "alpha",
                "object": "shop",
                "rule": "942100",
                "field": "ARGS:q",
                "path": "/search",
                "chosen_path": "/search",
                "scope": "field_paths",
            },
        )
        self.assertIn('href="/changes?cluster=alpha" data-drawer>Review', saved.text)
        self.assertIn('href="/panel/alpha/shop?time=next"', saved.text)
        self.assertIn("shop", client.get("/changes?cluster=alpha").text)

    def test_exception_actions(self) -> None:
        client = logged(self)
        client.get("/panel")
        self.alpha.versions[self.alpha.newest]["shop"] = document(
            "shop",
            extra="waf:\n  mode: log\n  exceptions:\n  - {rule: 942100, field: 'ARGS:q', paths: [/b]}\n",
        )
        self.enterContext(
            mock.patch.object(db, "waf_counted_parts", return_value=[part("ARGS:q", "/b", 7)])
        )
        page = client.get("/waf?view=exceptions&back=/panel").text
        self.assertIn('data-drawer href="/waf/exceptions/edit?', page)
        form = client.get(link(page, "/waf/exceptions/edit?")).text
        self.assertIn('action="/waf/exceptions/edit?back=%2Fpanel"', form)
        self.assertIn('data-place="Logs"', form)
        fields = {
            "csrf_token": auth.csrf_token(client.cookies[auth.SESSION_COOKIE]),
            "cluster": "alpha",
            "object": "shop",
            "rule": "942100",
            "field": "ARGS:q",
            "path": "/b",
        }
        removed = client.post("/waf/exceptions/remove?back=/panel", data=fields)
        self.assertIn('action="/waf/exceptions/undo?back=%2Fpanel"', removed.text)
        undone = client.post("/waf/exceptions/undo?back=/panel", data=fields)
        self.assertIn('action="/waf/exceptions/remove?back=%2Fpanel"', undone.text)

    def test_job_diagnostics(self) -> None:
        client = logged(self)
        client.get("/panel")
        self.alpha.job("failed")
        job = self.alpha.jobs[0] = replace(self.alpha.jobs[0], stderr_excerpt="Check failed")
        page = client.get(f"/jobs?job={job.id}&diagnostics=1").text
        self.assertIn(f'data-keep="job-{job.id}" open', page)
        self.assertIn("Check failed", page)

    def test_read_only(self) -> None:
        client = logged(self, writes=False)
        client.get("/panel")
        page = client.get("/waf").text
        self.assertIn("SQL Injection", page)
        self.assertNotIn("/waf/allow", page)
        self.assertNotIn("Edit proxy", page)
