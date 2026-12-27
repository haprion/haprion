"""What a version changed, in the form's words: every field named, and *Less protected* only where it is."""

from __future__ import annotations

import copy
import dataclasses
import json
import re
import unittest
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any
from unittest import mock

import yaml
from haprion import proxy_model
from haprion.proxy_model import ModelError, load_proxy

from haprion_ui import setting_changes
from haprion_ui.editor import FIELD_LABELS
from haprion_ui.preview import DEFAULTS, fields_and_rest
from haprion_ui.setting_changes import NOT_SHOWN, Setting, changed
from tests.test_editor_page import SHOP, EditorTestCase
from tests.test_waf_form import VERSIONS, objects_with, patching_node, status_of

GOLDEN = Path(__file__).resolve().parents[2] / "tests" / "golden"
#
# What no golden document says, so that every field of the model is in one of
# the documents below. A field the model gains fails the first test here until
# a document says it, and then the one after it until the page names it.
#
FULL = """\
schema: 1
name: full
description: The whole model
hostnames: [full.example.com]
listen: {protocol: https, certificate: example.com, tls: modern, redirect_http: true}
max_request_body: 10m
never_blocked: [office]
dynamic_block: {max_requests: 300, window: 10s, block_for: 30m, status: 429}
maintenance: {message: Back at noon, let_through: [office]}
unavailable: {message: Soon back}
headers: {request: {add: {X-Trace: '1'}}}
deny_paths: {mode: block, block_for: 2h, paths: [/.env]}
deny_rules:
  - {name: writes, mode: deny, path: /admin, methods: [POST, PUT]}
waf:
  mode: block
  paranoia: 2
  on_engine_error: allow
  application: wordpress
  virtual_patching: block
  log_only_from: [office]
  exceptions:
    - {rule: 942100, paths: [/search], by: admin, at: '2026-12-01T10:00:00Z', reason: Ours,
       counter: 2}
  patch_exceptions:
    - {patch: vpatch-CVE-2026-0001, by: admin, at: '2026-12-01T10:00:00Z', reason: Ours}
routes:
  - {path: /, backend: web}
  - {path: /old, redirect: {location: 'https://example.net/new', status: 302, keep_path: true}}
backends:
  web:
    balance: roundrobin
    server_timeout: 90s
    tls: {verify: ca, ca: internal, policy: legacy}
    health: {type: http, path: /}
    servers: [{host: app.example.net, port: 8443}]
"""
RESOLVER = """\
schema: 1
name: resolver
listen: {protocol: dns, port: 53}
backend: ns
backends:
  ns:
    balance: leastOutstanding
    health: {type: dns, must_resolve: true, over_tcp: false}
    servers: [{host: ns.example.net, port: 53, address: 192.0.2.53}]
"""
SITE = """\
schema: 1
name: site
hostnames: [site.example.com]
listen: {protocol: https, certificate: example.com}
routes:
  - {path: /, backend: site-pool}
backends:
  site-pool:
    balance: roundrobin
    health: {type: http, path: /}
    servers: [{host: 192.0.2.21, port: 8080}, {host: 192.0.2.22, port: 8080}]
"""


def documents() -> dict[str, dict[str, Any]]:
    found = {"full": yaml.safe_load(FULL), "resolver": yaml.safe_load(RESOLVER)}
    for path in sorted(GOLDEN.glob("*/*.yaml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and "listen" in data:
            found[f"{path.parent.name}/{path.stem}"] = data
    return found


def written(data: Mapping[str, Any]) -> str:
    return yaml.safe_dump(dict(data), sort_keys=False)


def places(value: Any, path: tuple[Any, ...] = ()) -> Iterator[tuple[Any, ...]]:
    entries = (
        value.items()
        if isinstance(value, dict)
        else enumerate(value)
        if isinstance(value, list)
        else ()
    )
    for key, item in entries:
        yield (*path, key)
        yield from places(item, (*path, key))


def without(data: Any, path: tuple[Any, ...]) -> Any:
    copied = copy.deepcopy(data)
    holder = copied
    for key in path[:-1]:
        holder = holder[key]
    del holder[path[-1]]
    return copied


def with_(**values: Any) -> str:
    return written({**yaml.safe_load(SITE), **values})


def pool(**values: Any) -> str:
    site = yaml.safe_load(SITE)
    site["backends"]["site-pool"].update(values)
    return written(site)


class EveryFieldIsNamed(unittest.TestCase):
    def test_the_documents_here_say_every_field_the_model_has(self) -> None:
        said: set[tuple[str, str]] = set()

        def walk(value: Any) -> None:
            if dataclasses.is_dataclass(value):
                for field in dataclasses.fields(value):
                    found = getattr(value, field.name)
                    if field.default is dataclasses.MISSING or found != field.default:
                        said.add((type(value).__name__, field.name))
                    walk(found)
            elif isinstance(value, (tuple, list)):
                for item in value:
                    walk(item)
            elif isinstance(value, Mapping):
                walk(tuple(value.values()))

        for data in documents().values():
            walk(load_proxy(data["name"], written(data).encode()))
        model = {
            (kind.__name__, field.name)
            for kind in vars(proxy_model).values()
            if isinstance(kind, type) and dataclasses.is_dataclass(kind)
            for field in dataclasses.fields(kind)
            if kind is not proxy_model.CertificateUse
        }
        self.assertEqual(model - said, set(), "say it in FULL, and see that the page names it")

    def test_an_exception_beside_a_new_one_is_not_a_change(self) -> None:
        """Its first counter is written down when another joins it on the rule (26-12-25)."""

        entry = {"rule": 942100, "field": "ARGS:a", "by": "admin", "at": "2026-12-01T10:00:00Z"}
        other = {**entry, "field": "ARGS:b", "counter": 2}
        forms = [
            {"waf_exceptions": json.dumps(listed)}
            for listed in ([entry], [{**entry, "counter": 1}, other])
        ]
        alone, beside = (setting_changes._exceptions(form, "waf_exceptions") for form in forms)
        self.assertEqual(alone["942100 (ARGS:a)"], beside["942100 (ARGS:a)"])
        self.assertIn("counter 2", beside["942100 (ARGS:b)"])

    def test_whatever_is_taken_out_of_a_document_is_named(self) -> None:
        tried = 0
        for name, data in documents().items():
            before = written(data)
            fields, _rest, _routed = fields_and_rest(before)
            for place in places(data):
                if place == ("name",):
                    continue
                after = written(without(data, place))
                try:
                    load_proxy(data["name"], after.encode())
                except ModelError:
                    continue
                tried += 1
                rows = [row for row in changed(before, after) if row.setting != NOT_SHOWN]
                if not rows:
                    with self.subTest(document=name, place=place):
                        #
                        # The one thing that is not named: a default written out,
                        # which is the same setting without it, or a proxy whose
                        # routes the form cannot read at all.
                        #
                        now, _rest, routed = fields_and_rest(after)
                        self.assertTrue(not routed or now == fields)
        self.assertGreater(tried, 200)

    def test_every_field_of_the_form_has_a_place_and_a_word(self) -> None:
        cards = {key for key, label in FIELD_LABELS.items() if label in setting_changes.CARDS}
        placed = [
            *setting_changes.OWN_KEYS,
            *setting_changes.POOL_KEYS,
            *setting_changes.SECOND_OF_A_PAIR,
            *setting_changes.NAMED_BY_THE_ROW,
            *cards,
        ]
        self.assertEqual(sorted(placed), sorted(DEFAULTS), "each once")
        known = {*DEFAULTS}
        for table in (
            setting_changes.WORDS,
            setting_changes.WHILE,
            setting_changes.WEAKER,
            setting_changes.PAIRS,
            setting_changes.LINES,
        ):
            self.assertEqual(set(table) - known, set())


class TheFormsOwnWords(EditorTestCase):
    def test_every_choice_is_said_as_its_box_says_it(self) -> None:
        nodes = status_of(patching_node("node-a", "0.9.0-2"))
        with (
            mock.patch(
                "haprion_ui.db.cluster_objects", return_value=[objects_with(SHOP, VERSIONS)]
            ),
            mock.patch("haprion_ui.db.cluster_statuses", return_value=[nodes]),
        ):
            page = self.editor().get("/proxies/alpha/shop/edit").text
        boxes: dict[str, dict[str, str]] = {}
        for name, box in re.findall(r'<select name="([a-z_]+)"[^>]*>(.*?)</select>', page, re.S):
            boxes.setdefault(name, {}).update(
                {
                    (value or "") if attribute else text.strip(): " ".join(text.split())
                    for attribute, value, text in re.findall(
                        r'<option(?: (value)="([^"]*)")?[^>]*>([^<]*)</option>', box
                    )
                }
            )
        self.assertEqual(set(setting_changes.WORDS) - set(boxes) - {"health_port"}, set())
        #
        # Said as something else: a list, a certificate nobody chose, and the
        # pool a route goes to, by its name.
        #
        apart = {*setting_changes.PAIRS, "certificate", "route_to", "default_to"}
        for key, options in boxes.items():
            for value, text in options.items():
                if key in DEFAULTS and key not in apart:
                    with self.subTest(field=key, value=value):
                        self.assertIn(setting_changes._said(key, value), text)
        for key, (_second, _label, none) in setting_changes.PAIRS.items():
            self.assertEqual(boxes[key][""], none)


class WhatIsSaid(unittest.TestCase):
    def rows(self, before: str, after: str) -> list[tuple[str, str, str]]:
        for document in (before, after):
            load_proxy(yaml.safe_load(document)["name"], document.encode())
        return [(row.setting, row.before, row.after) for row in changed(before, after)]

    def test_a_list_says_what_came_and_went_and_an_empty_one_what_it_means(self) -> None:
        third = {"host": "192.0.2.23", "port": 8080}
        site = yaml.safe_load(SITE)["backends"]["site-pool"]["servers"]
        self.assertEqual(
            self.rows(SITE, pool(servers=[*site, third])),
            [("Servers", "", "192.0.2.23:8080 added")],
        )
        self.assertEqual(
            self.rows(SITE, pool(servers=[site[1], third])),
            [("Servers", "", "192.0.2.23:8080 added · 192.0.2.21:8080 removed")],
        )
        self.assertEqual(
            self.rows(SITE, pool(servers=site[::-1])),
            [("Servers", "", "In another order: 192.0.2.22:8080, 192.0.2.21:8080")],
        )
        self.assertEqual(
            self.rows(with_(allow_from=["office", "192.0.2.0/24"]), SITE),
            [("Reachable from", "office, 192.0.2.0/24", "Everywhere")],
        )
        many = [f"198.51.100.{number}" for number in range(20)]
        [(_, _, after)] = self.rows(SITE, with_(allow_from=many))
        self.assertTrue(after.endswith("198.51.100.11 and 8 more"), after)

    def test_a_field_is_named_only_while_it_says_something(self) -> None:
        http, tcp = {"type": "http", "path": "/ok"}, {"type": "tcp"}
        self.assertEqual(
            self.rows(pool(health=http), pool(health=tcp)), [("Health check", "http", "tcp")]
        )
        self.assertEqual(
            self.rows(pool(health=tcp), pool(health=http)),
            [("Health check", "tcp", "http"), ("Health check path", "", "/ok")],
        )
        denied = {"mode": "deny", "sources": ["scanners"]}
        self.assertEqual(
            self.rows(SITE, with_(deny_from=denied)),
            [("Denied", "Nobody", "scanners"), ("Denied — mode", "", "deny")],
        )
        self.assertEqual(
            self.rows(with_(deny_from=denied), SITE), [("Denied", "scanners", "Nobody")]
        )

    def test_rules_limits_and_routes_are_compared_by_what_names_them(self) -> None:
        one, two = (
            {"name": "one", "mode": "deny", "path": "/a"},
            {"name": "two", "mode": "log", "query": {"contains": "x"}},
        )
        self.assertEqual(
            self.rows(
                with_(deny_rules=[one, two]),
                with_(deny_rules=[two, {**one, "mode": "block", "block_for": "1h"}]),
            ),
            [
                ("Rule one — Mode", "deny", "deny and block the address"),
                ("Rule one — Block for", "", "1h"),
                ("Rules", "", "In another order: two, one"),
            ],
        )
        self.assertEqual(
            self.rows(with_(deny_rules=[one]), with_(deny_rules=[two])),
            [("Rule one", "", "Removed"), ("Rule two", "", "Added · log only")],
        )
        limit = {"path": "/login", "max_requests": 5, "window": "10s"}
        self.assertEqual(
            self.rows(
                with_(path_limits=[limit]), with_(path_limits=[{**limit, "max_requests": 9}])
            ),
            [("Path limit /login", "5 requests in 10s", "9 requests in 10s")],
        )
        root = {"path": "/", "backend": "site-pool"}
        old = {"path": "/old", "redirect": {"location": "https://example.net/new"}}
        self.assertEqual(
            self.rows(
                with_(routes=[root, old]),
                with_(
                    routes=[
                        root,
                        {**old, "redirect": {"location": "https://example.net/newer"}},
                        {"path": "/x", "match": "exact", "backend": "site-pool"},
                    ]
                ),
            ),
            [
                (
                    "Route /old — Redirect to",
                    "https://example.net/new",
                    "https://example.net/newer",
                ),
                ("Route /x (exact)", "", "Added · site-pool"),
            ],
        )

    def test_a_pool_is_followed_through_a_new_name_and_said_beside_its_settings(self) -> None:
        site = yaml.safe_load(SITE)
        only = site["backends"]["site-pool"]

        def pools(root: str, **found: Any) -> str:
            routes = [{"path": "/", "backend": root}]
            routes += [{"path": f"/{name}", "backend": name} for name in found if name != root]
            return with_(routes=routes, backends=found)

        slower = {**only, "health": {**only["health"], "interval": "9s"}}
        self.assertEqual(
            self.rows(pools("web", web=only), pools("www", www=slower)),
            [("Backend name", "web", "www"), ("Check interval", "Not set", "9s")],
        )
        api = {**only, "servers": [{"host": "192.0.2.30", "port": 80}]}
        self.assertEqual(
            self.rows(pools("web", web=only), pools("web", web=slower, api=api)),
            [
                ("Check interval · web", "Not set", "9s"),
                ("Backend api", "", "Added · 192.0.2.30:80"),
                ("Route /api", "", "Added · api"),
            ],
        )
        # The pool everything else goes to is another one: neither pool changed.
        self.assertEqual(
            self.rows(
                with_(
                    routes=[{"path": "/", "backend": "web"}, {"path": "/api", "backend": "api"}],
                    backends={"web": only, "api": api},
                ),
                with_(
                    routes=[{"path": "/", "backend": "api"}, {"path": "/api", "backend": "web"}],
                    backends={"web": only, "api": api},
                ),
            ),
            [("Route / — Goes to", "web", "api"), ("Route /api — Goes to", "api", "web")],
        )

    def test_what_the_form_does_not_show_is_pointed_to_and_the_rest_still_named(self) -> None:
        below = with_(
            routes=[{"path": "/app", "backend": "site-pool", "add_prefix": "/x"}],
        )
        quicker = yaml.safe_load(below)
        quicker["backends"]["site-pool"]["health"]["interval"] = "9s"
        self.assertEqual(
            self.rows(below, written(quicker)),
            [("Check interval", "Not set", "9s"), (NOT_SHOWN, "", "See Raw config")],
        )
        self.assertEqual(self.rows(SITE, "# A note\n" + SITE), [(NOT_SHOWN, "", "See Raw config")])

    def test_a_document_that_cannot_be_read_costs_its_own_rows_and_no_more(self) -> None:
        for odd in (
            "- a list\n",
            "",
            with_(max_request_body="lots"),
            with_(routes="none"),
            with_(waf={"mode": "block", "paranoia": "high"}),
            with_(deny_rules=["one"], path_limits=[None], backends={"site-pool": None}),
        ):
            for pair in ((SITE, odd), (odd, SITE)):
                with self.subTest(pair=pair):
                    self.assertTrue(changed(*pair))

    def test_advanced_config_is_named_and_not_translated(self) -> None:
        text = {"advanced": "backend site-pool\n    option redispatch\n"}
        self.assertEqual(
            self.rows(SITE, with_(**text)), [("Advanced config", "", "Added · see Raw config")]
        )

    def test_a_saved_address_and_an_exception_are_said(self) -> None:
        self.assertEqual(
            self.rows(RESOLVER, RESOLVER.replace("192.0.2.53", "192.0.2.54")),
            [("Address of ns.example.net", "192.0.2.53", "192.0.2.54")],
        )
        entry = {"rule": 942100, "by": "admin", "at": "2026-12-01T10:00:00Z"}
        block = {"mode": "block", "exceptions": [entry]}
        self.assertEqual(
            self.rows(
                with_(waf=block),
                with_(waf={**block, "exceptions": [entry, {**entry, "paths": ["/a"]}]}),
            ),
            [("CRS exceptions", "", "942100 (/a) added")],
        )
        self.assertEqual(
            self.rows(
                with_(waf=block), with_(waf={**block, "exceptions": [{**entry, "reason": "Ours"}]})
            ),
            [("CRS exceptions", "", "Another note: 942100")],
        )


class LessProtected(unittest.TestCase):
    """Said where the change can be read one way, and nowhere else. Every pair is tried both ways."""

    def weaker(self, before: str, after: str) -> list[str]:
        return [row.setting for row in changed(before, after) if row.weaker]

    def test_each_loss_is_marked_and_the_way_back_is_not(self) -> None:
        deny = {"mode": "deny", "sources": ["scanners", "203.0.113.0/24"]}
        paths = {"mode": "deny", "paths": ["/.env", "/x"]}
        rule = {"name": "one", "mode": "deny", "path": "/a"}
        rate = {"max_requests": 100, "window": "10s"}
        limit = {"path": "/login", "max_requests": 5, "window": "10s"}
        blocking = {"max_requests": 300, "window": "10s", "block_for": "30m"}
        waf = {"mode": "block", "paranoia": 2, "virtual_patching": "block"}
        entry = {"rule": 942100, "by": "admin", "at": "2026-12-01T10:00:00Z"}
        patch = {"patch": "vpatch-CVE-2026-0001", "by": "admin", "at": entry["at"]}
        listen = {"protocol": "https", "certificate": "example.com"}
        named = [{"host": "app.example.net", "port": 8443}]

        def tls(**values: str) -> str:
            return pool(servers=named, **({"tls": values} if values else {}))

        cases = {
            "Reachable from": (with_(allow_from=["office"]), SITE),
            "Reachable from, wider": (
                with_(allow_from=["192.0.2.0/25"]),
                with_(allow_from=["192.0.2.0/24"]),
            ),
            "Reachable from, more": (
                with_(allow_from=["office"]),
                with_(allow_from=["office", "guests"]),
            ),
            "Denied": (
                with_(deny_from=deny),
                with_(deny_from={**deny, "sources": ["scanners"]}),
            ),
            "Denied, all": (with_(deny_from=deny), SITE),
            "Denied — mode": (with_(deny_from=deny), with_(deny_from={**deny, "mode": "log"})),
            "Denied paths": (
                with_(deny_paths=paths),
                with_(deny_paths={**paths, "paths": ["/x"]}),
            ),
            "Denied paths — mode": (
                with_(deny_paths=paths),
                with_(deny_paths={**paths, "mode": "log"}),
            ),
            "Rule one": (with_(deny_rules=[rule]), SITE),
            "Rule one — Mode": (
                with_(deny_rules=[rule]),
                with_(deny_rules=[{**rule, "mode": "log"}]),
            ),
            "Rate limit": (with_(rate_limit=rate), with_(rate_limit={**rate, "max_requests": 200})),
            "Rate limit, gone": (with_(rate_limit=rate), SITE),
            "Rate window": (with_(rate_limit=rate), with_(rate_limit={**rate, "window": "5s"})),
            "Path limit /login": (with_(path_limits=[limit]), SITE),
            "Block on deny rules": (with_(dynamic_block=blocking), SITE),
            "Block window": (
                with_(dynamic_block=blocking),
                with_(dynamic_block={**blocking, "window": "5s"}),
            ),
            "Never blocked": (
                with_(dynamic_block=blocking),
                with_(dynamic_block=blocking, never_blocked=["office"]),
            ),
            "Max request body": (with_(max_request_body="900k"), with_(max_request_body="1m")),
            "Max path length": (with_(max_path_length=1024), SITE),
            "Max query length": (with_(max_query_length=1024), with_(max_query_length=2048)),
            "CRS": (with_(waf=waf), with_(waf={**waf, "mode": "log"})),
            "CRS strictness level": (with_(waf=waf), with_(waf={**waf, "paranoia": 1})),
            "Virtual patching": (with_(waf=waf), with_(waf={**waf, "virtual_patching": "off"})),
            "WAF engine not answering": (
                with_(waf={**waf, "on_engine_error": "deny"}),
                with_(waf={**waf, "on_engine_error": "allow"}),
            ),
            "WAF logs only from": (
                with_(waf=waf),
                with_(waf={**waf, "log_only_from": ["192.0.2.7"]}),
            ),
            "CRS application exceptions": (
                with_(waf=waf),
                with_(waf={**waf, "application": "wordpress"}),
            ),
            "CRS exceptions": (with_(waf=waf), with_(waf={**waf, "exceptions": [entry]})),
            "Virtual patching exceptions": (
                with_(waf=waf),
                with_(waf={**waf, "patch_exceptions": [patch]}),
            ),
            "HSTS": (with_(listen={**listen, "hsts": {"max_age": 31536000}}), SITE),
            "Redirect HTTP to HTTPS": (with_(listen={**listen, "redirect_http": True}), SITE),
            "TLS policy": (
                with_(listen={**listen, "tls": "modern"}),
                with_(listen={**listen, "tls": "intermediate"}),
            ),
            "Protocol": (SITE, with_(listen={"protocol": "http"})),
            "TLS to the servers": (
                tls(verify="system"),
                tls(verify="none"),
            ),
            "TLS to the servers, off": (tls(verify="none"), tls()),
            "Server TLS policy": (
                tls(verify="system"),
                tls(verify="system", policy="legacy"),
            ),
        }
        for name, (before, after) in cases.items():
            with self.subTest(name):
                for document in (before, after):
                    load_proxy("site", document.encode())
                self.assertEqual(self.weaker(before, after), [name.partition(",")[0]])
                self.assertEqual(self.weaker(after, before), [])
        marked = {name.partition(",")[0] for name in cases}
        labels = {
            setting_changes.PAIRS[key][1] if key in setting_changes.PAIRS else FIELD_LABELS[key]
            for key in setting_changes.WEAKER
        }
        # The three that count something are one rule; one of them stands for it.
        self.assertEqual(labels - marked, {"Block on errors", "Block on new connections"})

    def test_what_can_be_read_two_ways_is_not_marked(self) -> None:
        rate = {"max_requests": 100, "window": "10s"}
        log = {"mode": "log", "sources": ["scanners"]}
        entry = {"rule": 942100, "by": "admin", "at": "2026-12-01T10:00:00Z"}
        for name, before, after in (
            ("exchanged", with_(allow_from=["office"]), with_(allow_from=["guests"])),
            (
                "more over a longer time",
                with_(rate_limit=rate),
                with_(rate_limit={"max_requests": 200, "window": "1m"}),
            ),
            ("only logged", with_(deny_from=log), SITE),
            (
                "an exception where nothing is blocked",
                with_(waf={"mode": "log"}),
                with_(waf={"mode": "log", "exceptions": [entry]}),
            ),
            ("nothing blocks", SITE, with_(never_blocked=["office"])),
            ("a policy that was the VIP's", SITE, SITE.replace("example.com}", "example.com, tls: intermediate}")),
        ):  # fmt: skip
            with self.subTest(name):
                self.assertNotEqual(changed(before, after), ())
                self.assertEqual(self.weaker(before, after), [])


class AWholeVersion(unittest.TestCase):
    @staticmethod
    def entry(name: str, before: str | None, after: str | None, left_out: bool = False) -> Any:
        return {"name": name, "before": before, "after": after, "left_out": left_out}

    def rows(self, *objects: Any, parts: Any = ()) -> list[Setting]:
        view = setting_changes.build({"objects": list(objects), "parts": list(parts)})
        if view is None:
            self.fail("a kept diff builds a view")
        self.assertTrue(view.read)
        return list(view.rows)

    def test_a_proxy_that_came_went_or_was_too_large_is_one_row(self) -> None:
        other = SITE.replace("site.example.com", "other.example.com")
        self.assertEqual(
            self.rows(
                self.entry("big", None, None, True),
                self.entry("new", None, SITE),
                self.entry("old", other, None),
            ),
            [
                Setting("big", NOT_SHOWN, "", "See Raw config"),
                Setting("new", "Proxy", "", "Added"),
                Setting("old", "Proxy", "", "Removed"),
            ],
        )

    def test_a_proxy_under_a_new_name_is_followed_by_its_hostnames(self) -> None:
        renamed = SITE.replace("name: site", "name: shop")
        self.assertEqual(
            self.rows(self.entry("shop", None, renamed), self.entry("site", SITE, None)),
            [Setting("shop", "Name", "site", "shop")],
        )
        self.assertEqual(
            self.rows(
                self.entry("shop", None, renamed + "allow_from: [office]\n"),
                self.entry("site", SITE, None),
            ),
            [
                Setting("shop", "Name", "site", "shop"),
                Setting("shop", "Reachable from", "Everywhere", "office"),
            ],
        )

    def test_the_cluster_s_other_parts_are_named_after_the_proxies(self) -> None:
        def part(kind: str, name: str = "", detail: str = "", change: str = "changed") -> Any:
            return {"kind": kind, "name": name, "change": change, "detail": detail}

        self.assertEqual(
            [
                (row.proxy, row.setting, row.before, row.after)
                for row in self.rows(
                    self.entry("site", SITE, with_(description="Ours")),
                    parts=[
                        part("network"),
                        part("rule_set", detail="4.1.0 → 4.2.0"),
                        part("handwritten", "manual/conf.d/a.cfg", change="removed"),
                    ],
                )
            ],
            [
                ("site", "Description", "Not set", "Ours"),
                ("Cluster", "Network description", "", "Changed · see Raw config"),
                ("Cluster", "WAF rule set", "4.1.0", "4.2.0"),
                ("Cluster", "manual/conf.d/a.cfg", "", "Removed · see Raw config"),
            ],
        )

    def test_a_diff_without_the_documents_says_nothing_about_them(self) -> None:
        view = setting_changes.build({"files": []})
        self.assertEqual(view, setting_changes.SettingsView((), read=False))
        self.assertIsNone(setting_changes.build(None))


if __name__ == "__main__":
    unittest.main()
