"""Every page and action has a place, and the panel keeps the classic controls."""

from __future__ import annotations

import re
import unittest
from collections import defaultdict
from dataclasses import replace
from html.parser import HTMLParser
from typing import Any
from unittest import mock
from urllib.parse import urljoin, urlsplit

from haprion.version_compare_socket import CompareError

from haprion_ui import auth, db, view_choice
from haprion_ui.pages import dashboard
from tests import test_route_roles as roles
from tests.test_blocklist_view import blocklist_row
from tests.test_login import configuration
from tests.test_path_list_view import list_row
from tests.test_settings_oidc import provider
from tests.test_virtual_patching_pages import switch

SHARED = "Shared"

PLACES = {
    "/certificates": "Certificates",
    "/certificates/import": "Certificates",
    "/certificates/new": "Certificates",
    "/certificates/receivers": "Certificates",
    "/certificates/receivers/bmc/new": "Certificates",
    "/certificates/receivers/bmc/{bmc_id}": "Certificates",
    "/certificates/receivers/key": "Certificates",
    "/certificates/receivers/new": "Certificates",
    "/dns-profiles": "Certificates",
    "/dns-profiles/new": "Certificates",
    "/dns-profiles/{profile_id}/remove": "Certificates",
    "/dns-profiles/{profile_id}/replace": "Certificates",
    "/http01": "Certificates",
    "/http01/{cluster}": "Certificates",
    "/ndes-profiles": "Certificates",
    "/ndes-profiles/new": "Certificates",
    "/ndes-profiles/servers/new": "Certificates",
    "/ndes-profiles/{profile_id}/remove": "Certificates",
    "/ndes-profiles/{profile_id}/replace": "Certificates",
    "/clusters/{cluster}/facts": "Panel",
    "/clusters/{cluster}/metrics": "Logs",
    "/jobs": "Logs",
    "/logs": "Logs",
    "/metrics": "Logs",
    "/waf": "Logs",
    "/waf/allow": "Logs",
    "/waf/exceptions/edit": "Logs",
    "/": "Panel",
    "/account/password": "Panel",
    "/panel": "Panel",
    "/panel/{cluster}/{name}": "Panel",
    "/panel/{cluster}/{name}/settings": "Panel",
    "/panel/{cluster}/{name}/yaml": "Panel",
    "/proxies": "Panel",
    "/proxies/last-request": "Panel",
    "/proxies/review": "Panel",
    "/proxies/{cluster}/new": "Panel",
    "/proxies/{cluster}/{name}": "Panel",
    "/proxies/{cluster}/{name}/edit": "Panel",
    "/proxies/{cluster}/{name}/remove": "Panel",
    "/search": "Panel",
    "/certificates/{certificate_id}/csr": SHARED,  # Signing request download.
    "/clusters/busy": SHARED,  # Busy indicator fragment.
    "/first-cluster": SHARED,  # First cluster guide.
    "/first-cluster/{name}": SHARED,  # Node package download.
    "/healthz": SHARED,  # Health probe.
    "/login": SHARED,  # Sign in.
    "/login/oidc": SHARED,  # Start sign-in.
    "/login/oidc/callback": SHARED,  # Finish sign-in.
    "/logs/warning": SHARED,  # Log warning fragment.
    "/proxies/rows": SHARED,  # Proxy list fragment.
    "/proxies/{cluster}/{name}/servers/left": SHARED,  # Server availability fragment.
    "/session": SHARED,  # Whether the browser is signed in.
    "/status/attention.json": SHARED,  # Monitoring feed.
    "/status/metrics": SHARED,  # Monitoring feed.
    "/view/{view}": SHARED,  # Switch views and redirect.
    "/backups": "Settings",
    "/backups/restore/new": "Settings",
    "/backups/restore/{run}": "Settings",
    "/network": "Settings",
    "/settings": "Settings",
    "/settings/api-tokens": "Settings",
    "/settings/api-tokens/new": "Settings",
    "/settings/api-tokens/{name}/extend": "Settings",
    "/settings/api-tokens/{name}/revoke": "Settings",
    "/settings/blocklists/new": "Settings",
    "/settings/blocklists/{name}/add-to-proxies": "Settings",
    "/settings/blocklists/{name}/edit": "Settings",
    "/settings/blocklists/{name}/remove": "Settings",
    "/settings/clusters/{cluster}": "Settings",
    "/settings/features/{name}": "Settings",
    "/settings/new-cluster": "Settings",
    "/settings/new-user": "Settings",
    "/settings/nodes/{cluster}": "Settings",
    "/settings/oidc": "Settings",
    "/settings/path-lists/new": "Settings",
    "/settings/path-lists/{name}/add-to-proxies": "Settings",
    "/settings/path-lists/{name}/edit": "Settings",
    "/settings/path-lists/{name}/remove": "Settings",
    "/settings/status-access": "Settings",
    "/settings/tls-profiles/new": "Settings",
    "/settings/tls-profiles/{cluster}/{name}": "Settings",
    "/settings/tls-profiles/{cluster}/{name}/remove": "Settings",
    "/settings/users/{name}": "Settings",
    "/settings/users/{name}/delete": "Settings",
    "/settings/virtual-patching/add-to-proxies": "Settings",
    "/settings/virtual-patching/new": "Settings",
    "/settings/virtual-patching/rules": "Settings",
    "/settings/virtual-patching/{source}/edit": "Settings",
    "/settings/virtual-patching/{source}/remove": "Settings",
    "/changes": "Versions",
    "/history": "Versions",
    "/history/{cluster}/handwritten": "Versions",
    "/history/{cluster}/regenerated": "Versions",
    "/history/{cluster}/versions/{commit}": "Versions",
    "/history/{cluster}/versions/{commit}/compare": "Versions",
}

ACTIONS = {
    "/certificates/abandon": "Certificates",
    "/certificates/abandon/confirm": "Certificates",
    "/certificates/delete": "Certificates",
    "/certificates/delete/confirm": "Certificates",
    "/certificates/export": "Certificates",
    "/certificates/import": "Certificates",
    "/certificates/new": "Certificates",
    "/certificates/new/check-http01": "Certificates",
    "/certificates/receivers/bmc/check": "Certificates",
    "/certificates/receivers/bmc/save": "Certificates",
    "/certificates/receivers/bmc/{bmc_id}/assign": "Certificates",
    "/certificates/receivers/bmc/{bmc_id}/check": "Certificates",
    "/certificates/receivers/bmc/{bmc_id}/install": "Certificates",
    "/certificates/receivers/bmc/{bmc_id}/remove": "Certificates",
    "/certificates/receivers/key": "Certificates",
    "/certificates/receivers/new": "Certificates",
    "/certificates/receivers/remove": "Certificates",
    "/certificates/receivers/secret": "Certificates",
    "/certificates/renew": "Certificates",
    "/certificates/renew/confirm": "Certificates",
    "/certificates/request-again": "Certificates",
    "/certificates/targets/{action}": "Certificates",
    "/certificates/targets/{action}/confirm": "Certificates",
    "/certificates/{certificate_id}/download": "Certificates",
    "/certificates/{certificate_id}/export": "Certificates",
    "/certificates/{certificate_id}/publish": "Certificates",
    "/certificates/{certificate_id}/resume": "Certificates",
    "/certificates/{certificate_id}/upload": "Certificates",
    "/dns-profiles/new": "Certificates",
    "/dns-profiles/{profile_id}/remove": "Certificates",
    "/dns-profiles/{profile_id}/replace": "Certificates",
    "/http01/{cluster}": "Certificates",
    "/ndes-profiles/new": "Certificates",
    "/ndes-profiles/servers/confirm": "Certificates",
    "/ndes-profiles/servers/new": "Certificates",
    "/ndes-profiles/servers/remove": "Certificates",
    "/ndes-profiles/{profile_id}/remove": "Certificates",
    "/ndes-profiles/{profile_id}/replace": "Certificates",
    "/jobs/{job_id}/held": "Logs",
    "/waf/allow": "Logs",
    "/waf/exceptions/edit": "Logs",
    "/waf/exceptions/remove": "Logs",
    "/waf/exceptions/undo": "Logs",
    "/account/password": "Panel",
    "/attention/acknowledge": "Panel",
    "/getting-started/hide": "Panel",
    "/getting-started/show": "Panel",
    "/operations": "Panel",  # Also used by Versions, Certificates and Settings.
    "/proxies/review/accept": "Panel",
    "/proxies/review/undo": "Panel",
    "/proxies/review/view": "Panel",
    "/proxies/{cluster}/new": "Panel",
    "/proxies/{cluster}/{name}/advanced": "Panel",
    "/proxies/{cluster}/{name}/edit": "Panel",
    "/proxies/{cluster}/{name}/lookup": "Panel",
    "/proxies/{cluster}/{name}/remove": "Panel",
    "/proxies/{cluster}/{name}/servers": "Panel",
    "/proxies/{cluster}/{name}/unblock": "Panel",
    "/first-cluster/first-node": SHARED,  # First cluster guide.
    "/first-cluster/name": SHARED,  # First cluster guide.
    "/first-cluster/second-node": SHARED,  # First cluster guide.
    "/login": SHARED,  # Sign in.
    "/logout": SHARED,  # Sign out.
    "/backups/restore/new": "Settings",
    "/backups/restore/{run}/discard": "Settings",
    "/backups/restore/{run}/preview": "Settings",
    "/backups/restore/{run}/run": "Settings",
    "/backups/restore/{run}/status": "Settings",
    "/settings/api-tokens/new": "Settings",
    "/settings/api-tokens/{name}/extend": "Settings",
    "/settings/api-tokens/{name}/remove": "Settings",
    "/settings/api-tokens/{name}/revoke": "Settings",
    "/settings/apply-virtual-patching": "Settings",
    "/settings/blocklists/new": "Settings",
    "/settings/blocklists/{name}/accept": "Settings",
    "/settings/blocklists/{name}/add-to-proxies": "Settings",
    "/settings/blocklists/{name}/apply-again": "Settings",
    "/settings/blocklists/{name}/edit": "Settings",
    "/settings/blocklists/{name}/remove": "Settings",
    "/settings/clusters/{cluster}": "Settings",
    "/settings/features/{name}": "Settings",
    "/settings/new-cluster": "Settings",
    "/settings/new-user": "Settings",
    "/settings/nodes/{cluster}/add": "Settings",
    "/settings/nodes/{cluster}/host": "Settings",
    "/settings/nodes/{cluster}/remove": "Settings",
    "/settings/nodes/{cluster}/remove-cluster": "Settings",
    "/settings/oidc": "Settings",
    "/settings/path-lists/new": "Settings",
    "/settings/path-lists/{name}/add-to-proxies": "Settings",
    "/settings/path-lists/{name}/apply-again": "Settings",
    "/settings/path-lists/{name}/edit": "Settings",
    "/settings/path-lists/{name}/remove": "Settings",
    "/settings/path-lists/{name}/take-in": "Settings",
    "/settings/status-access": "Settings",
    "/settings/tls-profiles/new": "Settings",
    "/settings/tls-profiles/{cluster}/{name}": "Settings",
    "/settings/tls-profiles/{cluster}/{name}/remove": "Settings",
    "/settings/users/{name}": "Settings",
    "/settings/virtual-patching/add-to-proxies": "Settings",
    "/settings/virtual-patching/new": "Settings",
    "/settings/virtual-patching/{source}/accept": "Settings",
    "/settings/virtual-patching/{source}/edit": "Settings",
    "/settings/virtual-patching/{source}/remove": "Settings",
    "/history/{cluster}/handwritten": "Versions",
    "/history/{cluster}/publish": "Versions",
    "/history/{cluster}/regenerated": "Versions",
}

UNAVAILABLE = {
    "/backups/restore/new": "No backup archive to choose.",
    "/backups/restore/{run}": "No restore run.",
    "/certificates/receivers/bmc/{bmc_id}": "No registered BMC.",
    "/settings/tls-profiles/{cluster}/{name}": "Only built-in TLS profiles.",
    "/settings/tls-profiles/{cluster}/{name}/remove": "Only built-in TLS profiles.",
    "/waf/exceptions/edit": "No saved exception to edit.",
}

# A control moved from (route, control) must still appear on the named panel page.
ELSEWHERE: dict[tuple[str, str], str] = {
    #
    # What is saved is one line on Versions, and its list is in Changes.
    #
    ("/history", "link /network"): "/changes",
    ("/history", "link /proxies/edge-demo/brand-new/edit"): "/changes",
    ("/history", "link /proxies/edge-demo/public-web/edit"): "/changes",
    ("/history", "link /settings/clusters/edge-demo"): "/changes",
    #
    # A deploy is on Versions and in Changes, and is not repeated on the racks.
    #
    ("/", "POST /operations (cluster, expected_version, operation)"): "/history",
    #
    # Back leads to the proxy's cable, and from there to the panel.
    #
    ("/proxies/{cluster}/{name}", "link /proxies"): "/panel/{cluster}/{name}",
    ("/proxies/{cluster}/{name}/edit", "link /proxies"): "/panel/{cluster}/{name}",
}

#
# Not what a form asks, but how it is sent and where its answer leads.
#
SENT_ALONG = {auth.CSRF_FIELD, "idempotency_key", "return_to"}
CONTROLS = {"button", "input", "select", "textarea"}


class Main(HTMLParser):
    def __init__(self, url: str, html: str) -> None:
        super().__init__()
        self.url = url
        self.inside = False
        self.seen = False
        self.places: set[str] = set()
        self.controls: set[str] = set()
        self.form = ""
        self.forms: list[tuple[str, str, str]] = []
        self.fields: dict[str, set[str]] = defaultdict(set)
        self.feed(html)
        self.close()
        # A field can name a form that comes later on the page.
        for key, method, action in self.forms:
            names = ", ".join(sorted(self.fields[key]))
            self.controls.add(f"{method} {action} ({names})")

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "main":
            self.inside = self.seen = True
        if not self.inside:
            return
        values = {key: value or "" for key, value in attrs}
        if "data-place" in values:
            self.places.add(values["data-place"])
        if tag == "a" and "href" in values:
            self.controls.add("link " + urlsplit(urljoin(self.url, values["href"])).path)
        if tag == "form":
            self.form = values.get("id") or f"#{len(self.forms)}"
            method = values.get("method", "get").upper()
            self.forms.append((self.form, method, values.get("action") or self.url))
        if tag in CONTROLS and (name := values.get("name")):
            if values.get("type") == "hidden" and name in SENT_ALONG:
                return
            self.fields[values.get("form", self.form)].add(name)

    def handle_endtag(self, tag: str) -> None:
        if tag == "main":
            self.inside = False
        if tag == "form":
            self.form = ""


def address(route: Any) -> str:
    path = route.path
    url = roles.concrete(route)
    if "{cluster}" in path:
        url = url.replace("/alpha", "/edge-demo", 1)
    if path == "/panel/{cluster}/{name}/yaml":
        return url.replace("/alpha", "/public-web") + "?time=-1"
    if path == "/panel/{cluster}/{name}/settings":
        return url.replace("/alpha", "/public-web") + "?part=limits"
    if path.startswith(("/proxies/", "/panel/")):
        return url.replace("/alpha", "/public-web")
    if "{commit}" in path:
        return url.replace("alpha", "24".zfill(40))
    if path.startswith("/settings/api-tokens/"):
        return url.replace("/alpha", "/monitoring")
    if path == "/settings/features/{name}":
        return "/settings/features/node_backups"
    if "{source}" in path:
        return url.replace("/alpha", "/cves")
    if path == "/waf/allow":
        return url + "?cluster=edge-demo&object=public-web&rule=123456"
    return url


def in_the_panel(control: str) -> str:
    """The panel is the dashboard and the list, and has a page of its own for a proxy."""

    if control in ("link /", "link /proxies"):
        return "link /panel"
    if control == "link /history":
        return "link /changes"
    return re.sub(r"^link /proxies/([^/]+)/([^/]+)$", r"link /panel/\1/\2", control)


def everything(cleanup: Any, enter: Any) -> tuple[Any, Any]:
    """The role walk's traffic, saved changes and profiles, and a client that has every page of it."""

    fixture = roles.AReaderIsGivenWhatAnAdminIsGivenToRead()
    cleanup(fixture.doCleanups)
    fixture.setUp()
    fixture.provider = provider()
    fixture.switches["virtual_patching"] = switch()
    for name, value in (
        ("account_row", db.AccountRow(2, "alpha", "reader", False, 0, None, False)),
        ("blocklist", blocklist_row(name="alpha")),
        ("path_list", list_row(name="alpha")),
        ("dns_profile", roles.profile_row(id="alpha")),
        ("ndes_profile", roles.profile_row(id="alpha", provider_id="ndes")),
        ("read_pool_requests", {}),
        ("read_version_diff", None),
        ("waf_finding_matched", ""),
    ):
        enter(mock.patch.object(db, name, return_value=value))
    enter(mock.patch.object(dashboard, "ask_comparison", side_effect=CompareError("Unavailable")))
    return fixture, fixture.client(
        replace(configuration(), demo_fixture=True, management_writes=True)
    )


class ViewCoverage(unittest.TestCase):
    routes: list[Any]
    classic: dict[str, Main]
    panel: dict[str, Main]

    @classmethod
    def setUpClass(cls) -> None:
        fixture, client = everything(cls.addClassCleanup, cls.enterClassContext)
        cls.routes = roles.routes(client.app.routes, [])
        cls.classic = {}
        cls.panel = {}

        def render(path: str, url: str) -> None:
            for view, pages in (("classic", cls.classic), ("panel", cls.panel)):
                client.cookies.set(view_choice.COOKIE, view, domain="manager.example.com", path="/")
                answer = client.get(url, follow_redirects=False)
                if answer.status_code == 303:
                    #
                    # A page one view has and the other shows in another place:
                    # the panel's place is held to all of it, and what is only
                    # the panel's asks nothing of it.
                    #
                    there = client.get(answer.headers["location"], follow_redirects=False)
                    fixture.assertEqual(there.status_code, 200, f"{view} {path}")
                    shown = there.text if view == "panel" else "<main></main>"
                else:
                    fixture.assertEqual(answer.status_code, 200, f"{view} {path}")
                    shown = answer.text
                pages[path] = Main(url, shown)
                fixture.assertTrue(pages[path].seen, f"{view} {path} has no main")
                if (view, path) == ("panel", "/settings"):
                    #
                    # One place at a time there: what the classic page has is in one of them.
                    #
                    for place in view_choice.PLACES:
                        part = f"{url}?place={place}"
                        pages[path].controls |= Main(url, client.get(part).text).controls
                if view == "panel" and path in ("/", "/panel", "/proxies"):
                    #
                    # What is saved or a draft is on the panel in *Next*.
                    #
                    coming = client.get("/panel?time=next").text
                    pages[path].controls |= Main(url, coming).controls

        render("/login", "/login")
        fixture.assertEqual(fixture.sign_in(client).status_code, 303)
        for route in cls.routes:
            path = route.path
            if (
                "GET" in route.methods
                and path not in roles.PUBLIC
                and path not in UNAVAILABLE
                and PLACES.get(path, SHARED) != SHARED
            ):
                # The last source cannot be removed, and two leave no room for a new one.
                if path == "/settings/virtual-patching/{source}/remove":
                    with mock.patch.dict(
                        fixture.switches, virtual_patching=switch(cves={}, wordpress={})
                    ):
                        render(path, address(route))
                else:
                    render(path, address(route))

    def test_every_route_has_a_place(self) -> None:
        actual = {(method, route.path) for route in self.routes for method in route.methods}
        listed = {("GET", path) for path in PLACES} | {("POST", path) for path in ACTIONS}
        for method, path in sorted(actual ^ listed):
            with self.subTest(method=method, path=path):
                problem = "unlisted" if (method, path) in actual else "stale"
                self.fail(f"{problem} {method} {path}")
        pages = {path for path, place in PLACES.items() if place != SHARED}
        for path, place in (*PLACES.items(), *ACTIONS.items()):
            self.assertIn(
                place, {"Panel", "Versions", "Certificates", "Logs", "Settings", SHARED}, path
            )
        self.assertLessEqual(UNAVAILABLE.keys(), pages)
        self.assertEqual(pages - UNAVAILABLE.keys(), self.panel.keys() - {"/login"})
        for path in sorted(pages - UNAVAILABLE.keys()):
            with self.subTest(path=path):
                expected = {PLACES[path]}
                found = self.panel[path].places
                if found != expected:
                    self.fail(
                        f"panel {path} expected data-place {sorted(expected)}, found {sorted(found)}"
                    )

    def test_the_panel_keeps_every_classic_control(self) -> None:
        missing = {
            (path, control)
            for path, page in self.classic.items()
            for control in page.controls - self.panel[path].controls
            if in_the_panel(control) not in self.panel[path].controls
        }
        for path, control in sorted(missing | ELSEWHERE.keys()):
            with self.subTest(path=path, control=control):
                target = ELSEWHERE.get((path, control))
                if (path, control) not in missing:
                    self.fail(f"stale ELSEWHERE entry for {path}: {control}")
                if target is None:
                    self.fail(f"panel {path} lacks {control}")
                if target not in self.panel or not self.panel[target].controls & {
                    control,
                    in_the_panel(control),
                }:
                    self.fail(f"panel {target} lacks {control} moved from {path}")
