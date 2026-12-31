"""The certificate rack and the pages behind its controls."""

from dataclasses import replace
from html import unescape
from typing import Any
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from haprion_ui import auth, db, traffic_logs, view_choice
from haprion_ui.config import TrafficLogs
from haprion_ui.pages import certificates
from tests import shared_app
from tests.test_certificate_form import CertificateFormRouteTestCase
from tests.test_certificate_receivers import record
from tests.test_certificates import certificate, overview, reading, registered, with_registry
from tests.test_external_certificates import external
from tests.test_login import LoginTestCase, configuration


def inventory(test: Any) -> None:
    data = with_registry(
        reading(),
        registered(sans=["example.com", "alpha.example.com"]),
        registered("beta.example.com", kind="import", clusters=(), receivers=({"id": "alpha"},)),
        external(),
        receivers=("alpha",),
    )
    data.result["registry"]["receiver_records"] = [record("alpha")]
    for name, result in (
        ("cluster_certificates", [data]),
        ("dns_profiles", []),
        ("ndes_profiles", []),
        ("recent_jobs", []),
        ("live_drafts", []),
    ):
        test.enterContext(mock.patch.object(db, name, return_value=result))
    test.enterContext(mock.patch("haprion_ui.features.is_on", return_value=True))
    test.enterContext(mock.patch("haprion_ui.certificate_form.http01_offered", return_value=True))


class Certificates(LoginTestCase):
    def panel(
        self, role: str = "admin", writes: bool = True, demo: bool = False, logs: bool = False
    ) -> Any:
        inventory(self)
        self.account = replace(self.account, role=role)
        client = self.client(
            replace(
                configuration(),
                management_writes=writes,
                clusters=("alpha", "beta"),
                demo_fixture=demo,
                traffic_logs=TrafficLogs(True, shared_app.directory(self), 500)
                if logs
                else configuration().traffic_logs,
            )
        )
        self.sign_in(client)
        client.cookies.set(view_choice.COOKIE, "panel", domain="manager.example.com")
        return client

    def test_lifetime(self) -> None:
        registry = overview(
            with_registry(reading(), registered(days_left=15, lifetime_days=60))
        ).registry
        if registry is None:
            self.fail("Missing registry")
        self.assertEqual(registry.certificates[0].lifetime_left, 0.25)

    def test_filter_and_questions(self) -> None:
        client = self.panel()
        page = client.get("/certificates?view=clusters").text
        self.assertIn('<progress aria-label="Validity"', page)
        self.assertIn('open=beta.example.com" hidden', page)
        self.assertIn('open=example.com">', page)
        ids = ["example.com", "beta.example.com"]
        for path in ("targets/add", "targets/remove", "delete"):
            with self.subTest(path=path):
                answer = client.post(
                    "/certificates/" + path,
                    data={
                        auth.CSRF_FIELD: auth.csrf_token(client.cookies[auth.SESSION_COOKIE]),
                        "certificate": ids,
                    },
                )
                self.assertEqual(answer.status_code, 200)
                self.assertIn('data-place="Certificates"', answer.text)
                for name in ids:
                    self.assertIn(f"<strong>{name}</strong>", answer.text)

    def test_no_way_to_a_log_that_is_off(self) -> None:
        self.assertNotIn(">Traffic log<", self.panel().get("/certificates?open=example.com").text)

    def test_detail_and_log_return(self) -> None:
        client = self.panel(logs=True)
        reading = traffic_logs.Reading((), (), 0, False)
        self.enterContext(mock.patch.object(traffic_logs, "read_database", return_value=reading))
        html = client.get("/certificates?open=example.com").text.split("<main")[1]
        self.assertNotIn("beta.example.com", html)
        self.assertIn("/clusters/alpha/facts", html)
        self.assertIn('formaction="/certificates/renew"', html)
        query = unescape(html.split('href="/logs?')[1].split('"')[0])
        params = parse_qs(urlsplit("/logs?" + query).query)
        self.assertEqual(params["q"], ["example.com OR alpha.example.com"])
        self.assertEqual(params["back"], ["/certificates?view=registry&open=example.com"])
        self.assertIn(params["back"][0], unescape(client.get("/logs?" + query).text))

    def test_manager_and_signing_request(self) -> None:
        client = self.panel()
        own = registered("manager.example.com", clusters=())
        own["interface"] = True
        pending = registered("signed.example.com", kind="import", readable=False)
        pending["request_state"] = "pending"
        pending["request"] = {"kind": "csr", "domains": ["signed.example.com"], "csr_pem": "CSR"}
        data = with_registry(reading(), own, pending)
        data.result["interface_served"] = dict(own, server_name="manager.example.com")
        with mock.patch.object(db, "cluster_certificates", return_value=[data]):
            page = client.get("/certificates").text
            self.assertIn("This manager", page)
            self.assertNotIn("No targets", page)
            self.assertNotIn('aria-label="Select manager.example.com"', page)
            detail = client.get("/certificates?open=signed.example.com").text
            self.assertIn('href="/certificates/signed.example.com/csr"', detail)
            self.assertIn('action="/certificates/renew" data-drawer', detail)

    def test_cluster_only_and_expiring(self) -> None:
        client = self.panel()
        with mock.patch.object(db, "cluster_certificates", return_value=[reading()]):
            html = client.get("/certificates").text
            self.assertIn("open=example.com", html)
            self.assertNotIn("data-delete-pick", html)
            self.assertIn('href="/clusters/alpha/facts"', html)
        expired = registered("expired.example.com", days_left=-1)
        current = registered("current.example.com", kind="import", days_left=3650)
        data = with_registry(reading(), expired, current)
        with mock.patch.object(db, "cluster_certificates", return_value=[data]):
            html = client.get("/certificates?view=expiring").text
            self.assertIn('open=current.example.com" hidden', html)
            self.assertIn('open=expired.example.com">', html)

    def test_two_clusters_copies_have_the_state_of_the_worst(self) -> None:
        client = self.panel()
        unread = certificate(valid=False, deployable=False, validation_error="Could not be read")
        copies = {
            "Unreadable": reading(certificates=[unread]),
            "Expired": reading(certificates=[certificate(days_left=-1)]),
        }
        well = reading(cluster="beta", certificates=[certificate(days_left=3650)])
        for word, bad in copies.items():
            for held in (
                [bad, well],
                [replace(well, cluster="alpha"), replace(bad, cluster="beta")],
            ):
                with (
                    self.subTest(word=word, last=held[1] is well),
                    mock.patch.object(db, "cluster_certificates", return_value=held),
                ):
                    page = client.get("/certificates").text
                    self.assertEqual(page.count('class="registry-row"'), 1)
                    self.assertIn(word, page.split('class="registry-row"')[1].split("</tr>")[0])
                    expiring = client.get("/certificates?view=expiring").text
                    hidden = 'open=example.com" hidden' in expiring
                    self.assertEqual(hidden, word == "Unreadable")
                    if word == "Unreadable":
                        where = "alpha" if held[0] is bad else "beta"
                        detail = client.get("/certificates?open=example.com").text
                        self.assertIn(where + ": Could not be read", detail)

    def test_a_warning_is_not_hidden_by_a_copy_that_ends_sooner_and_is_well(self) -> None:
        renewed = reading(certificates=[certificate(days_left=26, lifetime_days=90)])
        by_hand = reading(
            cluster="beta", certificates=[certificate(days_left=28, lifecycle="static")]
        )
        for held in ((renewed, by_hand), (by_hand, renewed)):
            both = overview(*held, clusters=("alpha", "beta"))
            listed = certificates._panel_list(both, "expiring", "example.com")
            self.assertEqual(listed["visible"], {"example.com"})
            row = listed["detail"]
            self.assertEqual((row.tone, row.expiry_label), ("warning", "in 26 days"))

    def test_proxy_address(self) -> None:
        html = self.panel(demo=True).get("/certificates?open=demo.example.pem").text
        self.assertIn('href="/panel/edge-demo/public-web"', html)

    def test_read_only(self) -> None:
        for role, writes in (("reader", True), ("admin", False)):
            client = self.panel(role, writes)
            for path in ("/certificates", "/certificates?open=example.com"):
                main = client.get(path).text.split("<main")[1].split("</main>")[0]
                self.assertNotIn("data-delete-pick", main)
                self.assertNotIn("/certificates/new", main)
                self.assertNotIn('method="post"', main)


class ReturnFromDrawer(CertificateFormRouteTestCase):
    def test_return_to_filter_only_on_success_and_only_here(self) -> None:
        client = self.writing_client()
        client.cookies.set(view_choice.COOKIE, "panel", domain="manager.example.com")
        back = "/certificates?view=expiring"
        refused = self.post(client, domain="", return_to=back)
        self.assertIn('data-place="Certificates"', refused.text)
        self.assertIn("form-problem", refused.text)
        self.assertEqual(self.post(client, return_to=back).headers["location"], back)
        self.assertEqual(
            self.post(client, return_to="//other.example.com").headers["location"],
            "/certificates?view=registry",
        )
