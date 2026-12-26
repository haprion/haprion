"""The certificate form: what it accepts, what it refuses, and what it queues.

Two halves. The module turns a submission into a `cert_issue` payload or a
sentence, and it is tested on its own because the sentences are the product:
each one is what a person reads instead of a failed job on another page. The
route is tested as HTTP because it is the control - a page that does not draw
the button is a courtesy, and what stops a reader or a stale form is here.
"""

from __future__ import annotations

import html
import re
import tempfile
import unittest
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest import mock
from uuid import UUID, uuid4

from haprion.http01_check import Check, CheckError

from haprion_ui import auth, certificate_form, db, http01_answer, jobs
from tests.test_certificates import reading as certificate_reading
from tests.test_certificates import registered, with_registry
from tests.test_login import LoginTestCase, configuration
from tests.test_queue_route import queued

CHOICES = certificate_form.IssueChoices(
    clusters=("alpha", "beta"), receivers=("lb-01.example.net",)
)


def form(**overrides: Any) -> certificate_form.IssueForm:
    fields: dict[str, Any] = {
        "domain": "app.example.com",
        "method": "dns-01",
        "clusters": ("alpha",),
        "receivers": (),
    }
    return certificate_form.IssueForm(**{**fields, **overrides})


def problem_of(submission: certificate_form.IssueForm) -> str:
    try:
        certificate_form.payload_from_form(submission, CHOICES)
    except certificate_form.FormProblem as problem:
        return str(problem)
    raise AssertionError("the form accepted a submission it should have refused")


class WhatTheFormAccepts(unittest.TestCase):
    def test_a_name_a_method_and_a_cluster_become_the_engine_payload(self) -> None:
        payload = certificate_form.payload_from_form(form(), CHOICES)

        self.assertEqual(
            payload,
            {
                "domain": "app.example.com",
                "method": "dns-01",
                "clusters": ["alpha"],
                "receivers": [],
            },
        )

    def test_the_name_is_trimmed_lowercased_and_stripped_of_its_dot(self) -> None:
        #
        # The name becomes a lineage, a file and a registry key, and none of
        # them wants "App.Example.COM." - but a person pasting one should not
        # be sent back for it.
        #
        payload = certificate_form.payload_from_form(form(domain="  App.Example.COM. "), CHOICES)

        self.assertEqual(payload["domain"], "app.example.com")

    def test_a_wildcard_over_dns_is_accepted(self) -> None:
        payload = certificate_form.payload_from_form(form(domain="*.example.com"), CHOICES)

        self.assertEqual(payload["domain"], "*.example.com")

    def test_receivers_alone_are_a_target(self) -> None:
        payload = certificate_form.payload_from_form(
            form(clusters=(), receivers=("lb-01.example.net",)), CHOICES
        )

        self.assertEqual(payload["clusters"], [])
        self.assertEqual(payload["receivers"], ["lb-01.example.net"])

    def test_a_receiver_s_format_travels_beside_the_receivers(self) -> None:
        """B159: PKCS#12 is stated per receiver; PEM is the default and is not carried."""

        payload = certificate_form.payload_from_form(
            form(
                clusters=(),
                receivers=("lb-01.example.net",),
                formats=("lb-01.example.net=pkcs12",),
            ),
            CHOICES,
        )
        self.assertEqual(payload["formats"], {"lb-01.example.net": "pkcs12"})

        payload = certificate_form.payload_from_form(
            form(clusters=(), receivers=("lb-01.example.net",), formats=("lb-01.example.net=pem",)),
            CHOICES,
        )
        self.assertNotIn("formats", payload)

    def test_a_format_for_an_unticked_receiver_is_dropped_and_a_bad_one_refused(self) -> None:
        # Every receiver's select is submitted; only the ticked ones count.
        payload = certificate_form.payload_from_form(
            form(formats=("lb-01.example.net=pkcs12",)), CHOICES
        )
        self.assertNotIn("formats", payload)
        self.assertIn(
            "PEM or PKCS#12",
            problem_of(
                form(
                    clusters=(),
                    receivers=("lb-01.example.net",),
                    formats=("lb-01.example.net=der",),
                )
            ),
        )

    def test_a_target_ticked_twice_is_one_target(self) -> None:
        payload = certificate_form.payload_from_form(form(clusters=("alpha", "alpha")), CHOICES)

        self.assertEqual(payload["clusters"], ["alpha"])

    def test_an_in_effect_profile_becomes_the_only_dns_credential_reference(self) -> None:
        choices = replace(CHOICES, dns_profiles=("cf-main",), profiles_required=True)
        payload = certificate_form.payload_from_form(form(dns_profile="cf-main"), choices)

        self.assertEqual(payload["dns_profile"], "cf-main")


class WhatTheFormRefuses(unittest.TestCase):
    def test_an_empty_name(self) -> None:
        self.assertIn("domain name is required", problem_of(form(domain="")))

    def test_a_name_the_engine_would_not_issue_for(self) -> None:
        #
        # The engine's rule, not a second one: the same call the helper makes.
        # A name with a space, an underscore or one label fails there, and so
        # fails here, without naming what was typed.
        #
        for bad in ("not a name", "under_score.example.com", "localhost", "*.*.example.com"):
            with self.subTest(bad=bad):
                sentence = problem_of(form(domain=bad))
                self.assertIn("not a domain name", sentence)
                self.assertNotIn(bad, sentence)

    def test_a_name_the_registry_already_holds_is_sent_to_publish_to(self) -> None:
        #
        # The engine would refuse it too (`already_exists`), as a failed job
        # on the Jobs page. Here it is a sentence on the form, and the sentence
        # names the action that adds a target to the certificate that exists.
        # The ID is the base name, so the wildcard spelling is the same one.
        #
        choices = replace(CHOICES, registered=("app.example.com",))
        for spelling in ("app.example.com", "*.app.example.com", " App.Example.COM. "):
            with self.subTest(spelling=spelling):
                with self.assertRaises(certificate_form.FormProblem) as refused:
                    certificate_form.payload_from_form(form(domain=spelling), choices)
                self.assertIn("app.example.com is already in the registry", str(refused.exception))
                self.assertIn("Publish to…", str(refused.exception))
        certificate_form.payload_from_form(form(domain="other.example.com"), choices)

    def test_a_wildcard_over_http(self) -> None:
        #
        # The one rule a reader can act on before pressing the button, said
        # here rather than by a failed job on another page.
        #
        self.assertIn(
            "wildcard name needs DNS-01",
            problem_of(form(domain="*.example.com", method="http-01")),
        )

    def test_an_unknown_method(self) -> None:
        self.assertIn("Choose a challenge method", problem_of(form(method="tls-alpn-01")))

    def test_no_target_at_all(self) -> None:
        self.assertIn("at least one target", problem_of(form(clusters=(), receivers=())))

    def test_a_cluster_that_was_not_offered(self) -> None:
        self.assertIn("not a cluster this manager has", problem_of(form(clusters=("gamma",))))

    def test_a_receiver_that_was_not_offered_is_sent_to_the_manager(self) -> None:
        #
        # A receiver is a directory, an account and a key; a name typed into
        # a form is none of those. The sentence says where one is made.
        #
        sentence = problem_of(form(receivers=("server724.example.net",)))

        self.assertIn("not registered", sentence)
        self.assertIn("on the manager", sentence)
        self.assertNotIn("server724", sentence)

    def test_dns_needs_a_profile_that_is_in_effect_once_profiles_are_enabled(self) -> None:
        choices = replace(CHOICES, dns_profiles=("cf-main",), profiles_required=True)
        for submission in (form(), form(dns_profile="old-profile")):
            with (
                self.subTest(profile=submission.dns_profile),
                self.assertRaises(certificate_form.FormProblem),
            ):
                certificate_form.payload_from_form(submission, choices)

    def test_http_refuses_a_dns_profile(self) -> None:
        with self.assertRaisesRegex(certificate_form.FormProblem, "belongs to DNS-01"):
            certificate_form.payload_from_form(
                form(method="http-01", dns_profile="cf-main"), CHOICES
            )


KEY = str(uuid4())


class SeveralNames(unittest.TestCase):
    """Pass Ä (26-11-30): *Subject alternative names (SAN)*, the further names beside the domain."""

    def test_the_box_is_read_one_name_per_line(self) -> None:
        self.assertEqual(
            certificate_form.names_from_text(
                "www.example.com\r\n api.example.com, cdn.example.com\n\n"
            ),
            ("www.example.com", "api.example.com", "cdn.example.com"),
        )
        self.assertEqual(certificate_form.names_from_text(""), ())

    def test_further_names_travel_beside_the_domain_in_the_order_typed(self) -> None:
        payload = certificate_form.payload_from_form(
            form(names=("www.example.com", "*.example.org")), CHOICES
        )

        self.assertEqual(payload["domain"], "app.example.com")
        self.assertEqual(payload["names"], ["www.example.com", "*.example.org"])

    def test_they_are_trimmed_lowercased_and_the_domain_s_own_are_dropped(self) -> None:
        payload = certificate_form.payload_from_form(
            form(names=(" WWW.Example.com. ", "www.example.com", "app.example.com")), CHOICES
        )
        self.assertEqual(payload["names"], ["www.example.com"])
        #
        # A wildcard domain covers its base name already; a name it covers is
        # not a further one, and a payload without further names is the one
        # the form sent before pass Ä.
        #
        payload = certificate_form.payload_from_form(
            form(domain="*.example.com", names=("example.com",)), CHOICES
        )
        self.assertNotIn("names", payload)

    def test_a_name_that_is_not_one_is_refused_without_its_text(self) -> None:
        said = problem_of(form(names=("www.example.com", "bad_name")))

        self.assertIn("subject alternative names is not a domain name", said)
        self.assertNotIn("bad_name", said)

    def test_more_than_the_engine_takes_is_refused(self) -> None:
        names = tuple(f"n{number}.example.com" for number in range(31))

        payload = certificate_form.payload_from_form(form(names=names), CHOICES)
        self.assertEqual(len(payload["names"]), 31)
        self.assertIn("at most 32 names", problem_of(form(names=(*names, "one-more.example.com"))))

    def test_a_wildcard_among_them_needs_dns_01(self) -> None:
        self.assertIn(
            "wildcard name needs DNS-01",
            problem_of(form(method="http-01", names=("www.example.com", "*.example.org"))),
        )

    def test_an_exportable_certificate_takes_several_names_and_no_wildcard(self) -> None:
        payload = certificate_form.payload_from_form(
            form(clusters=(), exportable=True, names=("nas.example.com",)), CHOICES
        )
        self.assertEqual((payload["names"], payload["exportable"]), (["nas.example.com"], True))
        self.assertIn(
            "has no wildcard name",
            problem_of(form(clusters=(), exportable=True, names=("*.example.com",))),
        )

    def test_ndes_and_a_csr_get_every_name_with_the_base_name_first(self) -> None:
        choices = replace(CHOICES, ndes_profiles=("corp",))
        for method, extra in (("ndes", {"ndes_profile": "corp"}), ("csr", {})):
            with self.subTest(method=method):
                payload = certificate_form.payload_from_form(
                    form(
                        domain="*.corp.example.com",
                        method=method,
                        names=("www.corp.example.com", "corp.example.com"),
                        **extra,
                    ),
                    choices,
                )
                self.assertEqual(
                    payload["domains"],
                    ["corp.example.com", "*.corp.example.com", "www.corp.example.com"],
                )

    def test_the_interface_may_be_served_on_a_further_name(self) -> None:
        choices = replace(CHOICES, manager="mgr.example.com", taken=())
        payload = certificate_form.payload_from_form(
            form(
                domain="admin.example.com",
                names=("mgr.example.com",),
                clusters=(),
                interface=True,
            ),
            choices,
        )
        self.assertEqual(
            (payload["domain"], payload["names"], payload["interface"]),
            ("admin.example.com", ["mgr.example.com"], True),
        )
        self.assertIn(
            "must name mgr.example.com",
            problem_of_with(
                form(
                    domain="admin.example.com",
                    names=("www.example.com",),
                    clusters=(),
                    interface=True,
                ),
                choices,
            ),
        )


def problem_of_with(
    submission: certificate_form.IssueForm, choices: certificate_form.IssueChoices
) -> str:
    try:
        certificate_form.payload_from_form(submission, choices)
    except certificate_form.FormProblem as problem:
        return str(problem)
    raise AssertionError("the form accepted a submission it should have refused")


class CertificateFormRouteTestCase(LoginTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.queued: list[dict[str, Any]] = []

        def queue(_c: object, **fields: Any) -> db.Job:
            self.queued.append(fields)
            return queued(operation="cert_issue", cluster=None)

        for patch in (
            mock.patch("haprion_ui.db.queue_job", side_effect=queue),
            mock.patch(
                "haprion_ui.db.cluster_certificates",
                return_value=[
                    with_registry(
                        certificate_reading(),
                        registered(fingerprint="a" * 64),
                        receivers=("lb-01.example.net",),
                    )
                ],
            ),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def writing_client(self, *, role: str = "admin") -> Any:
        self.account = replace(self.account, role=role)
        client = self.client(
            replace(configuration(), management_writes=True, clusters=("alpha", "beta"))
        )
        self.sign_in(client)
        return client

    def post(self, client: Any, **fields: Any) -> Any:
        token = auth.csrf_token(client.cookies[auth.SESSION_COOKIE])
        data: dict[str, Any] = {
            "domain": "app.example.com",
            "method": "dns-01",
            "cluster": ["alpha"],
            "idempotency_key": KEY,
            auth.CSRF_FIELD: token,
        }
        data.update(fields)
        return client.post("/certificates/new", data=data, follow_redirects=False)


class TheFormPage(CertificateFormRouteTestCase):
    def test_it_offers_the_clusters_and_the_registered_receivers_as_boxes(self) -> None:
        page = self.writing_client().get("/certificates/new").text

        self.assertIn('name="cluster" value="alpha"', page)
        self.assertIn('name="cluster" value="beta"', page)
        self.assertIn('name="receiver" value="lb-01.example.net"', page)
        #
        # No free-text receiver: one is registered on the manager, and the
        # page says so where the boxes are.
        #
        self.assertNotIn('name="receiver" type="text"', page)
        self.assertIn('<a href="/certificates/receivers">Manage receivers and BMCs</a>', page)
        # The format select beside the box, PEM selected until chosen otherwise.
        self.assertIn(
            '<select name="format" class="receiver-format" aria-label="Format for lb-01.example.net">'
            '<option value="lb-01.example.net=pem" selected>PEM pair</option>'
            '<option value="lb-01.example.net=pkcs12">PKCS#12 + password</option></select>',
            page,
        )
        self.assertIn("0 selected", page)
        self.assertNotIn("data-receiver-search", page)
        self.assertIn("Request the certificate", page)

    def test_a_large_receiver_registry_gets_the_searchable_bounded_picker(self) -> None:
        receivers = tuple(f"receiver-{number:02}.example.net" for number in range(28))
        reading = [
            with_registry(
                certificate_reading(), registered(fingerprint="a" * 64), receivers=receivers
            )
        ]
        with mock.patch("haprion_ui.db.cluster_certificates", return_value=reading):
            page = self.writing_client().get("/certificates/new").text

        self.assertEqual(page.count(" data-receiver-option>"), 28)
        self.assertIn("data-receiver-search hidden", page)
        self.assertIn("receiver-options-many", page)

    def test_validation_guidance_sits_at_the_top_and_the_form_has_no_cluster_accent(self) -> None:
        page = self.writing_client().get("/certificates/new").text

        self.assertIn('class="challenge-note certificate-guidance"', page)
        self.assertIn(
            "Certificate validation requires some knowledge of the chosen CA.",
            page,
        )
        self.assertIn("the domain must already point here", page)
        # Information, not a warning: no triangle, and no vague "existing wildcard" (26-11-02).
        self.assertNotIn("M12 4 3 20h18L12 4Z", page)
        self.assertNotIn("existing wildcard", page)
        # The domain's own note is one sentence (mock 26-11-29, pass Ä).
        self.assertIn("<small>Becomes the certificate's name.</small>", page)
        #
        # Three lines: the general sentence, the two Let's Encrypt challenges,
        # the NDES one - the reader picks the line for the CA they chose.
        #
        self.assertIn("the chosen CA.<br>DNS-01:", page)
        self.assertIn("point here.<br>NDES:", page)
        self.assertNotIn("Provide DNS access", page)
        self.assertIn("Let's Encrypt; DNS record, wildcards", page)
        self.assertIn("Let's Encrypt; webroot, no wildcards", page)
        self.assertNotIn("Asks the ACME account", page)
        self.assertNotIn("cluster-accent-", page)

    def test_the_profile_field_gives_way_under_http_01_and_the_page_wires_it(self) -> None:
        client = self.writing_client()
        page = client.get("/certificates/new").text
        self.assertIn("certificate-form.js", page)
        self.assertIn('<div class="field profile-field" data-profile-field>', page)
        self.assertIn(
            '<select name="dns_profile" class="dns-only" aria-labelledby="profile-field-title">',
            page,
        )
        #
        # One field for the reader: the NDES select is there for the server
        # but hidden until its CA is chosen, and only one hint shows.
        #
        self.assertIn(
            '<select name="ndes_profile" class="ndes-only" aria-labelledby="profile-field-title" disabled hidden>',
            page,
        )
        self.assertIn('<small data-profile-hint="dns-01">Required for DNS-01.', page)
        self.assertNotIn("Not used with HTTP-01", page)
        self.assertEqual(page.count("DNS profile</span>"), 1)

        #
        # A refused HTTP-01 form is redrawn with the choice kept, so the
        # server draws the field the way the script would have: the profile
        # gone, as under NDES and CSR (26-11-14), the field titled for the check.
        #
        page = self.post(client, domain="*.example.com", method="http-01").text
        self.assertIn(
            '<select name="dns_profile" class="dns-only" aria-labelledby="profile-field-title" disabled hidden>',
            page,
        )
        self.assertIn(">Challenge path</span>", page)
        self.assertIn('<small data-profile-hint="dns-01" hidden>', page)

    def test_a_registry_that_could_not_be_read_is_said_on_the_page_and_in_attention(self) -> None:
        failed = db.ManagerCertificates(
            observed_at=datetime.now(UTC),
            outcome="failed",
            result={},
            warnings=[],
            error={"code": "registry_invalid", "message": "unreadable"},
            poll_error=None,
        )
        client = self.writing_client()
        with mock.patch("haprion_ui.db.manager_certificates", return_value=failed):
            page = client.get("/certificates").text
            home = client.get("/").text
        self.assertIn("The certificate registry could not be read.", page)
        self.assertIn("certificate registry", home)
        self.assertIn("could not be read", home)
        # Not read yet is the poller's to say, not a certificate fault.
        with mock.patch("haprion_ui.db.manager_certificates", return_value=None):
            self.assertNotIn("could not be read", client.get("/certificates").text)

    def test_the_listing_links_to_it_for_an_admin_only(self) -> None:
        self.assertIn('href="/certificates/new"', self.writing_client().get("/certificates").text)
        self.assertNotIn(
            'href="/certificates/new"',
            self.writing_client(role="reader").get("/certificates").text,
        )

    def test_it_is_not_there_when_writes_are_off_and_refused_to_a_reader(self) -> None:
        client = self.client(configuration())
        self.sign_in(client)
        self.assertEqual(client.get("/certificates/new").status_code, 404)
        self.assertEqual(
            self.writing_client(role="reader").get("/certificates/new").status_code, 403
        )

    def test_a_running_certificate_job_is_said_and_the_button_held(self) -> None:
        with mock.patch(
            "haprion_ui.db.recent_jobs",
            return_value=[queued(operation="cert_issue", cluster=None, state="running")],
        ):
            page = self.writing_client().get("/certificates/new").text

        self.assertIn("Issuing certificate is in progress", page)
        self.assertIn("disabled>Request the certificate", page)

    def test_a_held_certificate_job_is_said_as_one_that_does_not_finish(self) -> None:
        """Review 26-10-29, A3: "Held is in progress ... once it has finished"."""

        held = replace(
            queued(operation="cert_issue", cluster=None, state="pending"),
            held_since=datetime.now(UTC),
        )
        with mock.patch("haprion_ui.db.recent_jobs", return_value=[held]):
            page = self.writing_client().get("/certificates/new").text
        #
        # Events → Jobs leads to the job, as the restore run's page does
        # (review 26-10-29, rig).
        #
        linked = f'<a href="/jobs?job={held.id}#job-{held.id}">Events → Jobs</a>'
        self.assertIn(linked, html.unescape(page))
        self.assertIn(jobs.HELD_BUSY, html.unescape(page).replace(linked, "Events → Jobs"))
        self.assertNotIn("is in progress", page)
        self.assertIn("disabled>Request the certificate", page)
        with mock.patch("haprion_ui.db.queue_job", side_effect=db.CertificateBusy(active=held)):
            response = self.post(self.writing_client())
        self.assertIn(jobs.HELD_BUSY, html.unescape(response.text))
        self.assertNotIn("Wait for it to finish", response.text)

    def test_only_an_in_effect_dns_profile_is_offered(self) -> None:
        now = datetime.now(UTC)
        profile = db.DnsProfile(
            "cf-main",
            "Cloudflare",
            "cloudflare",
            1,
            "0123456789abcdef",
            2,
            now,
            "admin",
            now,
            "admin",
        )
        config = replace(
            configuration(),
            management_writes=True,
            clusters=("alpha", "beta"),
            dns_profiles_public_key=Path("/example/public.key"),
        )
        ndes = replace(
            profile, id="certserver1", name="certserver1", provider_id="ndes", revision=1
        )
        applied = queued(
            operation="dns_profile_apply",
            cluster=None,
            state="done",
            payload={"profile": "cf-main", "revision": 2},
        )
        with (
            mock.patch("haprion_ui.db.dns_profiles", return_value=[profile]),
            mock.patch("haprion_ui.db.ndes_profiles", return_value=[ndes]),
            mock.patch("haprion_ui.db.recent_jobs", return_value=[applied]),
        ):
            client = self.client(config)
            self.sign_in(client)
            page = client.get("/certificates/new").text

        self.assertIn('name="dns_profile"', page)
        self.assertIn('value="cf-main"', page)
        # The NDES profile is saved but not applied: the third choice says why it is off.
        self.assertIn('value="ndes" disabled', page)
        self.assertIn("Microsoft AD CS; no profile in effect", page)

        enrolled = replace(
            applied,
            id=9,
            operation="ndes_profile_apply",
            payload={"profile": "certserver1", "revision": 1},
        )
        with (
            mock.patch("haprion_ui.db.dns_profiles", return_value=[profile]),
            mock.patch("haprion_ui.db.ndes_profiles", return_value=[ndes]),
            mock.patch("haprion_ui.db.recent_jobs", return_value=[enrolled, applied]),
        ):
            client = self.client(config)
            self.sign_in(client)
            page = client.get("/certificates/new").text
        self.assertNotIn('value="ndes" disabled', page)
        self.assertIn('<option value="certserver1"', page)


class HttpWithoutAWebroot(CertificateFormRouteTestCase):
    """7-4: HTTP-01 looked like DNS-01's equal and the job refused it later."""

    def test_the_choice_is_greyed_with_the_reason(self) -> None:
        with mock.patch("haprion_ui.certificate_form.http01_offered", return_value=False):
            page = self.writing_client().get("/certificates/new").text

        self.assertIn('value="http-01" disabled', page)
        self.assertIn("no webroot in the runtime policy", page)

    def test_a_submission_is_refused_before_a_job(self) -> None:
        with mock.patch("haprion_ui.certificate_form.http01_offered", return_value=False):
            answer = self.post(self.writing_client(), method="http-01")

        self.assertEqual(answer.status_code, 200)
        self.assertIn("acme.webroot", answer.text)
        self.assertEqual(self.queued, [])

    def test_the_refused_form_draws_the_dns_field_not_a_path_over_nothing(self) -> None:
        """Cosmetic, 26-11-14: with no webroot there is no Check HTTP-01 for the title to name."""

        with mock.patch("haprion_ui.certificate_form.http01_offered", return_value=False):
            page = self.post(self.writing_client(), domain="*.example.com", method="http-01").text

        self.assertIn(">DNS profile</span>", page)
        self.assertNotIn(">Challenge path</span>", page)
        self.assertIn(
            '<select name="dns_profile" class="dns-only" aria-labelledby="profile-field-title">',
            page,
        )


class TheWebrootComesFromThePolicy(unittest.TestCase):
    def test_a_policy_without_one_and_none_at_all_offer_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            policy = Path(raw) / "policy.yaml"
            policy.write_text("schema_version: 1\n")
            self.assertFalse(certificate_form.http01_offered(policy))
        self.assertFalse(certificate_form.http01_offered(Path("/nonexistent/policy.yaml")))


class SendingTheFormOverNdes(CertificateFormRouteTestCase):
    def ndes_client(self, *, in_effect: bool = True) -> Any:
        now = datetime.now(UTC)
        profile = db.DnsProfile(
            "certserver1",
            "certserver1",
            "ndes",
            1,
            "0123456789abcdef",
            1,
            now,
            "admin",
            now,
            "admin",
        )
        jobs = (
            [
                queued(
                    operation="ndes_profile_apply",
                    cluster=None,
                    state="done",
                    payload={"profile": "certserver1", "revision": 1},
                )
            ]
            if in_effect
            else []
        )
        for patch in (
            mock.patch("haprion_ui.db.dns_profiles", return_value=[]),
            mock.patch("haprion_ui.db.ndes_profiles", return_value=[profile]),
            mock.patch("haprion_ui.db.recent_jobs", return_value=jobs),
        ):
            patch.start()
            self.addCleanup(patch.stop)
        self.account = replace(self.account, role="admin")
        client = self.client(
            replace(
                configuration(),
                management_writes=True,
                clusters=("alpha", "beta"),
                dns_profiles_public_key=Path("/example/public.key"),
            )
        )
        self.sign_in(client)
        return client

    def test_a_pkcs12_receiver_is_in_the_job_and_kept_on_a_redrawn_form(self) -> None:
        response = self.post(
            self.ndes_client(),
            method="ndes",
            ndes_profile="certserver1",
            cluster=[],
            receiver=["lb-01.example.net"],
            format=["lb-01.example.net=pkcs12"],
        )
        self.assertEqual(response.status_code, 303, response.text)
        (job,) = self.queued
        self.assertEqual(job["payload"]["formats"], {"lb-01.example.net": "pkcs12"})

        page = self.post(
            self.ndes_client(),
            domain="",
            method="ndes",
            ndes_profile="certserver1",
            receiver=["lb-01.example.net"],
            format=["lb-01.example.net=pkcs12"],
        ).text
        self.assertIn('<option value="lb-01.example.net=pkcs12" selected>', page)

    def test_a_wildcard_over_ndes_becomes_one_cert_scep_job(self) -> None:
        response = self.post(
            self.ndes_client(), domain="*.example.org", method="ndes", ndes_profile="certserver1"
        )
        self.assertEqual(response.status_code, 303, response.text)
        self.assertEqual(response.headers["location"], "/certificates?view=registry")
        (job,) = self.queued
        self.assertEqual(job["operation"], "cert_scep")
        self.assertIsNone(job["cluster"])
        self.assertEqual(
            job["payload"],
            {
                "id": "example.org",
                "profile": "certserver1",
                "domains": ["example.org", "*.example.org"],
                "clusters": ["alpha"],
                "receivers": [],
            },
        )

    def test_the_first_profile_is_preselected_and_a_typed_choice_is_kept(self) -> None:
        """One profile per CA is the ordinary installation; picking it is a click for nothing."""

        page = self.ndes_client().get("/certificates/new").text
        self.assertIn('<option value="certserver1" selected>certserver1</option>', page)
        self.assertNotIn("Choose a profile", page)
        page = self.post(
            self.ndes_client(), method="ndes", ndes_profile="certserver1", cluster=[]
        ).text
        self.assertIn('<option value="certserver1" selected>certserver1</option>', page)

    def test_a_refused_ndes_form_is_redrawn_with_the_ndes_select_shown(self) -> None:
        page = self.post(self.ndes_client(), method="ndes").text
        self.assertIn(
            '<select name="dns_profile" class="dns-only" aria-labelledby="profile-field-title" disabled hidden>',
            page,
        )
        self.assertIn(
            '<select name="ndes_profile" class="ndes-only" aria-labelledby="profile-field-title">',
            page,
        )
        self.assertIn('<small data-profile-hint="ndes">Required for Microsoft AD CS.', page)
        self.assertIn('<small data-profile-hint="dns-01" hidden>', page)

    def test_ndes_needs_a_profile_in_effect_and_refuses_a_dns_profile(self) -> None:
        page = self.post(self.ndes_client(), method="ndes").text
        self.assertIn("Choose an NDES profile that is in effect", page)
        page = self.post(
            self.ndes_client(in_effect=False), method="ndes", ndes_profile="certserver1"
        ).text
        self.assertIn("enrollment over NDES is unavailable", page)
        page = self.post(self.ndes_client(), method="dns-01", ndes_profile="certserver1").text
        self.assertIn("belongs to NDES enrollment only", page)
        self.assertEqual(self.queued, [])


class SendingTheForm(CertificateFormRouteTestCase):
    def test_a_good_submission_queues_one_cert_issue_job_with_no_cluster(self) -> None:
        response = self.post(self.writing_client())

        self.assertEqual(response.status_code, 303)
        # To the listing, opened on the row that is now "Requesting" - not to
        # the jobs page, which is where a person looks when something failed.
        self.assertEqual(response.headers["location"], "/certificates?view=registry")
        self.assertEqual(len(self.queued), 1)
        job = self.queued[0]
        self.assertEqual(job["operation"], "cert_issue")
        self.assertIsNone(job["cluster"])
        self.assertEqual(job["idempotency_key"], UUID(KEY))
        self.assertEqual(
            job["payload"],
            {
                "domain": "app.example.com",
                "method": "dns-01",
                "clusters": ["alpha"],
                "receivers": [],
            },
        )
        self.assertIn("queue_job", self.audit)

    def test_the_san_box_becomes_the_job_s_names(self) -> None:
        response = self.post(self.writing_client(), names="www.example.com\r\napi.example.com\r\n")

        self.assertEqual(response.status_code, 303, response.text[-400:])
        (job,) = self.queued
        self.assertEqual(job["payload"]["names"], ["www.example.com", "api.example.com"])

    def test_a_refused_form_keeps_the_names_in_their_box(self) -> None:
        response = self.post(
            self.writing_client(), method="http-01", names="www.example.com\n*.example.org"
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn("wildcard name needs DNS-01", response.text)
        self.assertIn(">www.example.com\n*.example.org</textarea>", response.text)
        self.assertEqual(self.queued, [])

    def test_the_kind_switch_carries_the_names(self) -> None:
        page = (
            self.writing_client()
            .get("/certificates/new?for=external&names=nas.example.com%0Aalt.example.com")
            .text
        )

        self.assertIn(">nas.example.com\nalt.example.com</textarea>", page)
        self.assertIn("<small>No wildcard: the key goes with it.</small>", page)

    def test_a_refused_submission_is_the_form_again_with_the_typed_values(self) -> None:
        response = self.post(
            self.writing_client(), domain="*.example.org", method="http-01", cluster=["beta"]
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn("wildcard name needs DNS-01", response.text)
        self.assertIn('value="*.example.org"', response.text)
        self.assertIn('value="http-01" checked', response.text)
        self.assertIn('value="beta" checked', response.text)
        self.assertEqual(self.queued, [])

    def test_a_registered_name_is_refused_on_the_form_and_queues_nothing(self) -> None:
        response = self.post(self.writing_client(), domain="example.com")

        self.assertEqual(response.status_code, 200)
        self.assertIn("example.com is already in the registry", response.text)
        self.assertIn("Publish to…", response.text)
        self.assertIn('value="example.com"', response.text)
        self.assertEqual(self.queued, [])

    def test_a_receiver_typed_rather_than_ticked_queues_nothing(self) -> None:
        response = self.post(self.writing_client(), receiver=["server724.example.net"])

        self.assertEqual(response.status_code, 200)
        self.assertIn("not registered", response.text)
        self.assertEqual(self.queued, [])

    def test_a_busy_certificate_slot_is_a_sentence_on_the_form(self) -> None:
        with mock.patch("haprion_ui.db.queue_job", side_effect=db.CertificateBusy()):
            response = self.post(self.writing_client())

        self.assertEqual(response.status_code, 200)
        self.assertIn("already running", response.text)

    def test_the_four_refusals_come_before_the_form_is_read(self) -> None:
        client = self.client(configuration())
        self.sign_in(client)
        self.assertEqual(self.post(client).status_code, 404)
        self.assertEqual(self.post(self.writing_client(role="reader")).status_code, 403)
        self.assertEqual(
            self.post(self.writing_client(), **{auth.CSRF_FIELD: "stale"}).status_code, 403
        )
        self.assertEqual(self.post(self.writing_client(), idempotency_key="x").status_code, 400)
        self.assertEqual(self.queued, [])


CHECKS = {
    "reached": Check("app.example.com", "reached", "192.0.2.80", 200, None),
    "other": Check("app.example.com", "other", "192.0.2.80", 404, None),
    "other with a problem": Check(
        "app.example.com",
        "other",
        "192.0.2.80",
        301,
        "redirected to https://x.app.example.com/, where port 443 did not answer",
    ),
    "silent": Check("app.example.com", "silent", "192.0.2.80", None, "did not answer in 5 seconds"),
    "unresolved": Check("app.example.com", "unresolved", None, None, None),
}


def stripped(markup: str) -> str:
    return html.unescape(re.sub(r"<[^>]+>", "", markup))


def answered(check: Check) -> http01_answer.Answer:
    return http01_answer._answer(check, check.sentence())


class TheAnswerIsTheEnginesSentence(unittest.TestCase):
    def test_stripped_of_markup_it_is_the_sentence_for_every_answer(self) -> None:
        for label, check in CHECKS.items():
            with self.subTest(label):
                answer = answered(check)
                self.assertEqual(answer.text, check.sentence())

    def test_the_name_and_its_address_are_code_and_nothing_else(self) -> None:
        answer = answered(CHECKS["reached"])
        self.assertEqual(
            [text for text, code in answer.pieces if code], ["http://app.example.com/"]
        )
        other = answered(CHECKS["other with a problem"])
        self.assertEqual([text for text, code in other.pieces if code], ["app.example.com"])

    def test_the_tone_is_healthy_only_for_reached(self) -> None:
        tones = {label: answered(check).tone for label, check in CHECKS.items()}
        self.assertEqual(tones.pop("reached"), "healthy")
        self.assertEqual(set(tones.values()), {"critical"})


class CheckingHttpOnTheForm(CertificateFormRouteTestCase):
    def setUp(self) -> None:
        super().setUp()
        offered = mock.patch("haprion_ui.certificate_form.http01_offered", return_value=True)
        offered.start()
        self.addCleanup(offered.stop)

    def check(self, client: Any, **fields: Any) -> Any:
        token = auth.csrf_token(client.cookies[auth.SESSION_COOKIE])
        data: dict[str, Any] = {
            "domain": "App.Example.com",
            "method": "http-01",
            "cluster": ["alpha"],
            "idempotency_key": KEY,
            auth.CSRF_FIELD: token,
        }
        data.update(fields)
        return client.post("/certificates/new/check-http01", data=data, follow_redirects=False)

    def answer_of(self, page: str) -> str:
        found = re.search(r'<div class="path-answers" role="status">(.*?)</div>', page, re.S)
        self.assertIsNotNone(found)
        return stripped(found.group(1)) if found else ""

    def test_each_answer_is_drawn_as_the_sentence(self) -> None:
        for label, check in CHECKS.items():
            with (
                self.subTest(label),
                mock.patch("haprion.http01_check_socket.ask", return_value=(check,)) as ask,
            ):
                response = self.check(self.writing_client())
                self.assertEqual(response.status_code, 200)
                ask.assert_called_once_with(("app.example.com",))
                self.assertEqual(self.answer_of(response.text), check.sentence())
                tone = "healthy" if check.answer == "reached" else "critical"
                self.assertIn(f'<span class="status-dot status-{tone}">', response.text)

    def test_every_name_is_checked_and_is_a_line_with_where_from_once(self) -> None:
        """Pass Ä: the domain and each further name, as the CA will ask for them."""

        answers = (
            Check("app.example.com", "reached", "192.0.2.80", None, None),
            Check("www.example.com", "unresolved", None, None, None),
        )
        with mock.patch("haprion.http01_check_socket.ask", return_value=answers) as ask:
            response = self.check(self.writing_client(), names="WWW.example.com\n")

        ask.assert_called_once_with(("app.example.com", "www.example.com"))
        found = re.search(
            r'<div class="path-answers" role="status">(.*?)</div>', response.text, re.S
        )
        lines = re.findall(
            r'<p class="path-answer[^"]*">(.*?)</p>', found.group(1) if found else "", re.S
        )
        self.assertEqual(
            [stripped(line) for line in lines],
            [
                answers[0].sentence(where_from=False),
                answers[1].sentence(),
                "Checked from this manager, not from the internet.",
            ],
        )
        # A dot for each name's answer; the line on where from has none.
        self.assertEqual(
            (found.group(1) if found else "").count('<span class="status-dot status-'), 2
        )
        self.assertIn(">www.example.com</textarea>", response.text)

    def test_more_names_than_a_certificate_covers_is_the_forms_sentence_not_the_helpers(
        self,
    ) -> None:
        names = "\n".join(f"n{number}.example.com" for number in range(32))
        with mock.patch("haprion.http01_check_socket.ask") as ask:
            response = self.check(self.writing_client(), names=names)

        ask.assert_not_called()
        self.assertEqual(
            self.answer_of(response.text),
            "A certificate covers at most 32 names, the domain's included"
            " (a wildcard domain counts as two: *.example.com and example.com).",
        )
        self.assertNotIn("parameters.names", response.text)
        self.assertIn("status-critical", response.text)

    def test_the_names_box_stops_the_typing_where_the_server_refuses(self) -> None:
        with mock.patch("haprion.http01_check_socket.ask", return_value=(CHECKS["reached"],)):
            response = self.check(self.writing_client())

        self.assertIn(f'name="names" rows="4" maxlength="{32 * 256}"', response.text)

    def test_a_check_error_is_drawn_as_its_sentence(self) -> None:
        error = CheckError("unavailable", "the HTTP-01 check helper is not running")
        with mock.patch("haprion.http01_check_socket.ask", side_effect=error):
            response = self.check(self.writing_client())

        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.answer_of(response.text), "the HTTP-01 check helper is not running")
        self.assertIn("status-critical", response.text)

    def test_what_was_filled_in_is_kept_and_nothing_is_queued(self) -> None:
        with mock.patch("haprion.http01_check_socket.ask", return_value=(CHECKS["reached"],)):
            response = self.check(self.writing_client(), cluster=["alpha", "beta"])

        page = response.text
        self.assertIn('name="domain" value="app.example.com"', page)
        self.assertIn('value="http-01" checked', page)
        self.assertRegex(page, r'name="cluster" value="alpha"[^>]* checked')
        self.assertRegex(page, r'name="cluster" value="beta"[^>]* checked')
        self.assertEqual(self.queued, [])

    def test_the_forms_request_key_is_not_consumed(self) -> None:
        client = self.writing_client()
        with (
            mock.patch("haprion.http01_check_socket.ask", return_value=(CHECKS["reached"],)),
            mock.patch("haprion_ui.db.record_audit_event") as audit,
        ):
            response = self.check(client)

        self.assertEqual(self.queued, [])
        audit.assert_not_called()
        self.assertNotIn(f'name="idempotency_key" value="{KEY}"', response.text)
        self.assertRegex(response.text, r'name="idempotency_key" value="[0-9a-f-]{36}"')

    def test_the_refusals_come_before_the_helper_is_asked(self) -> None:
        with mock.patch("haprion.http01_check_socket.ask") as ask:
            client = self.client(configuration())
            self.sign_in(client)
            self.assertEqual(self.check(client).status_code, 404)
            self.assertEqual(self.check(self.writing_client(role="reader")).status_code, 403)
            self.assertEqual(
                self.check(self.writing_client(), **{auth.CSRF_FIELD: "stale"}).status_code, 403
            )
        ask.assert_not_called()

    def test_the_button_and_the_row_are_drawn_where_http_is_offered(self) -> None:
        page = self.writing_client().get("/certificates/new?method=http-01").text

        self.assertIn('formaction="/certificates/new/check-http01" formnovalidate', page)
        self.assertIn('class="http01-check" data-http01-check>', page)
        dns = self.writing_client().get("/certificates/new").text
        self.assertIn("data-http01-check hidden>", dns)
        self.assertIn("hidden disabled>Check HTTP-01", dns)

    def test_without_a_webroot_there_is_neither_button_nor_row_nor_route(self) -> None:
        with (
            mock.patch("haprion_ui.certificate_form.http01_offered", return_value=False),
            mock.patch("haprion.http01_check_socket.ask") as ask,
        ):
            client = self.writing_client()
            page = client.get("/certificates/new").text
            response = self.check(client)

        self.assertNotIn("Check HTTP-01", page)
        self.assertNotIn("http01-check", page)
        self.assertEqual(response.status_code, 404)
        ask.assert_not_called()


if __name__ == "__main__":
    unittest.main()


class TheCsrMethod(unittest.TestCase):
    """The fourth radio (C9b): a key made here, a request signed elsewhere."""

    def test_a_name_becomes_one_cert_request_payload_with_the_default_key(self) -> None:
        submission = form(domain="*.example.org", method="csr", receivers=("lb-01.example.net",))
        self.assertEqual(certificate_form.operation_of(submission), "cert_request")
        self.assertEqual(
            certificate_form.payload_from_form(submission, CHOICES),
            {
                "id": "example.org",
                "domains": ["example.org", "*.example.org"],
                "key_type": "ec-p256",
                "clusters": ["alpha"],
                "receivers": ["lb-01.example.net"],
            },
        )

    def test_a_chosen_key_type_travels_and_a_wrong_one_is_refused(self) -> None:
        payload = certificate_form.payload_from_form(
            form(method="csr", key_type="rsa-4096"), CHOICES
        )
        self.assertEqual(payload["key_type"], "rsa-4096")
        self.assertIn("key type", problem_of(form(method="csr", key_type="dsa-1024")))

    def test_a_name_whose_request_is_waiting_is_sent_to_its_row(self) -> None:
        choices = replace(CHOICES, registered=("app.example.com",), waiting=("app.example.com",))
        with self.assertRaises(certificate_form.FormProblem) as caught:
            certificate_form.payload_from_form(form(method="csr"), choices)
        self.assertIn("already waiting", str(caught.exception))

    def test_a_profile_or_a_key_type_on_the_wrong_method(self) -> None:
        self.assertIn("provider profile", problem_of(form(method="csr", dns_profile="cf")))
        self.assertIn(
            "provider profile", problem_of(form(method="csr", ndes_profile="certserver1"))
        )
        self.assertIn("signing request", problem_of(form(method="dns-01", key_type="rsa-2048")))


class SendingTheFormAsACsr(CertificateFormRouteTestCase):
    def test_the_page_offers_the_radio_and_the_key_types(self) -> None:
        page = self.writing_client().get("/certificates/new").text
        self.assertIn('value="csr"', page)
        self.assertIn('<select name="key_type" class="csr-only"', page)
        self.assertIn("EC P-256 (recommended)", page)
        self.assertIn('data-profile-hint="csr" hidden', page)
        self.assertIn('data-key-title="Key type"', page)

    def test_without_the_script_a_csr_does_not_say_dns_01_is_required(self) -> None:
        page = self.writing_client().get("/certificates/new?method=csr").text
        self.assertIn('<small data-profile-hint="dns-01" hidden>', page)

    def test_a_submission_queues_one_cert_request_job_with_no_cluster(self) -> None:
        response = self.post(
            self.writing_client(),
            domain="*.example.org",
            method="csr",
            key_type="rsa-2048",
            receiver=["lb-01.example.net"],
            format=["lb-01.example.net=pkcs12"],
        )
        self.assertEqual(response.status_code, 303, response.text)
        self.assertEqual(response.headers["location"], "/certificates?view=registry")
        (job,) = self.queued
        self.assertEqual(job["operation"], "cert_request")
        self.assertIsNone(job["cluster"])
        self.assertEqual(
            job["payload"],
            {
                "id": "example.org",
                "domains": ["example.org", "*.example.org"],
                "key_type": "rsa-2048",
                "clusters": ["alpha"],
                "receivers": ["lb-01.example.net"],
                "formats": {"lb-01.example.net": "pkcs12"},
            },
        )

    def test_a_refused_csr_form_is_redrawn_with_the_key_select_shown(self) -> None:
        page = self.post(self.writing_client(), method="csr", key_type="rsa-4096", cluster=[]).text
        self.assertIn("Choose at least one target", page)
        self.assertIn('value="csr" checked', page)
        self.assertIn(
            '<select name="key_type" class="csr-only" aria-labelledby="profile-field-title">', page
        )
        self.assertIn('<option value="rsa-4096" selected>', page)
        self.assertIn(
            'id="profile-field-title" data-profile-title="DNS profile" data-http01-title="Challenge path" data-ndes-title="NDES profile" data-key-title="Key type">Key type<',
            page,
        )
        self.assertEqual(self.queued, [])


class AFailedRequestFillsTheFormBackIn(unittest.TestCase):
    """*Request again…* (26-11-15): the payload a form made gives the form back."""

    choices = certificate_form.IssueChoices(
        clusters=("alpha", "beta"),
        receivers=("lb-01.example.net",),
        dns_profiles=("cf-main",),
        ndes_profiles=("corp",),
        http01=True,
    )

    def round_trip(self, original: certificate_form.IssueForm) -> None:
        operation = certificate_form.operation_of(original)
        payload = certificate_form.payload_from_form(original, self.choices)
        again = certificate_form.form_from_payload(operation, payload)
        if again is None:
            self.fail(f"{operation} gave no form back")
        self.assertEqual(certificate_form.payload_from_form(again, self.choices), payload)

    def test_every_new_request_comes_back_as_it_was_sent(self) -> None:
        for original in (
            form(method="dns-01", dns_profile="cf-main", clusters=("alpha", "beta")),
            form(domain="*.example.com", method="dns-01", dns_profile="cf-main"),
            form(
                method="http-01",
                clusters=(),
                receivers=("lb-01.example.net",),
                formats=("lb-01.example.net=pkcs12",),
            ),
            form(method="ndes", ndes_profile="corp", domain="*.corp.example.com"),
            form(method="ndes", ndes_profile="corp", clusters=(), exportable=True),
            form(method="csr", key_type="rsa-4096", domain="*.csr.example.com"),
            # Pass Ä: the further names come back in their box.
            form(dns_profile="cf-main", names=("www.example.com", "*.example.org")),
            form(
                method="ndes",
                ndes_profile="corp",
                domain="*.corp.example.com",
                names=("www.corp.example.com",),
            ),
            form(method="csr", domain="csr.example.com", names=("alt.example.net",)),
        ):
            with self.subTest(method=original.method, domain=original.domain):
                self.round_trip(original)

    def test_what_is_not_a_new_request_gives_nothing(self) -> None:
        for operation, payload in (
            ("cert_issue", {"domain": "app.example.com", "renew": True}),
            ("cert_issue", {"domain": "mgr.example.com", "method": "dns-01", "interface": True}),
            ("cert_scep", {"id": "app.example.com", "action": "abandon"}),
            ("cert_import", {"id": "app.example.com"}),
            ("cert_issue", {"domain": 7}),
            ("cert_scep", {"id": "app.example.com", "domains": []}),
        ):
            with self.subTest(operation=operation, payload=payload):
                self.assertIsNone(certificate_form.form_from_payload(operation, payload))


BMC_CHOICES = replace(
    CHOICES, bmcs={"bmc-a.example.net": None, "bmc-b.example.net": "bmc-b.example.net"}
)


class ACertificateForABmc(unittest.TestCase):
    """Pass Å (26-11-29): a BMC among the targets; its certificate goes to it alone."""

    def payload(self, **overrides: Any) -> dict[str, Any]:
        fields: dict[str, Any] = {
            "domain": "bmc-a.example.net",
            "clusters": (),
            "receivers": ("bmc-a.example.net",),
            **overrides,
        }
        return certificate_form.payload_from_form(form(**fields), BMC_CHOICES)

    def problem(self, **overrides: Any) -> str:
        with self.assertRaises(certificate_form.FormProblem) as refused:
            self.payload(**overrides)
        return str(refused.exception)

    def test_the_payload_is_exportable_and_names_the_bmc_alone(self) -> None:
        self.assertEqual(
            self.payload(),
            {
                "domain": "bmc-a.example.net",
                "method": "dns-01",
                "clusters": [],
                "receivers": ["bmc-a.example.net"],
                "exportable": True,
            },
        )

    def test_ndes_carries_the_mark_too(self) -> None:
        choices = replace(BMC_CHOICES, ndes_profiles=("certserver1",))
        payload = certificate_form.payload_from_form(
            form(
                domain="bmc-a.example.net",
                method="ndes",
                ndes_profile="certserver1",
                clusters=(),
                receivers=("bmc-a.example.net",),
            ),
            choices,
        )
        self.assertEqual(
            (payload["receivers"], payload["exportable"]), (["bmc-a.example.net"], True)
        )

    def test_what_it_cannot_have_is_said_before_the_ca_is_asked(self) -> None:
        for overrides, said in (
            ({"clusters": ("alpha",)}, "goes to that BMC alone"),
            ({"receivers": ("bmc-a.example.net", "lb-01.example.net")}, "goes to that BMC alone"),
            ({"receivers": ("bmc-a.example.net", "bmc-b.example.net")}, "to one BMC"),
            ({"receivers": ("bmc-b.example.net",)}, "already carries bmc-b.example.net"),
            ({"domain": "*.example.com"}, "no wildcard"),
            ({"names": ("*.example.net",)}, "no wildcard"),
            ({"method": "csr"}, "not a CSR"),
        ):
            with self.subTest(overrides=overrides):
                self.assertIn(said, self.problem(**overrides))

    def test_a_bmc_takes_several_names(self) -> None:
        """Pass Ä (26-11-29): "BMC får flera namn"; no wildcard, since the key goes with it."""

        self.assertEqual(
            self.payload(names=("ipmi-a.example.net",))["names"], ["ipmi-a.example.net"]
        )

    def test_request_again_fills_in_the_form_with_targets(self) -> None:
        refilled = certificate_form.form_from_payload("cert_issue", self.payload())

        if refilled is None:
            self.fail("the payload gave no form")
        self.assertEqual(refilled.receivers, ("bmc-a.example.net",))
        self.assertFalse(refilled.exportable)


class TheFormWithBmcs(CertificateFormRouteTestCase):
    def setUp(self) -> None:
        super().setUp()
        listing = with_registry(
            certificate_reading(),
            registered(fingerprint="a" * 64),
            receivers=("lb-01.example.net",),
        )
        listing.result["registry"]["bmc_records"] = [
            {
                "id": "bmc-a.example.net",
                "port": 443,
                "username": "admin",
                "fingerprint_sha256": "ab" * 32,
                "certificate": None,
            },
            {
                "id": "bmc-b.example.net",
                "port": 443,
                "username": "admin",
                "fingerprint_sha256": "cd" * 32,
                "certificate": "example.com",
            },
        ]
        patch = mock.patch("haprion_ui.db.cluster_certificates", return_value=[listing])
        patch.start()
        self.addCleanup(patch.stop)

    def test_each_bmc_is_a_row_and_one_that_carries_a_certificate_is_off(self) -> None:
        page = self.writing_client().get("/certificates/new").text

        self.assertIn('name="receiver" value="bmc-a.example.net" data-target-pick>', page)
        self.assertIn('BMC · Redfish <span class="optional">· carries none yet</span>', page)
        self.assertIn('name="receiver" value="bmc-b.example.net" disabled data-target-pick>', page)
        self.assertIn('title="It carries example.com; a BMC serves one certificate"', page)
        self.assertIn("data-bmc-note hidden", page)

    def test_request_its_certificate_ticks_the_bmc_and_names_it(self) -> None:
        page = self.writing_client().get("/certificates/new?bmc=bmc-a.example.net").text

        self.assertIn('name="receiver" value="bmc-a.example.net" checked data-target-pick>', page)
        self.assertIn('name="domain" value="bmc-a.example.net"', page)
        # Under the SAN box (pass Ä): a BMC takes several names, no wildcard.
        self.assertIn('<small data-bmc-hint="bmc">No wildcard: the key goes with it.</small>', page)
        self.assertNotIn("data-bmc-note hidden", page)
        self.assertIn("Once issued it is installed on the BMC", page)

    def test_a_bmc_that_carries_a_certificate_draws_no_bmc_notes(self) -> None:
        """Review 26-11-29: `?bmc=` for one that carries a certificate drew them anyway."""

        page = self.writing_client().get("/certificates/new?bmc=bmc-b.example.net").text

        self.assertIn("data-bmc-note hidden", page)
        self.assertIn('data-bmc-hint="bmc" hidden', page)

    def test_the_receiver_search_reaches_the_bmc_rows(self) -> None:
        page = self.writing_client().get("/certificates/new").text

        self.assertEqual(page.count(" data-bmc-option data-receiver-option>"), 2)

    def test_the_submission_queues_an_exportable_issue_for_the_bmc(self) -> None:
        answer = self.post(
            self.writing_client(),
            domain="bmc-a.example.net",
            cluster=[],
            receiver=["bmc-a.example.net"],
        )

        self.assertEqual(answer.status_code, 303, answer.text[-400:])
        (job,) = self.queued
        self.assertEqual(
            (job["operation"], job["payload"]["receivers"], job["payload"]["exportable"]),
            ("cert_issue", ["bmc-a.example.net"], True),
        )
