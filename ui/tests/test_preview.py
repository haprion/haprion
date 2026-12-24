"""The form's whole path: fields in, an object and a configuration out.

There was a preview page once, and it is gone (B73) - the editor does the same
thing against the cluster's real addresses. What the page left behind is the
example cluster, and these tests, which are the reason to keep it: they run the
form's entire path without standing up a cluster, and every one of them says
that the answer is the engine's answer rather than a second opinion the
interface formed on its own.
"""

from __future__ import annotations

import unittest
from dataclasses import replace
from pathlib import Path
from typing import Any, ClassVar

import yaml
from haprion.cluster_settings import AcmeChallenge, ClusterSettings, Metrics, Peers
from haprion.proxy_model import ModelError, load_proxy
from haprion.reservations import Reservations

from haprion_ui import editor
from haprion_ui.preview import (
    CHECKS_OVER_TLS,
    DEFAULTS,
    PREVIEW_CERTIFICATE_SANS,
    PREVIEW_CLUSTER,
    ROUTE_FIELDS,
    Preview,
    Unexpressible,
    build_document,
    check_kind,
    check_tls,
    check_type_of,
    form_from_document,
    suggested_cookie,
)

#
# The example cluster as the editor holds a cluster, and the editor's own
# check over it: what these tests prove is what the editor runs (review
# 26-10-24, 07-10).
#
PREVIEW_EDITOR = editor.EditorCluster(
    cluster=PREVIEW_CLUSTER.cluster_id,
    default_vip=PREVIEW_CLUSTER.default_vip,
    vips=PREVIEW_CLUSTER.vips,
    sources=PREVIEW_CLUSTER.sources,
    networks=PREVIEW_CLUSTER.networks,
    certificate_ids=PREVIEW_CLUSTER.certificate_ids,
    certificate_sans=PREVIEW_CERTIFICATE_SANS,
    complete=True,
    authority_ids=PREVIEW_CLUSTER.authority_ids,
)


def check(written: dict[str, object]) -> Preview:
    return editor.check(written, PREVIEW_EDITOR)


def form(**overrides: object) -> dict[str, object]:
    #
    # A hostname and a server are supplied here rather than taken from
    # `DEFAULTS`. The form deliberately opens with both fields empty so the
    # placeholders can show what goes there, and a prefilled value is one that
    # can be saved by not being looked at - but every object below has to have
    # them.
    #
    return (
        dict(DEFAULTS)
        | {
            "hostnames": "app.example.com",
            "certificate": "wildcard-example-com",
            "servers": "198.51.100.10:8080",
        }
        | overrides
    )


class TheChallengeTakesPort80(unittest.TestCase):
    """A cluster that sends HTTP-01 to the manager has port 80 on its https addresses."""

    SENDING = replace(
        PREVIEW_EDITOR, settings=ClusterSettings(acme_challenge=AcmeChallenge("192.0.2.5", 80))
    )

    def neighbour(self) -> tuple[str, str]:
        return "app", build_document(form(name="app", redirect_http=False))

    def tcp_on_80(self) -> dict[str, object]:
        return form(name="ssh", protocol="tcp", tcp_port="80", hostnames="", certificate="")

    def test_a_tcp_object_on_port_80_is_refused_by_the_check_and_told_what_to_do(self) -> None:
        result = editor.check(self.tcp_on_80(), self.SENDING, others=[self.neighbour()])

        self.assertIn("HTTP-01 challenge", str(result.problem))
        self.assertIn("choose another port", str(result.problem).lower())
        self.assertIn("HTTP-01 page", str(result.problem))

    def test_the_same_object_passes_on_a_cluster_that_sends_nothing(self) -> None:
        result = editor.check(self.tcp_on_80(), PREVIEW_EDITOR, others=[self.neighbour()])

        self.assertIsNone(result.problem)

    def test_a_cluster_that_exports_metrics_and_shares_counters_still_checks(self) -> None:
        # 26-11-15, in production on 1.2.1: with the cluster's settings came the
        # exporter and the shared counters, which listen on the nodes' own
        # addresses the form does not have, and every Validate on such a
        # cluster answered that none were given.
        settings = ClusterSettings(
            metrics=Metrics(port=8405, sources=("192.0.2.0/24",)),
            peers=Peers(port=10000),
            acme_challenge=AcmeChallenge("192.0.2.5", 80),
        )
        busy = replace(PREVIEW_EDITOR, settings=settings)

        self.assertIsNone(editor.check(form(), busy, others=[self.neighbour()]).problem)
        refused = editor.check(self.tcp_on_80(), busy, others=[self.neighbour()])
        self.assertIn("HTTP-01 challenge", str(refused.problem))


class TheFormBecomesTheObjectTheEngineReads(unittest.TestCase):
    def test_the_document_is_what_would_be_stored(self) -> None:
        result = check(form())

        self.assertIsNone(result.problem)
        self.assertIn("schema: 1", result.document)
        self.assertIn("certificate: wildcard-example-com", result.document)
        # The generated `global` first (B576): an https object needs the DH parameters.
        self.assertEqual(
            sorted(result.files), ["1000-cluster.cfg", "1000-frontends.cfg", "1001-app.cfg"]
        )
        self.assertIn("ssl-dh-param-file", result.files["1000-cluster.cfg"])

    def test_the_generated_configuration_is_the_engine_s(self) -> None:
        result = check(form(hsts=True, hsts_subdomains=True))

        frontends = result.files["1000-frontends.cfg"]
        self.assertIn("bind 192.0.2.20:443 ssl crt", frontends)
        self.assertIn("alpn h2,http/1.1", frontends)
        self.assertIn("redirect scheme https code 301", frontends)
        self.assertIn('str("max-age=31536000; includeSubDomains")', frontends)
        self.assertIn("http-after-response set-header Strict-Transport-Security", frontends)

    def test_a_refusal_is_the_engine_s_words_not_ours(self) -> None:
        """The page must not have its own opinion about what is valid.

        If it did, somebody would be told their object is fine here and find
        out otherwise during a publish - which is the failure this preview is
        supposed to prevent.
        """

        result = check(form(certificate="not-issued"))

        self.assertIsNotNone(result.problem)
        self.assertIn("not-issued", str(result.problem))
        self.assertIn("schema: 1", result.document)

    def test_a_server_line_that_is_not_a_host_and_port_says_so(self) -> None:
        result = check(form(servers="not a server"))

        self.assertIn("host and port", str(result.problem))

    def test_a_hostname_is_never_pasted_into_yaml_as_text(self) -> None:
        """The document is dumped from data, so a typed value cannot be syntax.

        A form field is not trusted to be safe YAML, and hand-quoting it is how
        an input ends up changing the structure of the document rather than a
        value in it.
        """

        document = build_document(form(name="app", hostnames="a.example.com\\nb: evil"))

        self.assertNotIn("\\nb: evil\\n", document.replace("  ", ""))
        self.assertIn("schema: 1", document)

    def test_an_international_name_is_saved_in_its_ascii_form(self) -> None:
        """B517, 9: only the xn-- form is kept, so it is what the form shows when reopened."""

        document = build_document(form(name="app", hostnames="bücher.example.com, straße.example"))

        self.assertIn("xn--bcher-kva.example.com", document)
        self.assertNotIn("bücher", document)
        self.assertNotIn("strasse", document)
        self.assertIn("IDNA version", check(form(hostnames="straße.example")).problem or "")


class ThePageIsGone(unittest.TestCase):
    """The preview page was removed once the editor did the same job better.

    Kept as one case rather than deleted outright: the route answered without
    `management_writes`, which made it the one form a read-only installation
    could show. Somebody will reasonably wonder where it went, and a test that
    names the removal is a better answer than a 404.
    """

    def test_the_route_no_longer_exists(self) -> None:
        from haprion_ui import views

        self.assertFalse(
            [name for name in dir(views) if "preview_page" in name or "preview_form" in name]
        )


class TheFieldsAddedAfterTheFirstLook(unittest.TestCase):
    """What the maintainer asked for once the page existed.

    Each of these is a field somebody wanted the moment they saw the form,
    which is the whole reason the page was built before the rest of the model.
    """

    def test_addresses_may_be_written_straight_into_the_object(self) -> None:
        """A range belonging to one site has no business being named cluster-wide."""

        result = check(form(allow_ranges="198.51.100.0/24\n203.0.113.10"))

        self.assertIsNone(result.problem)
        self.assertIn("198.51.100.0/24", result.document)
        self.assertIn(
            "acl mgd-app-allow src 198.51.100.0/24 203.0.113.10/32",
            result.files["1000-frontends.cfg"],
        )

    def test_a_group_and_an_address_may_be_used_together(self) -> None:
        result = check(form(allow_from=("office",), allow_ranges="203.0.113.10"))

        self.assertIn(
            "acl mgd-app-allow src 198.51.100.0/24 203.0.113.10/32",
            result.files["1000-frontends.cfg"],
        )

    def test_the_health_check_may_answer_on_its_own_port(self) -> None:
        result = check(form(health_type="http", health_port="8413"))

        self.assertIn("check port 8413", result.files["1001-app.cfg"])

    def test_no_port_means_the_server_s_own(self) -> None:
        result = check(form(health_type="http"))

        self.assertNotIn("check port", result.files["1001-app.cfg"])
        self.assertIn("check inter", result.files["1001-app.cfg"])

    def test_a_port_that_is_not_a_number_says_so(self) -> None:
        result = check(form(health_type="http", health_port="eight"))

        self.assertIn("port must be a number", str(result.problem))

    def test_the_suggested_cookie_name_carries_the_object_s_name(self) -> None:
        self.assertEqual(suggested_cookie("shop"), "hap_shop")
        self.assertEqual(suggested_cookie(""), "hap_site")


class WhatTheObjectIsFor(unittest.TestCase):
    """`description` (26-10-10): beside the name, absent where nobody wrote one."""

    def test_it_is_written_beside_the_name_and_read_back(self) -> None:
        written = form(description="  The shop, ask the web team ")
        document = build_document(written)

        self.assertEqual(list(yaml.safe_load(document))[:3], ["schema", "name", "description"])
        self.assertEqual(
            form_from_document(document, networks=())["description"],
            "The shop, ask the web team",
        )
        self.assertIsNone(check(written).problem)

    def test_an_empty_one_is_not_written(self) -> None:
        self.assertNotIn("description", yaml.safe_load(build_document(form())))

    def test_the_engine_refuses_what_is_not_a_note(self) -> None:
        result = check(form(description="x" * 201))

        self.assertIn("at most 200", result.problem or "")


class TheSourceAddressMayBeChosen(unittest.TestCase):
    """A VIP carries a default source; it is not a rule.

    HAProxy takes the source address per backend, so an object may leave on a
    different address than the one it arrived on. Most never do, which is why
    the VIP still carries a default and this is the exception that has to be
    named.
    """

    def test_the_vip_s_own_source_is_used_when_nothing_is_chosen(self) -> None:
        result = check(form(vip="internal"))

        self.assertIn("source 192.0.2.25", result.files["1001-app.cfg"])

    def test_a_named_source_overrides_it(self) -> None:
        result = check(form(vip="internal", source="outbound"))

        self.assertIn("source 192.0.2.35", result.files["1001-app.cfg"])
        self.assertIn("source: outbound", result.document)

    def test_everywhere_is_not_a_group_name(self) -> None:
        """The `Everywhere` option submits an empty value, which must not be a group."""

        result = check(form(allow_from=("",)))

        self.assertIsNone(result.problem)
        self.assertNotIn("allow_from", result.document)
        #
        # Named for the object's own allowlist rather than any deny: the
        # cluster's abuse brake writes denies of its own, and they are not what
        # this is about.
        #
        self.assertNotIn("mgd-app-allow", result.files["1000-frontends.cfg"])


class ARefusalNamesTheFieldItIsAbout(unittest.TestCase):
    def test_the_field_is_separated_from_the_sentence(self) -> None:
        result = check(form(certificate=""))

        self.assertEqual(result.problem_field, "app.listen.certificate")
        self.assertEqual(result.problem_text, "is required for https")

    def test_a_refusal_without_a_field_is_shown_whole(self) -> None:
        result = check(form(servers="not a server"))

        self.assertEqual(result.problem_field, "")
        self.assertEqual(result.problem_text, str(result.problem))


class MaintenanceIsAStateOfTheObject(unittest.TestCase):
    """The checkbox produces a `maintenance` block, and nothing else moves."""

    def test_the_message_reaches_both_the_object_and_the_configuration(self) -> None:
        result = check(form(maintenance=True, maintenance_message="Back at 18:00."))

        self.assertIsNone(result.problem)
        self.assertIn("message: Back at 18:00.", result.document)
        self.assertIn('string "Back at 18:00."', result.files["1000-frontends.cfg"])

    def test_an_unticked_box_writes_no_block_at_all(self) -> None:
        result = check(
            form(maintenance_message="Back at 18:00.", maintenance_through_ranges="192.0.2.10")
        )

        self.assertNotIn("maintenance", result.document)

    def test_a_ticked_box_without_a_message_is_refused_by_the_engine(self) -> None:
        """Not defaulted by the form: what a visitor is told is not this page's to decide."""

        result = check(form(maintenance=True))

        self.assertEqual(result.problem_field, "app.maintenance.message")


class TheAnswerWhenNoServerAnswers(unittest.TestCase):
    """A message rather than a checkbox: writing one is what turns it on."""

    def test_the_message_reaches_the_backend(self) -> None:
        result = check(form(unavailable_message="The shop is not answering."))

        self.assertIsNone(result.problem)
        self.assertIn(
            'http-error status 503 content-type "text/plain; charset=utf-8" string "The shop is not answering."',
            result.files["1001-app.cfg"],
        )

    def test_an_empty_field_leaves_haproxy_s_own_text(self) -> None:
        result = check(form())

        self.assertNotIn("http-error", result.files["1001-app.cfg"])


class TheSiteNameCanBeAskedForRatherThanTyped(unittest.TestCase):
    def test_the_token_reaches_the_configuration_as_the_site_s_name(self) -> None:
        result = check(form(unavailable_message="The site %URL% is not answering."))

        self.assertIsNone(result.problem)
        self.assertIn("message: The site %URL% is not answering.", result.document)
        self.assertIn(
            'string "The site app.example.com is not answering."', result.files["1001-app.cfg"]
        )

    def test_a_message_that_starts_with_the_token_is_written_so_it_can_be_read_back(self) -> None:
        """YAML gives `%` a meaning at the start of a scalar, and only there.

        The dumper quotes it and the parser accepts it again, which is what
        keeps the document the interface writes and the document somebody
        writes by hand the same document.
        """

        result = check(form(unavailable_message="%URL% is not answering."))

        self.assertIsNone(result.problem)
        self.assertIn("'%URL% is not answering.'", result.document)
        self.assertIn('string "app.example.com is not answering."', result.files["1001-app.cfg"])

    def test_a_token_nobody_fills_in_is_refused_before_it_reaches_a_visitor(self) -> None:
        result = check(form(unavailable_message="The site %SITE% is down."))

        self.assertEqual(result.problem_field, "app.unavailable.message")


class BoundingWhatOneServerIsHanded(unittest.TestCase):
    def test_a_limit_reaches_the_server_line_and_bounds_the_queue(self) -> None:
        result = check(form(max_connections="50"))

        self.assertIsNone(result.problem)
        self.assertIn(" maxconn 50", result.files["1001-app.cfg"])
        self.assertIn("timeout queue 5s", result.files["1001-app.cfg"])

    def test_a_ramp_reaches_the_server_line(self) -> None:
        result = check(form(health_type="http", slow_start="30s"))

        self.assertIsNone(result.problem)
        self.assertIn(" slowstart 30s", result.files["1001-app.cfg"])

    def test_a_server_timeout_reaches_the_backend(self) -> None:
        result = check(form(server_timeout="5m"))

        self.assertIsNone(result.problem)
        self.assertIn("    timeout server 5m\n", result.files["1001-app.cfg"])

    def test_a_server_timeout_past_the_ceiling_is_refused(self) -> None:
        result = check(form(server_timeout="100m"))

        self.assertIsNotNone(result.problem)

    def test_a_limit_that_is_not_a_number_is_named_before_the_engine_sees_it(self) -> None:
        result = check(form(max_connections="fifty"))

        self.assertIsNotNone(result.problem)


class TheClusterWideRulesAreVisibleInThePreview(unittest.TestCase):
    """The page shows the whole frontend, not only the object's part of it."""

    def test_the_forwarded_headers_are_written_before_any_routing(self) -> None:
        frontends = check(form()).files["1000-frontends.cfg"]

        self.assertIn("http-request del-header X-Forwarded-For", frontends)
        self.assertIn("set-header X-Forwarded-Proto https", frontends)

    def test_the_abuse_brake_is_written_with_its_thresholds(self) -> None:
        frontends = check(form()).files["1000-frontends.cfg"]

        self.assertIn("stick-table type ip", frontends)
        self.assertIn("sc_http_req_rate(0) gt 100", frontends)


class HeaderEditsAreWrittenAsLines(unittest.TestCase):
    """One line per edit, in the three shapes the note describes."""

    def test_the_three_shapes_become_the_three_actions(self) -> None:
        result = check(form(request_headers="X-Tenant: acme\n+X-Trace: 1\n-X-Debug"))

        self.assertIsNone(result.problem)
        backend = result.files["1001-app.cfg"]
        self.assertIn("http-request set-header X-Tenant 'acme'", backend)
        self.assertIn("http-request add-header X-Trace '1'", backend)
        self.assertIn("http-request del-header X-Debug", backend)

    def test_the_response_direction_is_separate(self) -> None:
        result = check(response_headers_form())

        self.assertIn("http-response del-header Server", result.files["1001-app.cfg"])

    def test_a_name_written_twice_for_one_action_is_refused_with_both_lines(self) -> None:
        """Review 26-10-24, 15-09: the last of the two won, and nothing was said."""

        for written, lines in (
            ("+Set-Cookie: a=1\n+set-cookie: b=2", "1 and 2"),
            ("X-A: 1\n\nX-A: 2", "1 and 3"),
            ("-X-Debug\n-x-debug", "1 and 2"),
        ):
            with self.subTest(written):
                result = check(form(request_headers=written))
                self.assertIn(f"lines {lines}", result.problem or "")
                self.assertTrue(result.about_the_object)

    def test_a_line_that_is_not_an_edit_is_named_before_the_engine_sees_it(self) -> None:
        result = check(form(request_headers="X-Tenant acme"))

        self.assertIsNotNone(result.problem)

    def test_a_quoted_policy_is_written_as_the_engine_writes_it(self) -> None:
        """B496, 2: the same CSP from the form and from a file, one line in HAProxy."""

        result = check(
            form(response_headers="Content-Security-Policy: default-src 'self'; img-src 'none'")
        )

        self.assertIsNone(result.problem)
        self.assertIn(
            "http-response set-header Content-Security-Policy "
            "'default-src '\\''self'\\''; img-src '\\''none'\\'''",
            result.files["1001-app.cfg"],
        )

    def test_a_forwarded_header_is_refused_by_the_engine(self) -> None:
        result = check(form(request_headers="X-Forwarded-For: 203.0.113.1"))

        self.assertEqual(result.problem_field, "app.headers.request.set")


def response_headers_form() -> dict[str, object]:
    return form(response_headers="X-Frame-Options: DENY\n-Server")


def routes(*cards: dict[str, str]) -> dict[str, list[str]]:
    """Route cards as the page posts them: seven parallel lists (B578)."""

    lists: dict[str, list[str]] = {f"route_{name}": [] for name in ROUTE_FIELDS}
    for card in cards:
        for name in ROUTE_FIELDS:
            lists[f"route_{name}"].append(card.get(name, ""))
    return lists


def redirect(
    path: str, location: str, *, match: str = "prefix", status: str = "301"
) -> dict[str, str]:
    return {"path": path, "match": match, "to": "redirect", "location": location, "status": status}


class ARouteMayRedirect(unittest.TestCase):
    def test_the_redirect_becomes_a_backend_of_its_own(self) -> None:
        result = check(
            form(**routes(redirect("/old", "https://example.net/new", status="308"))),
        )

        self.assertIsNone(result.problem)
        self.assertIn(
            "http-request redirect location 'https://example.net/new' code 308",
            result.files["1001-app.cfg"],
        )

    def test_a_path_without_a_location_is_named_before_the_engine_sees_it(self) -> None:
        result = check(form(**routes(redirect("/old", ""))))

        self.assertIsNotNone(result.problem)

    def test_a_site_root_may_redirect_while_the_rest_of_the_site_proxies(self) -> None:
        """The shape the redirect field was not first written for.

        An application whose front page is somewhere other than `/` - the entry
        point is `/web/admin/login`, and `/` answers with a redirect to it -
        while every other address still reaches the backend. It only works as an
        exact match: as a prefix, the redirect on `/` would cover the address
        it points at and the browser would follow it forever.
        """

        result = check(
            form(**routes(redirect("/", "https://app.example.com/web/admin/login", match="exact"))),
        )

        self.assertIsNone(result.problem)
        generated = result.files["1001-app.cfg"]
        self.assertIn(
            "http-request redirect location 'https://app.example.com/web/admin/login' code 301",
            generated,
        )

    def test_a_prefix_redirect_on_the_root_is_refused_in_the_form_s_words(self) -> None:
        """The same form without the exact match, which is the same route twice.

        Refused rather than quietly turned into an exact match: the person may
        have meant the whole site to redirect, and that is an object with
        nowhere to send anything - which is worth saying out loud.

        Said by the form, not by the engine. "routes matches the same path
        twice" is true and describes a document the person never saw; it does
        not name the field that fixes it, and this is the shape people reach
        for often enough that meeting it with a puzzle is the wrong answer.
        """

        result = check(
            form(**routes(redirect("/", "https://app.example.com/web/admin/login"))),
        )

        self.assertIsNotNone(result.problem)
        self.assertEqual(result.problem_field, "app.routes[1].match")
        self.assertIn("must be exact", result.problem_text)

    def test_a_prefix_redirect_is_written_as_it_always_was(self) -> None:
        """The default carries no `match` key, so older objects round-trip.

        A stored object written before the field existed has no `match` on its
        redirect route, and one written now with the default must be the same
        document - otherwise every such object would show a difference it did
        not ask for the first time somebody opened it.
        """

        result = check(
            form(**routes(redirect("/old", "https://example.net/new"))),
        )

        self.assertIsNone(result.problem)
        self.assertNotIn("match:", result.document)

    def test_a_redirect_that_leads_back_to_itself_is_refused_as_the_engine_refuses_it(self) -> None:
        """A route ignores a trailing slash, so `/docs` -> `/docs/` is a loop (B577)."""

        result = check(
            form(**routes(redirect("/docs", "https://app.example.com/docs/", match="exact"))),
        )

        self.assertEqual(result.problem_field, "app.routes[1].redirect.location")
        self.assertIn("redirect loop", result.problem_text)

    def test_no_redirect_leaves_the_object_with_one_route(self) -> None:
        result = check(form())

        self.assertNotIn("redirect", result.files["1001-app.cfg"])


class ARawPortIsPreviewedToo(unittest.TestCase):
    """One form, two shapes: the fields that mean nothing are left out."""

    def test_a_tcp_object_becomes_a_port_and_one_backend(self) -> None:
        result = check(form(protocol="tcp", tcp_port="5432", hostnames=""))

        self.assertIsNone(result.problem)
        self.assertIn("frontend mgd-internal-tcp-5432", result.files["1000-frontends.cfg"])
        self.assertIn("mode tcp", result.files["1001-app.cfg"])
        self.assertNotIn("hostnames", result.document)

    def test_a_hostname_left_in_the_form_is_not_sent(self) -> None:
        """The form hides it for a raw port, so it does not send it (26-10-06).

        It used to be sent and refused, so a preview never showed an object the
        person did not describe. Since the field is hidden rather than greyed,
        that refusal named a field nobody could see or clear: a dns object was
        refused for hostnames left from before its protocol was changed.
        """

        result = check(form(protocol="tcp", tcp_port="5432", hostnames="db.example.com"))

        self.assertIsNone(result.problem)
        self.assertNotIn("hostnames", result.document)

    def test_a_redirect_left_in_the_form_is_not_sent(self) -> None:
        result = check(
            form(
                protocol="tcp",
                tcp_port="5432",
                hostnames="",
                **routes(redirect("/old", "https://example.com/new")),
            ),
        )

        self.assertIsNone(result.problem)
        self.assertNotIn("routes", result.document)

    def test_a_tcp_object_without_a_port_is_named_before_the_engine_sees_it(self) -> None:
        result = check(form(protocol="tcp"))

        self.assertIsNotNone(result.problem)

    def test_session_persistence_left_in_the_form_is_not_sent_for_a_raw_port(self) -> None:
        """Hidden for a raw port, so not sent; the engine still refuses it in a file."""

        result = check(form(protocol="tcp", tcp_port="5432", hostnames="", cookie="SRV"))

        self.assertIsNone(result.problem)
        self.assertNotIn("cookie", result.document)


class TheRateLimitTheObjectAsksFor(unittest.TestCase):
    """One number, which the object's shape turns into requests or connections."""

    def test_an_empty_box_writes_no_limit(self) -> None:
        self.assertNotIn("rate_limit:", build_document(form()))

    def test_a_site_counts_requests_in_its_own_backend(self) -> None:
        result = check(form(rate_limit="100", rate_window="1m"))

        self.assertIsNone(result.problem)
        self.assertIn(
            "http-request deny deny_status 429 if { sc_http_req_rate(1) gt 100 }",
            result.files["1001-app.cfg"],
        )

    def test_a_raw_port_counts_new_connections(self) -> None:
        written = form(protocol="tcp", tcp_port="5432", hostnames="", rate_limit="20")

        self.assertIn("max_new_connections: 20", build_document(written))
        self.assertIsNone(check(written).problem)

    def test_a_window_without_a_limit_is_named_before_the_engine_sees_it(self) -> None:
        with self.assertRaises(ValueError) as raised:
            build_document(form(rate_window="1m"))

        self.assertIn("needs a limit", str(raised.exception))

    def test_a_limit_that_is_not_a_number_is_named(self) -> None:
        with self.assertRaises(ValueError) as raised:
            build_document(form(rate_limit="many"))

        self.assertIn("must be a number", str(raised.exception))

    def test_http2_to_the_servers_is_written_only_when_chosen(self) -> None:
        """B517 p. 14: `http_version: "2"`; HTTP/1.1 is the default and is not written."""

        for protocol in ("http", "https"):
            with self.subTest(protocol=protocol):
                chosen = form(protocol=protocol, backend_http_version="2")
                self.assertEqual(build_document(chosen).count("http_version: '2'"), 1)
                reopened = form_from_document(build_document(chosen), networks=())
                self.assertEqual(reopened["backend_http_version"], "2")
        self.assertNotIn("http_version", build_document(form(backend_http_version="")))
        tcp = form(protocol="tcp", tcp_port="5432", hostnames="", backend_http_version="2")
        self.assertNotIn("http_version", build_document(tcp))

    def test_the_check_s_method_survives_a_round_trip(self) -> None:
        for method in ("", "HEAD", "OPTIONS"):
            with self.subTest(method=method):
                written = form(health_type="http", health_path="/healthz", health_method=method)
                reopened = form_from_document(build_document(written), networks=())
                self.assertEqual(reopened["health_method"], method)

    def test_the_limit_survives_a_round_trip_for_both_shapes(self) -> None:
        for written in (
            form(rate_limit="100"),
            form(rate_limit="100", rate_window="1m"),
            form(protocol="tcp", tcp_port="5432", hostnames="", rate_limit="20", rate_window="30s"),
        ):
            with self.subTest(written["protocol"], window=written["rate_window"]):
                reopened = form_from_document(build_document(written), networks=())

                self.assertEqual(reopened["rate_limit"], written["rate_limit"])
                self.assertEqual(reopened["rate_window"], written["rate_window"])


class TheDynamicBlockTheObjectAsksFor(unittest.TestCase):
    """B271: a trigger turns it on; the window, the time and the answer stand filled in."""

    def test_the_filled_in_fields_alone_write_nothing(self) -> None:
        self.assertEqual(
            (DEFAULTS["block_window"], DEFAULTS["block_for"], DEFAULTS["block_status"]),
            ("10s", "30m", "404"),
        )
        self.assertNotIn("dynamic_block", build_document(form()))

    def test_a_trigger_writes_only_what_differs_from_the_engine(self) -> None:
        document = yaml.safe_load(build_document(form(block_requests="300")))

        self.assertEqual(document["dynamic_block"], {"max_requests": 300, "block_for": "30m"})

    def test_everything_written_reaches_the_generated_configuration(self) -> None:
        written = form(
            block_requests="300",
            block_errors="20",
            block_window="1m",
            block_for="2h",
            block_status="429",
            block_exempt_from=("office",),
            block_exempt_ranges="192.0.2.10",
        )
        document = yaml.safe_load(build_document(written))
        self.assertEqual(
            document["dynamic_block"],
            {
                "window": "1m",
                "max_requests": 300,
                "max_errors": 20,
                "block_for": "2h",
                "status": 429,
            },
        )
        self.assertEqual(document["never_blocked"], ["office", "192.0.2.10"])
        result = check(written)
        self.assertIsNone(result.problem)
        self.assertIn(
            "deny_status 429 if { var(txn.dynblock) -m found }",
            result.files["1001-app.cfg"],
        )

    def test_a_raw_port_counts_connections_and_sends_no_answer(self) -> None:
        written = form(
            protocol="tcp",
            tcp_port="5432",
            hostnames="",
            block_connections="50",
            block_requests="300",
            block_status="429",
        )
        document = yaml.safe_load(build_document(written))

        self.assertEqual(document["dynamic_block"], {"max_new_connections": 50, "block_for": "30m"})
        self.assertIsNone(check(written).problem)

    def test_never_blocked_stands_without_a_trigger(self) -> None:
        written = form(block_exempt_from=("office",), block_exempt_ranges="192.0.2.10")
        document = yaml.safe_load(build_document(written))

        self.assertNotIn("dynamic_block", document)
        self.assertEqual(document["never_blocked"], ["office", "192.0.2.10"])
        self.assertIsNone(check(written).problem)
        reopened = form_from_document(build_document(written), networks=("office",))
        self.assertEqual(reopened["block_exempt_from"], ("office",))
        self.assertEqual(reopened["block_exempt_ranges"], "192.0.2.10")

    def test_the_older_exempt_opens_in_never_blocked_and_saves_as_the_new_key(self) -> None:
        older = build_document(form(block_requests="300", block_for="1h")).replace(
            "  block_for: 1h\n", "  block_for: 1h\n  exempt:\n  - 192.0.2.10\n  - office\n"
        )
        self.assertIn("exempt:", older)
        opened = form_from_document(older, networks=("office",))

        self.assertEqual(opened["block_exempt_from"], ("office",))
        self.assertEqual(opened["block_exempt_ranges"], "192.0.2.10")
        saved = yaml.safe_load(build_document(opened))
        self.assertEqual(saved["never_blocked"], ["office", "192.0.2.10"])
        self.assertNotIn("exempt", saved["dynamic_block"])

    def test_numbers_that_are_not_numbers_are_named(self) -> None:
        for fields, said in (
            ({"block_requests": "many"}, "Requests must be a number"),
            ({"block_errors": "2O"}, "Errors must be a number"),
            ({"block_requests": "5", "block_for": ""}, "Block for needs a time"),
        ):
            with self.subTest(fields), self.assertRaises(ValueError) as raised:
                build_document(form(**fields))
            self.assertIn(said, str(raised.exception))

    def test_it_survives_a_round_trip_with_its_groups_apart(self) -> None:
        for written in (
            form(block_requests="300"),
            form(block_errors="20", block_window="1m", block_for="1h", block_status="403"),
            form(
                block_requests="5",
                block_exempt_from=("office",),
                block_exempt_ranges="192.0.2.10/32",
            ),
            form(protocol="tcp", tcp_port="5432", hostnames="", block_connections="50"),
        ):
            with self.subTest(written["protocol"], requests=written["block_requests"]):
                reopened = form_from_document(build_document(written), networks=("office",))
                for key in (
                    "block_requests",
                    "block_errors",
                    "block_connections",
                    "block_window",
                    "block_for",
                    "block_exempt_from",
                    "block_exempt_ranges",
                ):
                    expected = (
                        written[key]
                        if written["protocol"] != "tcp"
                        or key not in ("block_requests", "block_errors")
                        else ""
                    )
                    self.assertEqual(reopened[key], expected, key)

    def test_a_block_rule_without_a_time_shows_the_one_it_inherits(self) -> None:
        stored = build_document(
            form(
                block_requests="300",
                block_for="1h",
                rule_index=["0"],
                rule_name=["probe"],
                rule_mode=["block"],
                rule_block_for=["1h"],
                rule_path=["/.env"],
            )
        ).replace("  path: /.env\n  block_for: 1h\n", "  path: /.env\n", 1)
        self.assertEqual(stored.count("block_for"), 1)

        reopened = form_from_document(stored, networks=())

        self.assertEqual(reopened["rule_block_for"], ["1h"])
        plain = build_document(
            form(
                rule_index=["0"],
                rule_name=["probe"],
                rule_mode=["block"],
                rule_block_for=["30m"],
                rule_path=["/.env"],
            )
        ).replace("  block_for: 30m\n", "")
        self.assertEqual(form_from_document(plain, networks=())["rule_block_for"], ["30m"])

    def test_a_stored_block_that_spells_out_the_defaults_still_opens(self) -> None:
        stored = build_document(form(block_requests="300")).replace(
            "  block_for: 30m\n", "  block_for: 30m\n  window: 10s\n  status: 404\n"
        )
        self.assertIn("status: 404", stored)

        reopened = form_from_document(stored, networks=())

        self.assertEqual((reopened["block_window"], reopened["block_status"]), ("10s", "404"))


class AStoredObjectMayWriteWhatTheFormLeavesUnsaid(unittest.TestCase):
    """The same object, spelled another way, opens in the form as it does spelled the short way."""

    def stored(self, pool_line: str = "", check_line: str = "") -> str:
        return (
            build_document(form(health_type="http", health_path="/up"))
            .replace(
                "    servers:",
                f"{pool_line}    servers:",
                1,
            )
            .replace("      path: /up\n", f"      path: /up\n{check_line}", 1)
        )

    def test_the_default_http_version_written_out_opens(self) -> None:
        for written in ("    http_version: '1.1'\n", "    http_version: 1.1\n"):
            with self.subTest(written=written):
                reopened = form_from_document(self.stored(written))
                self.assertEqual(reopened["backend_http_version"], "")

    def test_http_version_2_written_as_a_number_opens(self) -> None:
        reopened = form_from_document(self.stored("    http_version: 2\n"))

        self.assertEqual(reopened["backend_http_version"], "2")

    def test_the_default_check_method_written_out_opens(self) -> None:
        reopened = form_from_document(self.stored(check_line="      method: GET\n"))

        self.assertEqual(reopened["health_method"], "")

    def test_another_check_method_still_comes_back(self) -> None:
        reopened = form_from_document(self.stored(check_line="      method: HEAD\n"))

        self.assertEqual(reopened["health_method"], "HEAD")


class ASourceListWrittenByHandOpens(unittest.TestCase):
    """Every list of sources and of paths, in an order or an emptiness the form never writes."""

    ADDRESS = "203.0.113.10"

    def opened(self, **fields: object) -> dict[str, Any]:
        stored = yaml.safe_dump({**yaml.safe_load(build_document(form())), **fields})
        return form_from_document(stored, networks=("office",))

    def test_an_address_ahead_of_a_group(self) -> None:
        mixed = [self.ADDRESS, "office"]
        for groups, ranges, fields in (
            ("allow_from", "allow_ranges", {"allow_from": mixed}),
            ("deny_from", "deny_ranges", {"deny_from": {"mode": "deny", "sources": mixed}}),
            ("block_exempt_from", "block_exempt_ranges", {"never_blocked": mixed}),
            (
                "maintenance_through_from",
                "maintenance_through_ranges",
                {"maintenance": {"message": "Back soon", "let_through": mixed}},
            ),
        ):
            with self.subTest(groups=groups):
                reopened = self.opened(**fields)
                self.assertEqual(reopened[groups], ("office",))
                self.assertEqual(reopened[ranges], self.ADDRESS)

    def test_a_list_with_nothing_in_it_is_a_list_left_out(self) -> None:
        maintenance = {"message": "Back soon"}
        denied = {"mode": "deny", "paths": ["/x"]}
        listed = {"mode": "deny", "lists": ["wordpress"]}
        for written, unsaid in (
            ({"allow_from": []}, {}),
            ({"never_blocked": []}, {}),
            ({"maintenance": {**maintenance, "let_through": []}}, {"maintenance": maintenance}),
            ({"deny_paths": {**denied, "lists": []}}, {"deny_paths": denied}),
            ({"deny_paths": {**listed, "paths": []}}, {"deny_paths": listed}),
        ):
            with self.subTest(written=written):
                self.assertEqual(self.opened(**written), self.opened(**unsaid))


class AnInternationalNameOpensAsItsAsciiForm(unittest.TestCase):
    def test_a_name_stored_in_unicode_opens_as_xn(self) -> None:
        stored = build_document(form()).replace("app.example.com", "b\u00fccher.example.com")
        self.assertIn("b\u00fccher.example.com", stored)

        reopened = form_from_document(stored)

        self.assertEqual(reopened["hostnames"], "xn--bcher-kva.example.com")


class TheCheckTimingTheObjectAsksFor(unittest.TestCase):
    """Interval, rise and fall, which the form had no field for until now.

    Every object written here carried HAProxy's own values because nothing
    could say otherwise - which was invisible, since the generated file states
    them either way. The three are optional, and left empty they must stay out
    of the document rather than be written into it as though somebody chose
    them.
    """

    def test_nothing_written_leaves_the_defaults_to_the_engine(self) -> None:
        document = build_document(form(health_type="http"))

        self.assertNotIn("interval:", document)
        self.assertNotIn("rise:", document)
        self.assertNotIn("fast_interval:", document)
        self.assertNotIn("down_interval:", document)
        self.assertNotIn("fall:", document)

    def test_what_is_written_reaches_the_server_line(self) -> None:
        result = check(
            form(health_type="http", health_interval="5s", health_rise="3", health_fall="2"),
        )

        self.assertIsNone(result.problem)
        # Fast and down are ours when not written (proxy_model.DEFAULT_FAST_INTERVAL).
        self.assertIn(
            "check inter 5s fastinter 1s downinter 1s rise 3 fall 2", result.files["1001-app.cfg"]
        )

    def test_a_written_fast_and_down_interval_win_over_the_default(self) -> None:
        result = check(
            form(health_type="http", health_fast_interval="1s", health_down_interval="3s"),
        )

        self.assertIsNone(result.problem)
        self.assertIn(
            "check inter 2s fastinter 1s downinter 3s rise 2 fall 3", result.files["1001-app.cfg"]
        )

    def test_a_count_that_is_not_a_count_is_named_before_the_engine_sees_it(self) -> None:
        result = check(form(health_type="http", health_rise="twice"))

        self.assertIn("rise must be a number", str(result.problem))

    def test_the_timing_survives_a_round_trip_through_the_document(self) -> None:
        """Opened, saved and opened again must not change what it says."""

        written = form(
            health_type="http",
            health_interval="5s",
            health_fast_interval="1s",
            health_down_interval="3s",
            health_rise="3",
            health_fall="2",
        )
        reopened = form_from_document(build_document(written), networks=())

        self.assertEqual(reopened["health_interval"], "5s")
        self.assertEqual(reopened["health_fast_interval"], "1s")
        self.assertEqual(reopened["health_down_interval"], "3s")
        self.assertEqual(reopened["health_rise"], "3")
        self.assertEqual(reopened["health_fall"], "2")

    def test_a_disabled_check_carries_no_timing_at_all(self) -> None:
        document = build_document(form(health_type="disabled", health_interval="5s"))

        self.assertNotIn("interval", document)


class EverythingTheModelAllowsInOneRouteAndOnePool(unittest.TestCase):
    """The form expresses every field of a health check and of a server.

    It expressed most of them, and an object using one of the rest was refused
    outright - honestly, with the field named, but with nothing to do about it
    except edit the file by hand. The round trip is what proves the boundary is
    where it is claimed to be: one route and one backend, and inside those,
    everything.
    """

    def document(self, **fields: object) -> dict[str, Any]:
        form = dict(DEFAULTS)
        form.update(
            {
                "name": "shop",
                "hostnames": "shop.example.com",
                "protocol": "http",
                "backend": "web",
                "servers": "198.51.100.10:8080",
            }
        )
        form.update(fields)
        document: dict[str, Any] = yaml.safe_load(build_document(form))
        return document

    def test_a_check_may_speak_tls_where_the_backend_does_not(self) -> None:
        document = self.document(health_type="https", health_port="9443")
        health = document["backends"]["web"]["health"]

        self.assertEqual(health["type"], "http")
        self.assertEqual(health["tls"], True)
        self.assertEqual(health["port"], 9443)

    def test_a_check_may_be_plaintext_on_a_backend_that_is_not(self) -> None:
        """The combination that could not be written before. `no-check-ssl`."""

        document = self.document(
            health_type="http",
            health_port="9443",
            backend_tls="none",
            servers="app.example.com:8443",
        )

        self.assertEqual(document["backends"]["web"]["health"]["tls"], False)

    def test_a_check_that_says_what_the_backend_says_writes_nothing(self) -> None:
        """The backend already decides it, and a repeated word is a line in every diff."""

        plain = self.document(health_type="http", health_port="9443")
        self.assertNotIn("tls", plain["backends"]["web"]["health"])

        secure = self.document(
            health_type="https", backend_tls="none", servers="app.example.com:8443"
        )
        self.assertNotIn("tls", secure["backends"]["web"]["health"])

    def test_a_tcp_check_may_ask_for_the_handshake_itself(self) -> None:
        document = self.document(health_type="tcp-tls")
        health = document["backends"]["web"]["health"]

        self.assertEqual((health["type"], health["tls"]), ("tcp", True))

    def test_every_check_says_its_tls_by_one_rule(self) -> None:
        """Written only where it differs from the pool, and read back as the same choice."""

        for over_tls, plain in CHECKS_OVER_TLS.items():
            for pool in ("", "none"):
                for chosen in (over_tls, plain):
                    with self.subTest(chosen=chosen, pool=pool):
                        health: dict[str, object] = {"type": check_kind(chosen)}
                        said = check_tls(chosen, pool)
                        self.assertEqual(said is None, (chosen == over_tls) == bool(pool))
                        if said is not None:
                            health["tls"] = said
                        self.assertEqual(check_type_of(health, pool), chosen)

    def test_an_http_check_may_name_what_a_good_answer_is(self) -> None:
        """Text, not a number, because the model reads it as text.

        Written as a YAML integer until 2026-09-06, which the engine refuses:
        the value is matched against a pattern that must also accept `200-299`.
        Any status typed into the form therefore produced a document that could
        not be published, and the refusal named a rule the form gave no way to
        satisfy. A range is now accepted here too, for the same reason.
        """

        document = self.document(
            health_type="http", health_expect_status="204", health_expect_body="ok"
        )
        health = document["backends"]["web"]["health"]

        self.assertEqual((health["expect_status"], health["expect_body"]), ("204", "ok"))

    def test_an_http_check_may_choose_its_method(self) -> None:
        """B517 p. 3: written only when it is not GET, so an object that never chose keeps its document."""

        for chosen, written in (
            ("", None),
            ("GET", None),
            ("HEAD", "HEAD"),
            ("OPTIONS", "OPTIONS"),
        ):
            with self.subTest(chosen=chosen):
                health = self.document(health_type="http", health_method=chosen)["backends"]["web"][
                    "health"
                ]
                self.assertEqual(health.get("method"), written)

    def test_head_with_an_expected_body_is_refused_by_the_engine(self) -> None:
        document = self.document(health_type="http", health_method="HEAD", health_expect_body="ok")
        with self.assertRaises(ModelError) as refused:
            load_proxy("shop", yaml.safe_dump(document).encode())
        self.assertIn("cannot be checked with HEAD", str(refused.exception))

    def test_a_range_is_as_good_an_answer_as_a_status(self) -> None:
        document = self.document(health_type="http", health_expect_status="200-299")

        self.assertEqual(document["backends"]["web"]["health"]["expect_status"], "200-299")

    def test_something_that_is_neither_is_refused_with_both_shapes_named(self) -> None:
        with self.assertRaises(ValueError) as refused:
            self.document(health_type="http", health_expect_status="twohundred")

        self.assertIn("200-299", str(refused.exception))

    def test_a_tcp_check_may_hold_a_conversation(self) -> None:
        document = self.document(health_type="tcp", health_send="PING", health_expect="PONG")
        health = document["backends"]["web"]["health"]

        self.assertEqual((health["send"], health["expect"]), ("PING", "PONG"))

    def test_the_expectations_belong_to_the_kind_of_check_that_has_them(self) -> None:
        #
        # The model refuses an http field on a tcp check and the other way
        # round, so the form must not write one there - it would build a
        # document nothing can read.
        #
        tcp = self.document(health_type="tcp", health_expect_status="204", health_expect_body="ok")
        http = self.document(health_type="http", health_send="PING", health_expect="PONG")

        self.assertNotIn("expect_status", tcp["backends"]["web"]["health"])
        self.assertNotIn("send", http["backends"]["web"]["health"])

    def test_a_disabled_check_writes_none_of_them(self) -> None:
        document = self.document(health_type="disabled", health_send="PING")

        self.assertEqual(document["backends"]["web"]["health"], {"type": "disabled"})

    def test_a_server_may_be_a_standby(self) -> None:
        document = self.document(servers="198.51.100.10:8080\n198.51.100.11:8080 backup")
        servers = document["backends"]["web"]["servers"]

        self.assertEqual(servers[0], {"host": "198.51.100.10", "port": 8080})
        self.assertEqual(servers[1], {"host": "198.51.100.11", "port": 8080, "backup": True})

    def test_a_backend_of_nothing_but_standbys_is_refused(self) -> None:
        #
        # HAProxy would take it. The person writing it meant something else.
        #
        with self.assertRaises(ValueError):
            self.document(servers="198.51.100.10:8080 backup")

    def test_a_standby_survives_the_round_trip(self) -> None:
        written = build_document(
            {
                **DEFAULTS,
                "name": "shop",
                "hostnames": "shop.example.com",
                "protocol": "http",
                "backend": "web",
                "servers": "198.51.100.10:8080\n198.51.100.11:8080 backup",
            }
        )

        back = form_from_document(written)

        self.assertEqual(back["servers"], "198.51.100.10:8080\n198.51.100.11:8080 backup")

    def test_a_weight_and_a_standby_in_either_order(self) -> None:
        """B263: `weight N` and `backup` after the address, as a person might write them."""

        document = self.document(
            servers="198.51.100.10:8080 weight 50\n"
            "198.51.100.11:8080 backup weight 5\n"
            "198.51.100.12:8080 WEIGHT 7 backup"
        )
        servers = document["backends"]["web"]["servers"]

        self.assertEqual(servers[0], {"host": "198.51.100.10", "port": 8080, "weight": 50})
        self.assertEqual(
            servers[1], {"host": "198.51.100.11", "port": 8080, "backup": True, "weight": 5}
        )
        self.assertEqual(
            servers[2], {"host": "198.51.100.12", "port": 8080, "weight": 7, "backup": True}
        )

    def test_a_weight_needs_its_number_and_comes_once(self) -> None:
        for line in (
            "198.51.100.10:8080 weight",
            "198.51.100.10:8080 weight fifty",
            "198.51.100.10:8080 weight 5 weight 6",
            "198.51.100.10:8080 backup backup",
            "198.51.100.10:8080 heavy",
        ):
            with self.subTest(line), self.assertRaises(ValueError):
                self.document(servers=line)

    def test_a_weight_survives_the_round_trip(self) -> None:
        written = build_document(
            {
                **DEFAULTS,
                "name": "shop",
                "hostnames": "shop.example.com",
                "protocol": "http",
                "backend": "web",
                "servers": "198.51.100.10:8080 backup weight 5\n198.51.100.11:8080 weight 50",
            }
        )

        back = form_from_document(written)

        self.assertEqual(
            back["servers"], "198.51.100.10:8080 weight 5 backup\n198.51.100.11:8080 weight 50"
        )


class WhereTheFormStops(unittest.TestCase):
    """Every object the engine is tested against opens, and saves as it was (B578).

    Several pools and routes were the boundary until 26-12-11: a repeating group,
    which is a different form rather than more fields on this one. Now the form
    has it, and the golden objects are the proof - they are the shapes the
    engine is tested against, so an object refused here is one somebody could
    plausibly write. What is still outside (a `/` route that rewrites, no `/`
    route at all) is refused with the place named, never opened with a part
    silently dropped.
    """

    def golden(self) -> list[Path]:
        root = Path(__file__).resolve().parents[2] / "tests" / "golden"
        #
        # Network documents describe a cluster's addresses, and `_cluster.yaml`
        # its log targets and exporter. Neither is an object and the editor
        # never opens one.
        #
        return [
            path
            for path in sorted(root.rglob("*.yaml"))
            if path.name not in ("vips.yaml", "_cluster.yaml")
        ]

    def test_every_golden_object_opens(self) -> None:
        refused = []
        for path in self.golden():
            try:
                form_from_document(path.read_text(encoding="utf-8"))
            except Unexpressible as refusal:
                refused.append((f"{path.parent.name}/{path.name}", str(refusal)))

        self.assertEqual(refused, [])

    def test_every_golden_object_is_saved_as_it_was_through_the_editor(self) -> None:
        """Opened, carried through the form model as a post is, and written again."""

        for path in self.golden():
            stored = path.read_text(encoding="utf-8")
            with self.subTest(path.parent.name + "/" + path.name):
                fields = editor.ObjectForm(**form_from_document(stored)).fields()
                rebuilt = form_from_document(build_document(fields))

                self.assertEqual(rebuilt, form_from_document(stored))

    def test_a_root_that_adds_a_prefix_opens_with_it_on_everything_else(self) -> None:
        """B583: what `/` everything else becomes at the server is a field of its own."""

        document = build_document(form(name="app")).replace(
            "- path: /\n  backend: app\n", "- path: /\n  backend: app\n  add_prefix: /v2\n"
        )

        opened = form_from_document(document)

        self.assertEqual(opened["default_server"], "/v2")
        self.assertEqual(build_document(opened), document)


class TheAdvancedConfigIsCarriedThrough(unittest.TestCase):
    """The form opens an object with advanced config and writes the text back unchanged.

    The text is edited in its own dialog (Fas 17, B223); the form has no field
    for it and must not be where it is lost. Nor a pool the text writes (B224):
    the form shows no pool fields for one, and saves it as it found it.
    """

    GOLDEN = Path(__file__).resolve().parents[2] / "tests" / "golden" / "advanced"

    def round_trip(self, name: str) -> tuple[dict[str, object], dict[str, object]]:
        stored = (self.GOLDEN / f"{name}.yaml").read_text(encoding="utf-8")
        return yaml.safe_load(stored), yaml.safe_load(build_document(form_from_document(stored)))

    def test_the_text_comes_back_byte_for_byte(self) -> None:
        for name in ("db", "shop"):
            with self.subTest(name):
                stored, written = self.round_trip(name)
                self.assertEqual(written["advanced"], stored["advanced"])

    def test_a_pool_the_text_writes_stays_empty_and_alone(self) -> None:
        stored, written = self.round_trip("shop")

        self.assertEqual(written["backends"], {"web": {"servers": []}})
        self.assertEqual(written["backends"], stored["backends"])

    def test_pool_fields_left_on_the_form_do_not_reach_a_written_pool(self) -> None:
        document = yaml.safe_load(
            build_document(
                form(
                    protocol="http",
                    servers="",
                    balance="leastconn",
                    cookie="SRV",
                    max_connections="50",
                    handwritten_pool=True,
                    advanced="server app1 198.51.100.20:8080\n",
                )
            )
        )

        self.assertEqual(document["backends"], {"app": {"servers": []}})

    def test_the_line_ends_a_browser_sends_change_nothing(self) -> None:
        document = build_document(form(advanced="timeout server 2m   \r\nretries 5\r\n\r\n"))

        self.assertEqual(yaml.safe_load(document)["advanced"], "timeout server 2m\nretries 5\n")
        self.assertIn("advanced: |", document)

    def test_an_empty_text_is_no_advanced_config(self) -> None:
        document = yaml.safe_load(build_document(form(advanced=" \r\n\n")))

        self.assertNotIn("advanced", document)

    def test_a_text_the_engine_would_store_differently_still_opens(self) -> None:
        stored = (self.GOLDEN / "db.yaml").read_text(encoding="utf-8")
        loose = stored.replace("retries 5\n", "retries 5   \n")
        self.assertNotEqual(yaml.safe_load(loose)["advanced"], yaml.safe_load(stored)["advanced"])

        written = yaml.safe_load(build_document(form_from_document(loose)))

        self.assertEqual(written["advanced"], yaml.safe_load(stored)["advanced"])

    def test_advanced_config_that_is_not_text_is_refused_rather_than_dropped(self) -> None:
        stored = yaml.safe_load((self.GOLDEN / "db.yaml").read_text(encoding="utf-8"))
        stored["advanced"] = ["retries 5"]

        with self.assertRaises(Unexpressible) as refusal:
            form_from_document(yaml.safe_dump(stored))

        self.assertIn("advanced", str(refusal.exception))


class APoolVerifiedAgainstACa(unittest.TestCase):
    """B276: the form's third TLS choice, written as the engine reads it and read back."""

    def test_the_choice_and_the_ca_reach_the_document_and_the_configuration(self) -> None:
        result = check(
            form(
                backend_tls="ca", backend_tls_ca="example-root-ca", servers="app.example.com:8443"
            ),
        )

        self.assertIsNone(result.problem)
        self.assertIn("ca: example-root-ca", result.document)
        configuration = "".join(result.files.values())
        self.assertIn("ca-file /etc/haproxy/certs/ca/example-root-ca.pem", configuration)

    def test_a_ca_the_cluster_does_not_carry_is_the_engines_refusal(self) -> None:
        result = check(
            form(backend_tls="ca", backend_tls_ca="unknown-ca", servers="app.example.com:8443"),
        )

        self.assertIn("does not carry", result.problem or "")

    def test_the_document_reads_back_into_the_same_fields(self) -> None:
        document = build_document(
            form(backend_tls="ca", backend_tls_ca="example-root-ca", servers="app.example.com:8443")
        )

        fields = form_from_document(document)

        self.assertEqual(
            (fields["backend_tls"], fields["backend_tls_ca"]), ("ca", "example-root-ca")
        )

    def test_another_choice_writes_no_ca(self) -> None:
        document = build_document(
            form(
                backend_tls="system",
                backend_tls_ca="example-root-ca",
                servers="app.example.com:8443",
            )
        )

        self.assertNotIn("ca:", document)
        self.assertIn("verify: system", document)


class ATcpPoolToldTheClientsAddress(unittest.TestCase):
    """B279: the box is a tcp pool's, written as `proxy_protocol: v2` and read back."""

    def tcp(self, **fields: object) -> dict[str, object]:
        return form(protocol="tcp", tcp_port="2525", hostnames="", certificate="", **fields)

    def test_the_box_becomes_the_key_and_the_server_line(self) -> None:
        result = check(self.tcp(proxy_protocol="on"))

        self.assertIsNone(result.problem)
        self.assertIn("proxy_protocol: v2", result.document)
        self.assertIn("send-proxy-v2", "".join(result.files.values()))

    def test_it_reads_back_ticked(self) -> None:
        document = build_document(self.tcp(proxy_protocol="on"))

        self.assertIs(form_from_document(document)["proxy_protocol"], True)

    def test_an_http_object_does_not_send_what_it_cannot_see(self) -> None:
        document = build_document(form(protocol="https", proxy_protocol="on"))

        self.assertNotIn("proxy_protocol", document)


class TheReservationsAreTheEngines(unittest.TestCase):
    """Review 26-10-24, 15-07: a reserved name was valid here and refused by the publish."""

    INVENTORY: ClassVar[dict[str, object]] = {
        "reservations": {
            "hostnames": ["app.example.com"],
            "tcp_ports": [9000],
            "tcp_listeners": ["192.0.2.20:5432", "2001:db8::1:6379"],
        }
    }

    def test_the_inventory_s_document_is_read_back(self) -> None:
        reserved = editor.reservations_from_inventory(self.INVENTORY)

        self.assertEqual(reserved.hostnames, frozenset({"app.example.com"}))
        self.assertEqual(reserved.tcp_ports, frozenset({9000}))
        self.assertEqual(
            reserved.tcp_listeners, frozenset({("192.0.2.20", 5432), ("2001:db8::1", 6379)})
        )
        self.assertEqual(editor.reservations_from_inventory(None), Reservations())

    def test_a_reserved_name_is_refused_in_the_publish_s_words(self) -> None:
        cluster = replace(
            PREVIEW_EDITOR, reservations=editor.reservations_from_inventory(self.INVENTORY)
        )

        result = editor.check(form(), cluster)

        self.assertIn("reserved in manual/reservations.yaml", result.problem or "")
        self.assertIsNone(check(form()).problem)
