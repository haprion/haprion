"""What the certificate page says, and what it deliberately stays quiet about.

The thresholds are the interesting part. A certificate four weeks from expiry is
either normal or a failed renewal depending on what is supposed to renew it, and
the tests below pin both readings so a later simplification to one deadline has
to argue with a failing test rather than with a comment.
"""

from __future__ import annotations

import json
import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

from haprion_ui import moments
from haprion_ui.certificates import (
    CertificateOverview,
    RegistryView,
    build_certificate_overview,
    short_issuer,
)
from haprion_ui.db import ClusterCertificates, ClusterStatus
from tests.registry_fixture import manager_of

NOW = datetime(2026, 8, 29, 10, 0, tzinfo=UTC)
STALE_AFTER = timedelta(minutes=2)


def certificate(
    identifier: str = "example.com",
    *,
    days_left: int = 60,
    lifecycle: str = "acme",
    referenced: bool = True,
    deployable: bool = True,
    valid: bool = True,
    fingerprint: str | None = None,
    validation_error: str | None = None,
    renewed_days_ago: int = 1,
    lifetime_days: int | None = None,
) -> dict[str, object]:
    not_after = NOW + timedelta(days=days_left)
    if lifetime_days is not None:
        renewed_days_ago = lifetime_days - days_left
    return {
        "id": identifier,
        "fingerprint_sha256": fingerprint or ("c" * 64),
        "common_name": "*.example.com",
        "sans": ["*.example.com", "example.com"],
        "not_before": (NOW - timedelta(days=renewed_days_ago)).isoformat().replace("+00:00", "Z"),
        "not_after": not_after.isoformat().replace("+00:00", "Z"),
        "issuer": "Example Test CA",
        "lifecycle": lifecycle,
        "valid": valid,
        "referenced_by_cluster": referenced,
        "deployable": deployable,
        "validation_error": validation_error,
    }


def reading(
    *,
    cluster: str = "alpha",
    age_seconds: int = 15,
    outcome: str = "done",
    poll_error: str | None = None,
    certificates: list[dict[str, object]] | None = None,
) -> ClusterCertificates:
    return ClusterCertificates(
        cluster=cluster,
        observed_at=NOW - timedelta(seconds=age_seconds),
        outcome=outcome,
        result={"certificates": [certificate()] if certificates is None else certificates},
        warnings=[],
        error=None,
        poll_error=poll_error,
    )


def overview(
    *readings: ClusterCertificates,
    clusters: tuple[str, ...] = ("alpha",),
    status: tuple[ClusterStatus, ...] = (),
) -> CertificateOverview:
    return build_certificate_overview(
        clusters,
        readings,
        status_readings=status,
        now=NOW,
        stale_after=STALE_AFTER,
        manager=manager_of(readings),
    )


def registered(
    identifier: str = "example.com",
    *,
    kind: str = "acme",
    clusters: tuple[str, ...] = ("alpha",),
    receivers: tuple[dict[str, object], ...] = (),
    distribution: dict[str, object] | None = None,
    readable: bool = True,
    validation_error: str | None = None,
    days_left: int = 60,
    fingerprint: str | None = None,
    sans: list[str] | None = None,
    renewed_days_ago: int = 1,
    lifetime_days: int | None = None,
) -> dict[str, Any]:
    not_after = NOW + timedelta(days=days_left)
    if lifetime_days is not None:
        renewed_days_ago = lifetime_days - days_left
    if distribution is None and clusters:
        distribution = {"published_at": _stamp(NOW - timedelta(days=1)), "current": True}
    return {
        "id": identifier,
        "source": {"kind": kind, "lineage": f"{identifier}-wildcard" if kind == "acme" else None},
        "targets": {"clusters": list(clusters), "receivers": list(receivers)},
        "distribution": distribution,
        "readable": readable,
        "validation_error": validation_error,
        "fingerprint_sha256": (fingerprint or "c" * 64) if readable else None,
        "common_name": "*.example.com",
        "sans": ["*.example.com", "example.com"] if sans is None else sans,
        "not_before": _stamp(NOW - timedelta(days=renewed_days_ago)),
        "not_after": _stamp(not_after),
        "issuer": "Example Test CA",
        "lifecycle": "acme" if kind == "acme" else "static",
        "valid": readable,
    }


def _stamp(moment: datetime) -> str:
    return moment.isoformat().replace("+00:00", "Z")


def with_registry(
    reading_: ClusterCertificates,
    *entries: dict[str, object],
    receivers: tuple[str, ...] = (),
) -> ClusterCertificates:
    result = dict(reading_.result)
    result["registry"] = {"certificates": list(entries), "receivers": list(receivers)}
    return replace(reading_, result=result)


def node(*carried: tuple[str, str], reachable: bool = True) -> dict[str, object]:
    """One node as the status helper reports it, carrying these certificates.

    The shape is the status contract's - `fixtures/haprion-status/valid/` -
    with the certificate list inside the node's `status` document. The first
    version of this helper put it beside `name`, the page read it there too,
    and the two agreed with each other and not with the machine: every
    cluster certificate stood as merely Published in production.
    """

    entry: dict[str, object] = {"name": "node-a", "reachable": reachable, "status_ok": reachable}
    entry["status"] = (
        {
            "certificates": [
                {"id": identifier, "fingerprint_sha256": fingerprint, "valid": True}
                for identifier, fingerprint in carried
            ]
        }
        if reachable
        else None
    )
    return entry


def status(*nodes: dict[str, object], cluster: str = "alpha") -> ClusterStatus:
    return ClusterStatus(
        cluster=cluster,
        observed_at=NOW - timedelta(seconds=15),
        outcome="done",
        result={"nodes": list(nodes)},
        warnings=[],
        error=None,
        poll_error=None,
    )


class ExpiryTests(unittest.TestCase):
    def test_the_same_days_left_means_something_different_per_lifecycle(self) -> None:
        #
        # Four weeks out, a certificate somebody renews by hand is due and one
        # certbot renews is still inside the renewal timer's own lag. Five days
        # further down, certbot has failed roughly ten attempts and that is
        # worth saying.
        #
        for days, expected in ((27, "healthy"), (20, "warning")):
            with self.subTest(days=days):
                acme = overview(
                    reading(
                        certificates=[
                            certificate(days_left=days, lifecycle="acme", lifetime_days=90)
                        ]
                    )
                )
                self.assertEqual(acme.clusters[0].certificates[0].tone, expected)

        static = overview(reading(certificates=[certificate(days_left=27, lifecycle="static")]))
        self.assertEqual(static.clusters[0].certificates[0].tone, "warning")

    def test_a_certbot_warning_follows_the_certificates_life(self) -> None:
        """26-12-09: certbot renews two thirds in (half for under ten days), not at 30 days.

        Let's Encrypt's default goes to 64 days on 2027-02-10 and 45 on
        2028-02-16; a fixed 25-day warning would flag each certificate for days
        before every renewal. Not yet late at the renewal point, a warning five
        days past it (at most half of what is left there), critical a day later
        and never before the last twelve hours.
        """

        cases = (
            # lifetime, days left, tone
            (90, 26, "healthy"),
            (90, 24, "warning"),
            (90, 6, "critical"),
            (64, 21, "healthy"),
            (64, 17, "healthy"),
            (64, 16, "warning"),
            (45, 15, "healthy"),
            (45, 11, "healthy"),
            (45, 10, "warning"),
            (45, 8, "warning"),
            (45, 6, "critical"),
            (6, 3, "healthy"),
            (6, 2, "healthy"),
            (6, 1, "warning"),
        )
        for lifetime, days, expected in cases:
            with self.subTest(lifetime=lifetime, days=days):
                listed = certificate(days_left=days, lifecycle="acme", lifetime_days=lifetime)
                entry = registered(days_left=days, lifetime_days=lifetime)
                on_node = overview(reading(certificates=[listed])).clusters[0]
                in_registry = registry_of(overview(with_registry(reading(), entry)))
                self.assertEqual(on_node.certificates[0].tone, expected)
                self.assertEqual(in_registry.certificates[0].tone, expected)

    def test_a_certbot_certificate_without_a_readable_start_keeps_the_ninety_day_warning(
        self,
    ) -> None:
        for days, expected in ((26, "healthy"), (24, "warning")):
            with self.subTest(days=days):
                entry = certificate(days_left=days, lifecycle="acme")
                entry["not_before"] = "not a time"
                view = overview(reading(certificates=[entry])).clusters[0].certificates[0]
                self.assertEqual(view.tone, expected)

    def test_an_ndes_certificate_warns_below_the_day_the_timer_renews_it(self) -> None:
        """26-11-05, C04: not on the very day the scheduled renewal is due."""

        def tone(days_left: int, renew_days: int | None) -> str:
            row = registered(kind="import", days_left=days_left)
            row["source"]["ndes_profile"] = "corp"
            if renew_days is not None:
                row["ndes_renew_days"] = renew_days
            registry = registry_of(overview(with_registry(reading(), row)))
            return registry.certificates[0].tone

        self.assertEqual(tone(27, 30), "healthy")
        self.assertEqual(tone(24, 30), "warning")
        self.assertEqual(tone(20, 30), "warning")
        # A shorter window follows its own policy; a certificate renewed at 10 days is fine at 8.
        self.assertEqual(tone(8, 10), "healthy")
        self.assertEqual(tone(6, 10), "healthy")
        self.assertEqual(tone(5, 10), "warning")
        self.assertEqual(tone(3, 10), "critical")
        # A listing without the number reads as the default.
        self.assertEqual(tone(27, None), "healthy")

    def test_a_short_renewal_window_keeps_a_warning_and_is_not_critical_before_it_is_due(
        self,
    ) -> None:
        """26-11-05, CC01: `renew_days` of 1-7 was critical from the start or never warned."""

        def tone(days_left: int, renew_days: int) -> str:
            row = registered(kind="import", days_left=days_left)
            row["source"]["ndes_profile"] = "corp"
            row["ndes_renew_days"] = renew_days
            return registry_of(overview(with_registry(reading(), row))).certificates[0].tone

        # Due at 7 days left: healthy until then, a warning one day late, critical after two.
        self.assertEqual(tone(10, 7), "healthy")
        self.assertEqual(tone(7, 7), "healthy")
        self.assertEqual(tone(2, 7), "warning")
        self.assertEqual(tone(1, 7), "critical")
        # Due at 3 days left.
        self.assertEqual(tone(5, 3), "healthy")
        self.assertEqual(tone(3, 3), "healthy")
        self.assertEqual(tone(1, 3), "warning")
        # Due at 1 day left: a warning until it expires, and expired is critical.
        self.assertEqual(tone(3, 1), "healthy")
        self.assertEqual(tone(1, 1), "warning")

    def test_the_last_half_day_before_expiry_is_critical_for_a_short_renewal_window(self) -> None:
        """26-11-05, XX05: `renew_days` of 6 or less had no critical band before expiry."""

        def tone(hours_left: int, renew_days: int) -> str:
            row = registered(kind="import")
            row["not_after"] = _stamp(NOW + timedelta(hours=hours_left))
            row["source"]["ndes_profile"] = "corp"
            row["ndes_renew_days"] = renew_days
            return registry_of(overview(with_registry(reading(), row))).certificates[0].tone

        for renew_days in (1, 3, 6):
            with self.subTest(renew_days=renew_days):
                self.assertEqual(tone(18, renew_days), "warning")
                self.assertEqual(tone(6, renew_days), "critical")

    def test_an_imported_certificate_without_a_profile_still_warns_at_a_month(self) -> None:
        row = registered(kind="import", days_left=27)
        self.assertEqual(
            registry_of(overview(with_registry(reading(), row))).certificates[0].tone, "warning"
        )

    def test_the_last_week_is_critical_whatever_renews_it(self) -> None:
        for lifecycle in ("acme", "static"):
            with self.subTest(lifecycle=lifecycle):
                view = overview(
                    reading(
                        certificates=[
                            certificate(days_left=5, lifecycle=lifecycle, lifetime_days=90)
                        ]
                    )
                )
                entry = view.clusters[0].certificates[0]
                self.assertEqual(entry.tone, "critical")
                self.assertEqual(entry.expiry_label, "in 5 days")

    def test_an_expired_certificate_says_so_rather_than_counting_backwards(self) -> None:
        view = overview(reading(certificates=[certificate(days_left=-3)]))
        entry = view.clusters[0].certificates[0]

        self.assertEqual(entry.expiry_label, "Expired")
        self.assertEqual(entry.tone, "critical")

    def test_a_healthy_certificate_still_states_how_long_it_has(self) -> None:
        entry = overview(reading()).clusters[0].certificates[0]

        self.assertEqual(entry.tone, "healthy")
        self.assertEqual(entry.expiry_label, "in 60 days")
        self.assertEqual(entry.expires, (NOW + timedelta(days=60)).strftime(moments.DAY))


class UnreadableCertificateTests(unittest.TestCase):
    def test_nothing_measured_is_read_from_an_undeployable_certificate(self) -> None:
        #
        # Schema v1 requires all nine measured fields, so an unreadable
        # certificate carries inert placeholders in them. The view must not
        # render a placeholder expiry as if it had been measured.
        #
        entry = (
            overview(
                reading(
                    certificates=[
                        certificate(
                            deployable=False,
                            validation_error="the leaf block could not be parsed",
                        )
                    ]
                )
            )
            .clusters[0]
            .certificates[0]
        )

        self.assertFalse(entry.usable)
        self.assertEqual(entry.expires, "—")
        self.assertEqual(entry.expiry_label, "Unusable")
        self.assertEqual(entry.sans, ())
        self.assertEqual(entry.problem, "the leaf block could not be parsed")

    def test_a_certificate_the_helper_could_not_name_is_dropped(self) -> None:
        view = overview(reading(certificates=[{"id": "", "deployable": True}]))

        self.assertEqual(view.clusters[0].certificates, ())


class ClusterBadgeTests(unittest.TestCase):
    def test_only_referenced_certificates_decide_the_badge(self) -> None:
        #
        # An expired certificate nobody serves is housekeeping. It keeps its own
        # red row, but a card coloured by something the operator cannot act on
        # is how a badge stops being read.
        #
        view = overview(
            reading(
                certificates=[
                    certificate(days_left=60, referenced=True),
                    certificate("legacy.example.com.pem", days_left=-30, referenced=False),
                ]
            )
        )
        cluster = view.clusters[0]

        self.assertEqual(cluster.tone, "healthy")
        self.assertEqual(cluster.label, "Current")
        self.assertEqual(cluster.certificates[1].tone, "critical")

    def test_a_referenced_certificate_that_cannot_be_read_is_critical(self) -> None:
        cluster = overview(
            reading(certificates=[certificate(deployable=False, validation_error="unreadable")])
        ).clusters[0]

        self.assertEqual(cluster.tone, "critical")
        self.assertEqual(cluster.label, "1 unusable")

    def test_a_cluster_referencing_nothing_is_not_a_failure(self) -> None:
        cluster = overview(reading(certificates=[certificate(referenced=False)])).clusters[0]

        self.assertEqual(cluster.tone, "unknown")
        self.assertEqual(cluster.label, "None referenced")

    def test_a_failed_read_and_a_failed_poll_are_told_apart(self) -> None:
        failed = overview(reading(outcome="failed")).clusters[0]
        unpolled = overview(reading(poll_error="sudo refused")).clusters[0]

        self.assertEqual(failed.label, "Certificates unavailable")
        self.assertEqual(unpolled.label, "Collection unavailable")

    def test_old_data_is_marked_stale_before_it_is_believed(self) -> None:
        cluster = overview(reading(age_seconds=600)).clusters[0]

        self.assertTrue(cluster.stale)
        self.assertEqual(cluster.label, "Stale data")

    def test_a_configured_cluster_without_a_reading_still_renders(self) -> None:
        view = build_certificate_overview(
            ("alpha", "beta"), (reading(),), now=NOW, stale_after=STALE_AFTER
        )

        self.assertEqual([cluster.cluster for cluster in view.clusters], ["alpha", "beta"])
        self.assertEqual(view.clusters[1].label, "No certificate data yet")
        self.assertEqual(view.clusters[1].age_label, "Never")

    def test_a_reading_for_a_cluster_no_longer_configured_is_still_shown(self) -> None:
        view = build_certificate_overview(
            (), (reading(cluster="beta"),), now=NOW, stale_after=STALE_AFTER
        )

        self.assertEqual(view.clusters[0].cluster, "beta")
        self.assertFalse(view.clusters[0].configured)


class OrderAndCountTests(unittest.TestCase):
    def test_referenced_certificates_come_first_and_the_worst_leads_each_group(self) -> None:
        view = overview(
            reading(
                certificates=[
                    certificate("spare.example.com.pem", days_left=90, referenced=False),
                    certificate("healthy.example.com.pem", days_left=90, referenced=True),
                    certificate("expiring.example.com.pem", days_left=2, referenced=True),
                ]
            )
        )

        self.assertEqual(
            [entry.identifier for entry in view.clusters[0].certificates],
            [
                "expiring.example.com.pem",
                "healthy.example.com.pem",
                "spare.example.com.pem",
            ],
        )

    def test_one_certificate_read_by_two_clusters_is_counted_once(self) -> None:
        #
        # Every cluster reads the same distribution directory and differs only
        # in what it references. Counting per listing would report one wildcard
        # twice, and the number would grow with the cluster count rather than
        # with the material somebody has to look after.
        #
        shared = certificate(fingerprint="a" * 64)
        view = build_certificate_overview(
            ("alpha", "beta"),
            (
                reading(cluster="alpha", certificates=[shared]),
                reading(cluster="beta", certificates=[{**shared, "referenced_by_cluster": False}]),
            ),
            now=NOW,
            stale_after=STALE_AFTER,
        )

        self.assertEqual(view.cluster_count, 2)
        self.assertEqual(view.certificate_count, 1)
        self.assertEqual(view.acme_count, 1)

    def test_two_certificates_sharing_a_fingerprint_prefix_are_two(self) -> None:
        #
        # The identity of the material is the whole digest. A shortened key
        # would fold two certificates into one, and the symptom would be a
        # counter that is quietly too low rather than an error anybody sees.
        #
        view = build_certificate_overview(
            ("alpha",),
            (
                reading(
                    cluster="alpha",
                    certificates=[
                        certificate("a.example.com.pem", fingerprint="a" * 12 + "1" * 52),
                        certificate("b.example.com.pem", fingerprint="a" * 12 + "2" * 52),
                    ],
                ),
            ),
            now=NOW,
            stale_after=STALE_AFTER,
        )

        self.assertEqual(view.certificate_count, 2)

    def test_certificates_needing_attention_are_counted_across_clusters(self) -> None:
        view = build_certificate_overview(
            ("alpha",),
            (
                reading(
                    certificates=[
                        certificate("a.example.com.pem", days_left=90, fingerprint="a" * 64),
                        certificate(
                            "b.example.com.pem", days_left=3, fingerprint="b" * 64, lifetime_days=90
                        ),
                        certificate(
                            "c.example.com.pem",
                            days_left=20,
                            lifecycle="acme",
                            fingerprint="c" * 64,
                            lifetime_days=90,
                        ),
                    ]
                ),
            ),
            now=NOW,
            stale_after=STALE_AFTER,
        )

        self.assertEqual(view.certificate_count, 3)
        self.assertEqual(view.attention_count, 2)


class LifecycleLabelTests(unittest.TestCase):
    def test_the_label_names_what_actually_renews_the_certificate(self) -> None:
        #
        # The registry's word for a certificate certbot does not renew, so the
        # badge reads the same in both views.
        #
        labels = {
            "acme": "Certbot",
            "static": "Imported",
            "something-else": "Unknown",
        }
        for lifecycle, expected in labels.items():
            with self.subTest(lifecycle=lifecycle):
                entry = (
                    overview(reading(certificates=[certificate(lifecycle=lifecycle)]))
                    .clusters[0]
                    .certificates[0]
                )
                self.assertEqual(entry.lifecycle_label, expected)


if __name__ == "__main__":
    unittest.main()


def registry_of(view: CertificateOverview) -> RegistryView:
    """The overview's registry, or a clear failure instead of an AttributeError."""

    if view.registry is None:
        raise AssertionError("the overview carried no registry")
    return view.registry


class TheRegistryCardsLampAndAge(unittest.TestCase):
    """Review 26-10-24, 04-05: green beside expired certificates, and silent when the reading stopped."""

    def test_a_fresh_registry_with_nothing_due_is_green_and_dated(self) -> None:
        registry = registry_of(overview(with_registry(reading(), registered())))
        self.assertEqual((registry.tone, registry.stale), ("healthy", False))
        self.assertEqual(registry.observed_at, NOW - timedelta(seconds=15))
        self.assertTrue(registry.age_label)

    def test_a_certificate_needing_attention_turns_the_lamp(self) -> None:
        registry = registry_of(overview(with_registry(reading(), registered(days_left=-1))))
        self.assertEqual(registry.attention_count, 1)
        self.assertEqual(registry.tone, "warning")

    def test_a_reading_older_than_the_poll_window_is_stale(self) -> None:
        old = reading(age_seconds=int(STALE_AFTER.total_seconds()) + 60)
        registry = registry_of(overview(with_registry(old, registered())))
        self.assertEqual((registry.tone, registry.stale), ("warning", True))


class TheRegistryViewSaysOnlyWhatIsMeasured(unittest.TestCase):
    """The C5 central view. Its whole risk is claiming more than it knows.

    The mockup that preceded it said "On all targets" on every row, including
    for receivers that fetch on their own schedule and report nothing back.
    These pin the two kinds of certainty apart so that phrasing cannot return.
    """

    def test_a_cluster_certificate_reports_what_the_nodes_carry(self) -> None:
        entry = registered(fingerprint="a" * 64)
        view = overview(
            with_registry(reading(), entry),
            status=(status(node(("example.com", "a" * 64)), node(("example.com", "a" * 64))),),
        )

        certificate_view = registry_of(view).certificates[0]
        self.assertEqual(certificate_view.state_label, "On all 2 nodes")
        self.assertEqual(certificate_view.state_tone, "healthy")

    def test_the_scheduled_renewal_s_last_word_outranks_the_copies(self) -> None:
        """A readable certificate whose renewal failed is not "on all nodes" (2026-09-15)."""

        entry = registered(fingerprint="a" * 64, kind="import")
        entry["source"]["ndes_profile"] = "certserver1"
        entry["renewal"] = {
            "attempted_at": "2026-09-15T05:00:00Z",
            "outcome": "failed",
            "message": "Certmonger enrollment stopped: CA_REJECTED",
        }
        view = overview(
            with_registry(reading(), entry),
            status=(status(node(("example.com", "a" * 64)), node(("example.com", "a" * 64))),),
        )
        row = registry_of(view).certificates[0]
        self.assertEqual((row.state_label, row.state_tone), ("Renewal failed", "critical"))
        self.assertIn("CA_REJECTED", row.state_detail)
        self.assertIn("(tried 26-09-15 ", row.state_detail)

        self.assertFalse(row.request_pending)
        entry["renewal"]["outcome"] = "pending"
        entry["request_state"] = "pending"
        row = registry_of(view := overview(with_registry(reading(), entry))).certificates[0]
        self.assertEqual((row.state_label, row.state_tone), ("Renewal pending", "info"))
        self.assertTrue(row.request_pending)

        entry["renewal"]["outcome"] = "renewed"
        del entry["request_state"]
        view = overview(
            with_registry(reading(), entry),
            status=(status(node(("example.com", "a" * 64)), node(("example.com", "a" * 64))),),
        )
        self.assertEqual(registry_of(view).certificates[0].state_label, "On all 2 nodes")

    def test_the_request_on_the_disk_decides_whether_a_renewal_waits(self) -> None:
        """Review 2026-10-29 again, BB01 and BB03.

        A renewal whose resume was refused still holds its request, and the
        row's *Abandon request…* is the way out its sentence names; a
        "pending" record whose request was given up is no request.
        """

        entry = registered(fingerprint="a" * 64, kind="import")
        entry["source"]["ndes_profile"] = "certserver1"
        entry["renewal"] = {
            "attempted_at": "2026-09-15T05:00:00Z",
            "outcome": "failed",
            "message": "the NDES server's CA changed since the request waiting at the CA was made",
        }
        entry["request_state"] = "pending"
        nodes = (status(node(("example.com", "a" * 64)), node(("example.com", "a" * 64))),)
        row = registry_of(overview(with_registry(reading(), entry), status=nodes)).certificates[0]
        self.assertEqual(row.state_label, "Renewal failed")
        self.assertTrue(row.request_pending)

        entry["renewal"]["outcome"] = "pending"
        del entry["request_state"]
        row = registry_of(overview(with_registry(reading(), entry), status=nodes)).certificates[0]
        self.assertEqual(row.state_label, "On all 2 nodes")
        self.assertFalse(row.request_pending)

        # A renewal asked for from the page has no record of the pass's own.
        del entry["renewal"]
        entry["request_state"] = "pending"
        row = registry_of(overview(with_registry(reading(), entry), status=nodes)).certificates[0]
        self.assertEqual(row.state_label, "Renewal pending")
        self.assertTrue(row.request_pending)

    def test_a_node_that_is_behind_is_counted_and_named_as_such(self) -> None:
        entry = registered(fingerprint="a" * 64)
        view = overview(
            with_registry(reading(), entry),
            status=(status(node(("example.com", "a" * 64)), node()),),
        )

        self.assertEqual(registry_of(view).certificates[0].state_label, "On 1 of 2 nodes")
        self.assertEqual(registry_of(view).certificates[0].state_tone, "warning")

    def test_an_unreachable_node_is_not_counted_as_missing_the_certificate(self) -> None:
        #
        # "One of two nodes" would otherwise mean both "a node is behind" and
        # "a node is down". They are different problems with different answers,
        # so a node that reported no certificate list at all leaves the
        # denominator rather than joining it as a failure.
        #
        entry = registered(fingerprint="a" * 64)
        view = overview(
            with_registry(reading(), entry),
            status=(status(node(("example.com", "a" * 64)), node(reachable=False)),),
        )

        self.assertEqual(registry_of(view).certificates[0].state_label, "On the node")

    def test_a_node_holding_the_same_name_with_different_bytes_is_not_deployed(self) -> None:
        entry = registered(fingerprint="a" * 64)
        view = overview(
            with_registry(reading(), entry),
            status=(status(node(("example.com", "b" * 64))),),
        )

        row = registry_of(view).certificates[0]
        self.assertEqual(row.state_label, "Nodes hold an older copy")
        self.assertEqual(row.state_detail, "Different certificate bytes reported")
        self.assertLessEqual(len(row.state_detail.split()), 6)
        self.assertEqual(row.state_tone, "warning")
        self.assertEqual(row.older_copy_clusters, ("alpha",))

    def test_an_older_copy_a_week_after_the_renewal_is_critical_and_not_before(self) -> None:
        """26-11-05, E02: counted from the source certificate's not_before; no expiry is guessed."""

        def rows(days: int) -> tuple[tuple[str, str], tuple[str, str]]:
            entry = registered(fingerprint="a" * 64, renewed_days_ago=days)
            listed = certificate(fingerprint="a" * 64, renewed_days_ago=days)
            view = overview(
                with_registry(reading(certificates=[listed]), entry),
                status=(status(node(("example.com", "b" * 64))),),
            )
            registry_row = registry_of(view).certificates[0]
            cluster_row = view.clusters[0].certificates[0]
            return (
                (registry_row.state_label, registry_row.state_tone),
                (cluster_row.state_label, cluster_row.state_tone),
            )

        for days, tone in ((0, "warning"), (7, "warning"), (8, "critical"), (40, "critical")):
            with self.subTest(days=days):
                self.assertEqual(rows(days), (("Nodes hold an older copy", tone),) * 2)

        entry = registered(fingerprint="a" * 64, renewed_days_ago=10)
        view = overview(
            with_registry(reading(), entry),
            status=(status(node(("example.com", "b" * 64))),),
        )
        self.assertEqual(
            registry_of(view).certificates[0].state_detail, "Still different 10 days after renewal"
        )

    def test_the_week_counts_from_when_the_cluster_received_the_copy(self) -> None:
        """26-11-05, XX06: an imported certificate with an old not_before is not critical at once."""

        def rows(published_days_ago: int) -> tuple[tuple[str, str], tuple[str, str]]:
            at = _stamp(NOW - timedelta(days=published_days_ago))
            entry = registered(
                fingerprint="a" * 64,
                renewed_days_ago=40,
                distribution={"published_at": at, "current": True, "clusters": {"alpha": at}},
            )
            listed = certificate(fingerprint="a" * 64, renewed_days_ago=40)
            view = overview(
                with_registry(reading(certificates=[listed]), entry),
                status=(status(node(("example.com", "b" * 64))),),
            )
            registry_row = registry_of(view).certificates[0]
            cluster_row = view.clusters[0].certificates[0]
            return (
                (registry_row.state_label, registry_row.state_tone),
                (cluster_row.state_label, cluster_row.state_tone),
            )

        for days, tone in ((0, "warning"), (7, "warning"), (8, "critical")):
            with self.subTest(days=days):
                self.assertEqual(rows(days), (("Nodes hold an older copy", tone),) * 2)

    def test_each_cluster_is_counted_from_its_own_copy_and_not_the_oldest(self) -> None:
        old, new = _stamp(NOW - timedelta(days=20)), _stamp(NOW - timedelta(days=1))
        entry = registered(
            fingerprint="a" * 64,
            clusters=("alpha", "beta"),
            renewed_days_ago=40,
            distribution={
                "published_at": old,
                "current": True,
                "clusters": {"alpha": old, "beta": new},
            },
        )
        view = overview(
            with_registry(reading(), entry),
            clusters=("alpha", "beta"),
            status=(
                status(node(("example.com", "a" * 64)), cluster="alpha"),
                status(node(("example.com", "b" * 64)), cluster="beta"),
            ),
        )

        self.assertEqual(registry_of(view).certificates[0].state_tone, "warning")

    def test_a_certificate_that_never_reaches_the_nodes_is_critical_after_a_week(self) -> None:
        """26-11-05, XX02: Not on the nodes and On x of y nodes follow the same rule."""

        def row(days: int, carried: bool, nodes: int) -> tuple[str, str]:
            at = _stamp(NOW - timedelta(days=days))
            entry = registered(
                fingerprint="a" * 64,
                renewed_days_ago=days,
                distribution={"published_at": at, "current": True, "clusters": {"alpha": at}},
            )
            held = [node(("example.com", "a" * 64)) if carried else node() for _ in range(1)]
            held += [node() for _ in range(nodes - 1)]
            view = overview(with_registry(reading(), entry), status=(status(*held),))
            found = registry_of(view).certificates[0]
            return found.state_label, found.state_tone

        self.assertEqual(row(3, False, 1), ("Not on the nodes", "warning"))
        self.assertEqual(row(9, False, 1), ("Not on the nodes", "critical"))
        self.assertEqual(row(3, True, 2), ("On 1 of 2 nodes", "warning"))
        self.assertEqual(row(9, True, 2), ("On 1 of 2 nodes", "critical"))

    def test_only_the_cluster_holding_the_older_copy_is_named_for_deploy(self) -> None:
        entry = registered(fingerprint="a" * 64, clusters=("alpha", "beta"))
        view = overview(
            with_registry(reading(), entry),
            clusters=("alpha", "beta"),
            status=(
                status(node(("example.com", "a" * 64)), cluster="alpha"),
                status(node(("example.com", "b" * 64)), cluster="beta"),
            ),
        )

        row = registry_of(view).certificates[0]
        self.assertEqual(row.state_label, "Nodes hold an older copy")
        self.assertEqual(row.older_copy_clusters, ("beta",))

    def test_one_old_node_is_not_hidden_by_another_node_holding_the_current_copy(self) -> None:
        entry = registered(fingerprint="a" * 64)
        view = overview(
            with_registry(reading(), entry),
            status=(
                status(
                    node(("example.com", "a" * 64)),
                    node(("example.com", "b" * 64)),
                ),
            ),
        )

        row = registry_of(view).certificates[0]
        self.assertEqual(row.state_label, "Nodes hold an older copy")
        self.assertEqual(row.older_copy_clusters, ("alpha",))

    def test_a_receiver_certificate_reports_publication_and_never_arrival(self) -> None:
        entry = registered(
            "lb-01.example.net",
            clusters=(),
            receivers=({"id": "lb-01", "published_at": _stamp(NOW), "current": True},),
        )
        view = overview(with_registry(reading(), entry, receivers=("lb-01",)))

        certificate_view = registry_of(view).certificates[0]
        self.assertEqual(certificate_view.state_label, "Published 26-08-29")
        self.assertEqual(certificate_view.state_tone, "healthy")
        #
        # The words the mockup used, which the manager cannot know for a
        # receiver. Asserted as absent rather than trusted to review.
        #
        for claim in ("on all targets", "installed", "deployed", "arrived"):
            self.assertNotIn(claim, certificate_view.state_label.lower())
            self.assertNotIn(claim, certificate_view.state_detail.lower())

    def test_a_receiver_with_no_copy_yet_says_so(self) -> None:
        entry = registered(
            "lb-01.example.net",
            clusters=(),
            receivers=({"id": "lb-01", "published_at": None, "current": None},),
        )
        view = overview(with_registry(reading(), entry, receivers=("lb-01",)))

        self.assertEqual(registry_of(view).certificates[0].state_label, "Not published")

    def test_a_receiver_without_a_copy_is_said_behind_a_healthy_cluster(self) -> None:
        #
        # Seen 2026-09-20 with a throwaway import to a cluster and a receiver:
        # the receiver's copy removed, the row still said "On all 2 nodes -
        # Published to 1 receiver too", the detail said "(older version)" of
        # a file that was not there, and nothing offered to publish it.
        #
        entry = registered(
            "example.com",
            fingerprint="a" * 64,
            receivers=({"id": "lb-01", "published_at": None, "current": False},),
        )
        nodes = status(node(("example.com", "a" * 64)), node(("example.com", "a" * 64)))
        row = registry_of(
            overview(with_registry(reading(), entry, receivers=("lb-01",)), status=(nodes,))
        ).certificates[0]

        self.assertEqual((row.state_label, row.state_tone), ("Not published", "warning"))
        self.assertEqual(row.state_detail, "On all 2 nodes; 1 receiver has no copy")
        self.assertTrue(row.needs_publish)
        receiver = next(target for target in row.targets if target.kind == "receiver")
        self.assertEqual(receiver.published_label, "Not published")
        self.assertIsNone(receiver.current)

        # A copy the source has moved past is the other thing a publish fixes.
        entry["targets"]["receivers"][0].update(published_at="2026-08-29T10:00:00Z", current=False)
        row = registry_of(
            overview(with_registry(reading(), entry, receivers=("lb-01",)), status=(nodes,))
        ).certificates[0]
        self.assertEqual(row.state_label, "Older version published")
        self.assertEqual(row.state_detail, "On all 2 nodes; 1 receiver holds an older copy")
        self.assertTrue(row.needs_publish)
        receiver = next(target for target in row.targets if target.kind == "receiver")
        self.assertIs(receiver.current, False)

        # And a current copy is what it was: the cluster's word, plus the count.
        entry["targets"]["receivers"][0].update(current=True)
        row = registry_of(
            overview(with_registry(reading(), entry, receivers=("lb-01",)), status=(nodes,))
        ).certificates[0]
        self.assertEqual(row.state_label, "On nodes & published")
        self.assertEqual(row.state_detail, "On all 2 nodes; published to 1 receiver")
        self.assertFalse(row.needs_publish)

    def test_an_unreadable_certificate_never_renders_its_placeholder_fields(self) -> None:
        #
        # Schema v1 fills the measured fields of an unreadable entry with inert
        # values, so an expiry drawn from one would be a date nobody measured.
        #
        entry = registered(readable=False, validation_error="no material at its source yet")
        view = overview(with_registry(reading(), entry))

        certificate_view = registry_of(view).certificates[0]
        self.assertEqual(certificate_view.state_label, "Unreadable")
        self.assertEqual(certificate_view.expires, "—")
        self.assertEqual(certificate_view.expiry_label, "Unknown")
        self.assertIsNone(certificate_view.material_note)

    def test_facts_read_off_the_published_copy_say_so(self) -> None:
        #
        # The engine measures the published cluster copy when an import's own
        # source is still empty. The facts are real - they are the nodes' -
        # but the reader is told which file they came from.
        #
        entry = registered(kind="import")
        entry["measured_at"] = "distribution"
        view = overview(with_registry(reading(), entry))

        certificate_view = registry_of(view).certificates[0]
        self.assertTrue(certificate_view.readable)
        self.assertIn("published cluster copy", certificate_view.material_note or "")

        for measured_at in ("source", None, "something-new"):
            with self.subTest(measured_at=measured_at):
                entry = registered(kind="import")
                if measured_at is not None:
                    entry["measured_at"] = measured_at
                view = overview(with_registry(reading(), entry))
                self.assertIsNone(registry_of(view).certificates[0].material_note)

    def test_the_counters_count_the_registry_and_not_one_cluster_listing(self) -> None:
        #
        # The number the page reported before C5 came from a cluster's
        # distribution directory, so a certificate that goes only to a receiver
        # was counted by nothing. It is material this manager looks after, and
        # the summary is the one place that says how much of it there is.
        #
        view = overview(
            with_registry(
                reading(),
                registered(),
                registered("lb-01.example.net", clusters=(), receivers=()),
                registered("internal", kind="import", clusters=("alpha",)),
            )
        )

        self.assertEqual(view.certificate_count, 3)
        self.assertEqual(view.acme_count, 2)

    def test_an_import_the_manager_enrolled_over_ndes_names_its_ca(self) -> None:
        enrolled = registered("webserver1-scep", kind="import", clusters=())
        enrolled["source"]["ndes_profile"] = "certserver1"
        by_hand = registered("by-hand", kind="import", clusters=())
        view = overview(with_registry(reading(cluster="alpha"), enrolled, by_hand))
        labels = {e.identifier: e.source_label for e in registry_of(view).certificates}
        self.assertEqual(labels, {"webserver1-scep": "NDES", "by-hand": "Imported"})

    def test_the_freshest_cluster_row_supplies_the_registry(self) -> None:
        #
        # Every cluster's listing carries the same block. Taking the newest
        # rather than merging them means a registry rewritten between two polls
        # is shown whole rather than half from each.
        #
        old = with_registry(reading(cluster="alpha", age_seconds=300), registered("older"))
        fresh = with_registry(reading(cluster="beta", age_seconds=10), registered("newer"))
        view = overview(old, fresh, clusters=("alpha", "beta"))

        self.assertEqual([entry.identifier for entry in registry_of(view).certificates], ["newer"])

    def test_an_installation_without_a_registry_keeps_the_page_it_had(self) -> None:
        view = overview(reading())

        self.assertIsNone(view.registry)
        self.assertEqual(view.certificate_count, 1)


class TheTwoViewsShareTheirColumns(unittest.TestCase):
    """Asked for on 2026-09-12: the same seven columns, the same words, on both.

    The cluster row gets the registry's columns filled from the same readings
    the registry uses - Used by from the registry block, State from the
    cluster's own node status - so the two tables cannot answer differently
    about one certificate.
    """

    def test_a_cluster_row_carries_where_the_certificate_goes(self) -> None:
        entry = registered(
            receivers=({"id": "lb-01", "published_at": "2026-08-01T00:00:00Z", "current": True},)
        )
        view = overview(with_registry(reading(), entry, receivers=("lb-01",)))

        row = view.clusters[0].certificates[0]
        self.assertEqual(
            [(t.name, t.kind) for t in row.targets], [("alpha", "cluster"), ("lb-01", "receiver")]
        )

    def test_a_registry_row_says_both_halves_when_it_goes_to_nodes_and_receivers(self) -> None:
        fingerprint = "c" * 64
        entry = registered(
            fingerprint=fingerprint,
            receivers=({"id": "lb-01", "published_at": "2026-08-01T00:00:00Z"},),
        )
        view = overview(
            with_registry(reading(), entry, receivers=("lb-01",)),
            status=(status(node(("example.com", fingerprint))),),
        )

        row = registry_of(view).certificates[0]
        self.assertEqual(row.state_label, "On nodes & published")
        self.assertEqual(row.state_detail, "On the node; published to 1 receiver")

    def test_without_a_registry_the_cluster_itself_is_the_only_known_target(self) -> None:
        row = overview(reading()).clusters[0].certificates[0]

        self.assertEqual([(t.name, t.kind) for t in row.targets], [("alpha", "cluster")])

    def test_the_state_is_measured_against_this_clusters_nodes_only(self) -> None:
        #
        # Two clusters reference the same certificate; only alpha's nodes
        # carry it. The registry says "1 of 2"; alpha's card says all, beta's
        # says none. Each card answers for itself.
        #
        fingerprint = "c" * 64
        entry = registered(clusters=("alpha", "beta"), fingerprint=fingerprint)
        readings = [
            with_registry(reading(), entry),
            with_registry(reading(cluster="beta"), entry),
        ]
        view = overview(
            *readings,
            clusters=("alpha", "beta"),
            status=(
                status(node(("example.com", fingerprint)), cluster="alpha"),
                status(node(), cluster="beta"),
            ),
        )

        by_cluster = {c.cluster: c.certificates[0] for c in view.clusters}
        self.assertEqual(by_cluster["alpha"].state_label, "On the node")
        self.assertEqual(by_cluster["beta"].state_label, "Not on the nodes")
        self.assertEqual(registry_of(view).certificates[0].state_label, "On 1 of 2 nodes")

    def test_valid_from_is_the_measured_start_on_both_views(self) -> None:
        view = overview(with_registry(reading(), registered()))

        self.assertNotEqual(view.clusters[0].certificates[0].valid_from, "—")
        self.assertRegex(view.clusters[0].certificates[0].valid_from, r"^\d{2}-\d{2}-\d{2}$")
        self.assertRegex(registry_of(view).certificates[0].valid_from, r"^\d{2}-\d{2}-\d{2}$")

    def test_an_unreadable_row_has_no_start_date(self) -> None:
        entry = registered(readable=False, validation_error="no material at its source yet")
        view = overview(with_registry(reading(), entry))

        self.assertEqual(registry_of(view).certificates[0].valid_from, "—")


class TheIssuerIsCutToWhatAPersonSays(unittest.TestCase):
    def test_only_cn_and_o_are_kept(self) -> None:
        cases = {
            "CN=R3,O=Let's Encrypt,C=US": "CN=R3,O=Let's Encrypt",
            "CN=ca,DC=example,DC=com": "CN=ca",
            "C=US,O=Example Inc,CN=Example CA": "O=Example Inc,CN=Example CA",
            "CN=a\\,b,O=Comma\\, Inc,C=US": "CN=a\\,b,O=Comma\\, Inc",
            "Example Test CA": "Example Test CA",
            "unknown": "unknown",
        }
        for issuer, expected in cases.items():
            with self.subTest(issuer=issuer):
                self.assertEqual(short_issuer(issuer), expected)

    def test_both_views_show_the_short_form(self) -> None:
        entry = registered()
        entry["issuer"] = "CN=R3,O=Let's Encrypt,C=US"
        row = reading(certificates=[certificate()])
        row.result["certificates"][0]["issuer"] = "CN=R3,O=Let's Encrypt,C=US"
        view = overview(with_registry(row, entry))

        self.assertEqual(view.clusters[0].certificates[0].issuer, "CN=R3,O=Let's Encrypt")
        self.assertEqual(registry_of(view).certificates[0].issuer, "CN=R3,O=Let's Encrypt")


class TheRowsAreAlphabetical(unittest.TestCase):
    """Asked for on 2026-09-12: both views in order of the Certificate column.

    Urgency is in the expiry column's colour, not in the row order, so a row
    does not move when its expiry crosses a threshold.
    """

    def test_a_cluster_lists_what_it_references_by_name_not_by_urgency(self) -> None:
        view = overview(
            reading(
                certificates=[
                    certificate("zulu.example.com", days_left=2),
                    certificate("alpha.example.com", days_left=90),
                ]
            )
        )

        self.assertEqual(
            [entry.identifier for entry in view.clusters[0].certificates],
            ["alpha.example.com", "zulu.example.com"],
        )

    def test_the_registry_lists_by_name_not_by_state(self) -> None:
        view = overview(
            with_registry(
                reading(),
                registered("zulu.example.com", days_left=90),
                registered("alpha.example.com", readable=False, validation_error="broken"),
            )
        )

        self.assertEqual(
            [entry.identifier for entry in registry_of(view).certificates],
            ["alpha.example.com", "zulu.example.com"],
        )


class WhatTheSwitchCounts(unittest.TestCase):
    def test_on_clusters_counts_distinct_referenced_certificates_not_clusters(self) -> None:
        #
        # Two clusters, three certificates on them, one shared: the label says
        # certificates, so the number is three - not two clusters, and not
        # four rows.
        #
        # Every listing names every file in the shared directory, so what beta
        # serves is in alpha's listing as unreferenced - and alpha's comes
        # first. Counted from the first listing seen, "two" was missed.
        shared = certificate("shared.example.com", fingerprint="a" * 64)
        view = overview(
            reading(
                certificates=[
                    shared,
                    certificate("one.example.com", fingerprint="b" * 64),
                    certificate("two.example.com", fingerprint="c" * 64, referenced=False),
                ]
            ),
            reading(
                cluster="beta",
                certificates=[
                    shared,
                    certificate("two.example.com", fingerprint="c" * 64),
                    certificate("spare.example.com", fingerprint="d" * 64, referenced=False),
                ],
            ),
            clusters=("alpha", "beta"),
        )

        self.assertEqual(view.cluster_count, 2)
        self.assertEqual(view.on_clusters_count, 3)


class TheStateIsReadFromTheContractsShape(unittest.TestCase):
    """The frozen status fixture, not a hand-written node, decides the shape.

    The page and its own test helper agreed on a node shape that was not the
    status helper's, and every cluster certificate stood as merely Published
    in production. A fixture the contract gate validates cannot drift like
    that, so the carriage is proven against one.
    """

    def test_a_contract_status_fixture_counts_as_nodes_reporting(self) -> None:
        fixture = Path(__file__).parents[2] / "fixtures" / "haprion-status" / "valid"
        document = json.loads((fixture / "done-single-owner.json").read_text())
        held = ClusterStatus(
            cluster="alpha",
            observed_at=NOW - timedelta(seconds=15),
            outcome="done",
            result=document["result"],
            warnings=[],
            error=None,
            poll_error=None,
        )
        fingerprint = document["result"]["nodes"][0]["status"]["certificates"][0][
            "fingerprint_sha256"
        ]
        view = overview(
            with_registry(
                reading(certificates=[certificate(fingerprint=fingerprint)]),
                registered(fingerprint=fingerprint),
            ),
            status=(held,),
        )

        self.assertEqual(registry_of(view).certificates[0].state_label, "On all 2 nodes")
        self.assertEqual(view.clusters[0].certificates[0].state_label, "On all 2 nodes")


class ANodeHoldingAnotherChainHoldsAnOlderCopy(unittest.TestCase):
    """E03: the same leaf behind another chain is the file a chain repair replaced."""

    def view(self, node_chain: str | None) -> tuple[str, str]:
        node_entry = node(("example.com", "c" * 64))
        node_status = cast(dict[str, Any], node_entry["status"])
        if node_chain is not None:
            node_status["certificates"][0]["chain_sha256"] = node_chain
        listed = certificate(fingerprint="c" * 64)
        listed["chain_sha256"] = "1" * 64
        row = registered(fingerprint="c" * 64)
        row["chain_sha256"] = "1" * 64
        view = overview(
            with_registry(reading(certificates=[listed]), row), status=(status(node_entry),)
        )
        return (
            registry_of(view).certificates[0].state_label,
            view.clusters[0].certificates[0].state_label,
        )

    def test_another_chain_is_an_older_copy_in_both_views(self) -> None:
        self.assertEqual(self.view("2" * 64), ("Nodes hold an older copy",) * 2)

    def test_the_same_chain_is_current(self) -> None:
        self.assertEqual(self.view("1" * 64), ("On the node",) * 2)

    def test_a_node_that_reports_no_chain_is_judged_by_the_leaf(self) -> None:
        self.assertEqual(self.view(None), ("On the node",) * 2)


class GettingStartedCountsWhatAProxyCouldServe(unittest.TestCase):
    """Imported and CSR-signed certificates count, wherever they came from (review 26-10-24, 12-08).

    Only ACME and NDES counted, so an installation of imported certificates
    showed "None from ACME or NDES yet" for good.
    """

    def test_every_source_counts_but_a_ca_a_waiting_request_and_the_interface(self) -> None:
        authority = registered("corp-root", kind="authority", fingerprint="d" * 64, sans=[])
        authority["bundle_sha256"] = "e" * 64
        waiting = registered("signed.example.com", kind="import", readable=False, clusters=())
        waiting["request"] = {"kind": "csr", "domains": ["signed.example.com"], "csr_pem": "CSR"}
        interface = registered("manager.example.com", kind="import", clusters=())
        interface["interface"] = True
        taken_out = registered("laptop.example.com", kind="import", clusters=())
        taken_out["exportable"] = True
        view = overview(
            with_registry(
                reading(),
                registered("acme.example.com"),
                registered("imported.example.com", kind="import"),
                authority,
                waiting,
                interface,
                taken_out,
            )
        )

        self.assertEqual(registry_of(view).for_proxies, 2)


class ACaCertificateIsARowOfItsOwn(unittest.TestCase):
    """B276: a CA reads as one, is judged by every certificate in it, and is offered to pools."""

    def entry(self) -> dict[str, object]:
        row = registered("corp-root", kind="authority", fingerprint="d" * 64, sans=[])
        row["bundle_sha256"] = "e" * 64
        return row

    def test_the_source_says_ca_and_the_nodes_are_compared_by_the_whole_file(self) -> None:
        node_entry = node(("example.com", "c" * 64))
        node_status = node_entry["status"]
        self.assertIsInstance(node_status, dict)
        cast(dict[str, object], node_status)["authorities"] = [
            {"id": "corp-root", "fingerprint_sha256": "e" * 64}
        ]

        view = overview(
            with_registry(reading(), registered(fingerprint="c" * 64), self.entry()),
            status=(status(node_entry),),
        )
        row = next(r for r in registry_of(view).certificates if r.identifier == "corp-root")

        self.assertEqual(row.source_label, "CA")
        self.assertEqual(row.state_label, "On the node")

    def test_the_cluster_offers_it_to_its_pools(self) -> None:
        view = overview(with_registry(reading(), registered(fingerprint="c" * 64), self.entry()))

        self.assertEqual(view.clusters[0].authorities, ("corp-root",))
