"""What needs doing, on the dashboard and for a monitor (B274)."""

from __future__ import annotations

import json
import re
import unittest
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, ClassVar
from unittest import mock

from haprion import address_ranges

from haprion_ui import attention, auth, dashboard, db, health, jobs, operations
from haprion_ui.dashboard import EngineBehind
from haprion_ui.db import StatusAccess
from tests.test_job_page import job
from tests.test_login import LoginTestCase, configuration

NOW = datetime(2026, 10, 11, 18, 40, 2, tzinfo=UTC)


def cluster(name: str = "alpha", **fields: Any) -> Any:
    values: dict[str, Any] = {
        "cluster": name,
        "configured": True,
        "stale": False,
        "behind": False,
        "age_label": "15 s ago",
        "observed_at": NOW - timedelta(seconds=15),
        "nodes": (),
        "label": "Healthy",
        "tone": "healthy",
        "detail": "",
    }
    values.update(fields)
    return SimpleNamespace(**values)


def node(
    name: str,
    tone: str,
    label: str = "Down",
    detail: str = "",
    *,
    prepare_pending: bool = False,
    package_message: str | None = None,
    engines: tuple[EngineBehind, ...] = (),
    host_name_message: str | None = None,
    older_haproxy: str | None = None,
) -> Any:
    return SimpleNamespace(
        name=name,
        tone=tone,
        label=label,
        detail=detail,
        prepare_pending=prepare_pending,
        package_message=package_message,
        engines=engines,
        host_name_message=host_name_message,
        older_haproxy=older_haproxy,
    )


class ARetiredOperationIsJudgedByNobody(unittest.TestCase):
    """B419, 26-11-01: a `block_client` job that failed, or that the upgrade ended,
    cannot be settled by a later run, as the queue no longer takes it."""

    def test_its_failure_is_not_a_row_but_is_named_on_the_jobs_page(self) -> None:
        from haprion_ui import views

        retired = replace(
            job(state="failed", outcome="failed", operation="block_client"),
            id=1,
            created_at=NOW - timedelta(hours=1),
        )
        other = replace(
            job(state="failed", outcome="failed", operation="deploy"),
            id=2,
            created_at=NOW - timedelta(hours=2),
        )
        with (
            mock.patch.object(db, "recent_jobs", return_value=[retired, other]),
            mock.patch.object(db, "attention_evidence", return_value=[]),
        ):
            _, judged = views.attention_jobs(mock.Mock(), ["alpha"])

        self.assertEqual([item.id for item in judged], [2])
        self.assertNotEqual(jobs.failure_label(retired, "block_client", "failed"), "block_client")
        self.assertEqual(jobs._operation("block_client"), "External blocking client (removed)")
        #
        # One the upgrade ended as `unknown` says there is nothing left to
        # check, rather than sending a person to look at what it changed.
        #
        ended = replace(retired, state="unknown", outcome="unknown")
        self.assertEqual(
            jobs.unknown_note(ended), "Blocking over ssh was removed; there is nothing to check."
        )
        self.assertNotIn("Block client", jobs._operation("block_client"))


class EachKindComesAndGoes(unittest.TestCase):
    def test_a_failed_job_stands_until_the_same_operation_works(self) -> None:
        failed = job(state="failed", outcome="failed", operation="deploy")
        failed = replace(failed, id=1, created_at=NOW - timedelta(hours=2))
        other = replace(
            job(state="done", outcome="done", operation="cert_deploy"),
            id=2,
            created_at=NOW - timedelta(hours=1),
        )
        fixed = replace(
            job(state="done", outcome="done", operation="deploy"),
            id=3,
            created_at=NOW - timedelta(minutes=5),
        )

        self.assertEqual([item.subject for item in attention.from_jobs([failed, other])], ["job 1"])
        self.assertEqual(attention.from_jobs([failed, other, fixed]), [])

    def test_a_certificate_that_works_does_not_end_another_s_failure(self) -> None:
        """Review 26-10-24, 02-02: issuing Y hid that issuing X had failed."""

        def issue(job_id: int, domain: str, state: str, minutes: int) -> Any:
            row = job(state=state, outcome=state, operation="cert_issue", cluster=None)
            return replace(
                row,
                id=job_id,
                payload={"domain": domain},
                created_at=NOW - timedelta(minutes=minutes),
            )

        failed_x = issue(1, "x.example.com", "failed", 30)
        done_y = issue(2, "y.example.com", "done", 20)
        self.assertEqual(
            [item.subject for item in attention.from_jobs([failed_x, done_y])], ["job 1"]
        )
        done_x = issue(3, "x.example.com", "done", 10)
        self.assertEqual(attention.from_jobs([failed_x, done_y, done_x]), [])

    def test_the_names_of_one_certificate_are_one_subject(self) -> None:
        """Pass Ä review: `*.example.com` and `example.com` are the same certificate ID."""

        def issue(job_id: int, domain: str, state: str, minutes: int, **payload: Any) -> Any:
            row = job(state=state, outcome=state, operation="cert_issue", cluster=None)
            return replace(
                row,
                id=job_id,
                payload={"domain": domain, **payload},
                created_at=NOW - timedelta(minutes=minutes),
            )

        failed = issue(1, "*.example.com", "failed", 30)
        self.assertEqual(jobs.subjects(failed), ("example.com",))
        self.assertEqual(len(attention.from_jobs([failed])), 1)
        # Issued again under the plain name: the same certificate.
        done = issue(2, "example.com", "done", 20, names=["*.example.com"])
        self.assertEqual(attention.from_jobs([failed, done]), [])
        # A renewal's subject is the ID, which ends a failed issue of it.
        renewed = issue(3, "example.com", "done", 10, renew=True)
        self.assertEqual(attention.from_jobs([failed, renewed]), [])
        # And the other way round.
        failed_plain = issue(4, "example.com", "failed", 30)
        done_wild = issue(5, "*.example.com", "done", 20)
        self.assertEqual(attention.from_jobs([failed_plain, done_wild]), [])

    def test_a_certificate_that_was_issued_and_not_distributed_says_so(self) -> None:
        """Review 26-10-29, O02: it read *Certificate issue failed* until a second issue."""

        def ended(job_id: int, operation: str, minutes: int, **fields: Any) -> Any:
            row = job(state=fields.pop("state", "done"), operation=operation, cluster=None)
            return replace(
                row,
                id=job_id,
                outcome=row.state,
                created_at=NOW - timedelta(minutes=minutes),
                **fields,
            )

        def distribution(deployed: dict[str, int], failed: bool = False) -> dict[str, Any]:
            return {
                "certificates": [
                    {"id": "example.com", "status": "failed" if failed else "published"}
                ],
                "changed_clusters": list(deployed),
                "deployments": [
                    {"cluster": name, "exit_code": code} for name, code in deployed.items()
                ],
            }

        for operation, payload, body in (
            ("cert_issue", {"domain": "example.com"}, {"id": "example.com"}),
            ("cert_import", {"id": "example.com"}, {"certificate": "example.com"}),
        ):
            with self.subTest(operation):

                def undistributed(
                    operation: str = operation,
                    payload: dict[str, Any] = payload,
                    body: dict[str, Any] = body,
                    **publish: Any,
                ) -> Any:
                    return ended(
                        1,
                        operation,
                        30,
                        state="failed",
                        payload=payload,
                        result={
                            "outcome": "failed",
                            "result": {**body, "publish": distribution(**publish)},
                            "error": {"code": "publish_failed", "message": "not deployed: alpha"},
                        },
                    )

                failed = undistributed(deployed={"alpha": 1})
                verb = "issued" if operation == "cert_issue" else "imported"
                [item] = attention.from_jobs([failed])
                self.assertEqual(item.message, f"Certificate {verb}; distribution failed")
                self.assertEqual(jobs.failure_label(failed), item.message)
                self.assertIn(
                    "Certificates",
                    jobs.build_job_overview([failed], writes=True).jobs[0].note or "",
                )

                published = ended(2, "cert_publish", 20, payload={"certificates": ["example.com"]})
                self.assertEqual(attention.from_jobs([failed, published]), [])
                deployed = replace(
                    ended(3, "cert_deploy", 20, payload={"allow_vip_unknown": False}),
                    cluster="alpha",
                )
                self.assertEqual(attention.from_jobs([failed, deployed]), [])
                elsewhere = replace(deployed, cluster="beta")
                self.assertEqual(len(attention.from_jobs([failed, elsewhere])), 1)

                # A file not written is not mended by a rollout of the cluster.
                unwritten = undistributed(deployed={}, failed=True)
                self.assertEqual(len(attention.from_jobs([unwritten, deployed])), 1)
                self.assertEqual(attention.from_jobs([unwritten, published]), [])

                # Published again before it: still the job to open.
                earlier = replace(published, created_at=NOW - timedelta(minutes=40))
                self.assertEqual(len(attention.from_jobs([failed, earlier])), 1)

    def test_a_server_state_on_one_object_does_not_end_another_s_failure(self) -> None:
        def state(job_id: int, name: str, outcome: str, minutes: int) -> Any:
            row = job(state=outcome, outcome=outcome, operation="server_state")
            return replace(
                row,
                id=job_id,
                payload={"object": name, "servers": ["s1"], "state": "drain"},
                created_at=NOW - timedelta(minutes=minutes),
            )

        failed = state(1, "web", "failed", 30)
        other = state(2, "api", "done", 20)
        self.assertEqual([item.subject for item in attention.from_jobs([failed, other])], ["job 1"])
        self.assertEqual(attention.from_jobs([failed, other, state(3, "web", "done", 10)]), [])

    def test_a_list_of_certificates_is_settled_one_certificate_at_a_time(self) -> None:
        """Review 26-10-25, 2-02: a, b, c with c refused was never settled by c alone."""

        def delete(job_id: int, names: list[str], state: str, minutes: int, **body: Any) -> Any:
            row = job(state=state, outcome=state, operation="cert_delete", cluster=None)
            return replace(
                row,
                id=job_id,
                payload={"certificates": names},
                result={"outcome": state, "result": body} if body else None,
                created_at=NOW - timedelta(minutes=minutes),
            )

        refused_c = delete(1, ["a", "b", "c"], "partial", 30, refused=["c"])
        self.assertEqual([item.subject for item in attention.from_jobs([refused_c])], ["job 1"])
        done_c = delete(2, ["c"], "done", 20)
        self.assertEqual(attention.from_jobs([refused_c, done_c]), [])

        # An answer that names no certificate leaves the whole list as it ended.
        failed = delete(3, ["d", "e"], "failed", 15)
        done_d = delete(4, ["d"], "done", 10)
        self.assertEqual(
            [item.subject for item in attention.from_jobs([failed, done_d])], ["job 3"]
        )

    def test_one_profile_that_applies_does_not_end_another_s_failure(self) -> None:
        def apply(job_id: int, profile: str, state: str, minutes: int) -> Any:
            row = job(state=state, outcome=state, operation="dns_profile_apply", cluster=None)
            return replace(
                row,
                id=job_id,
                payload={"profile": profile, "revision": 1},
                created_at=NOW - timedelta(minutes=minutes),
            )

        rows = [apply(1, "p-a", "failed", 30), apply(2, "p-b", "done", 20)]

        self.assertEqual([item.subject for item in attention.from_jobs(rows)], ["job 1"])

    def test_only_operations_the_queue_takes_name_a_subject(self) -> None:
        self.assertLessEqual(set(jobs.SUBJECT_FIELDS), operations.OPERATIONS)

    def test_a_running_job_does_not_settle_anything(self) -> None:
        failed = replace(job(state="failed", outcome="failed"), id=1, created_at=NOW)
        running = replace(job(state="running"), id=2, created_at=NOW + timedelta(minutes=1))

        self.assertEqual(len(attention.from_jobs([failed, running])), 1)

    def test_a_wait_is_a_warning_and_a_discarded_job_is_not_listed(self) -> None:
        """Review 26-10-24, 02-08: both were a critical '... failed'."""

        for operation, code, message in (
            ("cert_scep", "request_pending", "Certificate enrollment waits for the CA"),
            (
                "cert_publish",
                "source_missing",
                "Certificate distribution waits for imported material",
            ),
        ):
            with self.subTest(code=code):
                result = {"warnings": [{"code": code, "message": "m"}]}
                waiting = job(
                    state="partial", outcome="partial", result=result, operation=operation
                )
                [item] = attention.from_jobs([replace(waiting, cluster=None)])
                self.assertEqual((item.severity, item.message), ("warning", message))
        mixed = {"warnings": [{"code": "source_missing"}, {"code": "write_failed"}]}
        partial = job(state="partial", outcome="partial", result=mixed, operation="cert_publish")
        self.assertEqual(attention.from_jobs([partial])[0].severity, "critical")

        failed = replace(job(state="failed", outcome="failed"), id=1, created_at=NOW)
        discarded = replace(
            job(state="blocked", outcome="blocked", result={"error": {"code": "held_discarded"}}),
            id=2,
            created_at=NOW + timedelta(minutes=1),
        )
        self.assertEqual(attention.from_jobs([discarded]), [])
        self.assertEqual(
            [item.subject for item in attention.from_jobs([failed, discarded])], ["job 1"]
        )
        self.assertEqual(jobs.last_failure([discarded]), {})
        self.assertEqual(jobs.last_failure([discarded, failed])["alpha"].label, "Deploy failed")

    def test_a_down_node_and_a_stale_reading_are_listed_and_a_drain_is_not(self) -> None:
        items = attention.from_dashboard(
            [
                cluster("alpha", nodes=(node("node-a", "critical"), node("node-b", "healthy"))),
                cluster("beta", stale=True, age_label="9 min ago"),
            ],
            drift_label="Behind",
        )

        self.assertEqual(
            [(item.kind, item.subject, item.link) for item in items],
            [("node", "node-a", "/#cluster-alpha"), ("reading", "beta", "/#cluster-beta")],
        )

    def test_a_node_whose_step_four_changed_is_its_own_row(self) -> None:
        """B363: a node upgraded unattended said nothing anywhere a person looks."""

        items = attention.from_dashboard(
            [
                cluster(
                    "alpha",
                    nodes=(
                        node("node-a", "healthy", "Online", prepare_pending=True),
                        node("node-b", "critical", prepare_pending=True),
                    ),
                )
            ],
            drift_label="Behind",
        )
        self.assertEqual(
            [(item.kind, item.subject, item.severity) for item in items],
            [
                ("preparation", "node-a", "warning"),
                ("preparation", "node-b", "warning"),
                ("node", "node-b", "critical"),
            ],
        )
        self.assertEqual(
            items[0].message,
            "the node's preparation step differs from the one last run on it:"
            " run  sudo haprion-node-prepare  on the node",
        )
        self.assertEqual(items[0].link, "/#cluster-alpha")
        self.assertNotEqual(items[1].key, items[2].key)

    def test_a_node_with_another_host_name_than_haprion_knows_is_its_own_row(self) -> None:
        """B447 N02: acknowledging a node that is down must not hide a renamed host."""

        said = "the node reports the host name node-z; Haprion knows it as node-a"
        items = attention.from_dashboard(
            [
                cluster(
                    "alpha", nodes=(node("node-a", "healthy", "Online", host_name_message=said),)
                )
            ],
            drift_label="Behind",
        )
        self.assertEqual(
            [(item.kind, item.subject, item.severity, item.message) for item in items],
            [("host_name", "node-a", "warning", said)],
        )
        self.assertEqual(items[0].link, "/#cluster-alpha")

    def test_nodes_on_an_older_haproxy_branch_are_one_row_that_asks_for_a_deploy(self) -> None:
        def rows(*nodes: Any) -> list[tuple[str, str, str]]:
            return [
                (item.kind, item.subject, item.message)
                for item in attention.from_dashboard(
                    [cluster("alpha", nodes=nodes)], drift_label="Behind"
                )
            ]

        first = node("node-a", "healthy", "Online", older_haproxy="3.4.11")
        second = node("node-b", "healthy", "Online", older_haproxy="3.4.8")
        moved = node("node-b", "healthy", "Online")
        asked = "Deploy configuration to move HAProxy to 3.5 on "
        self.assertEqual(
            rows(first, second),
            [("haproxy_branch", "alpha", asked + "node-a (3.4.11) and node-b (3.4.8)")],
        )
        self.assertEqual(
            rows(first, moved), [("haproxy_branch", "alpha", asked + "node-a (3.4.11)")]
        )
        self.assertEqual(rows(moved), [])
        # The node's own package comes first: an older one cannot move HAProxy.
        first.package_message = "haprion-node is older"
        self.assertEqual([kind for kind, _, _ in rows(first)], ["node_package"])

    def test_a_node_on_another_node_package_than_the_managers_is_its_own_row(self) -> None:
        """26-10-29: which nodes an upgrade round has not reached yet."""

        said = "haprion-node 1.5.0 (49d2aeb2) is installed; the manager's is 1.5.1 (0123abcd)"
        items = attention.from_dashboard(
            [
                cluster(
                    "alpha",
                    nodes=(
                        node("node-a", "healthy", "Online"),
                        node("node-b", "healthy", "Online", package_message=said),
                    ),
                )
            ],
            drift_label="Behind",
        )
        self.assertEqual(
            [(item.kind, item.subject, item.severity, item.message) for item in items],
            [("node_package", "node-b", "warning", said)],
        )
        self.assertEqual(items[0].link, "/#cluster-alpha")
        self.assertEqual(items[0].page, "Dashboard")

    def test_a_node_on_an_older_waf_engine_is_its_own_row_beside_the_package_row(self) -> None:
        engine = "WAF engine 0.9.1-2 is installed; 0.9.1-3 is published - run sudo apt upgrade on the node"
        package = "haprion-node is older than the manager's 1.5.1 (0123abcd)"
        items = attention.from_dashboard(
            [
                cluster(
                    "alpha",
                    nodes=(
                        node("node-a", "healthy", "Online"),
                        node(
                            "node-b",
                            "healthy",
                            "Online",
                            package_message=package,
                            engines=(EngineBehind("waf_engine", "", engine, "0.9.1-3"),),
                        ),
                    ),
                )
            ],
            drift_label="Behind",
        )
        self.assertEqual(
            [(item.kind, item.subject, item.severity, item.message) for item in items],
            [
                ("node_package", "node-b", "warning", package),
                ("node_package", "node-b", "warning", engine),
            ],
        )
        self.assertEqual(len({item.key for item in items}), 2)
        self.assertEqual(items[1].link, "/#cluster-alpha")

    def test_an_acknowledged_older_engine_row_returns_when_a_newer_engine_is_published(
        self,
    ) -> None:
        def row(known: str) -> Any:
            (item,) = attention.from_dashboard(
                [
                    cluster(
                        "alpha",
                        nodes=(
                            node(
                                "node-b",
                                "healthy",
                                "Online",
                                engines=(
                                    EngineBehind(
                                        "waf_engine",
                                        "",
                                        f"WAF engine 0.9.1-2 is installed; {known} is published",
                                        known,
                                    ),
                                ),
                            ),
                        ),
                    )
                ],
                drift_label="Behind",
            )
            return item

        self.assertEqual(row("0.9.1-3").key, row("0.9.1-3").key)
        self.assertNotEqual(row("0.9.1-3").key, row("0.9.1-4").key)

    def test_a_node_waiting_for_its_deploy_is_not_listed(self) -> None:
        items = attention.from_dashboard(
            [
                cluster(
                    behind=True,
                    nodes=(
                        node("node-a", "warning", "Behind"),
                        node("node-b", "warning", "Behind"),
                    ),
                )
            ],
            drift_label="Behind",
        )

        self.assertEqual(items, [])

    def test_a_registry_that_could_not_be_read_is_an_item(self) -> None:
        [item] = attention.from_certificates(None, (), registry_unreadable=True)
        self.assertEqual(
            (item.kind, item.severity, item.subject),
            ("certificate", "warning", "certificate registry"),
        )
        self.assertEqual(attention.from_certificates(None, ()), [])

    def test_a_certificate_running_out_is_listed_once(self) -> None:
        row = SimpleNamespace(
            identifier="shop.example.com",
            tone="critical",
            state_tone="healthy",
            expiry_label="4 days left",
            state_label="On all 2 nodes",
            interface=False,
            exportable=False,
            targets=("alpha",),
            placeholder=False,
        )
        registry = SimpleNamespace(certificates=(row,), interface=None, served=None)

        items = attention.from_certificates(registry, ())

        self.assertEqual(
            [(item.subject, item.message) for item in items], [("shop.example.com", "4 days left")]
        )

    def test_an_expired_certificate_that_goes_nowhere_is_a_warning(self) -> None:
        def listed(**kept: object) -> str:
            row = SimpleNamespace(
                identifier="old.example.com",
                tone="critical",
                state_tone="warning",
                expiry_label="expired",
                state_label="No targets",
                interface=False,
                exportable=False,
                targets=(),
                placeholder=False,
            )
            row.__dict__.update(kept)
            registry = SimpleNamespace(certificates=(row,), interface=None, served=None)
            return attention.from_certificates(registry, ())[0].severity

        self.assertEqual(listed(), "warning")
        self.assertEqual(listed(targets=("alpha",)), "critical")
        self.assertEqual(listed(exportable=True), "critical")

    def test_the_interface_certificate_counts_only_by_its_expiry(self) -> None:
        row = SimpleNamespace(
            identifier="mgr.example.com",
            tone="healthy",
            state_tone="warning",
            expiry_label="in 300 days",
            state_label="No targets",
            interface=True,
            placeholder=False,
        )
        registry = SimpleNamespace(certificates=(), interface=row, served=None)

        self.assertEqual(attention.from_certificates(registry, ()), [])

    def test_the_worst_comes_first_and_the_counts_add_up(self) -> None:
        warning = attention.Item("waf", "warning", "alpha", "shop", "x", NOW, "/waf")
        critical = attention.Item("job", "critical", "alpha", "job 1", "y", NOW, "/jobs")

        built = attention.build_attention(
            [warning, critical], status_age={"alpha": 10}, stale_after_seconds=40, now=NOW
        )

        self.assertEqual([item.kind for item in built.items], ["job", "waf"])
        self.assertEqual(built.counts(), {"critical": 1, "warning": 1})
        self.assertTrue(built.fresh)


class EveryClusterTheDashboardPaintsIsListed(unittest.TestCase):
    """Review 26-10-22, 2-1 and 8-2: the list is the installation's one alarm outward
    (`/status/attention.json`), and a VIP in split brain or a reading that failed
    was red on the card and absent from it. Built through the dashboard's own code,
    so a new red state without a row is a failing test rather than a quiet monitor.
    """

    def board(self) -> Any:
        from tests.test_dashboard import reading as status_reading

        healthy = status_reading("done-single-owner.json")

        def named(name: str, base: Any = healthy, **result: Any) -> Any:
            return replace(base, cluster=name, result={**base.result, **result})

        split = named("split", summary={**healthy.result["summary"], "vip_state": "split_brain"})
        orphaned = named("orphaned", summary={**healthy.result["summary"], "vip_state": "no_owner"})
        # As the poller writes a failed collection: no result, the error beside it.
        failed = replace(healthy, cluster="failed", result={}, poll_error="sudo refused")
        empty = named("empty", nodes=[])
        down = replace(status_reading("partial-unreachable.json"), cluster="down")
        readings = (named("fine"), split, orphaned, failed, empty, down)
        return dashboard.build_dashboard(
            [reading.cluster for reading in readings],
            readings,
            now=status_reading("done-single-owner.json").observed_at,
            stale_after=timedelta(seconds=120),
        )

    def test_every_red_or_amber_cluster_has_a_row(self) -> None:
        board = self.board()
        items = attention.from_dashboard(
            board.clusters,
            drift_label=dashboard.VERSION_DRIFT,
            cluster_faults=dashboard.CLUSTER_FAULTS,
        )
        listed = {item.cluster for item in items}
        painted = {
            view.cluster
            for view in board.clusters
            if view.tone in ("critical", "warning") and not view.behind
        }

        self.assertEqual(
            painted,
            {"split", "orphaned", "failed", "empty", "down"},
            [v.label for v in board.clusters],
        )
        self.assertEqual(painted - listed, set())
        faults = {item.cluster: item.message for item in items if item.kind == "cluster"}
        self.assertTrue(faults["split"].startswith("VIP fault"))
        self.assertTrue(faults["failed"].startswith("Collection unavailable"))

    def test_the_nodes_card_counts_a_cluster_it_cannot_read(self) -> None:
        board = self.board()

        self.assertEqual(board.unread_clusters, 2)
        self.assertEqual(board.node_tone, "critical")


class TheLogsComeOnlyWhenSomebodyIsWanted(unittest.TestCase):
    """26-10-12: the log page's warning on the list, less what heals itself."""

    NOW = datetime(2026, 10, 12, 9, 0, tzinfo=UTC)

    def freshness(self, **fields: Any) -> Any:
        from haprion_ui.traffic_logs import Freshness

        base: dict[str, Any] = {
            "cluster": "alpha",
            "node": "node-a",
            "last_attempt": self.NOW,
            "last_success": self.NOW,
            "outcome": "ok",
        }
        return Freshness(**{**base, **fields})

    def messages(self, *nodes: Any) -> list[str]:
        return [item.message for item in attention.from_traffic_logs(nodes, now=self.NOW)]

    def test_a_current_node_and_a_burst_being_caught_up_are_not_listed(self) -> None:
        self.assertEqual(
            self.messages(
                self.freshness(),
                self.freshness(node="node-b", current_complete=False, behind_runs=2),
            ),
            [],
        )

    def test_what_wants_somebody_is_listed(self) -> None:
        old = self.NOW - timedelta(minutes=12)
        self.assertEqual(
            self.messages(
                self.freshness(outcome="unreachable", last_success=old),
                self.freshness(node="node-b", last_attempt=None, last_success=None),
                self.freshness(node="node-c", last_attempt=old, last_success=old),
                self.freshness(node="node-d", current_complete=False, behind_runs=5),
                self.freshness(node="node-e", pending_days=2),
                self.freshness(node="node-f", outcome="budget", last_success=old),
                self.freshness(
                    node="node-g", outcome="budget", budget_reason="share", last_success=old
                ),
                self.freshness(node="node-h", outcome="clock", last_success=old),
            ),
            [
                "log collection failed (unreachable)",
                "log collection has never reached the node",
                "log collection last succeeded 12 min ago",
                "log collection behind for 5 runs",
                "log collection behind · 2 older days waiting",
                "log collection paused: the manager's copy is over its space budget",
                "log collection paused: this node's logs are most of the manager's copy"
                " until midnight UTC",
                "log collection failed: the node's clock differs from the manager's",
            ],
        )

    def test_a_journal_that_could_not_be_collected_is_listed_beside_the_traffic_log(self) -> None:
        """Review 2026-11-05, T03: the traffic log is current for that node, and
        *Findings* is empty - which reads as no attacks."""

        items = attention.from_traffic_logs(
            (
                self.freshness(waf_outcome="ssh"),
                self.freshness(node="node-b", waf_outcome="ok"),
                self.freshness(node="node-c", outcome="ssh", waf_outcome="ssh"),
            ),
            now=self.NOW,
        )
        self.assertEqual(
            [(item.subject, item.message, item.link) for item in items],
            [
                ("node-a", "WAF findings not collected (ssh)", "/waf"),
                ("node-c", "log collection failed (ssh)", "/logs"),
                ("node-c", "WAF findings not collected (ssh)", "/waf"),
            ],
        )

    def test_a_journal_behind_is_listed_once_it_has_lasted(self) -> None:
        """Review 26-12-23, R46."""

        self.assertEqual(
            self.messages(
                self.freshness(
                    waf_outcome="behind", waf_last_success=self.NOW - timedelta(minutes=2)
                ),
                self.freshness(
                    node="node-b",
                    waf_outcome="behind",
                    waf_last_success=self.NOW - timedelta(minutes=9),
                ),
                self.freshness(node="node-c", waf_outcome="behind", waf_last_success=None),
            ),
            ["WAF findings behind", "WAF findings behind"],
        )

    def test_a_node_whose_import_waits_for_the_database_budget_is_listed(self) -> None:
        """Review 2026-11-05, T05: today's logs stay in the manager's copy, not in the database."""

        self.assertEqual(
            self.messages(self.freshness(import_paused=True), self.freshness(node="node-b")),
            ["log import paused: the database is over its space budget until midnight UTC"],
        )

    def test_a_node_being_joined_is_not_listed_until_the_join_has_had_its_time(self) -> None:
        from haprion_ui.traffic_logs import JOINING_SECONDS

        joining = {"outcome": "ssh", "last_success": None}
        self.assertEqual(
            self.messages(
                self.freshness(**joining, first_attempt=self.NOW - timedelta(seconds=30)),
            ),
            [],
        )
        self.assertEqual(
            self.messages(
                self.freshness(
                    **joining, first_attempt=self.NOW - timedelta(seconds=JOINING_SECONDS)
                ),
            ),
            ["log collection failed (ssh)"],
        )

    def test_a_receiver_that_dropped_lines_is_critical(self) -> None:
        row = SimpleNamespace(
            cluster="alpha",
            result={
                "nodes": [
                    {
                        "name": "node-a",
                        "status_ok": True,
                        "status": {
                            "log_forwarding": {
                                "stats_age_sec": 40,
                                "receivers": [
                                    {"name": "graylog", "queued": 12, "dropped_last_hour": 0},
                                    {"name": "loki", "queued": 20000, "dropped_last_hour": 7},
                                ],
                            }
                        },
                    },
                    {"name": "node-b", "status_ok": True, "status": {"log_forwarding": None}},
                ]
            },
        )

        items = attention.from_log_forwarding([row], now=self.NOW)

        self.assertEqual(
            [(item.severity, item.subject, item.message) for item in items],
            [
                (
                    "critical",
                    "node-a → loki",
                    "traffic log: 7 lines dropped in the last hour",
                ),
                ("warning", "node-a → loki", "traffic log: 20 000 lines queued"),
            ],
        )


class ANodeThatDropsItsTrafficStream(unittest.TestCase):
    """Review 2026-10-30-igen, R3: nodes prepared first, or a revert, drop every record."""

    def items(self, **stream: bool | None) -> list[Any]:
        row = SimpleNamespace(
            cluster="alpha",
            result={
                "nodes": [
                    {"name": "node-a", "status_ok": True, "status": {"traffic_stream": stream}},
                    {"name": "node-b", "status_ok": True, "status": {"traffic_stream": None}},
                    {"name": "node-c", "status_ok": True, "status": {}},
                ]
            },
        )
        return attention.from_traffic_stream([row])

    def test_a_release_from_before_on_a_node_that_keeps_only_marked_lines(self) -> None:
        items = self.items(to_socket=False, marked_only=True, socket=True)
        self.assertEqual(
            [(item.kind, item.severity, item.subject, item.link) for item in items],
            [("traffic_stream", "critical", "node-a", "/#cluster-alpha")],
        )
        self.assertIn("publish and deploy the cluster again", items[0].message)

    def test_a_release_to_the_socket_on_a_node_without_it(self) -> None:
        items = self.items(to_socket=True, marked_only=True, socket=False)
        self.assertEqual([item.subject for item in items], ["node-a"])
        self.assertIn("haprion-node-prepare", items[0].message)

    def test_a_stream_that_arrives_is_not_listed(self) -> None:
        self.assertEqual(self.items(to_socket=True, marked_only=True, socket=True), [])
        self.assertEqual(self.items(to_socket=False, marked_only=False, socket=False), [])

    def test_the_dashboard_lists_it(self) -> None:
        source = (Path(attention.__file__).parent / "views.py").read_text()
        self.assertIn("attention.from_traffic_stream(status_rows, unread=unread)", source)

    def test_a_day_file_that_takes_any_account_s_lines_is_a_warning(self) -> None:
        """B403, measured on a node 2026-10-30: upgraded, prepared again, old day-file rule."""

        items = self.items(
            to_socket=True,
            marked_only=True,
            day_rule_marked_only=False,
            forward_marked_only=True,
            socket=True,
        )
        self.assertEqual(
            [(item.kind, item.severity, item.subject) for item in items],
            [("traffic_stream", "warning", "node-a")],
        )
        self.assertIn("run  sudo haprion-node-prepare  on the node", items[0].message)

    def test_a_current_day_file_or_none_is_not_listed(self) -> None:
        for day_rule in (True, None):
            self.assertEqual(
                self.items(
                    to_socket=True, marked_only=True, day_rule_marked_only=day_rule, socket=True
                ),
                [],
            )


class AQueueThatIsNotEmptied(unittest.TestCase):
    """26-10-12: on a quiet cluster a receiver out of reach is a few lines that never leave."""

    NOW = datetime(2026, 10, 12, 10, 30, tzinfo=UTC)

    def reading(
        self, queued: int, since: datetime | None, reason: str = "", before: int | None = None
    ) -> Any:
        from haprion_ui.db import _with_forward_waiting

        receiver: dict[str, Any] = {"name": "graylog", "queued": queued, "dropped_last_hour": 0}
        if reason:
            receiver["last_error"] = {"reason": reason, "age_sec": 30}
        node = {
            "name": "node-a",
            "status_ok": True,
            "status": {"log_forwarding": {"stats_age_sec": 20, "receivers": [receiver]}},
        }
        previous: Any = None
        if since is not None:
            earlier: dict[str, Any] = {
                "name": "node-a",
                "forward_waiting_since": {"graylog": since.isoformat()},
            }
            if before is not None:
                earlier["status"] = {
                    "log_forwarding": {
                        "receivers": [{"name": "graylog", "queued": before, "dropped_last_hour": 0}]
                    }
                }
            previous = {"nodes": [earlier]}
        return _with_forward_waiting({"nodes": [node]}, previous, self.NOW)

    def items(self, result: Any) -> list[Any]:
        row = SimpleNamespace(cluster="external", result=result)
        return attention.from_log_forwarding([row], now=self.NOW)

    def test_the_poller_carries_when_the_queue_last_was_empty(self) -> None:
        first = self.reading(3, None)
        self.assertEqual(
            first["nodes"][0]["forward_waiting_since"], {"graylog": self.NOW.isoformat()}
        )
        earlier = self.NOW - timedelta(minutes=7)
        self.assertEqual(
            self.reading(3, earlier)["nodes"][0]["forward_waiting_since"],
            {"graylog": earlier.isoformat()},
        )
        self.assertEqual(self.reading(0, earlier)["nodes"][0]["forward_waiting_since"], {})

    def test_a_dns_server_silent_over_tcp_is_a_row_after_three_minutes(self) -> None:
        """26-12-25: one missed answer is not a fault, and a server that is down is not this one's."""

        from haprion_ui.db import _with_dns_tcp_failing

        def reading(
            ok: bool = False,
            status: str = "UP",
            *,
            answers: bool = True,
            host: str = "ns1.example.com",
            obj: str = "resolvers",
            address: str = "192.0.2.53",
        ) -> Any:
            tcp: dict[str, Any] = {
                "object": obj,
                "server": "ad/s1",
                "host": host,
                "port": 53,
                "address": address,
            }
            tcp |= {"ok": ok, "error": None if ok else "no answer"}
            counters = {"servers": [{"pool": "ad", "server": "s1", "status": status}]}
            listener = {"tcp": [tcp], "counters": counters}
            node = {"name": "node-a", "status_ok": answers, "status": {"dns_listener": listener}}
            return {"nodes": [node if answers else {**node, "status": None}]}

        def after(minutes: int, result: Any, previous: Any) -> Any:
            return _with_dns_tcp_failing(result, previous, self.NOW + timedelta(minutes=minutes))

        def listed(minutes: int, result: Any) -> list[Any]:
            row = SimpleNamespace(cluster="alpha", result=result)
            now = self.NOW + timedelta(minutes=minutes)
            return attention.from_dns_over_tcp([row], now=now)

        first = after(0, reading(), None)
        self.assertEqual(listed(0, first), [])
        #
        # Through a node that says nothing and a reading that failed.
        #
        third = after(4, reading(), after(2, {}, after(1, reading(answers=False), first)))
        (item,) = listed(4, third)
        self.assertEqual(
            (item.kind, item.severity, item.subject, item.message, item.since, item.link),
            (
                "dns_tcp",
                "warning",
                "node-a → ns1.example.com:53",
                "resolvers: answers over UDP but not over TCP (no answer)",
                self.NOW,
                "/proxies/alpha/resolvers#servers",
            ),
        )
        self.assertEqual(
            attention.from_dns_over_tcp(
                [SimpleNamespace(cluster="alpha", result=third)], now=self.NOW, unread={"alpha"}
            ),
            [],
        )
        #
        # Another server in the same place in the pool has its own three
        # minutes, and another object that asks the same one its own row.
        #
        for new in (reading(host="ns2.example.com"), reading(address="192.0.2.54")):
            self.assertEqual(listed(5, after(5, new, third)), [])
        (other,) = listed(9, after(9, reading(obj="guests"), third))
        self.assertNotEqual(other.key, item.key)
        for name, result in (("answers", reading(ok=True)), ("down", reading(status="DOWN"))):
            with self.subTest(name):
                self.assertEqual(listed(9, after(9, result, third)), [])
                self.assertNotIn("dns_tcp_failing_since", after(9, result, third)["nodes"][0])

    def test_a_queue_that_shrank_is_a_receiver_reached(self) -> None:
        """A far receiver always has lines on their way (review 26-10-12 F3)."""

        earlier = self.NOW - timedelta(minutes=7)

        def since(queued: int, before: int) -> Any:
            return self.reading(queued, earlier, before=before)["nodes"][0]["forward_waiting_since"]

        self.assertEqual(since(3, 5), {"graylog": self.NOW.isoformat()})
        self.assertEqual(since(3, 3), {"graylog": earlier.isoformat()})
        self.assertEqual(since(4, 3), {"graylog": earlier.isoformat()})

    def test_a_cluster_read_long_ago_is_not_judged_by_a_queue_that_has_waited_since(self) -> None:
        """Review 2026-10-30, E5: not read is not "not delivered"."""

        result = self.reading(3, self.NOW - timedelta(minutes=7))
        row = SimpleNamespace(cluster="external", result=result)
        shown = attention.from_log_forwarding([row], now=self.NOW)
        self.assertEqual(len(shown), 1)
        self.assertEqual(
            attention.from_log_forwarding([row], now=self.NOW, unread={"external"}), []
        )
        self.assertEqual(attention.from_traffic_stream([row], unread={"external"}), [])

    def test_a_node_that_said_nothing_keeps_the_waiting_it_had(self) -> None:
        """Review 2026-10-30, E6: one missed reading does not start the time again."""

        from haprion_ui.db import _with_forward_waiting

        earlier = self.NOW - timedelta(minutes=7)
        silent = {
            "nodes": [{"name": "node-a", "reachable": False, "status_ok": False, "status": None}]
        }
        previous = {
            "nodes": [{"name": "node-a", "forward_waiting_since": {"graylog": earlier.isoformat()}}]
        }
        middle = _with_forward_waiting(silent, previous, self.NOW)
        self.assertEqual(
            middle["nodes"][0]["forward_waiting_since"], {"graylog": earlier.isoformat()}
        )
        again = self.reading(3, earlier)
        self.assertEqual(
            again["nodes"][0]["forward_waiting_since"], {"graylog": earlier.isoformat()}
        )

    def test_a_reading_that_failed_carries_the_waiting_to_the_next(self) -> None:
        from haprion_ui.db import _with_forward_waiting

        earlier = self.NOW - timedelta(minutes=7)
        previous = {
            "nodes": [{"name": "node-a", "forward_waiting_since": {"graylog": earlier.isoformat()}}]
        }
        failed = _with_forward_waiting({}, previous, self.NOW)
        node = {
            "name": "node-a",
            "status_ok": True,
            "status": {"log_forwarding": {"receivers": [{"name": "graylog", "queued": 3}]}},
        }
        after = _with_forward_waiting({"nodes": [node]}, failed, self.NOW)
        self.assertEqual(
            after["nodes"][0]["forward_waiting_since"], {"graylog": earlier.isoformat()}
        )
        self.assertEqual(_with_forward_waiting({}, None, self.NOW), {})

    def test_a_queue_that_shrank_across_a_missed_reading_is_still_a_receiver_reached(self) -> None:
        """Review 26-10-30, R6: the size was carried by nothing, so the clock was never restarted."""

        from haprion_ui.db import _with_forward_waiting

        def answered(queued: int) -> dict[str, Any]:
            return {
                "nodes": [
                    {
                        "name": "node-a",
                        "status_ok": True,
                        "status": {
                            "log_forwarding": {"receivers": [{"name": "graylog", "queued": queued}]}
                        },
                    }
                ]
            }

        silent = {
            "nodes": [{"name": "node-a", "reachable": False, "status_ok": False, "status": None}]
        }
        start = self.NOW - timedelta(minutes=5)
        first = _with_forward_waiting(answered(4), None, start)
        for missed in (silent, {}):
            with self.subTest(missed=missed):
                middle = _with_forward_waiting(missed, first, self.NOW - timedelta(minutes=2))
                after = _with_forward_waiting(answered(2), middle, self.NOW)
                self.assertEqual(
                    after["nodes"][0]["forward_waiting_since"], {"graylog": self.NOW.isoformat()}
                )
                # A queue that did not shrink still keeps its clock across the gap.
                same = _with_forward_waiting(answered(4), middle, self.NOW)
                self.assertEqual(
                    same["nodes"][0]["forward_waiting_since"], {"graylog": start.isoformat()}
                )

    def test_three_minutes_without_emptying_is_listed(self) -> None:
        self.assertEqual(self.items(self.reading(3, self.NOW - timedelta(minutes=2))), [])
        listed = self.items(self.reading(3, self.NOW - timedelta(minutes=7)))
        self.assertEqual(
            [(item.severity, item.subject, item.message) for item in listed],
            [("warning", "node-a → graylog", "traffic log: 3 lines not delivered")],
        )
        self.assertEqual(listed[0].since, self.NOW - timedelta(minutes=7))

    def test_the_row_says_why_and_leads_to_the_clusters_receivers(self) -> None:
        listed = self.items(
            self.reading(3, self.NOW - timedelta(minutes=7), reason="Connection timed out")
        )
        self.assertEqual(
            [(item.message, item.link) for item in listed],
            [
                (
                    "traffic log: 3 lines not delivered (Connection timed out)",
                    "/settings/clusters/external#delivery",
                )
            ],
        )

    def test_the_row_does_not_name_the_receiver_twice(self) -> None:
        """Cosmetic, review 26-10-30: the subject is "node-a → graylog" already."""

        (item,) = self.items(self.reading(1, self.NOW - timedelta(minutes=7)))
        self.assertIn("graylog", item.subject)
        self.assertNotIn("graylog", item.message)
        self.assertIn("1 line not delivered", item.message)

    def test_a_long_queue_is_said_once(self) -> None:
        listed = self.items(self.reading(20000, self.NOW - timedelta(minutes=30)))
        self.assertEqual([item.message for item in listed], ["traffic log: 20 000 lines queued"])


def regeneration(
    cluster: str = "alpha", reading: str = "done", **result: Any
) -> db.ClusterRegeneration:
    body: dict[str, Any] = {
        "outcome": "changed",
        "fingerprint": "a" * 64,
        "published_commit": "b" * 40,
        "published_version": 4,
        "installed_version": "0.99.11",
        "managed": True,
        "message": None,
        "causes": [],
        "objects": [{"name": "shop", "change": "changed", "parts": ["listener"]}],
        "files_changed": 1,
        "diff": None,
    }
    body.update(result)
    return db.ClusterRegeneration(
        cluster=cluster,
        observed_at=NOW,
        outcome=reading,
        result=body,
        warnings=[],
        error=None,
        poll_error=None,
    )


class WhatPublishingAgainWouldChange(unittest.TestCase):
    """0.99.11: a difference between the published version and what the installed product writes."""

    def test_a_difference_is_a_warning_that_leads_to_where_it_is_read(self) -> None:
        (item,) = attention.from_regeneration([regeneration()])

        self.assertEqual(
            (item.kind, item.severity, item.cluster, item.link, item.page),
            ("regeneration", "warning", "alpha", "/history/alpha/regenerated", "Review changes"),
        )
        self.assertEqual(item.message, "Publish & deploy to apply the update")

    def test_a_cause_the_engine_names_is_said(self) -> None:
        (item,) = attention.from_regeneration(
            [
                regeneration(
                    causes=[{"kind": "rule_set", "published": "4.25.1", "installed": "4.25.2"}]
                )
            ]
        )

        self.assertEqual(
            item.message,
            "Publish & deploy to apply the update (the WAF rule set 4.25.1 → 4.25.2)",
        )

    def test_a_difference_the_nodes_do_not_need_raises_the_same_row(self) -> None:
        """B614: the page it leads to publishes and deploys either way, so every difference is listed."""

        quiet = regeneration(required=False)
        (listed,) = attention.from_regeneration([quiet])
        self.assertEqual(listed.message, "Publish & deploy to apply the update")
        self.assertEqual(listed.severity, "warning")
        self.assertEqual(listed.link, attention.regeneration_page("alpha"))
        self.assertEqual(attention.regeneration_changes([quiet]), frozenset({"alpha"}))
        (item,) = attention.from_regeneration(
            [
                regeneration(
                    required=True,
                    causes=[{"kind": "generator", "published": "1", "installed": "2"}],
                )
            ]
        )
        self.assertEqual(
            item.message,
            "Publish & deploy to apply the update (a newer version writes the configuration"
            " differently)",
        )

    def test_the_other_causes_are_said_in_words_that_are_true(self) -> None:
        def said(*causes: dict[str, object]) -> str:
            (item,) = attention.from_regeneration(
                [regeneration(required=True, causes=list(causes))]
            )
            return item.message

        self.assertEqual(
            said({"kind": "rule_set", "published": "4.25.1", "installed": "4.25.1"}),
            "Publish & deploy to apply the update"
            " (the WAF rule files of version 4.25.1 are not the published ones)",
        )
        self.assertEqual(
            said({"kind": "addresses", "files": ["keepalived/node-node-a.conf"]}),
            "Publish & deploy to apply the update (the nodes' addresses are not the published ones)",
        )
        self.assertEqual(
            said({"kind": "generator", "published": "2", "installed": "1"}),
            "Publish & deploy to apply the update (the published version was written by a newer"
            " product than the installed one)",
        )

    def test_a_refusal_is_its_own_row_with_the_engines_words(self) -> None:
        (item,) = attention.from_regeneration(
            [regeneration(outcome="refused", message="a listener clashes")]
        )

        self.assertEqual(
            item.message,
            "The installed version cannot publish alpha's configuration again: a listener clashes",
        )
        self.assertEqual(item.severity, "warning")

    def test_one_row_asks_for_what_one_publish_puts_right(self) -> None:
        """26-12-24: two rows asked for one thing; 26-12-27: only a row that is shown answers for another."""

        def item(kind: str, name: str) -> attention.Item:
            return attention.Item(kind, "warning", name, name, "", None, "/")

        by_hand, update, branch = (
            [item(kind, name) for name in ("alpha", "beta")]
            for kind in ("handwritten", "regeneration", "haproxy_branch")
        )
        other = item("node", "alpha")
        for shown, left in (
            ([*branch, *update, *by_hand, other], [*by_hand, other]),
            ([*update, *branch], update),
            ([by_hand[0], *update, *branch], [by_hand[0], update[1]]),
            ([*branch, other], [*branch, other]),
        ):
            with self.subTest([(one.kind, one.cluster) for one in shown]):
                self.assertEqual(attention.without_covered(shown), left)

    def test_a_long_refusal_is_cut_to_one_line(self) -> None:
        (item,) = attention.from_regeneration([regeneration(outcome="refused", message="x" * 1000)])

        self.assertLess(len(item.message), 260)
        self.assertTrue(item.message.endswith("…"))

    def test_nothing_is_raised_for_unchanged_unpublished_or_a_failed_reading(self) -> None:
        for row in (
            regeneration(outcome="unchanged"),
            regeneration(outcome="unpublished", managed=False),
            regeneration(reading="failed"),
            regeneration(reading="unavailable"),
        ):
            with self.subTest(row.outcome, result=row.result["outcome"]):
                self.assertEqual(attention.from_regeneration([row]), [])

    def test_the_variant_follows_the_difference_and_not_the_inputs(self) -> None:
        (first,) = attention.from_regeneration([regeneration()])
        (same,) = attention.from_regeneration([regeneration(fingerprint="c" * 64)])
        (another,) = attention.from_regeneration(
            [regeneration(objects=[{"name": "api", "change": "changed", "parts": ["routing"]}])]
        )

        self.assertEqual(first.variant, same.variant)
        self.assertNotEqual(first.variant, another.variant)
        self.assertLessEqual(len(first.variant), 128)
        self.assertNotEqual(first.key, another.key)


class ThePageListsWhatPublishingAgainWouldChange(LoginTestCase):
    def page(self, rows: list[db.ClusterRegeneration]) -> str:
        client = self.client(replace(configuration(), clusters=("alpha",)))
        self.sign_in(client)
        with mock.patch("haprion_ui.db.cluster_regeneration", return_value=rows):
            return client.get("/").text

    def test_a_difference_is_a_row_that_leads_to_the_regenerated_page(self) -> None:
        page = self.page([regeneration()])

        self.assertIn("Publish &amp; deploy to apply the update", page)
        self.assertIn('href="/history/alpha/regenerated"', page)

    def test_a_reader_is_led_to_the_regenerated_page_too(self) -> None:
        self.account = replace(self.account, role="reader")

        page = self.page([regeneration()])

        self.assertIn('href="/history/alpha/regenerated"', page)

    def test_a_reader_is_led_to_the_token_list_and_not_to_settings(self) -> None:
        self.account = replace(self.account, role="reader")
        client = self.client(replace(configuration(), clusters=("alpha",), management_writes=True))
        self.sign_in(client)
        rows = [
            attention.Item("api_token", "warning", None, "t", "m", None, "/settings/api-tokens"),
            attention.Item(
                "forwarding",
                "warning",
                "alpha",
                "r",
                "m",
                None,
                "/settings/clusters/alpha#delivery",
            ),
        ]
        shown = attention.Attention(generated_at=NOW, items=tuple(rows), status_age={}, fresh=True)
        with mock.patch("haprion_ui.pages.dashboard.attention_items", return_value=shown):
            page = client.get("/").text

        row = page.split('aria-label="Needs attention"', 1)[1].split("</section>", 1)[0]
        self.assertIn('class="secondary-button" href="/settings/api-tokens"', row)
        self.assertNotIn("/settings/clusters/alpha", row)

    def test_no_difference_is_no_row(self) -> None:
        page = self.page([regeneration(outcome="unchanged")])

        self.assertNotIn("to apply the update", page)
        self.assertNotIn("/history/alpha/regenerated", page)


class ARowBeingPutRightSaysSo(LoginTestCase):
    """26-12-25: the row kept its buttons all through the publish that applied the update."""

    PUBLISH: ClassVar[dict[str, Any]] = {
        "operation": "changes_publish",
        "payload": {"deploy": True, "regenerate": True},
    }

    def rows(
        self, *jobs: db.Job, catching_up: Sequence[str] = (), role: str = "admin"
    ) -> list[str]:
        """The rows of a page with an update to apply in both clusters, in the clusters' order."""

        self.account = replace(self.account, role=role)
        client = self.client(
            replace(configuration(), clusters=("alpha", "beta"), management_writes=True)
        )
        self.sign_in(client)
        with (
            mock.patch(
                "haprion_ui.db.cluster_regeneration",
                return_value=[regeneration(), regeneration("beta")],
            ),
            mock.patch("haprion_ui.db.recent_jobs", return_value=list(jobs)),
            mock.patch("haprion_ui.db.clusters_catching_up", return_value=list(catching_up)),
        ):
            page = client.get("/").text
        listed = page.split('aria-label="Needs attention"', 1)[1].split("</section>", 1)[0]
        return [
            row for row in listed.split("<li>")[1:] if "Publish &amp; deploy to apply the" in row
        ]

    def assert_offered(self, row: str) -> None:
        self.assertIn(">Review changes</a>", row)
        self.assertNotIn("data-busy", row)

    def assert_under_way(self, row: str, label: str, cluster: str = "alpha") -> None:
        self.assertNotIn("Review changes", row)
        self.assertNotIn("attention-ack", row)
        self.assertIn(f'data-busy="{cluster}"', row)
        self.assertIn(f"</span>{label}</span>", row)

    def test_the_cluster_being_published_has_the_badge_and_the_other_its_buttons(self) -> None:
        for state in ("pending", "running"):
            with self.subTest(state):
                alpha, beta = self.rows(job(state=state, **self.PUBLISH))
                self.assert_under_way(alpha, "Publishing and deploying")
                self.assert_offered(beta)

    def test_a_reader_sees_it_too(self) -> None:
        alpha, _ = self.rows(job(state="running", **self.PUBLISH), role="reader")

        self.assert_under_way(alpha, "Publishing and deploying")

    def test_a_publish_that_worked_counts_until_the_cluster_is_read(self) -> None:
        done = job(state="done", outcome="done", **self.PUBLISH)

        alpha, beta = self.rows(done, catching_up=["alpha"])
        self.assert_under_way(alpha, "Reading the nodes")
        self.assert_offered(beta)

        alpha, _ = self.rows(done)
        self.assert_offered(alpha)

    def test_a_publish_that_failed_gives_the_buttons_back_at_once(self) -> None:
        alpha, _ = self.rows(
            job(state="failed", outcome="failed", **self.PUBLISH), catching_up=["alpha"]
        )

        self.assert_offered(alpha)

    def test_a_job_that_does_not_put_the_row_right_leaves_it_alone(self) -> None:
        for operation in ("backup_run", "deploy", "revert"):
            with self.subTest(operation):
                alpha, _ = self.rows(job(state="running", operation=operation))
                self.assert_offered(alpha)

    def test_each_kind_has_the_job_that_puts_it_right(self) -> None:
        for given, kinds in (
            (self.PUBLISH, {"regeneration", "handwritten", "haproxy_branch"}),
            ({"operation": "changes_publish"}, {"regeneration", "handwritten"}),
            ({"operation": "deploy"}, {"haproxy_branch"}),
            (
                {"operation": "cluster_node", "payload": {"action": "remove", "deploy": True}},
                {"haproxy_branch"},
            ),
            ({"operation": "cluster_node", "payload": {"action": "host"}}, set()),
        ):
            with self.subTest(given):
                under_way = attention.being_put_right(
                    [job(state="running", **given)], catching_up=(), writes=True
                )
                self.assertEqual(set(under_way), {(kind, "alpha") for kind in kinds})

    def test_only_a_clusters_newest_job_is_asked(self) -> None:
        rows = [
            job(state="failed", outcome="failed", **self.PUBLISH),
            job(state="done", outcome="done", **self.PUBLISH),
        ]

        self.assertEqual(
            attention.being_put_right(rows, catching_up=["alpha"], writes=True),
            {},
        )


class ARowAfterAnUpgradeCannotBeAcknowledged(LoginTestCase):
    """26-12-25: hidden, it left the nodes on the old configuration with nothing saying so."""

    UPGRADES: ClassVar[tuple[list[dict[str, Any]], ...]] = (
        [],
        [{"kind": "generator", "published": "8", "installed": "9"}],
        [{"kind": "rule_set", "published": "4.25.1", "installed": "4.25.2"}],
        [
            {"kind": "path_lists", "lists": ["admin"]},
            {"kind": "generator", "published": "8", "installed": "9"},
        ],
    )
    CHANGED_HERE: ClassVar[tuple[list[dict[str, Any]], ...]] = (
        [{"kind": "path_lists", "lists": ["admin"]}],
        [{"kind": "addresses", "files": ["keepalived.conf"]}],
    )

    def row(self, reading: db.ClusterRegeneration) -> attention.Item:
        (item,) = attention.from_regeneration([reading])
        return item

    def test_only_a_difference_an_upgrade_made_is_without_the_choice(self) -> None:
        for causes in self.UPGRADES:
            with self.subTest(causes):
                self.assertFalse(self.row(regeneration(causes=causes)).acknowledgeable)
        for causes in self.CHANGED_HERE:
            with self.subTest(causes):
                self.assertTrue(self.row(regeneration(causes=causes)).acknowledgeable)
        self.assertTrue(self.row(regeneration(outcome="refused", message="no")).acknowledgeable)

    def test_nor_is_the_move_to_a_newer_haproxy(self) -> None:
        (item,) = attention.from_dashboard(
            [
                cluster(
                    "alpha", nodes=(node("node-a", "healthy", "Online", older_haproxy="3.4.11"),)
                )
            ],
            drift_label="Behind",
        )

        self.assertEqual((item.kind, item.acknowledgeable), ("haproxy_branch", False))

    def test_one_acknowledged_before_is_shown_again_and_forgotten(self) -> None:
        item = self.row(regeneration())

        shown, forgotten = attention.unacknowledged([item], {item.key})

        self.assertEqual((shown, forgotten), ([item], {item.key}))

    def test_an_acknowledged_row_that_covered_it_brings_it_forward(self) -> None:
        """26-12-27: acknowledging the handwritten files hid that the upgrade waits, and from monitors too."""

        by_hand = db.ClusterHandwritten(
            cluster="alpha",
            observed_at=NOW,
            outcome="done",
            result={"state": "pending", "fingerprint": "f" * 64, "pending": []},
            warnings=[],
            error=None,
            poll_error=None,
        )
        (covering,) = attention.from_handwritten([by_hand])
        for stored, shown in (
            (set(), "Handwritten changes not published"),
            ({covering.key}, "Publish &amp; deploy to apply the update"),
        ):
            client = self.client(
                replace(configuration(), clusters=("alpha",), management_writes=True)
            )
            self.sign_in(client)
            with (
                self.subTest(shown),
                mock.patch("haprion_ui.db.cluster_regeneration", return_value=[regeneration()]),
                mock.patch("haprion_ui.db.cluster_handwritten", return_value=[by_hand]),
                mock.patch("haprion_ui.db.attention_acks", return_value=stored),
                mock.patch("haprion_ui.db.forget_attention_acks") as forgotten,
            ):
                page = client.get("/").text
                listed = page.split('aria-label="Needs attention"', 1)[1].split("</section>", 1)[0]
                said = [
                    text
                    for text in (
                        "Handwritten changes not published",
                        "Publish &amp; deploy to apply the update",
                    )
                    if text in listed
                ]
                self.assertEqual(said, [shown])
                forgotten.assert_not_called()

    def test_the_page_offers_it_only_where_it_can_be_and_a_made_up_answer_is_ignored(self) -> None:
        for causes, offered in ((self.UPGRADES[1], False), (self.CHANGED_HERE[0], True)):
            reading = regeneration(causes=causes)
            client = self.client(
                replace(configuration(), clusters=("alpha",), management_writes=True)
            )
            self.sign_in(client)
            kind, name, subject, severity, variant = self.row(reading).key
            with (
                self.subTest(causes),
                mock.patch("haprion_ui.db.cluster_regeneration", return_value=[reading]),
                mock.patch("haprion_ui.db.acknowledge_attention", return_value=True) as stored,
            ):
                page = client.get("/").text
                self.assertIn(">Review changes</a>", page)
                self.assertEqual(f'name="variant" value="{variant}"' in page, offered)
                client.post(
                    "/attention/acknowledge",
                    data={
                        "csrf_token": auth.csrf_token(client.cookies[auth.SESSION_COOKIE]),
                        "kind": kind,
                        "cluster": name,
                        "subject": subject,
                        "severity": severity,
                        "variant": variant,
                    },
                    follow_redirects=False,
                )
                self.assertEqual(stored.called, offered)


class EveryKindHasALabel(unittest.TestCase):
    def test_every_kind_names_the_page_its_row_goes_to(self) -> None:
        #
        # One list since 26-10-12: the template read its own copy, and a kind
        # missing there would have failed the dashboard.
        #
        self.assertEqual(set(attention.PAGES), set(attention.KINDS))
        self.assertTrue(all(attention.PAGES.values()))
        for kind in attention.KINDS:
            item = attention.Item(kind, "warning", "alpha", "x", "y", None, "/")
            self.assertEqual(item.page, attention.PAGES[kind])


class AServiceThatIsNotServed(unittest.TestCase):
    """An object's *Proxies* lamp, lifted to the list (26-10-12)."""

    def lamp(self, tone: str, label: str, detail: str) -> Any:
        return health.ObjectHealth(tone, label, detail, 0, 2)

    def test_red_and_amber_are_listed_and_lead_to_the_servers(self) -> None:
        items = attention.from_services(
            {
                "alpha": {
                    "shop": self.lamp("critical", "0/2 up", "No servers reachable"),
                    "api": self.lamp("warning", "1/2 up", "1 of 2 servers not up everywhere"),
                    "web": self.lamp("healthy", "2/2 up", "Every server is up"),
                }
            },
            chosen=health.CHOSEN_LABELS,
        )

        self.assertEqual(
            [(item.kind, item.severity, item.subject, item.message, item.link) for item in items],
            [
                (
                    "service",
                    "warning",
                    "api",
                    "1/2 up · 1 of 2 servers not up everywhere",
                    "/proxies/alpha/api#servers",
                ),
                (
                    "service",
                    "critical",
                    "shop",
                    "0/2 up · No servers reachable",
                    "/proxies/alpha/shop#servers",
                ),
            ],
        )

    def test_a_choice_and_what_nobody_checks_are_not_listed(self) -> None:
        items = attention.from_services(
            {
                "alpha": {
                    "held": self.lamp(
                        "warning", health.HELD_LABEL, "Every server is drained or in maintenance"
                    ),
                    "closed": self.lamp(
                        "warning", health.MAINTENANCE_LABEL, "Visitors get the maintenance page"
                    ),
                    "unchecked": self.lamp("unknown", "", "This proxy defines no health check"),
                }
            },
            chosen=health.CHOSEN_LABELS,
        )

        self.assertEqual(items, [])

    def test_the_lamp_and_the_list_agree_on_a_reading(self) -> None:
        reading = SimpleNamespace(
            cluster="alpha",
            observed_at=NOW,
            result={
                "nodes": [
                    {
                        "name": "node-a",
                        "status": {
                            "servers": [
                                {"backend": "shop", "server": "s1", "status": "DOWN"},
                                {"backend": "shop", "server": "s2", "status": "DOWN"},
                                {"backend": "web", "server": "s1", "status": "UP"},
                            ]
                        },
                    }
                ]
            },
        )
        lamps = health.object_healths(
            [reading],
            cluster="alpha",
            objects={"shop": (True, False), "web": (True, False)},
            owners={"shop": "shop", "web": "web"},
        )

        items = attention.from_services({"alpha": lamps}, chosen=health.CHOSEN_LABELS)

        self.assertEqual([(item.subject, item.severity) for item in items], [("shop", "critical")])


class TheTwoForms(unittest.TestCase):
    def built(self, ages: dict[str, int | None]) -> attention.Attention:
        item = attention.Item("job", "critical", "alpha", "job 1", "Deploy failed", NOW, "/jobs")
        return attention.build_attention([item], status_age=ages, stale_after_seconds=40, now=NOW)

    def test_the_json_names_what_a_monitor_asks(self) -> None:
        document = json.loads(self.built({"alpha": 10}).as_json())

        self.assertEqual(document["counts"], {"critical": 1, "warning": 0})
        self.assertTrue(document["fresh"])
        self.assertEqual(document["generated_at"], "2026-10-11T18:40:02Z")
        self.assertEqual(document["items"][0]["kind"], "job")

    def test_a_reading_that_stopped_is_not_fresh(self) -> None:
        self.assertFalse(self.built({"alpha": 300}).fresh)
        self.assertFalse(self.built({"alpha": None}).fresh)

    def test_no_cluster_is_fresh_while_the_cluster_list_is_read(self) -> None:
        # A new installation is not down until its first cluster (26-10-24);
        # a poller that stopped reading even the list still is.
        item = attention.Item("job", "critical", None, "job 1", "Deploy failed", NOW, "/jobs")

        def built(list_age: int | None) -> bool:
            return attention.build_attention(
                [item], status_age={}, stale_after_seconds=40, list_age=list_age, now=NOW
            ).fresh

        self.assertTrue(built(10))
        self.assertFalse(built(300))
        self.assertFalse(built(None))

    def test_the_metrics_carry_every_kind_and_each_clusters_age(self) -> None:
        text = self.built({"alpha": 10}).as_metrics()

        self.assertIn('haprion_attention_items{kind="job",severity="critical"} 1', text)
        self.assertIn('haprion_attention_items{kind="certificate",severity="warning"} 0', text)
        self.assertIn('haprion_status_age_seconds{cluster="alpha"} 10', text)

    def test_the_metrics_say_fresh_as_the_json_does(self) -> None:
        # D11-07: a cluster never read has no age, and so no series to alert on.
        self.assertIn("\nhaprion_fresh 1\n", self.built({"alpha": 10}).as_metrics())
        never = self.built({"alpha": None}).as_metrics()
        self.assertIn("\nhaprion_fresh 0\n", never)
        self.assertNotIn("haprion_status_age_seconds{", never)


class TheAccessList(unittest.TestCase):
    def test_addresses_and_networks_one_per_line(self) -> None:
        self.assertEqual(
            attention.access_list("192.0.2.10\n198.51.100.0/24\n\n192.0.2.10\n"),
            ("192.0.2.10/32", "198.51.100.0/24"),
        )

    def test_a_network_with_host_bits_is_a_typo(self) -> None:
        # Refused in the engine's words, as every list of ranges (review 26-10-24, 15-06).
        with self.assertRaisesRegex(ValueError, re.escape(address_ranges.HOST_BITS)):
            attention.access_list("192.0.2.1/24")
        with self.assertRaises(ValueError):
            attention.access_list("monitor.example.com")

    def test_an_ipv4_address_written_as_ipv6_is_refused_with_its_ipv4_form(self) -> None:
        # Review 26-10-31: the web knows a client by its IPv4 form, so this would never match.
        with self.assertRaisesRegex(ValueError, re.escape("write it as 192.0.2.0/24")):
            attention.access_list("::ffff:192.0.2.0/120")
        with self.assertRaisesRegex(ValueError, re.escape("write it as 192.0.2.10")):
            attention.access_list("::ffff:192.0.2.10")


class TheEndpoint(LoginTestCase):
    def ask(self, path: str, *, allowed: list[StatusAccess], address: str) -> Any:
        client = self.client()
        with mock.patch("haprion_ui.db.status_access", return_value=allowed):
            return client.get(path, headers={"X-Forwarded-For": address})

    def test_nobody_may_ask_while_the_list_is_empty(self) -> None:
        response = self.ask("/status/attention.json", allowed=[], address="192.0.2.10")

        self.assertEqual(response.status_code, 404)

    def test_an_address_on_the_list_is_answered_without_a_sign_in(self) -> None:
        listed = [StatusAccess("192.0.2.0/24", "admin", NOW)]

        answer = self.ask("/status/attention.json", allowed=listed, address="192.0.2.10")
        metrics = self.ask("/status/metrics", allowed=listed, address="192.0.2.10")
        refused = self.ask("/status/metrics", allowed=listed, address="198.51.100.7")

        self.assertEqual(answer.status_code, 200)
        self.assertEqual(json.loads(answer.text)["counts"], {"critical": 0, "warning": 0})
        self.assertEqual(metrics.status_code, 200)
        self.assertIn("haprion_attention_items", metrics.text)
        self.assertEqual(refused.status_code, 404)

    def test_an_address_that_cannot_be_known_is_on_no_list_not_even_loopback_s(self) -> None:
        """Review 26-12-12, I3: an address that did not parse was 127.0.0.1, inside 127.0.0.0/8."""

        listed = [StatusAccess("127.0.0.0/8", "admin", NOW)]
        with self.assertLogs("haprion_ui.access", "WARNING"):
            refused = self.ask("/status/attention.json", allowed=listed, address="not-an-address")

        self.assertEqual(refused.status_code, 404)


class TheSettingsCard(LoginTestCase):
    def test_saving_replaces_the_list_and_refuses_a_typo(self) -> None:
        client = self.client(replace(configuration(), management_writes=True))
        self.sign_in(client)
        token = auth.csrf_token(client.cookies[auth.SESSION_COOKIE])
        with mock.patch("haprion_ui.db.set_status_access") as stored:
            saved = client.post(
                "/settings/status-access",
                data={"csrf_token": token, "networks": "192.0.2.10\n"},
                follow_redirects=False,
            )
            refused = client.post(
                "/settings/status-access",
                data={"csrf_token": token, "networks": "192.0.2.1/24"},
                follow_redirects=False,
            )

        self.assertEqual(saved.status_code, 303)
        stored.assert_called_once()
        self.assertEqual(stored.call_args.kwargs["networks"], ("192.0.2.10/32",))
        self.assertEqual(refused.status_code, 400)
        self.assertIn("host bits", refused.text)
        # Refused on the edit page, with what was typed (26-10-12).
        self.assertIn("<h1>External monitoring</h1>", refused.text)
        self.assertIn(">192.0.2.1/24</textarea>", refused.text)

    def test_the_card_is_a_row_and_the_list_has_a_page_of_its_own(self) -> None:
        client = self.client(replace(configuration(), management_writes=True))
        self.sign_in(client)
        entry = StatusAccess(
            "192.0.2.10/32", "localadmin", datetime(2026, 10, 11, 19, 46, tzinfo=UTC)
        )
        with mock.patch("haprion_ui.db.status_access", return_value=[entry]):
            card = client.get("/settings").text.split('id="external-monitoring"', 1)[1]
            card = card.split("</section>", 1)[0]
            page = client.get("/settings/status-access").text

        self.assertIn('href="/settings/status-access">Edit</a>', card)
        self.assertIn("<code>192.0.2.10/32</code>", card)
        self.assertNotIn("<textarea", card)
        self.assertIn('<td data-label="Added by">localadmin</td>', page)
        self.assertIn(">192.0.2.10/32\n</textarea>", page)
        self.assertIn('href="/settings#external-monitoring">Cancel</a>', page)

    def test_off_is_written_as_the_logs_card_writes_it(self) -> None:
        """Review 26-10-24, 04-14 (26-10-25): text, not a pill with no colour."""

        client = self.client(replace(configuration(), management_writes=True))
        self.sign_in(client)
        with mock.patch("haprion_ui.db.status_access", return_value=[]):
            card = client.get("/settings").text.split('id="external-monitoring"', 1)[1]
        card = card.split("</section>", 1)[0]
        self.assertIn('<td data-label="Status" class="table-empty">Off</td>', card)


class TheManagersOwnServices(unittest.TestCase):
    """B333: the poller, the worker and the nightly maintenance, judged by their traces."""

    def items(self, **facts: Any) -> list[attention.Item]:
        arguments: dict[str, Any] = {
            "cluster_list_at": NOW - timedelta(seconds=20),
            "poller_silent_after": timedelta(minutes=5),
            "rows": [],
            "writes": True,
            "horizons": {
                table: NOW.date() + timedelta(days=ahead)
                for table, ahead in attention.MAINTENANCE_AHEAD.items()
            },
            "now": NOW,
        }
        arguments.update(facts)
        return attention.from_manager(**arguments)

    def test_all_three_at_work_is_nothing(self) -> None:
        self.assertEqual(self.items(), [])

    def test_a_run_that_did_not_finish_for_two_nights_is_listed(self) -> None:
        """Review 26-10-24, 05-09: the horizon was fresh, so nothing was said."""

        self.assertEqual(self.items(maintained_at=NOW - timedelta(hours=40)), [])
        late = NOW - timedelta(days=3)
        (item,) = self.items(maintained_at=late)
        self.assertEqual((item.subject, item.severity, item.since), ("retention", "warning", late))
        self.assertIn("has not finished;", item.message)
        self.assertIn("journalctl -u haprion-retention.service", item.message)
        short = {
            table: NOW.date() + timedelta(days=ahead - 3)
            for table, ahead in attention.MAINTENANCE_AHEAD.items()
        }
        (only,) = self.items(maintained_at=late, horizons=short)
        self.assertIn("has not run;", only.message)

    def test_a_poller_that_stopped_writing_is_listed(self) -> None:
        for at in (NOW - timedelta(minutes=6), None):
            with self.subTest(at=at):
                (item,) = self.items(cluster_list_at=at)
                self.assertEqual(
                    (item.kind, item.subject, item.severity), ("manager", "poller", "critical")
                )
                self.assertIn("(haprion-poller)", item.message)
                # The manager's cycle, not the clusters: those are read, and judged, one by one.
                self.assertIn("run its cycle", item.message)
                self.assertIn("systemctl status haprion-poller", item.message)
                self.assertNotIn("clusters", item.message)

    def test_a_job_waiting_ten_minutes_with_nothing_running_is_the_worker(self) -> None:
        waiting = replace(job(state="pending"), created_at=NOW - timedelta(minutes=11))
        (item,) = self.items(rows=[waiting])
        self.assertEqual((item.subject, item.link), ("worker", "/jobs"))
        self.assertIn("1 job waiting", item.message)
        #
        # Not while one runs (it holds the cluster), not for a job just queued,
        # and not with writes off - then the worker claims nothing on purpose.
        #
        self.assertEqual(self.items(rows=[waiting, job(state="running")]), [])
        self.assertEqual(
            self.items(rows=[replace(job(state="pending"), created_at=NOW - timedelta(minutes=2))]),
            [],
        )
        self.assertEqual(self.items(rows=[waiting], writes=False), [])

    def test_a_job_no_worker_holds_is_listed_and_hides_no_silent_worker(self) -> None:
        """Review 26-10-29, Q01/R01: a worker gone leaves its job `running`, which
        silenced the row about the worker and said nothing itself."""

        gone = replace(
            job(state="running"),
            id=12,
            lease_lapsed_since=NOW - jobs.NO_WORKER_AFTER - timedelta(minutes=5),
        )
        waiting = replace(
            job(state="pending", cluster="beta"), id=13, created_at=NOW - timedelta(hours=1)
        )
        listed = {item.subject: item for item in self.items(rows=[gone, waiting])}
        self.assertEqual(sorted(listed), ["job 12", "worker"])
        item = listed["job 12"]
        self.assertEqual(
            (item.kind, item.severity, item.cluster, item.link, item.since),
            ("manager", "critical", "alpha", "/jobs?job=12#job-12", gone.lease_lapsed_since),
        )
        self.assertEqual(item.message, "running, but no worker has held it since")
        # Its row goes to Events, not to the Dashboard its kind names (rig 26-10-29).
        self.assertEqual((item.page, listed["worker"].page), ("Events", "Events"))
        #
        # A lease just run out is a worker restarting or a helper finishing
        # behind its socket; a living lease still holds the worker's row back.
        #
        recent = replace(gone, lease_lapsed_since=NOW - timedelta(minutes=2))
        self.assertEqual(self.items(rows=[recent]), [])
        self.assertEqual(self.items(rows=[job(state="running"), waiting]), [])
        #
        # A held one is the held row's, and waits for an admin.
        #
        held = replace(gone, held_since=NOW - timedelta(minutes=40))
        (only,) = self.items(rows=[held])
        self.assertEqual(only.subject, "held jobs")

    def test_a_living_worker_busy_with_another_job_or_writes_off_is_no_worker_gone(self) -> None:
        """Review 26-10-29, A2: the worker settles a lapsed lease when its turn ends, and
        with writes off no job moves on purpose."""

        lapsed = NOW - jobs.NO_WORKER_AFTER - timedelta(minutes=5)
        gone = replace(job(state="running"), id=12, lease_lapsed_since=lapsed)
        busy = replace(gone, worker_busy=True)
        other = replace(job(state="running", cluster="beta"), id=13, worker_busy=True)
        self.assertEqual(self.items(rows=[busy, other]), [])
        self.assertEqual(self.items(rows=[gone], writes=False), [])
        (item,) = self.items(rows=[gone])
        self.assertEqual(item.subject, "job 12")

    def test_jobs_a_release_holds_are_not_the_worker_s_silence(self) -> None:
        """Review 26-10-29, Q06: the claims are paused, and the worker does as it should."""

        waiting = replace(job(state="pending"), created_at=NOW - timedelta(minutes=11))
        pause = db.ClaimPause(until=NOW + timedelta(minutes=5), by="release on mgr")
        self.assertEqual(self.items(rows=[waiting], claim_pause=pause), [])
        (item,) = self.items(rows=[waiting], claim_pause=None)
        self.assertEqual(item.subject, "worker")

    def test_a_held_job_waits_for_an_admin_not_for_the_worker(self) -> None:
        """0082: a job queued before the boot is its own row, never the worker's silence."""

        held = replace(
            job(state="pending"),
            created_at=NOW - timedelta(hours=3),
            held_since=NOW - timedelta(minutes=30),
        )
        (item,) = self.items(rows=[held])
        self.assertEqual(
            (item.subject, item.severity, item.link), ("held jobs", "warning", "/jobs")
        )
        #
        # Held after a restart or a restore (review 26-10-29, R04): a restored
        # database's jobs are held without any start.
        #
        self.assertEqual(
            item.message, "1 job held after a restart or a restore waits for Run or Discard"
        )
        #
        # Answered, it is the worker's again.
        #
        answered = replace(held, held_decision="run", held_decided_by="admin")
        (item,) = self.items(rows=[answered])
        self.assertEqual(item.subject, "worker")

    def test_a_partition_horizon_a_day_short_is_the_maintenance_not_run(self) -> None:
        ahead = attention.MAINTENANCE_AHEAD
        metric = NOW.date() + timedelta(days=ahead["metric_frontend"])
        short = {
            "traffic_log": NOW.date() + timedelta(days=ahead["traffic_log"] - 2),
            "metric_frontend": metric,
        }
        (item,) = self.items(horizons=short)
        self.assertEqual((item.subject, item.severity), ("retention", "warning"))
        self.assertEqual(item.since.date() if item.since else None, NOW.date() - timedelta(days=2))
        self.assertNotIn(str(NOW.date() - timedelta(days=2)), item.message)
        self.assertIn("journalctl -u haprion-retention.service", item.message)
        #
        # The night's run not yet made today is not late.
        #
        on_time = {
            "traffic_log": NOW.date() + timedelta(days=ahead["traffic_log"] - 1),
            "metric_frontend": metric,
        }
        self.assertEqual(self.items(horizons=on_time), [])

    def test_a_table_with_no_partition_is_the_maintenance_never_run(self) -> None:
        """Review 26-10-22, 3-2: the metric tables have none until the first run, every
        sample is refused, and the check compared a date it did not have."""

        horizons = {"traffic_log": NOW.date() + timedelta(days=31), "metric_frontend": None}
        (item,) = self.items(horizons=horizons)
        self.assertEqual((item.subject, item.severity), ("retention", "critical"))
        self.assertIn("never run", item.message)

    def test_the_days_ahead_are_the_maintenance_script_s(self) -> None:
        script = (
            Path(__file__).resolve().parents[2] / "install/platform/bin/haprion-retention"
        ).read_text()
        self.assertIn(f"TRAFFIC_AHEAD_DAYS={attention.MAINTENANCE_AHEAD['traffic_log']}\n", script)
        self.assertIn(
            f"METRIC_AHEAD_DAYS={attention.MAINTENANCE_AHEAD['metric_frontend']}\n", script
        )
        self.assertIn("metric_frontend", script)


class TheDashboardBox(LoginTestCase):
    def test_it_is_drawn_only_when_something_needs_doing(self) -> None:
        item = attention.Item(
            "job", "critical", "alpha", "job 7", "Deploy failed", NOW, "/jobs?job=7#job-7"
        )
        some = attention.build_attention([item], status_age={}, stale_after_seconds=40, now=NOW)
        none = attention.build_attention([], status_age={}, stale_after_seconds=40, now=NOW)
        client = self.client()
        self.sign_in(client)

        with mock.patch("haprion_ui.pages.dashboard.attention_items", return_value=some):
            drawn = client.get("/").text
        with mock.patch("haprion_ui.pages.dashboard.attention_items", return_value=none):
            empty = client.get("/").text

        self.assertIn("Needs attention", drawn)
        self.assertIn('<a class="secondary-button" href="/jobs?job=7#job-7">Events</a>', drawn)
        self.assertIn("Deploy failed", drawn)
        self.assertNotIn("Needs attention", empty)

    def test_a_manager_row_has_no_button_to_the_page_it_is_on(self) -> None:
        item = attention.Item("manager", "critical", None, "poller", "has not run", NOW, "/")
        some = attention.build_attention([item], status_age={}, stale_after_seconds=40, now=NOW)
        client = self.client()
        self.sign_in(client)

        with mock.patch("haprion_ui.pages.dashboard.attention_items", return_value=some):
            drawn = client.get("/").text

        self.assertIn("has not run", drawn)
        self.assertNotIn('<a class="secondary-button" href="/">', drawn)

    def test_a_node_on_an_older_node_package_says_so_in_its_row_and_in_the_box(self) -> None:
        """26-10-29: the demo's service-b, left behind by an upgrade round."""

        from haprion_ui import demo

        client = self.client(replace(configuration(), demo_fixture=True, clusters=demo.CLUSTERS))
        self.sign_in(client)
        page = client.get("/").text
        said = "haprion-node 1.5.0 (49d2aeb2) is installed; the manager&#39;s is 1.5.1 (0123abcd) - run sudo apt upgrade on the node"
        self.assertEqual(page.count(f'<small class="warning-text" title="{said}">'), 1)
        self.assertIn("Older node package</small>", page)
        self.assertIn(f"service-b · {said}", page)

    def test_a_settings_row_is_text_while_management_writes_are_off(self) -> None:
        """Review 26-10-24, 04-02: the link answered "Not found" in read-only mode."""

        item = attention.Item(
            "forwarding",
            "warning",
            "alpha",
            "receiver",
            "lines dropped",
            None,
            "/settings/clusters/alpha#delivery",
        )
        some = attention.build_attention([item], status_age={}, stale_after_seconds=40, now=NOW)
        for writes, linked in ((False, False), (True, True)):
            with self.subTest(writes=writes):
                client = self.client(replace(configuration(), management_writes=writes))
                self.sign_in(client)
                with mock.patch("haprion_ui.pages.dashboard.attention_items", return_value=some):
                    drawn = client.get("/").text
                self.assertIn("lines dropped", drawn)
                self.assertEqual('href="/settings/clusters/alpha#delivery"' in drawn, linked)

    def test_every_settings_link_is_one_that_needs_writes(self) -> None:
        for link, needs in (
            ("/settings", True),
            ("/settings#external-monitoring", True),
            ("/settings/clusters/alpha#delivery", True),
            ("/settings/api-tokens", False),
            ("/settings/api-tokens/new", True),
            ("/settingsx", False),
            ("/certificates", False),
            ("/#cluster-alpha", False),
        ):
            with self.subTest(link):
                item = attention.Item("logs", "warning", None, "x", "y", None, link)
                self.assertEqual(item.needs_writes, needs)

    def test_a_cluster_s_row_leads_to_its_card(self) -> None:
        """Review 26-10-24, 04-03: the row reloaded the top of the page it was on."""

        client = self.client(replace(configuration(), demo_fixture=True))
        self.sign_in(client)
        page = client.get("/").text
        self.assertIn('id="cluster-edge-demo"', page)
        self.assertEqual(attention.card_link("edge-demo"), "/#cluster-edge-demo")

    def test_a_card_offers_the_generated_changes_only_where_publishing_again_would_change_things(
        self,
    ) -> None:
        """B437, 26-11-02: the demo's edge-demo has such a reading, and an admin with writes on."""

        button = 'href="/history/edge-demo/regenerated">Review generated changes</a>'
        for writes, role, offered in (
            (True, "admin", True),
            (False, "admin", False),
            (True, "reader", False),
        ):
            with self.subTest(writes=writes, role=role):
                client = self.client(
                    replace(configuration(), demo_fixture=True, management_writes=writes)
                )
                self.account = replace(self.account, role=role)
                self.sign_in(client)
                self.assertEqual(button in client.get("/").text, offered)

        self.assertEqual(
            attention.regeneration_changes(
                [
                    SimpleNamespace(cluster="a", outcome="done", result={"outcome": "changed"}),
                    SimpleNamespace(cluster="b", outcome="done", result={"outcome": "unchanged"}),
                    SimpleNamespace(cluster="c", outcome="failed", result={"outcome": "changed"}),
                ]
            ),
            frozenset({"a"}),
        )


class AFixWaitingInTheRepository(unittest.TestCase):
    """0088, B357: one row per package, the waiting version in the row's own name."""

    def test_each_package_is_a_warning_about_the_manager(self) -> None:
        from haprion_ui.db import PackageWaiting

        at = datetime(2026, 10, 23, 22, 0, tzinfo=UTC)
        [item] = attention.from_packages([PackageWaiting("haprion-cli", "0.99.0", "0.99.1", at)])
        self.assertEqual(
            (item.kind, item.severity, item.cluster, item.subject, item.since),
            ("manager", "warning", None, "haprion-cli 0.99.1", at),
        )
        self.assertEqual(
            item.message, "waits in the repository; 0.99.0 is installed; run sudo apt upgrade"
        )
        self.assertEqual(attention.from_packages([]), [])


class ADatabaseJobThatFailed(unittest.TestCase):
    """B400: a row only when the last dump or restore check failed, with the command to run."""

    def test_only_a_failure_is_a_row_and_an_absent_job_is_none(self) -> None:
        failed = {"unit": "haprion-backup.service", "last_result": "exit-code", "last_run": None}
        fine = {"unit": "haprion-restore-check.service", "last_result": "success", "last_run": None}
        [item] = attention.from_database_jobs({"dump": failed, "restore_check": fine})
        self.assertEqual(
            (item.kind, item.severity, item.subject), ("manager", "critical", "Database dump")
        )
        self.assertEqual(item.message, "failed; run sudo systemctl start haprion-backup.service")
        [check] = attention.from_database_jobs({"dump": None, "restore_check": failed})
        self.assertEqual(check.subject, "Restore check")
        self.assertIn("systemctl start haprion-restore-check.service", check.message)
        self.assertEqual(attention.from_database_jobs({"dump": None, "restore_check": None}), [])
        self.assertEqual(attention.from_database_jobs(None), [])

    def test_a_failure_the_marker_kept_through_a_restart_is_still_a_row(self) -> None:
        """B407: the helper says `exit-code` for it, with the time the marker was written."""

        marked = {"unit": "haprion-restore-check.service", "last_result": "exit-code",
                  "last_run": "2026-10-26T04:00:03Z"}  # fmt: skip
        (row,) = attention.from_database_jobs({"dump": None, "restore_check": marked})
        self.assertEqual((row.severity, row.subject), ("critical", "Restore check"))

    def test_the_listing_the_poller_cached_carries_them_to_the_page(self) -> None:
        from haprion_ui import views

        older = SimpleNamespace(observed_at=NOW - timedelta(hours=2), result={})
        newer = SimpleNamespace(
            observed_at=NOW, result={"database": {"dump": None, "restore_check": None}}
        )
        self.assertEqual(
            views._database_jobs([older, newer]), {"dump": None, "restore_check": None}
        )
        self.assertIsNone(views._database_jobs([older]))


class TheAcknowledgement(LoginTestCase):
    """B299: an admin leaves a row out until it has gone; a new failure is a new row."""

    FAILED = replace(
        job(state="failed", outcome="failed", operation="deploy"), id=7, created_at=NOW
    )

    def setUp(self) -> None:
        super().setUp()
        for patch in (
            mock.patch("haprion_ui.db.recent_jobs", return_value=[self.FAILED]),
            mock.patch(
                "haprion_ui.db.status_access",
                return_value=[StatusAccess("192.0.2.0/24", "admin", NOW)],
            ),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def counts(self) -> dict[str, int]:
        answer = self.client().get(
            "/status/attention.json", headers={"X-Forwarded-For": "192.0.2.10"}
        )
        counts: dict[str, int] = json.loads(answer.text)["counts"]
        return counts

    def signed_in(self) -> Any:
        #
        # With a cluster: a new installation's dashboard is the first cluster's
        # guide (B315), and the rows are the dashboard's.
        #
        client = self.client(
            replace(
                configuration(), management_writes=True, clusters=(self.FAILED.cluster or "alpha",)
            )
        )
        self.sign_in(client)
        return client

    def test_the_row_offers_it_and_an_acknowledged_row_is_left_out_everywhere(self) -> None:
        page = self.signed_in().get("/")
        self.assertIn('action="/attention/acknowledge"', page.text)
        self.assertIn('name="subject" value="job 7"', page.text)
        self.assertEqual(sum(self.counts().values()), 1)

        self.acks = {("job", self.FAILED.cluster or "", "job 7", "critical", "")}

        self.assertEqual(sum(self.counts().values()), 0)
        self.assertNotIn('value="job 7"', self.signed_in().get("/").text)

    def test_acknowledging_a_shown_row_is_stored_and_audited(self) -> None:
        client = self.signed_in()
        token = auth.csrf_token(client.cookies[auth.SESSION_COOKIE])
        with mock.patch("haprion_ui.db.acknowledge_attention", return_value=True) as stored:
            answer = client.post(
                "/attention/acknowledge",
                data={
                    "csrf_token": token,
                    "kind": "job",
                    "cluster": self.FAILED.cluster or "",
                    "subject": "job 7",
                    "severity": "critical",
                },
                follow_redirects=False,
            )
        self.assertEqual(answer.status_code, 303)
        self.assertEqual(
            stored.call_args.args[1],
            ("job", self.FAILED.cluster or "", "job 7", "critical", ""),
        )
        self.assertIn("attention_acknowledged", self.audit)

    def test_a_row_the_list_does_not_show_is_acknowledged_by_nothing(self) -> None:
        client = self.signed_in()
        token = auth.csrf_token(client.cookies[auth.SESSION_COOKIE])
        with mock.patch("haprion_ui.db.acknowledge_attention") as stored:
            client.post(
                "/attention/acknowledge",
                data={"csrf_token": token, "kind": "job", "cluster": "alpha", "subject": "job 99"},
                follow_redirects=False,
            )
        stored.assert_not_called()

    def test_an_acknowledgement_whose_row_has_gone_is_forgotten(self) -> None:
        kept = ("job", "alpha", "job 7", "critical", "")
        gone = ("node", "alpha", "node-b", "critical", "Unreachable")
        item = attention.Item("job", "critical", "alpha", "job 7", "Deploy failed", NOW, "/jobs")

        shown, forgotten = attention.unacknowledged([item], {kept, gone})

        self.assertEqual(shown, [])
        self.assertEqual(forgotten, {gone})


class ARemovedCluster_sFailures(LoginTestCase):
    """Review 26-10-25, 4-02: no step runs on a cluster that is gone, so nothing settles them."""

    def failures_shown(self, cluster: str) -> bool:
        failed = replace(
            job(state="failed", outcome="failed", operation="deploy"),
            id=7,
            cluster=cluster,
            created_at=NOW,
        )
        with (
            mock.patch("haprion_ui.db.recent_jobs", return_value=[failed]),
            mock.patch("haprion_ui.db.attention_evidence", return_value=[failed]),
        ):
            client = self.client(
                replace(configuration(), management_writes=True, clusters=("alpha",))
            )
            self.sign_in(client)
            return "/jobs?job=7#job-7" in client.get("/").text

    def test_are_left_out_and_a_listed_cluster_s_are_not(self) -> None:
        self.assertTrue(self.failures_shown("alpha"))
        self.assertFalse(self.failures_shown("beta"))


class AcknowledgementsAcrossAGapInReading(unittest.TestCase):
    """Review 2026-10-30, E2: a reading that could not be made is not a row that has gone."""

    ACK = ("preparation", "alpha", "n1", "warning", "")

    def reading(
        self,
        *,
        age: int = 15,
        poll_error: str | None = None,
        nodes: Any = None,
        outcome: str = "done",
    ) -> Any:
        entries = [{"name": "n1", "reachable": True, "status_ok": True}] if nodes is None else nodes
        return db.ClusterStatus(
            cluster="alpha",
            observed_at=NOW - timedelta(seconds=age),
            outcome=outcome,
            result={} if poll_error else {"nodes": entries},
            warnings=[],
            error=None,
            poll_error=poll_error,
        )

    def forgotten(
        self,
        row: Any,
        key: tuple[str, str, str, str, str] | None = None,
        *,
        certificates_read: bool = True,
        regeneration: Any = (),
    ) -> set[Any]:
        return attention.held_through_gaps(
            {key or self.ACK},
            [row],
            now=NOW,
            stale_after=timedelta(seconds=100),
            certificates_read=certificates_read,
            regeneration_rows=regeneration,
        )

    def test_a_whole_fresh_reading_without_the_row_forgets_it(self) -> None:
        self.assertEqual(self.forgotten(self.reading()), {self.ACK})

    def test_an_old_reading_keeps_it(self) -> None:
        self.assertEqual(self.forgotten(self.reading(age=120)), set())

    def test_a_failed_reading_keeps_it(self) -> None:
        self.assertEqual(self.forgotten(self.reading(poll_error="sudo: timed out")), set())

    def test_a_node_that_did_not_answer_keeps_its_rows_only(self) -> None:
        silent = self.reading(
            nodes=[{"name": "n1", "reachable": False, "status_ok": False}], outcome="partial"
        )
        self.assertEqual(self.forgotten(silent), set())
        self.assertEqual(
            self.forgotten(self.reading(), ("service", "alpha", "web", "critical", "")),
            {("service", "alpha", "web", "critical", "")},
        )

    def test_a_certificate_row_is_not_about_a_cluster_reading(self) -> None:
        key = ("certificate", "", "x", "critical", "")
        self.assertEqual(self.forgotten(self.reading(age=500), key), {key})

    def test_a_certificate_keeps_its_acknowledgement_while_the_manager_is_unread(self) -> None:
        # D11-04: the row is made from the manager's reading; one that failed is no word.
        key = ("certificate", "", "shop.example.com", "warning", "")
        self.assertEqual(self.forgotten(self.reading(), key, certificates_read=False), set())
        self.assertEqual(self.forgotten(self.reading(), key, certificates_read=True), {key})

    def test_whoever_the_waf_only_logs_is_a_row_until_the_list_is_cleared(self) -> None:
        entries = ("office", "192.0.2.7/32", "192.0.2.8/32", "192.0.2.9/32")
        few, many = attention.from_log_only({("alpha", "a"): entries[:1], ("alpha", "b"): entries})
        self.assertEqual(few.message, "The WAF never blocks requests from office")
        self.assertEqual(
            many.message,
            "The WAF never blocks requests from office, 192.0.2.7/32, 192.0.2.8/32 and 1 more",
        )
        self.assertEqual(
            (few.severity, few.link, few.page), ("warning", "/proxies/alpha/a", "Proxies")
        )
        changed = attention.from_log_only({("alpha", "a"): entries[:2]})[0]
        self.assertNotEqual(few.key, changed.key, "an acknowledged row comes back when it changes")
        self.assertIn(few.kind, attention.READ_PER_OBJECTS)

    def test_a_kept_patch_exception_stays_kept_while_the_objects_are_unread(self) -> None:
        since = NOW - timedelta(days=1)
        rows = [
            attention.from_changed_patches({("alpha", "shop", patch): at})[0]
            for patch, at in (
                ("vpatch-one", since),
                ("vpatch-two", since),
                ("vpatch-one", since + timedelta(hours=1)),
            )
        ]
        self.assertEqual(len({row.key for row in rows}), 3, "another patch, or changed again")
        for row in rows:
            self.assertLessEqual(len(row.variant), 128, "what the form's field takes")
        for outcome, error, forgotten in (
            ("done", None, {rows[0].key}),
            ("done", "sudo: timed out", set()),
            ("failed", None, set()),
        ):
            with self.subTest(outcome=outcome, error=error):
                self.assertEqual(
                    attention.held_through_gaps(
                        {rows[0].key},
                        [self.reading()],
                        now=NOW,
                        stale_after=timedelta(seconds=100),
                        certificates_read=True,
                        regeneration_rows=(),
                        object_rows=[
                            SimpleNamespace(cluster="alpha", outcome=outcome, poll_error=error)
                        ],
                    ),
                    forgotten,
                )

    def test_a_regeneration_row_keeps_its_acknowledgement_while_its_reading_failed(self) -> None:
        key = ("regeneration", "alpha", "alpha", "warning", "")
        failed = SimpleNamespace(cluster="alpha", outcome="failed")
        done = SimpleNamespace(cluster="alpha", outcome="done")
        self.assertEqual(self.forgotten(self.reading(), key, regeneration=[failed]), set())
        self.assertEqual(self.forgotten(self.reading(), key, regeneration=[]), set())
        self.assertEqual(self.forgotten(self.reading(), key, regeneration=[done]), {key})


class WhyAReadingFailed(LoginTestCase):
    """Review 2026-10-30, E11: the words of the reading, for an administrator."""

    ASKED = "sudo: a password is required"

    def page(self, role: str) -> str:
        self.account = replace(self.account, role=role)
        failed = db.ClusterStatus(
            cluster="alpha",
            observed_at=datetime.now(UTC),
            outcome="unavailable",
            result={},
            warnings=[],
            error=None,
            poll_error=self.ASKED,
        )
        client = self.client(replace(configuration(), clusters=("alpha",)))
        self.sign_in(client)
        with mock.patch("haprion_ui.db.cluster_statuses", return_value=[failed]):
            return client.get("/").text

    def test_an_administrator_is_told_why_the_poller_could_not_read(self) -> None:
        self.assertIn(self.ASKED, self.page("admin"))

    def test_a_reader_is_told_as_well(self) -> None:
        page = self.page("reader")
        self.assertIn("Collection unavailable", page)
        self.assertIn(self.ASKED, page)

    def test_a_failed_status_command_keeps_the_nodes_words_for_a_signed_in_role(self) -> None:
        """Review 26-10-30, R4: its stderr is for the signed-in roles, not the box or the monitors."""

        failed = db.ClusterStatus(
            cluster="alpha",
            observed_at=datetime.now(UTC),
            outcome="partial",
            result={
                "nodes": [
                    {
                        "name": "n1",
                        "mgmt_host": "n1",
                        "reachable": True,
                        "status_ok": False,
                        "status": None,
                        "error": {
                            "code": "node_status_invalid",
                            "message": f"the status command failed on the node (exit 1): {self.ASKED}",
                        },
                    }
                ]
            },
            warnings=[],
            error=None,
            poll_error=None,
        )
        listed = [StatusAccess("192.0.2.0/24", "admin", NOW)]
        pages: dict[str, str] = {}
        for role in ("admin", "reader"):
            self.account = replace(self.account, role=role)
            client = self.client(replace(configuration(), clusters=("alpha",)))
            self.sign_in(client)
            with (
                mock.patch("haprion_ui.db.cluster_statuses", return_value=[failed]),
                mock.patch("haprion_ui.db.status_access", return_value=listed),
            ):
                pages[role] = client.get("/").text
                if role == "reader":
                    pages["json"] = client.get(
                        "/status/attention.json", headers={"X-Forwarded-For": "192.0.2.10"}
                    ).text
                    pages["metrics"] = client.get(
                        "/status/metrics", headers={"X-Forwarded-For": "192.0.2.10"}
                    ).text
        self.assertIn(self.ASKED, pages["admin"])
        self.assertIn(self.ASKED, pages["reader"])
        self.assertIn("The status command failed on the node", pages["reader"])
        self.assertIn("Invalid status", pages["json"])
        for shown in ("json", "metrics"):
            self.assertNotIn(self.ASKED, pages[shown])

    def test_the_node_row_carries_the_nodes_own_message_for_an_administrator(self) -> None:
        status = dashboard.build_dashboard(
            ("alpha",),
            (
                db.ClusterStatus(
                    cluster="alpha",
                    observed_at=NOW,
                    outcome="partial",
                    result={
                        "nodes": [
                            {
                                "name": "n1",
                                "mgmt_host": "n1",
                                "reachable": False,
                                "status_ok": False,
                                "status": None,
                                "error": {
                                    "code": "ssh_unreachable",
                                    "message": "SSH failed with exit 255",
                                },
                            }
                        ]
                    },
                    warnings=[],
                    error=None,
                    poll_error=None,
                ),
            ),
            now=NOW,
            stale_after=timedelta(seconds=100),
        )
        self.assertEqual(status.clusters[0].nodes[0].reason, "SSH failed with exit 255")


class AnAcknowledgementHoldsWhatItWasGivenFor(unittest.TestCase):
    """B406: a row that became worse is shown again, in the box and for the monitors."""

    def row(self, kind: str, severity: Any, subject: str, variant: str = "") -> Any:
        return attention.Item(kind, severity, "alpha", subject, "x", None, "/", variant=variant)

    def shown(self, acknowledged: Any, *rows: Any) -> list[Any]:
        listed, _ = attention.unacknowledged(rows, {row.key for row in acknowledged})
        return listed

    def test_a_certificate_acknowledged_as_a_warning_is_shown_again_when_it_expires(self) -> None:
        soon = self.row("certificate", "warning", "shop.example")
        expired = self.row("certificate", "critical", "shop.example")
        self.assertEqual(self.shown([soon], soon), [])
        self.assertEqual(self.shown([soon], expired), [expired])

    def test_a_node_acknowledged_for_its_counters_is_shown_again_when_unreachable(self) -> None:
        counters = self.row("node", "warning", "n1", "Counters not shared")
        silent = self.row("node", "critical", "n1", "Unreachable")
        self.assertEqual(self.shown([counters], silent), [silent])

    def test_a_node_whose_label_changed_at_the_same_severity_is_shown_again(self) -> None:
        keepalived = self.row("node", "critical", "n1", "Keepalived fault")
        stopped = self.row("node", "critical", "n1", "HAProxy stopped")
        self.assertEqual(self.shown([keepalived], stopped), [stopped])

    def test_an_object_acknowledged_yellow_is_shown_again_red(self) -> None:
        yellow = self.row("service", "warning", "shop")
        red = self.row("service", "critical", "shop")
        self.assertEqual(self.shown([yellow], red), [red])

    def test_acknowledging_one_receiver_does_not_hide_another_on_the_node(self) -> None:
        rows = {
            "nodes": [
                {
                    "name": "node-a",
                    "status_ok": True,
                    "status": {
                        "log_forwarding": {
                            "stats_age_sec": 5,
                            "receivers": [
                                {"name": "siem", "queued": 0, "dropped_last_hour": 0},
                                {"name": "loki", "queued": 0, "dropped_last_hour": 9},
                            ],
                        }
                    },
                }
            ]
        }
        found = attention.from_log_forwarding(
            [SimpleNamespace(cluster="alpha", result=rows)], now=NOW
        )
        self.assertEqual([item.subject for item in found], ["node-a → loki"])
        down = self.row("forwarding", "warning", "node-a → siem")
        self.assertEqual(self.shown([down], *found), found)

    def test_a_cluster_acknowledged_for_no_owner_is_shown_again_in_split_brain(self) -> None:
        """Review 26-10-30, R7: the cluster's own row had no variant."""

        def faults(detail: str) -> Any:
            (item,) = attention.from_dashboard(
                [cluster(label="VIP fault", tone="critical", detail=detail)],
                drift_label="Behind",
                cluster_faults=frozenset({"VIP fault"}),
            )
            return item

        no_owner = faults("VIP state: no owner")
        split = faults("VIP state: split brain")
        self.assertEqual(self.shown([no_owner], no_owner), [])
        self.assertEqual(self.shown([no_owner], split), [split])

    def test_a_node_row_carries_its_label_as_its_variant(self) -> None:
        (item,) = attention.from_dashboard(
            [cluster(nodes=(node("n1", "critical", "Unreachable"),))], drift_label="Behind"
        )
        self.assertEqual((item.severity, item.variant), ("critical", "Unreachable"))


if __name__ == "__main__":
    unittest.main()


MIGRATIONS = Path(__file__).resolve().parents[1] / "migrations" / "versions"


def evidence_subjects(through: str | None = None) -> dict[str, str]:
    """The subject field per operation in the newest `job_attention_evidence`, up to a revision."""

    newest: dict[str, str] = {}
    for path in sorted(MIGRATIONS.glob("[0-9]*.py")):
        if through is not None and path.name[:4] > through:
            break
        text = path.read_text()
        start = text.find("FUNCTION public.job_attention_evidence()")
        if start < 0:
            continue
        body = text[start : text.index("end as named", start)]
        newest = dict(re.findall(r"when '(\w+)' then payload->'(\w+)'", body))
    return newest


class TheEvidenceKeepsWhatThePageReads(unittest.TestCase):
    """Review 26-11-30, ÄR05: the pruning's subjects are the page's.

    `job_attention_evidence` keeps the newest finished job per cluster, step
    and subject; an operation it does not name is kept once per cluster, so a
    failure on one subject was pruned by a success on another while the page
    still keyed it apart. The database suite holds the two to one answer for
    the jobs it builds; this holds the lists.
    """

    def test_every_operation_with_a_subject_has_it_in_the_function(self) -> None:
        self.assertEqual(evidence_subjects(), jobs.SUBJECT_FIELDS)

    def test_the_function_before_0127_left_three_out(self) -> None:
        missing = set(jobs.SUBJECT_FIELDS) - set(evidence_subjects(through="0126"))
        self.assertEqual(missing, {"blocklist_apply", "bmc_install", "path_list_apply"})
