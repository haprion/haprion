"""Which version is published, and which documents the nodes run (review 26-12-23, A2)."""

from __future__ import annotations

import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

from haprion_ui import jobs, network, published
from haprion_ui.db import ClusterStatus, Job
from tests.test_queue_route import queued

NOW = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)


def job(operation: str, *, minutes_ago: int = 10, state: str = "done", **fields: Any) -> Job:
    return replace(
        queued(operation=operation, cluster="alpha", state=state),
        finished_at=NOW - timedelta(minutes=minutes_ago),
        **fields,
    )


def publish(version: Any, **fields: Any) -> Job:
    fields.setdefault("payload", {"network": "vips: {}\n"})
    return job(
        "changes_publish",
        result={"outcome": "done", "result": {"version": version}},
        **fields,
    )


def reading(version: Any = 7, *, observed: datetime = NOW, **documents: str) -> ClusterStatus:
    return ClusterStatus(
        cluster="alpha",
        observed_at=observed,
        outcome="done",
        result={
            "summary": {"target": {"version": version}},
            "documents": {name: {"state": state} for name, state in documents.items()},
        },
        warnings=[],
        error=None,
        poll_error=None,
    )


class ThePublishedVersion(unittest.TestCase):
    def version(self, read: ClusterStatus | None, *done: Job) -> int | None:
        return published.version("alpha", read, done)

    def test_it_is_the_reading_s_once_the_reading_is_newer(self) -> None:
        self.assertEqual(self.version(reading(7)), 7)
        self.assertEqual(self.version(reading(7), publish(6)), 7)
        self.assertEqual(
            self.version(reading(3), publish(9)), 3, "a restored repository counts from lower"
        )

    def test_a_publish_the_reading_may_not_have_seen_is_the_newest(self) -> None:
        for minutes in (0, -1):
            with self.subTest(minutes=minutes):
                self.assertEqual(self.version(reading(7), publish(8, minutes_ago=minutes)), 8)
        self.assertEqual(self.version(None, publish(8)), 8)

    def test_every_operation_that_publishes_says_its_number(self) -> None:
        added = {"publication": {"version": 8, "changed": True}}
        cases = {
            "revert": job("revert", result={"result": {"new_version": 8, "from_version": 7}}),
            "node": job("cluster_node", result={"result": added}),
            "node, deployed after it": job(
                "cluster_node",
                payload={"deploy": True},
                result={"step": "deploy", "result": {}, "node": {"result": added}},
            ),
            "publish whose deploy failed": job(
                "changes_publish",
                state="failed",
                payload={"deploy": True},
                result={"step": "deploy", "publish": {"result": {"version": 8}}},
            ),
        }
        for name, done in cases.items():
            with self.subTest(name):
                recent = replace(done, finished_at=NOW)
                self.assertEqual(self.version(reading(7), recent), 8)

    def test_nothing_known_is_no_version(self) -> None:
        self.assertIsNone(self.version(None))
        self.assertIsNone(self.version(reading(None)))
        self.assertIsNone(self.version(reading(True), publish(True, minutes_ago=0)))
        failed = job("cluster_node", result={"result": {"publication": {"error": {}}}})
        self.assertIsNone(self.version(None, failed))


class WhatWaitsForADeploy(unittest.TestCase):
    def waiting(self, read: ClusterStatus, *done: Job, part: str = "network") -> bool:
        return "alpha" in network.awaiting_deploy(done, part=part, readings=[read])

    def test_the_nodes_answer_where_the_jobs_know_nothing(self) -> None:
        """Published at a terminal, and deployed at one."""

        self.assertTrue(self.waiting(reading(network="changed", settings="current")))
        self.assertFalse(
            self.waiting(reading(network="changed", settings="current"), part="settings")
        )
        self.assertFalse(self.waiting(reading(network="current"), publish(7)))

    def test_a_publish_and_a_deploy_the_reading_has_not_seen_are_the_jobs(self) -> None:
        old = NOW - timedelta(minutes=20)
        self.assertTrue(self.waiting(reading(network="current", observed=old), publish(7)))
        deploy = job("deploy", minutes_ago=5)
        self.assertFalse(
            self.waiting(reading(network="changed", observed=old), deploy, publish(7)),
        )

    def test_a_reading_begun_before_the_deploy_ended_does_not_bring_the_wait_back(self) -> None:
        """Stored after the deploy, and read before it: a status read may take a minute."""

        deploy = replace(job("deploy"), finished_at=NOW - timedelta(seconds=20))
        self.assertFalse(self.waiting(reading(network="changed"), deploy))

    def test_a_job_that_left_the_configuration_as_it_was_leaves_the_reading_standing(self) -> None:
        """Published at a terminal; then a certificate deploy, or a publish that was refused."""

        certificates = job("cert_deploy", minutes_ago=0, result={"outcome": "done"})
        refused = job(
            "changes_publish", minutes_ago=0, state="failed", result={"outcome": "failed"}
        )
        for done in (certificates, refused):
            with self.subTest(done.operation):
                self.assertTrue(self.waiting(reading(network="changed"), done))

    def test_a_deploy_the_reading_has_not_seen_is_not_offered_again(self) -> None:
        fresh = job("deploy", minutes_ago=0)
        for done, since in (
            ((fresh,), True),
            ((job("deploy", minutes_ago=5),), False),
            ((replace(fresh, state="failed"),), False),
            ((publish(8, minutes_ago=0), fresh), False),
        ):
            with self.subTest(done=[one.operation for one in done], since=since):
                found = published.deployed_since([reading()], done)
                self.assertEqual("alpha" in found, since)

    def test_an_unknown_state_and_an_older_engine_leave_it_to_the_jobs(self) -> None:
        for read in (reading(network="unknown"), reading()):
            with self.subTest(read.result["documents"]):
                self.assertTrue(self.waiting(read, publish(7)))
                self.assertFalse(self.waiting(read))


class WhetherAJobDeployed(unittest.TestCase):
    """Read by the step it ended in, not by what it was asked for."""

    def test_a_publish_whose_deploy_was_discarded_is_no_deploy(self) -> None:
        discarded = publish(7, payload={"network": "vips: {}\n", "deploy": True})

        self.assertFalse(jobs.deployed(discarded))
        self.assertEqual(network.awaiting_deploy([discarded]), frozenset({"alpha"}))

    def test_a_publish_and_a_node_change_that_ran_one_are(self) -> None:
        for operation, key in (("changes_publish", "publish"), ("cluster_node", "node")):
            with self.subTest(operation):
                ran = job(operation, payload={"deploy": True}, result={"step": "deploy", key: {}})
                self.assertTrue(jobs.deployed(ran))
                self.assertFalse(jobs.deployed(replace(ran, state="partial")))
