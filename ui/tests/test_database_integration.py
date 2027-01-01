"""Checks that need PostgreSQL rather than an imitation of its cursor."""

from __future__ import annotations

import ast
import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from typing import Any, ClassVar
from unittest import mock
from uuid import uuid4

import psycopg
import psycopg.sql
from haprion import (
    blocklist_store,
    blocklists,
    exit_codes,
    path_lists,
    stored_documents,
    vpatch_store,
)
from haprion.config import CLUSTER_ID
from haprion.proxy_model import load_proxy
from haprion.traffic_collector import (
    RETENTION_DAYS,
    WAF_RAW_FIELDS,
    CollectorConfig,
    NodeTarget,
    _database_days,
    _database_window,
    _ingest_part,
    _ingest_waf_pages,
    _mirror_window,
    _parse_waf_response,
    _waf_data,
    forget_database_positions,
)
from psycopg.types.json import Jsonb

from haprion_ui import (
    api_token_apply,
    api_token_tool,
    api_tokens,
    attention,
    auth,
    block_trial,
    db,
    feature_switch,
    metrics,
    pending,
    poller,
    search_index,
    timing,
    traffic_logs,
    waf,
)
from haprion_ui import jobs as jobs_module
from haprion_ui.api.caller import Caller
from haprion_ui.metrics import METRIC_COUNTERS

DSN = os.environ.get("HAPRION_UI_TEST_DATABASE_DSN", "")


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class ARealDatabase(unittest.TestCase):
    def connect(self, role_variable: str = "HAPRION_UI_TEST_MIGRATION_ROLE") -> psycopg.Connection:
        role = os.environ[role_variable]
        return psycopg.connect(f"{DSN} user={role}")

    def test_the_timing_cursor_counts_each_statement_in_a_request(self) -> None:
        with psycopg.connect(
            f"{DSN} user={os.environ['HAPRION_UI_TEST_MIGRATION_ROLE']}",
            cursor_factory=timing.TimedCursor,
        ) as connection:
            # Outside a request: an ordinary cursor.
            self.assertEqual(connection.execute("select 1").fetchone(), (1,))
            measured = timing.Timing()
            token = timing._CURRENT.set(measured)
            try:
                connection.execute("select pg_sleep(0.01)")
                with connection.cursor() as cursor:
                    cursor.execute("select %s::int", (2,))
                    self.assertEqual(cursor.fetchone(), (2,))
            finally:
                timing._CURRENT.reset(token)
        self.assertEqual(measured.queries, 2)
        self.assertGreaterEqual(measured.database, 0.01)

    def drain(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        """`haprion-drain` itself, against this database, as the migration role."""

        directory = Path(tempfile.mkdtemp(prefix="drain-"))
        self.addCleanup(shutil.rmtree, directory)
        (directory / "ui-admin.conf").write_text(
            f"DB_NAME={os.environ['HAPRION_UI_TEST_DATABASE_NAME']}\n"
            f"DB_ROLE={os.environ['HAPRION_UI_TEST_MIGRATION_ROLE']}\n"
        )
        script = Path(__file__).resolve().parents[2] / "install/platform/bin/haprion-drain"
        return subprocess.run(  # noqa: S603 - fixed interpreter, the repository's script
            ["/bin/bash", str(script), *arguments],
            capture_output=True,
            text=True,
            check=False,
            env={
                **os.environ,
                "HAPRION_UI_DRAIN_CONFIG": str(directory),
                "PGHOST": os.environ["HAPRION_UI_TEST_DATABASE_SOCKET"],
            },
        )

    def running(self, operation: str, lease: str, cluster: str = "alpha") -> int:
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "insert into job (operation, cluster, payload, idempotency_key, state, "
                "claim_token, worker_id, lease_until, started_at) values (%s, %s, '{}', "
                "%s, 'running', %s, 'w', now() + %s::interval, now()) returning id",
                (operation, cluster, uuid4(), uuid4(), lease),
            )
            job = _first(cursor)
            connection.commit()
        self.addCleanup(self.forget_job, job)
        return int(job)

    def forget_job(self, job: int) -> None:
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute("delete from job where id = %s", (job,))
            cursor.execute("update job_claim_gate set paused_until = null, paused_by = null")
            connection.commit()

    def paused_until(self) -> object:
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute("select paused_until from job_claim_gate")
            return _first(cursor)

    def test_a_release_waits_for_a_running_job_and_refuses_after_its_wait(self) -> None:
        """CR-12: a running restore holds the restart; the pause is lifted on refusal."""

        job = self.running("node_restore", "10 minutes")

        answer = self.drain("pause", "--wait", "3")

        self.assertEqual(answer.returncode, 75, answer.stderr)
        self.assertIn(f"node_restore (job {job})", answer.stderr)
        self.assertIsNone(self.paused_until())

    def waiting_drain(self, seconds: int) -> subprocess.Popen[str]:
        """`haprion-drain pause --wait` started, and returned once it has paused."""

        directory = Path(tempfile.mkdtemp(prefix="drain-"))
        self.addCleanup(shutil.rmtree, directory)
        (directory / "ui-admin.conf").write_text(
            f"DB_NAME={os.environ['HAPRION_UI_TEST_DATABASE_NAME']}\n"
            f"DB_ROLE={os.environ['HAPRION_UI_TEST_MIGRATION_ROLE']}\n"
        )
        script = Path(__file__).resolve().parents[2] / "install/platform/bin/haprion-drain"
        drain = subprocess.Popen(  # noqa: S603 - fixed interpreter, the repository's script
            ["/bin/bash", str(script), "pause", "--wait", str(seconds)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env={
                **os.environ,
                "HAPRION_UI_DRAIN_CONFIG": str(directory),
                "PGHOST": os.environ["HAPRION_UI_TEST_DATABASE_SOCKET"],
            },
            # A group of its own, as a terminal's job is: Ctrl-C reaches all of it.
            start_new_session=True,
        )
        self.addCleanup(drain.communicate)
        if drain.stdout is None:
            self.fail("no output from haprion-drain")
        while "waiting for" not in drain.stdout.readline():
            if drain.poll() is not None:
                self.fail("haprion-drain ended before it waited")
        return drain

    def test_a_pause_stopped_during_its_wait_is_lifted(self) -> None:
        """Review 26-10-29, A5: Ctrl-C during the wait left the queue paused up to 20 min."""

        self.running("node_restore", "10 minutes")
        drain = self.waiting_drain(60)
        self.assertIsNotNone(self.paused_until())

        os.killpg(drain.pid, signal.SIGINT)

        self.assertNotEqual(drain.wait(timeout=20), 0)
        self.assertIsNone(self.paused_until())

    def test_the_pause_s_margin_is_counted_from_the_end_of_its_wait(self) -> None:
        """Review 26-10-29, A5: set when the wait began, a long wait spent the margin
        the dump and the migration have before claims start again."""

        job = self.running("node_restore", "10 minutes")
        drain = self.waiting_drain(60)
        time.sleep(6)
        with self.connect() as connection:
            connection.execute(
                "update job set lease_until = now() - interval '1 second' where id = %s", (job,)
            )
            connection.commit()
        self.assertEqual(drain.wait(timeout=30), 0)
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "select extract(epoch from paused_until - statement_timestamp()) from job_claim_gate"
            )
            left = float(_first(cursor))
        self.assertGreater(left, 60 + 300 - 3)

    def test_a_job_whose_lease_ran_out_is_not_waited_for(self) -> None:
        self.running("backup_run", "-1 minute")

        answer = self.drain("pause", "--wait", "3")

        self.assertEqual(answer.returncode, 0, answer.stderr)
        self.assertIsNotNone(self.paused_until())
        self.assertEqual(self.drain("resume").returncode, 0)
        self.assertIsNone(self.paused_until())

    def test_a_form_sent_again_is_one_queued_job_in_the_record(self) -> None:
        """Review 26-10-29, Q05: the second send returned the first job and wrote a second row."""

        key = uuid4()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            for _ in range(2):
                job = db.queue_job(
                    connection, operation="deploy", cluster="qfive", payload={}, idempotency_key=key
                )
                db.record_audit_event(
                    connection,
                    actor="admin",
                    action="queue_job",
                    cluster="qfive",
                    request_id=job.request_id,
                    detail={"operation": "deploy", "job": job.id},
                )
                connection.commit()
        self.addCleanup(self.forget_job, job.id)
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "select action from audit_event where request_id = %s order by id",
                (job.request_id,),
            )
            rows = [action for (action,) in cursor.fetchall()]
            cursor.execute("delete from audit_event where request_id = %s", (job.request_id,))
            connection.commit()
        self.assertEqual(rows, ["queue_job"])

    def test_a_key_is_held_to_the_digest_of_the_call_that_queued_it(self) -> None:
        """0110: the same key and digest is the job; another digest, or none stored, is not."""

        key, plain = uuid4(), uuid4()
        digest = os.urandom(32)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            self.assertIsNone(db.job_for_call(connection, key, request_digest=digest))
            job = db.queue_job(
                connection,
                operation="deploy",
                cluster="qfive",
                payload={},
                idempotency_key=key,
                request_digest=digest,
            )
            connection.commit()
            self.assertTrue(job.fresh)
            same = db.job_for_call(connection, key, request_digest=digest)
            other = db.job_for_call(connection, key, request_digest=os.urandom(32))
            self.assertEqual(same and (same[0].id, same[1]), (job.id, True))
            self.assertEqual(other and (other[0].id, other[1]), (job.id, False))
            #
            # Two calls at once are both told the key is new (review 26-12-23,
            # R18), so the queue holds it to the digest as well.
            #
            for asked, answer in ((digest, job.id), (os.urandom(32), None)):
                try:
                    queued = db.queue_job(
                        connection,
                        operation="deploy",
                        cluster="qfive",
                        payload={},
                        idempotency_key=key,
                        request_digest=asked,
                    ).id
                except (db.ClusterBusy, db.RequestConflict):
                    queued = None
                self.assertEqual(queued, answer)
            #
            # A job queued with no digest (a page's, or one from before 0110) is
            # not judged by the digest: the queue's own payload check decides.
            #
            page = db.queue_job(
                connection, operation="deploy", cluster="qsix", payload={}, idempotency_key=plain
            )
            connection.commit()
            unkeyed = db.job_for_call(connection, plain, request_digest=digest)
            self.assertIsNone(unkeyed)
            again = db.queue_job(
                connection, operation="deploy", cluster="qsix", payload={}, idempotency_key=plain
            )
            self.assertFalse(again.fresh)
            self.assertEqual(again.id, page.id)
            with self.assertRaises(db.RequestConflict):
                db.queue_job(
                    connection,
                    operation="deploy",
                    cluster="qsix",
                    payload={"other": 1},
                    idempotency_key=plain,
                    request_digest=digest,
                )
            connection.rollback()
        self.addCleanup(self.forget_job, job.id)
        self.addCleanup(self.forget_job, page.id)

    def test_a_token_s_own_jobs_are_told_by_its_id_and_its_name_only_since_it_was_made(
        self,
    ) -> None:
        """S2: a token made with a deleted token's name does not inherit its jobs or its retries."""

        actor = "token:certbot"
        made = datetime.now(UTC) - timedelta(minutes=5)
        queued: list[db.Job] = []
        digest_by_name = os.urandom(32)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            for detail in ({"token_id": 7}, {}):
                job = db.queue_job(
                    connection,
                    operation="cert_publish",
                    cluster=None,
                    payload={"certificates": [f"s2-{len(queued)}.example.com"]},
                    idempotency_key=uuid4(),
                    request_digest=digest_by_name,
                )
                db.record_audit_event(
                    connection,
                    actor=actor,
                    action="queue_job",
                    request_id=job.request_id,
                    detail={"operation": "cert_publish", "job": job.id, "via": "api", **detail},
                )
                connection.commit()
                queued.append(job)
                self.addCleanup(self.forget_job, job.id)
                #
                # One certificate job at a time: the first is ended before the next.
                #
                with self.connect() as owner:
                    owner.execute(
                        "update job set state = 'done', outcome = 'done', exit_code = 0,"
                        " finished_at = now() where id = %s",
                        (job.id,),
                    )
                    owner.commit()
            with_id, without = queued
            same = db.QueuedBy(actor=actor, token_id=7, since=made)
            later = db.QueuedBy(
                actor=actor, token_id=9, since=datetime.now(UTC) + timedelta(minutes=1)
            )
            other_id_made_before = db.QueuedBy(actor=actor, token_id=9, since=made)

            self.assertTrue(db.queued_by(connection, with_id, same))
            self.assertTrue(db.queued_by(connection, without, same))
            self.assertFalse(db.queued_by(connection, with_id, later))
            self.assertFalse(db.queued_by(connection, without, later))
            # The ID decides where it is kept, whatever the token's making.
            self.assertFalse(db.queued_by(connection, with_id, other_id_made_before))
            listed = {
                job.id
                for job in db.listed_jobs(
                    connection, clusters=["nothing-here"], limit=50, clusterless_by=later
                )
            }
            self.assertEqual(listed & {with_id.id, without.id}, set())
            listed = {
                job.id
                for job in db.listed_jobs(
                    connection, clusters=["nothing-here"], limit=50, clusterless_by=same
                )
            }
            self.assertEqual(listed & {with_id.id, without.id}, {with_id.id, without.id})
            #
            # The digest by the name is the same call for the token made before
            # the job, and not for one made after it.
            #
            key = without.idempotency_key
            assert key is not None  # noqa: S101 - queued with one just above
            other = os.urandom(32)
            before = db.job_for_call(
                connection,
                key,
                request_digest=other,
                legacy_digest=digest_by_name,
                legacy_since=made,
            )
            after = db.job_for_call(
                connection,
                key,
                request_digest=other,
                legacy_digest=digest_by_name,
                legacy_since=datetime.now(UTC) + timedelta(minutes=1),
            )
            self.assertEqual(before and before[1], True)
            self.assertEqual(after and after[1], False)
        with self.connect() as owner:
            owner.execute(
                "delete from audit_event where request_id = any(%s)",
                ([job.request_id for job in queued],),
            )
            owner.commit()

    def test_the_web_sees_a_lease_that_ran_out_and_a_release_s_pause(self) -> None:
        """Review 26-10-29, Q01/Q06: a job no worker holds, and a queue a release holds."""

        gone = self.running("backup_run", "-30 minutes")
        held = self.running("deploy", "1 minute", cluster="beta")
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            rows = {job.id: job for job in db.recent_jobs(connection, limit=1000)}
            self.assertIsNone(db.claim_pause(connection))
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                connection.execute("select claim_token from job")
            connection.rollback()
        lapsed = rows[gone].lease_lapsed_since
        self.assertIsNotNone(lapsed)
        if lapsed is not None:
            self.assertLess(lapsed, datetime.now(UTC) - timedelta(minutes=29))
        self.assertIsNone(rows[held].lease_lapsed_since)
        #
        # A job under a living lease is a worker alive: every row says so, and
        # the one it lapsed beside is not said to have none (review 26-10-29, A2).
        #
        self.assertTrue(rows[gone].worker_busy)

        self.forget_job(held)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            (alone,) = [job for job in db.recent_jobs(connection, limit=1000) if job.id == gone]
            active = db.active_job(connection, "alpha")
        self.assertFalse(alone.worker_busy)
        self.assertEqual((active.id, active.worker_busy) if active else None, (gone, False))
        self.assertEqual(self.drain("pause", "--wait", "3").returncode, 0)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            pause = db.claim_pause(connection)
        self.assertIsNotNone(pause)
        if pause is not None:
            self.assertTrue(pause.by.startswith("release on "), pause.by)
            self.assertGreater(pause.until, datetime.now(UTC))
        #
        # A pause past its end holds nothing, as the worker's claim reads it.
        #
        with self.connect() as connection:
            connection.execute("update job_claim_gate set paused_until = now() - interval '1 s'")
            connection.commit()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            self.assertIsNone(db.claim_pause(connection))

    def test_a_paused_gate_stops_the_worker_s_claim_and_resume_lets_it_go(self) -> None:
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "insert into job (operation, cluster, payload, idempotency_key) "
                "values ('deploy', 'alpha', '{}', %s) returning id",
                (uuid4(),),
            )
            pending = int(_first(cursor))
            connection.commit()
        self.addCleanup(self.forget_job, pending)
        self.assertEqual(self.drain("pause", "--wait", "3").returncode, 0)

        with self.connect("HAPRION_UI_TEST_WORKER_ROLE") as connection:
            self.assertIsNone(db.claim_job(connection, worker_id="w", lease_seconds=60))
            connection.rollback()
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                connection.execute("update job_claim_gate set paused_until = null")
            connection.rollback()

        self.assertEqual(self.drain("resume").returncode, 0)
        with self.connect("HAPRION_UI_TEST_WORKER_ROLE") as connection:
            claimed = db.claim_job(connection, worker_id="w", lease_seconds=60)
            connection.rollback()
        self.assertIsNotNone(claimed)
        self.assertEqual(claimed.id if claimed else None, pending)

    def test_a_claim_in_flight_is_either_finished_before_the_pause_or_waited_for(self) -> None:
        """The race a second SELECT would have left open: the claim that has not committed.

        The pause takes a SHARE lock on the job table, so it waits for the
        claim's transaction; the claim's job is then running, and is waited for.
        """

        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "insert into job (operation, cluster, payload, idempotency_key) "
                "values ('backup_run', 'alpha', '{}', %s) returning id",
                (uuid4(),),
            )
            pending = int(_first(cursor))
            connection.commit()
        self.addCleanup(self.forget_job, pending)

        script = Path(__file__).resolve().parents[2] / "install/platform/bin/haprion-drain"
        with self.connect("HAPRION_UI_TEST_WORKER_ROLE") as worker:
            claimed = db.claim_job(worker, worker_id="w", lease_seconds=60)
            self.assertIsNotNone(claimed)
            directory = Path(tempfile.mkdtemp(prefix="drain-"))
            self.addCleanup(shutil.rmtree, directory)
            (directory / "ui-admin.conf").write_text(
                f"DB_NAME={os.environ['HAPRION_UI_TEST_DATABASE_NAME']}\n"
                f"DB_ROLE={os.environ['HAPRION_UI_TEST_MIGRATION_ROLE']}\n"
            )
            pausing = subprocess.Popen(  # noqa: S603 - fixed interpreter, the repository's script
                ["/bin/bash", str(script), "pause", "--wait", "3"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env={
                    **os.environ,
                    "HAPRION_UI_DRAIN_CONFIG": str(directory),
                    "PGHOST": os.environ["HAPRION_UI_TEST_DATABASE_SOCKET"],
                },
            )
            with self.assertRaises(subprocess.TimeoutExpired):
                pausing.wait(timeout=1.5)
            worker.commit()
        _, stderr = pausing.communicate(timeout=30)

        self.assertEqual(pausing.returncode, 75, stderr)
        self.assertIn(f"backup_run (job {pending})", stderr)

    def adopt(self, job: int) -> db.ClaimedJob | None:
        with self.connect("HAPRION_UI_TEST_WORKER_ROLE") as worker:
            attempts = worker.execute("select attempts from job where id = %s", (job,)).fetchone()
            adopted = db.adopt_expired(
                worker,
                job_id=job,
                attempts=int(attempts[0]) if attempts else -1,
                worker_id="w2",
                lease_seconds=60,
            )
            worker.commit()
        return adopted

    def test_a_held_job_is_adopted_only_after_an_admin_s_answer(self) -> None:
        """Review 2026-10-28, F01: recovery took a held job over on its kept answer
        and ran the deploy after it, with no admin's Run."""

        free = self.running("cluster_node", "-1 minute")
        run = self.running("cluster_node", "-1 minute", cluster="beta")
        discard = self.running("cluster_node", "-1 minute", cluster="gamma")
        with self.connect() as connection:
            connection.execute(
                "update job set held_since = now() where id = any(%s)", ([run, discard],)
            )
            connection.commit()

        adopted = self.adopt(free)
        self.assertIsNotNone(adopted)
        self.assertIsNone(self.adopt(free), "a second worker adopted the same job")
        self.assertIsNone(self.adopt(run))
        self.assertIsNone(self.adopt(discard))

        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            self.assertTrue(
                db.decide_held_job(connection, job_id=run, decision="run", actor="admin")
            )
            self.assertTrue(
                db.decide_held_job(connection, job_id=discard, decision="discard", actor="admin")
            )
            connection.commit()
        answered = {job: self.adopt(job) for job in (run, discard)}
        self.assertEqual(
            {job: claimed.held_decision if claimed else None for job, claimed in answered.items()},
            {run: "run", discard: "discard"},
        )

    def test_a_job_given_up_keeps_its_helper_s_answer_beside_why(self) -> None:
        """Review 26-10-29, R03: the answer a helper kept was thrown away."""

        job = self.running("cluster_node", "-1 minute")
        with self.connect("HAPRION_UI_TEST_WORKER_ROLE") as worker:
            attempts = worker.execute("select attempts from job where id = %s", (job,)).fetchone()
            self.assertTrue(
                db.abandon_expired(
                    worker,
                    job_id=job,
                    attempts=int(attempts[0]) if attempts else -1,
                    code="follow_up_exhausted",
                    message="its helper answered",
                    answer={"outcome": "done"},
                )
            )
            worker.commit()
        with self.connect() as connection:
            row = connection.execute(
                "select state, result from job where id = %s", (job,)
            ).fetchone()
        self.assertEqual(
            row,
            (
                "unknown",
                {
                    "error": {"code": "follow_up_exhausted", "message": "its helper answered"},
                    "answer": {"outcome": "done"},
                },
            ),
        )

    def test_an_adoption_waits_while_a_release_has_paused_claims(self) -> None:
        """Review 2026-10-28, F03: the pause stopped a claim and not an adoption."""

        job = self.running("cluster_node", "-1 minute")
        self.assertEqual(self.drain("pause", "--wait", "3").returncode, 0)
        self.assertIsNone(self.adopt(job))
        self.assertEqual(self.drain("resume").returncode, 0)
        self.assertIsNotNone(self.adopt(job))

    def test_an_adoption_in_flight_is_either_finished_before_the_pause_or_waited_for(
        self,
    ) -> None:
        """Review 2026-10-28, F03: as a claim in flight is, by the same SHARE lock."""

        job = self.running("cluster_node", "-1 minute")
        script = Path(__file__).resolve().parents[2] / "install/platform/bin/haprion-drain"
        with self.connect("HAPRION_UI_TEST_WORKER_ROLE") as worker:
            adopted = db.adopt_expired(
                worker, job_id=job, attempts=0, worker_id="w2", lease_seconds=60
            )
            self.assertIsNotNone(adopted)
            directory = Path(tempfile.mkdtemp(prefix="drain-"))
            self.addCleanup(shutil.rmtree, directory)
            (directory / "ui-admin.conf").write_text(
                f"DB_NAME={os.environ['HAPRION_UI_TEST_DATABASE_NAME']}\n"
                f"DB_ROLE={os.environ['HAPRION_UI_TEST_MIGRATION_ROLE']}\n"
            )
            pausing = subprocess.Popen(  # noqa: S603 - fixed interpreter, the repository's script
                ["/bin/bash", str(script), "pause", "--wait", "3"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env={
                    **os.environ,
                    "HAPRION_UI_DRAIN_CONFIG": str(directory),
                    "PGHOST": os.environ["HAPRION_UI_TEST_DATABASE_SOCKET"],
                },
            )
            with self.assertRaises(subprocess.TimeoutExpired):
                pausing.wait(timeout=1.5)
            worker.commit()
        _, stderr = pausing.communicate(timeout=30)

        self.assertEqual(pausing.returncode, 75, stderr)
        self.assertIn(f"cluster_node (job {job})", stderr)

    def test_a_nul_in_what_a_helper_said_is_stored_shown_rather_than_refused(self) -> None:
        """Review 26-10-24, 05-08: PostgreSQL refused the NUL, and the worker died on it."""

        from haprion_ui import diagnostics

        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "insert into job (operation, cluster, payload, idempotency_key) "
                "values ('backup_run', 'alpha', '{}', %s) returning id",
                (uuid4(),),
            )
            job_id = int(_first(cursor))
            connection.commit()
        self.addCleanup(self.forget_job, job_id)
        said = {
            "outcome": "failed",
            "error": {"code": "x\x00", "details": {"diagnostics": "a\x00b"}},
        }
        with self.connect("HAPRION_UI_TEST_WORKER_ROLE") as worker:
            claimed = db.claim_job(worker, worker_id="w", lease_seconds=60)
            if claimed is None or claimed.id != job_id:
                self.fail("the worker did not claim the job this test made")
            worker.commit()
            with self.assertRaises(psycopg.DataError):
                db.finish_job(
                    worker, job_id=job_id, claim_token=claimed.claim_token, state="failed",
                    exit_code=1, outcome="failed", result=said, stderr_excerpt="stderr\x00",
                )  # fmt: skip
            worker.rollback()
            self.assertTrue(
                db.finish_job(
                    worker,
                    job_id=job_id,
                    claim_token=claimed.claim_token,
                    state="failed",
                    exit_code=1,
                    outcome="failed",
                    result=diagnostics.redact_result(said),
                    stderr_excerpt=diagnostics.safe_excerpt("stderr\x00"),
                )  # fmt: skip
            )
            worker.commit()
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute("select stderr_excerpt, result from job where id = %s", (job_id,))
            stored = cursor.fetchone()
        if stored is None:
            self.fail("the job is gone")
        self.assertEqual(stored[0], "stderr\ufffd")
        self.assertEqual(stored[1]["error"]["code"], "x\ufffd")

    def test_a_nul_in_a_helper_s_codes_is_stored_by_the_worker_with_its_audit_row(self) -> None:
        """Review 26-10-25, 5-02: the audit row took the codes unredacted and the end was lost."""

        from haprion_ui import worker as worker_module

        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "insert into job (operation, cluster, payload, idempotency_key) "
                "values ('backup_run', 'alpha', '{}', %s) returning id",
                (uuid4(),),
            )
            job_id = int(_first(cursor))
            connection.commit()
        self.addCleanup(self.forget_job, job_id)
        said = {
            "outcome": "failed",
            "error": {"code": "x\x00"},
            "warnings": [{"code": "w\x00", "message": "m"}],
        }
        with self.connect("HAPRION_UI_TEST_WORKER_ROLE") as worker:
            claimed = db.claim_job(worker, worker_id="w", lease_seconds=60)
            if claimed is None or claimed.id != job_id:
                self.fail("the worker did not claim the job this test made")
            worker.commit()
            self.assertTrue(
                worker_module._finish(
                    worker,
                    claimed,
                    state="failed",
                    outcome="failed",
                    exit_code=1,
                    result=said,
                    stderr_excerpt=None,
                    worker="w",
                )  # fmt: skip
            )
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "select state, result->'error'->>'code' from job where id = %s", (job_id,)
            )
            self.assertEqual(cursor.fetchone(), ("failed", "x\ufffd"))
            cursor.execute(
                "select detail->>'error_code' from audit_event "
                "where action = 'job_finished' and detail->>'job' = %s",
                (str(job_id),),
            )
            self.assertEqual(cursor.fetchone(), ("x\ufffd",))

    def test_a_pause_left_behind_by_a_killed_release_runs_out(self) -> None:
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "insert into job (operation, cluster, payload, idempotency_key) "
                "values ('deploy', 'alpha', '{}', %s) returning id",
                (uuid4(),),
            )
            pending = int(_first(cursor))
            cursor.execute("update job_claim_gate set paused_until = now() - interval '1 second'")
            connection.commit()
        self.addCleanup(self.forget_job, pending)

        with self.connect("HAPRION_UI_TEST_WORKER_ROLE") as connection:
            claimed = db.claim_job(connection, worker_id="w", lease_seconds=60)
            connection.rollback()

        self.assertIsNotNone(claimed)

    def test_retention_removes_oidc_sign_ins_older_than_a_day(self) -> None:
        """The clause is printed by the retention command itself, as above."""

        script = Path(__file__).resolve().parents[2] / "install/platform/bin/haprion-retention"
        clause = subprocess.run(  # noqa: S603 - fixed interpreter, the repository's script
            [
                "/bin/bash",
                "-c",
                'eval "$(sed -n'
                " '/^OIDC_LOGIN_KEEP_HOURS=/p;/^where_oidc_login_expired() {/,/^}/p'"
                ' "$0")"; where_oidc_login_expired',
                str(script),
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        ages = {"fresh": "1 minute", "used-today": "23 hours", "yesterday": "25 hours"}
        with self.connect() as connection, connection.cursor() as cursor:
            for name, age in ages.items():
                cursor.execute(
                    "insert into oidc_login (state, nonce, verifier, mode, pre_session_hash, "
                    "created_at, used_at) values (%(state)s, %(filler)s, %(filler)s, 'sign_in', "
                    "%(hash)s, now() - %(age)s::interval, "
                    "case when %(name)s = 'used-today' then now() end)",
                    {
                        "state": name.ljust(32, "-"),
                        "filler": "v" * 43,
                        "hash": b"h" * 32,
                        "age": age,
                        "name": name,
                    },
                )
            cursor.execute(f"select state from oidc_login where {clause}")  # noqa: S608 - the script's own
            removable = {row[0].rstrip("-") for row in cursor.fetchall()}
            self.assertEqual(removable, {"yesterday"})
            connection.rollback()

    def test_retention_removes_diffs_for_versions_no_longer_listed(self) -> None:
        """The poller only adds diffs; the retention command is what removes them."""

        clause = self.retention_clause("where_version_diff_unlisted", "VERSION_DIFF_NONE")
        listed, gone, other = "a" * 40, "b" * 40, "c" * 40
        with self.connect() as connection, connection.cursor() as cursor:
            for cluster, outcome, versions in (
                ("vd-done", "done", [{"hash": listed}]),
                ("vd-unread", "failed", []),
            ):
                cursor.execute(
                    "insert into cluster_history (cluster, outcome, result) values (%s, %s, %s)",
                    (cluster, outcome, Jsonb({"versions": versions})),
                )
            for cluster, commit in (
                ("vd-done", listed),
                ("vd-done", gone),
                ("vd-unread", other),
                ("vd-removed", other),
            ):
                cursor.execute(
                    "insert into version_diff (cluster, commit, diff) values (%s, %s, '{}')",
                    (cluster, commit),
                )
            cursor.execute(f"select cluster, commit from version_diff where {clause}")  # noqa: S608 - the script's own
            removable = set(cursor.fetchall())
            connection.rollback()
        self.assertEqual(removable, {("vd-done", gone), ("vd-removed", other)})

    def test_retention_clears_the_sealed_copy_of_a_finished_import_after_a_day(self) -> None:
        """B395: the row stays as the record; only the sealed upload goes."""

        clause = self.retention_clause("where_sealed_upload_spent", "UNUSED")
        sealed = Jsonb({"id": "shop.example", "ciphertext": "c2VhbGVk"})
        with self.connect() as connection, connection.cursor() as cursor:
            rows = {}
            for name, operation, state, age, payload in (
                ("spent", "cert_import", "done", "25 hours", sealed),
                ("failed", "cert_import", "failed", "3 days", sealed),
                ("fresh", "cert_import", "done", "1 hour", sealed),
                ("running", "cert_import", "pending", None, sealed),
                ("keyless", "cert_import", "done", "3 days", Jsonb({"id": "x"})),
            ):
                cursor.execute(
                    "insert into job (operation, cluster, payload, idempotency_key, state, "
                    "finished_at) values (%s, null, %s, %s, %s, "
                    "case when %s::text is null then null else now() - %s::interval end) "
                    "returning id",
                    (operation, payload, uuid4(), state, age, age),
                )
                rows[name] = _first(cursor)
            ids = tuple(rows.values())
            cursor.execute(
                f"update job set payload = payload - 'ciphertext' where id = any(%s) and {clause}",  # noqa: S608 - the script's own
                (list(ids),),
            )
            cursor.execute(
                "select id, payload ? 'ciphertext' from job where id = any(%s)", (list(ids),)
            )
            kept = {row[0]: row[1] for row in cursor.fetchall()}
            connection.rollback()
        self.assertEqual(
            {name: kept[job] for name, job in rows.items()},
            {"spent": False, "failed": False, "fresh": True, "running": True, "keyless": False},
        )

    def test_the_poller_asks_for_the_newest_versions_it_has_no_diff_for(self) -> None:
        hashes = [f"{n:x}" * 40 for n in range(1, 5)]
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "insert into cluster_history (cluster, outcome, result) values (%s, 'done', %s)",
                ("vd-ask", Jsonb({"versions": [{"hash": h} for h in hashes], "diffs": {}})),
            )
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            self.assertEqual(
                db.record_version_diffs(
                    connection,
                    cluster="vd-ask",
                    result={"diffs": {hashes[0]: {"files": []}, "not-a-hash": {}}},
                ),
                1,
            )
            connection.commit()
            self.assertEqual(
                db.versions_without_diff(connection, cluster="vd-ask", limit=2), tuple(hashes[1:3])
            )
            self.assertEqual(
                db.record_version_diffs(
                    connection, cluster="vd-ask", result={"diffs": {hashes[0]: {"files": [1]}}}
                ),
                0,
                "kept once; never replaced",
            )
            connection.commit()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            self.assertEqual(
                db.read_version_diff(connection, cluster="vd-ask", commit=hashes[0]), {"files": []}
            )
            self.assertIsNone(db.read_version_diff(connection, cluster="vd-ask", commit=hashes[1]))

    def retention_clause(self, function: str, keep: str) -> str:
        script = Path(__file__).resolve().parents[2] / "install/platform/bin/haprion-retention"
        return subprocess.run(  # noqa: S603 - fixed interpreter, the repository's script
            [
                "/bin/bash",
                "-c",
                f'eval "$(sed -n \'/^{keep}=/p;/^{function}() {{/,/^}}/p\' "$0")"; {function}',
                str(script),
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout

    def test_retention_removes_sessions_a_month_after_they_ended(self) -> None:
        """Review 2026-09-28 F07; the clause is the retention command's own."""

        from haprion_ui import auth

        clause = self.retention_clause("where_session_ended", "SESSION_KEEP_DAYS")
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "insert into app_user (username, password_hash, role) "
                "values ('retention-probe', %s, 'reader') returning id",
                (auth.hash_password("a long enough password"),),
            )
            user = _first(cursor)
            sessions = {
                b"live": ("now() - interval '1 day'", "now() + interval '1 day'", "null"),
                b"expired-recently": (
                    "now() - interval '9 days'",
                    "now() - interval '2 days'",
                    "null",
                ),
                b"expired-long-ago": (
                    "now() - interval '60 days'",
                    "now() - interval '40 days'",
                    "null",
                ),
                b"revoked-long-ago": (
                    "now() - interval '60 days'",
                    "now() + interval '1 day'",
                    "now() - interval '40 days'",
                ),
            }
            for name, (created, expires, revoked) in sessions.items():
                cursor.execute(
                    "insert into app_session (token_hash, user_id, created_at, last_seen_at, "  # noqa: S608 - fixed literals
                    f"expires_at, revoked_at) values (%s, %s, {created}, {created}, {expires}, {revoked})",
                    (name.ljust(32, b"-"), user),
                )
            cursor.execute(f"select token_hash from app_session where {clause}")  # noqa: S608 - the script's own
            removable = {bytes(row[0]).rstrip(b"-") for row in cursor.fetchall()}
            self.assertEqual(removable, {b"expired-long-ago", b"revoked-long-ago"})
            connection.rollback()

    def test_retention_keeps_each_name_s_last_sign_in(self) -> None:
        """Old attempts go, except the newest success that "Last sign-in" reads."""

        clause = self.retention_clause("where_login_attempt_old", "LOGIN_ATTEMPT_KEEP_DAYS")
        attempts = (
            ("recent-failure", "fresh", "1 day", False),
            ("old-failure", "fresh", "100 days", False),
            ("old-success", "fresh", "120 days", True),
            ("newer-old-success", "rare", "100 days", True),
            ("older-old-success", "rare", "200 days", True),
            ("recent-success", "fresh", "2 days", True),
        )
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute("delete from login_attempt")
            ids = {}
            for label, name, age, succeeded in attempts:
                cursor.execute(
                    "insert into login_attempt (at, username_normalised, client_ip, succeeded) "
                    "values (now() - %s::interval, %s, '192.0.2.10', %s) returning id",
                    (age, name, succeeded),
                )
                ids[_first(cursor)] = label
            cursor.execute(f"select id from login_attempt where {clause}")  # noqa: S608 - the script's own
            removable = {ids[row[0]] for row in cursor.fetchall()}
            self.assertEqual(removable, {"old-failure", "old-success", "older-old-success"})
            connection.rollback()

    def test_retention_removes_audit_records_after_two_years(self) -> None:
        """26-10-11: the record is kept two years, and nothing younger goes."""

        clause = self.retention_clause("where_audit_old", "AUDIT_KEEP_DAYS")
        with self.connect() as connection, connection.cursor() as cursor:
            ids = {}
            for label, age in (("old", "731 days"), ("kept", "729 days"), ("new", "1 day")):
                cursor.execute(
                    "insert into audit_event (at, actor, action, detail) "
                    "values (now() - %s::interval, 'admin', 'login', '{}') returning id",
                    (age,),
                )
                ids[_first(cursor)] = label
            cursor.execute(f"select id from audit_event where {clause}")  # noqa: S608 - the script's own
            removable = {ids[row[0]] for row in cursor.fetchall() if row[0] in ids}
            self.assertEqual(removable, {"old"})
            connection.rollback()

    def test_retention_keeps_each_external_certificate_s_newest_download(self) -> None:
        """26-10-18: the registry reads the version last taken out from that row."""

        clause = self.retention_clause("where_audit_old", "AUDIT_KEEP_DAYS")
        with self.connect() as connection, connection.cursor() as cursor:
            ids = {}
            for label, age, action, certificate in (
                ("older-download", "900 days", "certificate_download", "bmc.example.com"),
                ("newest-export", "800 days", "certificate_export", "bmc.example.com"),
                ("only-download", "800 days", "certificate_download", "nas.example.com"),
                ("old-login", "800 days", "login", None),
            ):
                cursor.execute(
                    "insert into audit_event (at, actor, action, detail) "
                    "values (now() - %s::interval, 'admin', %s, %s) returning id",
                    (age, action, Jsonb({"certificate": certificate} if certificate else {})),
                )
                ids[_first(cursor)] = label
            cursor.execute(f"select id from audit_event where {clause}")  # noqa: S608 - the script's own
            removable = {ids[row[0]] for row in cursor.fetchall() if row[0] in ids}
            self.assertEqual(removable, {"older-download", "old-login"})
            connection.rollback()

    def test_the_newest_download_of_each_external_certificate(self) -> None:
        """26-10-18 (0077): read by the web, either kind of event, the newest winning."""

        with self.connect() as connection, connection.cursor() as cursor:
            for actor, action, certificate, fingerprint in (
                ("alice", "certificate_download", "bmc.example.com", "a" * 64),
                ("bob", "certificate_export", "bmc.example.com", "b" * 64),
                ("carol", "certificate_download", "nas.example.com", "c" * 64),
                ("dave", "queue_job", "bmc.example.com", "d" * 64),
            ):
                cursor.execute(
                    "insert into audit_event (actor, action, detail) values (%s, %s, %s)",
                    (
                        actor,
                        action,
                        Jsonb({"certificate": certificate, "fingerprint_sha256": fingerprint}),
                    ),
                )
            connection.commit()
        with psycopg.connect(f"{DSN} user={os.environ['HAPRION_UI_TEST_WEB_ROLE']}") as connection:
            taken = db.certificate_takeouts(connection)

        self.assertEqual(
            {name: (row.actor, row.fingerprint) for name, row in taken.items()
             if name in ("bmc.example.com", "nas.example.com")},
            {"bmc.example.com": ("bob", "b" * 64), "nas.example.com": ("carol", "c" * 64)},
        )  # fmt: skip

    def test_the_newest_save_or_removal_of_a_bmc(self) -> None:
        """Pass Å (26-11-29): read by the web for the page right after Save; the newest wins."""

        with self.connect() as connection, connection.cursor() as cursor:
            for actor, action, bmc, age in (
                ("alice", "bmc_target_saved", "bmc-a.example.net", "0 seconds"),
                ("bob", "bmc_target_removed", "bmc-a.example.net", "0 seconds"),
                ("carol", "bmc_target_saved", "bmc-b.example.net", "0 seconds"),
                ("dave", "queue_job", "bmc-b.example.net", "0 seconds"),
                #
                # Older than the hour the page asks about (review 26-11-29, Å09).
                #
                ("erin", "bmc_target_saved", "bmc-c.example.net", "2 hours"),
            ):
                cursor.execute(
                    "insert into audit_event (at, actor, action, detail) "
                    "values (now() - %s::interval, %s, %s, %s)",
                    (age, actor, action, Jsonb({"bmc": bmc})),
                )
            connection.commit()
        with psycopg.connect(f"{DSN} user={os.environ['HAPRION_UI_TEST_WEB_ROLE']}") as connection:
            newest = {
                bmc: db.latest_bmc_change(connection, bmc)
                for bmc in ("bmc-a.example.net", "bmc-b.example.net", "bmc-c.example.net")
            }

        self.assertEqual(
            {bmc: (event.actor, event.action) if event else None for bmc, event in newest.items()},
            {
                "bmc-a.example.net": ("bob", "bmc_target_removed"),
                "bmc-b.example.net": ("carol", "bmc_target_saved"),
                "bmc-c.example.net": None,
            },
        )

    def test_retention_keeps_what_a_profile_s_state_is_read_from(self) -> None:
        """A profile in effect for months must not read "Not applied" after a week.

        The clause is printed by the retention command's own functions, so what
        is proved here is what prunes. Everything is a month old and the floor
        of recent rows is set to nothing, so only the profile rule keeps a row.
        """

        script = Path(__file__).resolve().parents[2] / "install/platform/bin/haprion-retention"
        clause = subprocess.run(  # noqa: S603 - fixed interpreter, the repository's script
            [
                "/bin/bash",
                "-c",
                'KEEP_DAYS=7; KEEP_MINIMUM=0; eval "$(sed -n'
                " '/^[a-z_]*_evidence() {/,/^}/p;"
                "/^where_removable() {/,/^}/p'"
                ' "$0")"; where_removable',
                str(script),
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        jobs: tuple[tuple[str, str, dict[str, object]], ...] = (
            ("old-apply", "dns_profile_apply", {"profile": "kept", "revision": 1}),
            ("newest-apply", "dns_profile_apply", {"profile": "kept", "revision": 2}),
            ("refused-removal", "dns_profile_apply", {"profile": "kept", "revision": 2,
                                                      "remove": True}),
            ("removed-profile", "dns_profile_apply", {"profile": "gone", "revision": 1}),
            ("older-deploy", "deploy", {}),
            ("deploy", "deploy", {}),
            # The newest apply of all, which Needs attention reads (05-01).
            ("newest-of-the-step", "dns_profile_apply", {"profile": "other", "revision": 1}),
        )  # fmt: skip
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "insert into dns_provider_profile (id, name, provider_id, schema_version, "
                "key_id, revision, ciphertext, created_by, updated_by) values "
                "('kept', 'kept', 'cloudflare', 1, '0123456789abcdef', 2, %(blob)s, 'a', 'a')",
                {"blob": b"x" * 48},
            )
            named = {}
            for name, operation, payload in jobs:
                cursor.execute(
                    "insert into job (operation, cluster, payload, idempotency_key, state, "
                    "started_at, finished_at) values (%(operation)s, %(cluster)s, %(payload)s, "
                    "%(key)s, 'done', now() - interval '30 days', now() - interval '30 days') "
                    "returning id",
                    {
                        "operation": operation,
                        "cluster": "alpha" if operation == "deploy" else None,
                        "payload": json.dumps(payload),
                        "key": uuid4(),
                    },
                )
                named[_first(cursor)] = name
            cursor.execute(f"select id from job where {clause}")  # noqa: S608 - the script's own
            removable = {named[row[0]] for row in cursor.fetchall() if row[0] in named}
            # The newest deploy stays for WAF's Not working (05-02), and the
            # newest apply of each profile, a removed one's too, is that
            # profile's Needs attention evidence (0091, B366).
            self.assertEqual(removable, {"old-apply", "older-deploy"})
            connection.rollback()

    def test_retention_keeps_the_newest_publish_and_deploy_of_each_cluster(self) -> None:
        """Review 26-10-24, 05-02: with both pruned, a WAF exception that did not work hid its finding."""

        script = Path(__file__).resolve().parents[2] / "install/platform/bin/haprion-retention"
        clause = subprocess.run(  # noqa: S603 - fixed interpreter, the repository's script
            [
                "/bin/bash",
                "-c",
                'KEEP_DAYS=7; KEEP_MINIMUM=0; eval "$(sed -n'
                " '/^[a-z_]*_evidence() {/,/^}/p;"
                "/^where_removable() {/,/^}/p'"
                ' "$0")"; where_removable',
                str(script),
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        jobs: tuple[tuple[str, str, str, dict[str, object], int], ...] = (
            ("alpha-old-publish", "alpha", "changes_publish", {}, 40),
            ("alpha-publish", "alpha", "changes_publish", {}, 30),
            ("alpha-old-deploy", "alpha", "deploy", {}, 39),
            ("alpha-deploy", "alpha", "deploy", {}, 29),
            ("beta-publish-and-deploy", "beta", "changes_publish", {"deploy": True}, 30),
        )
        with self.connect() as connection, connection.cursor() as cursor:
            named = {}
            for name, cluster, operation, payload, days in jobs:
                cursor.execute(
                    "insert into job (operation, cluster, payload, idempotency_key, state, "
                    "started_at, finished_at) values (%(operation)s, %(cluster)s, %(payload)s, "
                    "%(key)s, 'done', now() - make_interval(days => %(days)s), "
                    "now() - make_interval(days => %(days)s)) returning id",
                    {
                        "operation": operation,
                        "cluster": cluster,
                        "payload": json.dumps(payload),
                        "key": uuid4(),
                        "days": days,
                    },
                )
                named[_first(cursor)] = name
            cursor.execute(f"select id from job where {clause}")  # noqa: S608 - the script's own
            removable = {named[row[0]] for row in cursor.fetchall() if row[0] in named}
            self.assertEqual(removable, {"alpha-old-publish", "alpha-old-deploy"})
            connection.rollback()

    def test_retention_keeps_the_publish_the_newest_deploy_carried(self) -> None:
        """Review 26-10-25, 4-01: a later publish nobody deployed pushed it out.

        Saved, published and deployed weeks ago, then published again and not
        deployed. With the carried publish pruned the web found no deploy
        after the publish that took the exception, and read it as covering.
        """

        script = Path(__file__).resolve().parents[2] / "install/platform/bin/haprion-retention"
        clause = subprocess.run(  # noqa: S603 - fixed interpreter, the repository's script
            [
                "/bin/bash",
                "-c",
                'KEEP_DAYS=7; KEEP_MINIMUM=0; eval "$(sed -n'
                " '/^[a-z_]*_evidence() {/,/^}/p;"
                "/^where_removable() {/,/^}/p'"
                ' "$0")"; where_removable',
                str(script),
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        jobs = (("carried", "changes_publish", 20), ("deploy", "deploy", 19),
                ("later", "changes_publish", 8))  # fmt: skip
        with self.connect() as connection, connection.cursor() as cursor:
            named = {}
            for name, operation, days in jobs:
                cursor.execute(
                    "insert into job (operation, cluster, payload, idempotency_key, state, "
                    "created_at, started_at, finished_at) values (%(operation)s, 'gamma', '{}', "
                    "%(key)s, 'done', now() - make_interval(days => %(days)s), "
                    "now() - make_interval(days => %(days)s), "
                    "now() - make_interval(days => %(days)s) + interval '1 minute') returning id",
                    {"operation": operation, "key": uuid4(), "days": days},
                )
                named[_first(cursor)] = name
            cursor.execute(f"delete from job where {clause} and cluster = 'gamma'")  # noqa: S608
            cursor.execute("select id from job where cluster = 'gamma'")
            self.assertEqual({named[row[0]] for row in cursor.fetchall()}, set(named.values()))
            saved = datetime.now(UTC) - timedelta(days=21)
            carrying = db.deploys_carrying(connection, cluster="gamma", moments=[saved])
            self.assertIn(saved, carrying)
            connection.rollback()

    #
    # (operation, cluster, payload, state, result) in the order they were made.
    # Each step and subject of what Needs attention keys a failure on, and the
    # shapes the Python reading tells apart: lists in another order, a list with
    # a number in it, a field that is no string, Publish & deploy with and
    # without its deploy's answer, a held job discarded, a job still queued.
    #
    ATTENTION_JOBS: tuple[tuple[str, str | None, dict[str, Any], str, Any], ...] = (
        ("cert_issue", None, {"domain": "a.example.com"}, "failed", None),
        ("cert_issue", None, {"domain": "b.example.com"}, "done", None),
        ("cert_publish", None, {"certificates": ["b", "a"]}, "failed", None),
        ("cert_publish", None, {"certificates": ["a", "b"]}, "done", None),
        ("cert_delete", None, {"certificates": ["a", 1]}, "failed", None),
        ("cert_delete", None, {}, "done", None),
        ("cert_target", None, {"certificates": []}, "partial", None),
        ("server_state", "alpha", {"object": "shop"}, "partial", None),
        ("dynamic_unblock", "alpha", {"object": {"name": "shop"}}, "failed", None),
        ("changes_publish", "alpha", {"deploy": True}, "failed",
         {"publish": {"outcome": "done"}, "step": "deploy"}),
        ("changes_publish", "alpha", {"deploy": True}, "done", {"publish": "not an answer"}),
        ("deploy", "alpha", {}, "done", None),
        ("changes_publish", "beta", {"deploy": True}, "blocked",
         {"publish": {}, "operation": "cert_deploy"}),
        ("cluster_node", "beta", {"deploy": True}, "unknown", {"node": {}}),
        ("cluster_node", "beta", {"deploy": False}, "done", {"node": {}}),
        ("deploy", "beta", {}, "done", None),
        ("deploy", "beta", {}, "blocked", {"error": {"code": "held_discarded"}}),
        ("deploy", "beta", {}, "pending", None),
        ("cert_delete", None, {"certificates": ["x", "y", "z"]}, "partial",
         {"result": {"refused": ["z"]}}),
        ("cert_delete", None, {"certificates": ["z"]}, "done", None),
        ("dns_profile_apply", None, {"profile": "p-a"}, "failed", None),
        ("dns_profile_apply", None, {"profile": "p-b"}, "done", None),
        # A later publish on beta: the blocked one above is then kept by its
        # certificate deploy alone, which is how 07-06 shows (0091).
        ("changes_publish", "beta", {"deploy": False}, "done", None),
    )  # fmt: skip

    def _attention_jobs(self, cursor: Any) -> dict[int, int]:
        """The jobs above, a minute apart and a month old; position by id."""

        made = {}
        for position, (operation, cluster, payload, state, result) in enumerate(
            self.ATTENTION_JOBS
        ):
            finished = state not in ("pending", "running")
            cursor.execute(
                "insert into job (operation, cluster, payload, idempotency_key, state, result, "
                "created_at, started_at, finished_at) values (%(operation)s, %(cluster)s, "
                "%(payload)s, %(key)s, %(state)s, %(result)s, %(at)s, %(started)s, %(finished)s) "
                "returning id",
                {
                    "operation": operation,
                    "cluster": cluster,
                    "payload": json.dumps(payload),
                    "key": uuid4(),
                    "state": state,
                    "result": None if result is None else json.dumps(result),
                    "at": datetime.now(UTC) - timedelta(days=30) + timedelta(minutes=position),
                    "started": None
                    if state == "pending"
                    else datetime.now(UTC) - timedelta(days=30),
                    "finished": datetime.now(UTC) - timedelta(days=30) if finished else None,
                },
            )
            made[_first(cursor)] = position
        return made

    def test_the_attention_evidence_is_the_interface_s_own_reading(self) -> None:
        """0089, 0091: the SQL function and `from_jobs`' keying name the same jobs (05-01, 2-02)."""

        with self.connect() as connection, connection.cursor() as cursor:
            made = self._attention_jobs(cursor)
            connection.commit()
        try:
            with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
                rows = [job for job in db.recent_jobs(connection, limit=1000) if job.id in made]
                evidence = {job.id for job in db.attention_evidence(connection) if job.id in made}
            newest: dict[tuple[str | None, str, str], int] = {}
            for job in sorted(rows, key=lambda row: (row.created_at, row.id), reverse=True):
                if not jobs_module.ran(job):
                    continue
                for operation, subject, _state in jobs_module.keyed_states(job):
                    newest.setdefault((job.cluster, operation, subject), job.id)
            self.assertEqual(len(rows), len(self.ATTENTION_JOBS))
            self.assertEqual(
                sorted(made[job_id] for job_id in evidence),
                sorted({made[job_id] for job_id in newest.values()}),
            )
            # The cases above meant something: each kind of key is in it.
            self.assertEqual(sorted(made[job_id] for job_id in evidence),
                             [0, 1, 3, 5, 6, 7, 8, 10, 11, 12, 14, 15, 18, 19, 20, 21, 22])  # fmt: skip
        finally:
            with self.connect() as connection:
                connection.execute("delete from job where id = any(%s)", (list(made),))
                connection.commit()

    def test_a_finished_run_is_recorded_and_the_web_reads_it(self) -> None:
        """05-09: the prune's last act, as the command runs it, read as the web reads it."""

        script = Path(__file__).resolve().parents[2] / "install/platform/bin/haprion-retention"
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            before = db.retention_completed(connection)
        self.assertIsNotNone(before)
        subprocess.run(  # noqa: S603 - fixed interpreter, the repository's script
            [
                "/bin/bash",
                "-c",
                'log() { :; }; psql_as() { psql -U "$DB_ROLE" -d "$DB_NAME" -qtAX "$@"; }; '
                'eval "$(sed -n \'/^record_completed() {/,/^}/p\' "$0")"; record_completed',
                str(script),
            ],
            env={
                **os.environ,
                "DB_ROLE": os.environ["HAPRION_UI_TEST_MIGRATION_ROLE"],
                "DB_NAME": os.environ["HAPRION_UI_TEST_DATABASE_NAME"],
                "PGHOST": os.environ["HAPRION_UI_TEST_DATABASE_SOCKET"],
            },
            check=True,
        )
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            after = db.retention_completed(connection)
        if before is None or after is None:
            self.fail("the migration's row is gone")
        self.assertGreater(after, before)
        prune = script.read_text().split("        prune)", 1)[1].split(";;", 1)[0]
        self.assertTrue(prune.rstrip().endswith("record_completed"), prune[-200:])

    def test_a_failure_nothing_settled_outlives_the_pruning_and_the_newest_200(self) -> None:
        """Review 26-10-24, 05-01: a month old under 25 newer jobs, and still listed."""

        script = Path(__file__).resolve().parents[2] / "install/platform/bin/haprion-retention"
        clause = subprocess.run(  # noqa: S603 - fixed interpreter, the repository's script
            [
                "/bin/bash",
                "-c",
                'KEEP_DAYS=7; KEEP_MINIMUM=20; eval "$(sed -n'
                " '/^[a-z_]*_evidence() {/,/^}/p;"
                "/^where_removable() {/,/^}/p'"
                ' "$0")"; where_removable',
                str(script),
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "insert into job (operation, cluster, payload, idempotency_key, state, "
                "created_at, started_at, finished_at) values ('server_state', 'alpha', "
                "%(payload)s, %(key)s, 'failed', now() - interval '30 days', "
                "now() - interval '30 days', now() - interval '30 days') returning id",
                {"payload": json.dumps({"object": "shop"}), "key": uuid4()},
            )
            failed = _first(cursor)
            for _ in range(25):
                cursor.execute(
                    "insert into job (operation, cluster, payload, idempotency_key, state, "
                    "created_at, started_at, finished_at) values ('server_state', 'alpha', "
                    "%(payload)s, %(key)s, 'done', now() - interval '20 days', "
                    "now() - interval '20 days', now() - interval '20 days')",
                    {"payload": json.dumps({"object": "api"}), "key": uuid4()},
                )
            cursor.execute(f"select id from job where {clause}")  # noqa: S608 - the script's own
            removable = {row[0] for row in cursor.fetchall()}
            self.assertNotIn(failed, removable)
            self.assertEqual(len(removable & set(range(failed + 1, failed + 26))), 5)
            connection.commit()
        try:
            with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
                recent = db.recent_jobs(connection, limit=10)
                evidence = db.attention_evidence(connection)
            known = {job.id for job in recent}
            listed = attention.from_jobs(recent + [job for job in evidence if job.id not in known])
            self.assertIn(f"job {failed}", [item.subject for item in listed])
            self.assertNotIn(failed, known)
        finally:
            with self.connect() as connection:
                connection.execute("delete from job where id >= %s", (failed,))
                connection.commit()

    def test_retention_keeps_the_publish_a_draft_is_cleared_by(self) -> None:
        """A done publish is the evidence a draft is published; it outlives the week (CR-04).

        Kept while its draft exists, and pruned like any job once it does not.
        The clause is the retention command's own, as above.
        """

        script = Path(__file__).resolve().parents[2] / "install/platform/bin/haprion-retention"
        clause = subprocess.run(  # noqa: S603 - fixed interpreter, the repository's script
            [
                "/bin/bash",
                "-c",
                'KEEP_DAYS=7; KEEP_MINIMUM=0; eval "$(sed -n'
                " '/^[a-z_]*_evidence() {/,/^}/p;"
                "/^where_removable() {/,/^}/p'"
                ' "$0")"; where_removable',
                str(script),
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "insert into proxy_draft (cluster, object_id, yaml, base_hash, updated_by) "
                "values ('alpha', 'shop', 'schema: 1', %s, 'admin') returning id",
                ("a" * 40,),
            )
            kept = str(_first(cursor))
            named = {}
            # The last is the step's newest, which Needs attention reads (05-01).
            for name, draft in (
                ("kept", kept),
                ("gone", str(uuid4())),
                ("newest", str(uuid4())),
            ):
                cursor.execute(
                    "insert into job (operation, cluster, payload, idempotency_key, state, "
                    "started_at, finished_at) values ('changes_publish', 'alpha', %(payload)s, "
                    "%(key)s, 'done', now() - interval '30 days', now() - interval '30 days') "
                    "returning id",
                    {
                        "payload": json.dumps({"drafts": [{"id": draft, "revision": 1}]}),
                        "key": uuid4(),
                    },
                )
                named[_first(cursor)] = name
            cursor.execute(f"select id from job where {clause}")  # noqa: S608 - the script's own
            removable = {named[row[0]] for row in cursor.fetchall() if row[0] in named}
            self.assertEqual(removable, {"gone"})
            connection.rollback()

    def test_a_page_from_before_a_row_was_made_again_changes_nothing(self) -> None:
        """Review 26-12-23, D1: a new row began at revision 1, as the one before it had."""

        draft: dict[str, Any] = {
            "cluster": "alpha",
            "object_id": "shop",
            "base_version": 1,
            "base_hash": "a" * 40,
            "updated_by": "admin",
            "base_document": None,
        }
        document: dict[str, Any] = {
            "cluster": "alpha",
            "kind": "network",
            "base_hash": "a" * 40,
            "updated_by": "admin",
        }
        listed: dict[str, Any] = {
            "name": "scanners",
            "description": "",
            "paths": ["/.env"],
            "actor": "admin",
        }

        def clear() -> None:
            with self.connect() as owner, owner.cursor() as cursor:
                for table in ("proxy_draft", "cluster_change", "path_list"):
                    cursor.execute(f"delete from {table}")  # noqa: S608 - named above
                owner.commit()

        self.addCleanup(clear)
        clear()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as web:
            old = db.save_draft(web, **draft, yaml="name: shop", expected_revision=None).revision
            db.discard_draft(web, cluster="alpha", object_id="shop", expected_revision=old)
            new = db.save_draft(web, **draft, yaml="name: shop # new", expected_revision=None)
            web.commit()
            for attempt in (
                lambda: db.discard_draft(
                    web, cluster="alpha", object_id="shop", expected_revision=old
                ),
                lambda: db.save_draft(web, **draft, yaml="name: old", expected_revision=old),
                lambda: db.rename_draft(
                    web, **draft, new_object_id="store", yaml="name: store", expected_revision=old
                ),
                lambda: db.save_change(
                    web, **draft, yaml="name: old", saved_revision=None, draft_revision=old
                ),
            ):
                with self.assertRaises(db.DraftConflict):
                    attempt()
            self.assertEqual(db.cluster_drafts(web, "alpha"), [new])

            saved = db.save_change(
                web, **draft, yaml="name: shop", saved_revision=None, draft_revision=new.revision
            )
            db.discard_draft(
                web,
                cluster="alpha",
                object_id="shop",
                expected_revision=saved.revision,
                stage=db.SAVED,
            )
            again = db.save_change(
                web, **draft, yaml="name: shop # 2", saved_revision=None, draft_revision=None
            )
            with self.assertRaises(db.DraftConflict):
                db.save_change(
                    web,
                    **draft,
                    yaml="name: old",
                    saved_revision=saved.revision,
                    draft_revision=None,
                )
            self.assertEqual(db.cluster_drafts(web, "alpha"), [again])

            first = db.save_cluster_change(
                web, **document, document="vips: {}", expected_revision=None
            ).revision
            db.discard_cluster_change(web, cluster="alpha", kind="network", expected_revision=first)
            second = db.save_cluster_change(
                web, **document, document="vips: {x: 1}", expected_revision=None
            )
            with self.assertRaises(db.DraftConflict):
                db.save_cluster_change(
                    web, **document, document="vips: {}", expected_revision=first
                )
            with self.assertRaises(db.DraftConflict):
                db.discard_cluster_change(
                    web, cluster="alpha", kind="network", expected_revision=first
                )
            self.assertEqual(db.cluster_changes(web, "alpha"), {"network": second})

            listed_first = db.save_path_list(web, previous=None, **listed)
            web.commit()
            with self.connect("HAPRION_UI_TEST_WORKER_ROLE") as worker:
                db.delete_path_list(worker, "scanners", listed_first.revision)
                worker.commit()
            listed_again = db.save_path_list(web, previous=None, **listed)
            web.commit()
            with self.assertRaises(db.PathListChanged):
                db.save_path_list(web, previous=listed_first.revision, **listed)
            web.rollback()
            self.assertEqual(db.path_list(web, "scanners"), listed_again)

    def test_a_path_list_taken_in_is_numbered_past(self) -> None:
        """The file's revision is used; no later save is given it again."""

        def clear() -> None:
            with self.connect() as owner:
                owner.execute("delete from path_list")
                owner.commit()

        self.addCleanup(clear)
        clear()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as web:
            ahead = db.next_definition_revision(web) + 5
            db.take_in_path_list(
                web, name="scanners", description="", paths=["/x"], revision=ahead, actor="admin"
            )
            made = db.save_path_list(
                web, name="probes", previous=None, description="", paths=["/y"], actor="admin"
            )
            web.commit()
        self.assertGreater(made.revision, ahead)

    def test_the_web_saves_and_discards_a_cluster_s_network_and_settings(self) -> None:
        """B257: one saved document per cluster and kind, held to its revision."""

        common: dict[str, Any] = {
            "cluster": "alpha",
            "kind": "network",
            "base_hash": "a" * 40,
            "updated_by": "admin",
        }
        try:
            with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
                first = db.save_cluster_change(
                    connection, **common, document="vips: {}\n", expected_revision=None
                )
                with self.assertRaises(db.DraftConflict):
                    db.save_cluster_change(
                        connection, **common, document="vips: {}\n", expected_revision=None
                    )
                again = db.save_cluster_change(
                    connection,
                    **common,
                    document="vips: {x: 1}\n",
                    expected_revision=first.revision,
                )
                db.save_cluster_change(
                    connection,
                    **{**common, "kind": "settings"},
                    document="metrics: null\n",
                    expected_revision=None,
                )
                connection.commit()
                self.assertGreater(again.revision, first.revision)
                self.assertEqual(again.id, first.id)
                self.assertEqual(
                    sorted(db.cluster_changes(connection, "alpha")), ["network", "settings"]
                )
                with self.assertRaises(db.DraftConflict):
                    db.discard_cluster_change(
                        connection,
                        cluster="alpha",
                        kind="network",
                        expected_revision=first.revision,
                    )
                db.discard_cluster_change(
                    connection, cluster="alpha", kind="network", expected_revision=again.revision
                )
                connection.commit()
                self.assertEqual(list(db.cluster_changes(connection, "alpha")), ["settings"])
                with self.assertRaises(psycopg.errors.CheckViolation):
                    db.save_cluster_change(
                        connection,
                        **{**common, "kind": "objects"},
                        document="x\n",
                        expected_revision=None,
                    )
                connection.rollback()
        finally:
            with self.connect() as connection:
                connection.execute("delete from cluster_change")
                connection.commit()

    def test_retention_keeps_the_publish_a_saved_network_is_cleared_by(self) -> None:
        """The draft rule (CR-04), for a saved network description or settings (B257)."""

        script = Path(__file__).resolve().parents[2] / "install/platform/bin/haprion-retention"
        clause = subprocess.run(  # noqa: S603 - fixed interpreter, the repository's script
            [
                "/bin/bash",
                "-c",
                'KEEP_DAYS=7; KEEP_MINIMUM=0; eval "$(sed -n'
                " '/^[a-z_]*_evidence() {/,/^}/p;"
                "/^where_removable() {/,/^}/p'"
                ' "$0")"; where_removable',
                str(script),
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "insert into cluster_change (cluster, kind, document, base_hash, updated_by) "
                "values ('alpha', 'network', 'vips: {}', %s, 'admin') returning id",
                ("a" * 40,),
            )
            kept = str(_first(cursor))
            named = {}
            # The last is the step's newest, which Needs attention reads (05-01).
            for name, change in (
                ("kept", kept),
                ("gone", str(uuid4())),
                ("newest", str(uuid4())),
            ):
                cursor.execute(
                    "insert into job (operation, cluster, payload, idempotency_key, state, "
                    "started_at, finished_at) values ('changes_publish', 'alpha', %(payload)s, "
                    "%(key)s, 'done', now() - interval '30 days', now() - interval '30 days') "
                    "returning id",
                    {
                        "payload": json.dumps({"changes": [{"id": change, "revision": 1}]}),
                        "key": uuid4(),
                    },
                )
                named[_first(cursor)] = name
            cursor.execute(f"select id from job where {clause}")  # noqa: S608 - the script's own
            removable = {named[row[0]] for row in cursor.fetchall() if row[0] in named}
            self.assertEqual(removable, {"gone"})
            found = db.change_publishes(connection, cluster="alpha", change_ids={kept})
            self.assertEqual([job.payload["changes"][0]["id"] for job in found], [kept])
            connection.rollback()

    def stored_rows(self, cursor: psycopg.Cursor[Any], *, saved_only: bool) -> Any:
        """What the command `haprion.stored_documents` asks of this database: its own query."""

        cursor.execute(stored_documents.rows_query(saved_only=saved_only))
        return _first(cursor)

    def fill_for_the_stored_documents(self, cursor: psycopg.Cursor[Any]) -> None:
        for name, stage, deleted in (
            ("shop", "draft", False),
            ("shop", "saved", False),
            ("blog", "draft", True),
        ):
            cursor.execute(
                "insert into proxy_draft (cluster, object_id, yaml, base_hash, updated_by, "
                "stage, deleted) values ('alpha', %s, %s, %s, 'admin', %s, %s)",
                (name, f"schema: 1 # {stage}", "a" * 40, stage, deleted),
            )
        for kind in ("settings", "network"):
            cursor.execute(
                "insert into cluster_change (cluster, kind, document, base_hash, updated_by) "
                "values ('alpha', %s, %s, %s, 'admin')",
                (kind, f"# {kind}", "a" * 40),
            )

    def check_the_stored_rows(self, cursor: psycopg.Cursor[Any]) -> None:
        rows = self.stored_rows(cursor, saved_only=False)
        self.assertEqual(
            [(row["cluster"], row["name"], row["stage"]) for row in rows["drafts"]],
            [("alpha", "shop", "draft"), ("alpha", "shop", "saved")],
        )
        self.assertEqual(rows["drafts"][0]["yaml"], "schema: 1 # draft")
        self.assertEqual(
            [(row["cluster"], row["kind"], row["document"]) for row in rows["changes"]],
            [("alpha", "network", "# network"), ("alpha", "settings", "# settings")],
        )
        # The installer asks the saved changes: the drafts are the interface's.
        saved = self.stored_rows(cursor, saved_only=True)
        self.assertEqual(
            [(row["name"], row["stage"]) for row in saved["drafts"]], [("shop", "saved")]
        )
        self.assertEqual(len(saved["changes"]), 2)
        cursor.execute("delete from proxy_draft")
        cursor.execute("delete from cluster_change")
        for saved_only in (False, True):
            self.assertEqual(
                self.stored_rows(cursor, saved_only=saved_only), {"drafts": [], "changes": []}
            )

    def test_the_check_of_the_stored_documents_asks_for_every_draft_and_saved_change(self) -> None:
        """The query the command runs, against the real columns of the head."""

        with self.connect() as connection, connection.cursor() as cursor:
            self.fill_for_the_stored_documents(cursor)
            self.check_the_stored_rows(cursor)
            connection.rollback()

    def test_the_check_of_the_stored_documents_asks_the_schema_an_update_starts_from(self) -> None:
        """G10: the update asks it before the candidate's migration, so on the baseline's schema.

        A release that added a column and asked for it would stop every update
        to itself; the question is run on the schema the installed release has,
        which is the oldest an update meets.
        """

        baseline = json.loads(
            (Path(__file__).resolve().parents[1] / "src/haprion_ui/compatibility.json").read_text()
        )["requires"]["database_baseline"]
        with self.scratch_database(baseline, "haprion_ui_baseline") as cursor:
            cursor.execute("select version_num from alembic_version")
            self.assertEqual(cursor.fetchone(), (baseline,))
            self.fill_for_the_stored_documents(cursor)
            self.check_the_stored_rows(cursor)

    @contextlib.contextmanager
    def scratch_database(self, revision: str, scratch: str) -> Iterator[psycopg.Cursor[Any]]:
        """A cursor on a database migrated to `revision`, as the cluster's owner; rolled back, dropped."""

        bindir = Path(os.environ["HAPRION_UI_TEST_PG_BINDIR"])
        socket = os.environ["HAPRION_UI_TEST_DATABASE_SOCKET"]
        owner = os.environ["HAPRION_UI_TEST_MIGRATION_ROLE"]
        # The cluster's own user is its superuser (`initdb --auth=trust`), as the harness made it.
        self.addCleanup(
            subprocess.run,
            [str(bindir / "dropdb"), "-h", socket, "--if-exists", scratch],
            check=False,
            capture_output=True,
        )
        for command in (
            [str(bindir / "createdb"), "-h", socket, "-O", owner, scratch],
            [
                str(bindir / "psql"),
                "-h",
                socket,
                "-d",
                scratch,
                "-qtAX",
                "-c",
                "create extension pg_trgm",
            ],
        ):
            subprocess.run(command, check=True, capture_output=True)  # noqa: S603 - the server's own programs
        subprocess.run(  # noqa: S603 - the locked environment's alembic
            [str(Path(sys.executable).parent / "alembic"), "upgrade", revision],
            cwd=Path(__file__).resolve().parents[1],
            env={
                **os.environ,
                "HAPRION_UI_DATABASE_URL": f"postgresql+psycopg://{owner}@/{scratch}?host={socket}",
            },
            check=True,
            capture_output=True,
        )
        with (
            psycopg.connect(f"dbname={scratch} host={socket} user={owner}") as connection,
            connection.cursor() as cursor,
        ):
            yield cursor
            connection.rollback()

    #
    # Text a path list may hold that XML 1.0 does not: markup characters, quotes,
    # a character outside the basic plane, and the two code points no XML
    # document may carry.
    #
    AWKWARD = 'x<&>"\u201c\U0001f600\uffff\ufffe\u0080y'

    def check_the_awkward_path_lists(
        self, cursor: psycopg.Cursor[Any], *, with_match: bool
    ) -> None:
        """Every list goes through the question as it was saved, in the row and in the description."""

        listed = {"alpha": ["/a", self.AWKWARD], "beta": [self.AWKWARD, "/b<&>"]}
        for name, paths in listed.items():
            columns = "name, description, paths, revision, updated_by"
            values = "%s, %s, %s, 1, 'admin'"
            if with_match:
                columns += ", match"
                values += ", %s"
            cursor.execute(
                f"insert into path_list ({columns}) values ({values})",  # noqa: S608 - fixed columns
                (name, self.AWKWARD, paths, *(("contains",) if with_match else ())),
            )
        rows = self.stored_rows(cursor, saved_only=False)
        found = {entry["name"]: json.loads(entry["document"]) for entry in rows["path_lists"]}
        self.assertEqual(sorted(found), ["alpha", "beta"])
        for name, paths in listed.items():
            self.assertEqual(
                found[name],
                {
                    "paths": paths,
                    "description": self.AWKWARD,
                    "revision": 1,
                    "match": "contains" if with_match else "prefix",
                },
            )

    def test_a_path_list_with_any_text_reaches_the_check_of_the_stored_documents(self) -> None:
        """The question carries what a fragment or a description holds, whatever XML thinks of it (head)."""

        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute("delete from path_list")
            self.check_the_awkward_path_lists(cursor, with_match=True)
            connection.rollback()

    def test_a_path_list_with_any_text_reaches_the_check_on_the_schema_before_match(self) -> None:
        """0136 has no `match` column: the question reads it as prefix."""

        with self.scratch_database("0136", "haprion_ui_before_match") as cursor:
            self.check_the_awkward_path_lists(cursor, with_match=False)

    def test_a_package_s_publish_is_the_evidence_for_each_row_it_carried(self) -> None:
        """B257: `drafts` and `changes` lists, read and kept as one object's `draft` is."""

        script = Path(__file__).resolve().parents[2] / "install/platform/bin/haprion-retention"
        clause = subprocess.run(  # noqa: S603 - fixed interpreter, the repository's script
            [
                "/bin/bash",
                "-c",
                'KEEP_DAYS=7; KEEP_MINIMUM=0; eval "$(sed -n'
                " '/^[a-z_]*_evidence() {/,/^}/p;"
                "/^where_removable() {/,/^}/p'"
                ' "$0")"; where_removable',
                str(script),
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "insert into proxy_draft (cluster, object_id, yaml, base_hash, updated_by, stage) "
                "values ('alpha', 'shop', 'schema: 1', %s, 'admin', 'saved') returning id",
                ("a" * 40,),
            )
            draft = str(_first(cursor))
            cursor.execute(
                "insert into cluster_change (cluster, kind, document, base_hash, updated_by) "
                "values ('alpha', 'settings', 'metrics: null', %s, 'admin') returning id",
                ("a" * 40,),
            )
            change = str(_first(cursor))
            named = {}
            # "gone" first: the newest publish is kept for WAF's Not working (05-02).
            for name, payload in (
                ("gone", {"drafts": [{"id": str(uuid4()), "revision": 1}]}),
                ("objects", {"drafts": [{"id": draft, "revision": 1}]}),
                ("settings", {"changes": [{"id": change, "revision": 1}]}),
            ):
                cursor.execute(
                    "insert into job (operation, cluster, payload, idempotency_key, state, "
                    "started_at, finished_at) values ('changes_publish', 'alpha', %(payload)s, "
                    "%(key)s, 'done', now() - interval '30 days', now() - interval '30 days') "
                    "returning id",
                    {"payload": json.dumps(payload), "key": uuid4()},
                )
                named[_first(cursor)] = name
            cursor.execute(f"select id from job where {clause}")  # noqa: S608 - the script's own
            removable = {named[row[0]] for row in cursor.fetchall() if row[0] in named}
            self.assertEqual(removable, {"gone"})
            found = db.draft_publishes(connection, cluster="alpha", draft_ids={draft})
            self.assertEqual([named[job.id] for job in found], ["objects"])
            #
            # Publish & deploy whose deploy failed: the job is `failed`, and
            # the publish under `publish` still recorded the version.
            #
            cursor.execute(
                "insert into job (operation, cluster, payload, idempotency_key, state, result, "
                "started_at, finished_at) values ('changes_publish', 'alpha', %(payload)s, "
                "%(key)s, 'failed', %(result)s, now(), now()) returning id",
                {
                    "payload": json.dumps({"drafts": [{"id": draft, "revision": 1}]}),
                    "key": uuid4(),
                    "result": json.dumps({"outcome": "failed", "publish": {"outcome": "done"}}),
                },
            )
            named[_first(cursor)] = "deploy failed"
            found = db.draft_publishes(connection, cluster="alpha", draft_ids={draft})
            self.assertEqual(sorted(named[job.id] for job in found), ["deploy failed", "objects"])
            found = db.change_publishes(connection, cluster="alpha", change_ids={change})
            self.assertEqual([named[job.id] for job in found], ["settings"])
            connection.rollback()

    def test_the_web_reads_a_draft_s_publishes_by_its_id(self) -> None:
        """`draft_publishes` as the web runs it: done publishes of these drafts only (CR-04)."""

        with self.connect() as connection, connection.cursor() as cursor:
            mine, other = str(uuid4()), str(uuid4())
            for draft, state in ((mine, "done"), (mine, "failed"), (other, "done")):
                cursor.execute(
                    "insert into job (operation, cluster, payload, idempotency_key, state, "
                    "started_at, finished_at) values ('changes_publish', 'alpha', %(payload)s, "
                    "%(key)s, %(state)s, now(), now())",
                    {
                        "payload": json.dumps({"drafts": [{"id": draft, "revision": 1}]}),
                        "key": uuid4(),
                        "state": state,
                    },
                )
            connection.commit()
        try:
            with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
                found = db.draft_publishes(connection, cluster="alpha", draft_ids={mine})
            self.assertEqual([job.payload["drafts"][0]["id"] for job in found], [mine])
        finally:
            with self.connect() as connection, connection.cursor() as cursor:
                cursor.execute(
                    "delete from job where payload->'drafts'->0->>'id' = any(%s)", ([mine, other],)
                )
                connection.commit()

    def test_every_cluster_check_holds_the_engines_cluster_id(self) -> None:
        """Migration 0084: the database takes what the engine makes (2026-10-22).

        The CHECKs said the UI's own 32 characters with an underscore, so a
        cluster the engine accepted with a longer ID could not be cached or
        queued. Read from the catalogue, so a later migration that copies an
        old pattern fails here.
        """

        with self.connect() as connection:
            rows = connection.execute(
                "select conrelid::regclass::text, pg_get_constraintdef(oid) from pg_constraint "
                "where contype = 'c' and pg_get_constraintdef(oid) ~ '\\mcluster ~'"
            ).fetchall()
            self.assertGreaterEqual(len({table for table, _ in rows}), 21)
            for table, definition in rows:
                with self.subTest(table=table):
                    (pattern,) = re.findall(r"cluster ~ '([^']*)'", definition)
                    self.assertEqual(pattern, CLUSTER_ID.pattern)
            longest = "edge-" + "a" * 58
            connection.execute(
                "insert into cluster_pass (cluster, began_at) values (%s, now())", (longest,)
            )
            with self.assertRaises(psycopg.errors.CheckViolation):
                connection.execute(
                    "insert into cluster_pass (cluster, began_at) values ('1alpha', now())"
                )
            connection.rollback()

    def test_every_column_the_interface_writes_is_granted_to_one_of_its_roles(self) -> None:
        """A write no role may make is a refusal waiting for its first use.

        `rename_draft` set `object_id`, and no migration granted that column:
        every test of the rename imitated the cursor, so the first real rename
        of an unpublished draft was refused by the database (found
        2026-10-08). Read here from the statements themselves, so the next
        such column fails this test and not a person's save.
        """

        package = Path(__file__).resolve().parents[1] / "src/haprion_ui/db"
        statements = [
            node.value
            for module in sorted(package.glob("*.py"))
            for node in ast.walk(ast.parse(module.read_text()))
            if isinstance(node, ast.Constant) and isinstance(node.value, str)
        ]
        self.assertGreater(len(statements), 500)
        written: set[tuple[str, str, str]] = set()
        for statement in statements:
            text = " ".join(statement.split())
            for table, assignments in re.findall(
                r"\bupdate (\w+) set (.+?) (?:where|returning|$)", text
            ):
                for column in re.findall(r"(?:^|,)\s*(\w+)\s*=", assignments):
                    written.add(("UPDATE", table, column))
            for table, columns in re.findall(r"\binsert into (\w+) ?\(([^)]*)\)", text):
                for column in columns.split(","):
                    written.add(("INSERT", table, column.strip()))
        self.assertIn(("UPDATE", "proxy_draft", "object_id"), written)
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "select privilege_type, table_name, column_name "
                "  from information_schema.column_privileges "
                " where grantee in ('app_web', 'app_worker', 'app_poller', 'app_collector')"
            )
            granted = set(cursor.fetchall())
        self.assertEqual(sorted(written - granted), [])

    def test_the_poller_keeps_the_update_check_and_the_web_reads_it(self) -> None:
        """0081: the switch, an answer, then failures - the answer stays, the first failure's time too."""

        first = datetime(2026, 10, 20, 12, 0, tzinfo=UTC)
        url = "https://github.com/haprion/haprion/releases/tag/v0.9.3"
        try:
            with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
                self.assertFalse(db.switch_enabled(connection, "update_check"))
                db.record_update_answer(connection, tag="v0.9.3", url=url, at=first)
                db.record_update_failure(
                    connection, error="timed out", at=first + timedelta(hours=25)
                )
                db.record_update_failure(
                    connection, error="timed out", at=first + timedelta(hours=26)
                )
                connection.commit()
            with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
                kept = db.update_check(connection)
            assert kept is not None  # noqa: S101 - written just above
            self.assertEqual(
                (kept.latest_tag, kept.latest_url, kept.checked_at), ("v0.9.3", url, first)
            )
            self.assertEqual(kept.failing_since, first + timedelta(hours=25))
            self.assertEqual(kept.attempted_at, first + timedelta(hours=26))
            with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
                db.record_update_answer(
                    connection,
                    tag="v0.9.4",
                    url=url.replace("3", "4"),
                    at=first + timedelta(hours=27),
                )
                connection.commit()
                self.assertIsNone(db.update_check(connection).failing_since)  # type: ignore[union-attr]
            with (
                self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection,
                self.assertRaises(psycopg.errors.InsufficientPrivilege),
            ):
                connection.execute("update update_check set latest_tag = 'v9.9.9'")
        finally:
            with self.connect() as connection:
                connection.execute("delete from update_check")
                connection.commit()

    def test_the_poller_replaces_the_packages_waiting_and_the_web_reads_them(self) -> None:
        """0088: replaced whole by the poller, read by the web, written by nothing else."""

        at = datetime(2026, 10, 23, 22, 0, tzinfo=UTC)
        try:
            with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
                db.replace_package_waiting(
                    connection,
                    [("haprion-cli", "0.99.0", "0.99.1"), ("haprion-ui", "0.99.0", "0.99.1")],
                    at=at,
                )
                db.replace_package_waiting(connection, [("haprion-ui", "0.99.0", "0.99.1")], at=at)
                connection.commit()
            with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
                self.assertEqual(
                    db.package_waiting(connection),
                    [db.PackageWaiting("haprion-ui", "0.99.0", "0.99.1", at)],
                )
            with (
                self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection,
                self.assertRaises(psycopg.errors.InsufficientPrivilege),
            ):
                connection.execute("delete from package_waiting")
            with (
                self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection,
                self.assertRaises(psycopg.errors.CheckViolation),
            ):
                db.replace_package_waiting(connection, [("haproxy", "1", "2")], at=at)
        finally:
            with self.connect() as connection:
                connection.execute("delete from package_waiting")
                connection.commit()

    def test_the_web_can_rename_a_draft_it_wrote(self) -> None:
        """The rename moves the key, so the web needs `update` on `object_id` too.

        Every editor test imitated the cursor, and the grant left the column
        out: a rename of an unpublished draft was refused by the database.
        """

        try:
            with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
                draft = db.save_draft(
                    connection,
                    cluster="alpha",
                    object_id="console",
                    yaml="name: console\n",
                    base_version=None,
                    base_hash="a" * 40,
                    updated_by="admin",
                    base_document="",
                    expected_revision=None,
                )
                moved = db.rename_draft(
                    connection,
                    cluster="alpha",
                    object_id="console",
                    new_object_id="terminal",
                    yaml="name: terminal\n",
                    base_version=None,
                    base_hash="a" * 40,
                    updated_by="admin",
                    base_document="name: console\n",
                    expected_revision=draft.revision,
                )
                connection.commit()
            self.assertEqual((moved.object_id, moved.id), ("terminal", draft.id))
            # 0080: written and read back by the web role, as the editor does.
            self.assertEqual(draft.base_document, "")
            self.assertEqual(moved.base_document, "name: console\n")
        finally:
            with self.connect() as connection:
                connection.execute("delete from proxy_draft where cluster = 'alpha'")
                connection.commit()

    def test_a_cluster_no_longer_listed_holds_nothing_back(self) -> None:
        """Review 26-10-24, 11-02: a removed cluster's draft refused a certificate's deletion."""

        try:
            with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
                db.save_draft(
                    connection,
                    cluster="alpha",
                    object_id="console",
                    yaml="name: console\n",
                    base_version=None,
                    base_hash="a" * 40,
                    updated_by="admin",
                    base_document="",
                    expected_revision=None,
                )
                connection.commit()
                self.assertEqual(
                    [draft.object_id for draft in db.live_drafts(connection, ["alpha"])],
                    ["console"],
                )
                self.assertEqual(db.live_drafts(connection, ["beta"]), [])
        finally:
            with self.connect() as connection:
                connection.execute("delete from proxy_draft where cluster = 'alpha'")
                connection.commit()

    def test_a_removal_waits_for_a_rename_in_the_making_and_is_then_refused(self) -> None:
        """Review 26-11-05, V02/V03: the second save cannot pass the check before the first has committed."""

        import threading
        from types import SimpleNamespace

        from haprion_ui import editor_flow

        state: Any = SimpleNamespace(commit="a" * 40, stored=())
        first = self.connect("HAPRION_UI_TEST_WEB_ROLE")
        second = self.connect("HAPRION_UI_TEST_WEB_ROLE")
        outcome: list[str] = []

        def remove_market() -> None:
            try:
                editor_flow.hold_cluster_changes(
                    second, state, cluster="alpha", key="market", target="market", replaces=None
                )
                outcome.append("passed")
            except db.DraftConflict as conflict:
                outcome.append(str(conflict))
            finally:
                second.rollback()

        try:
            editor_flow.hold_cluster_changes(
                first, state, cluster="alpha", key="shop", target="shop", replaces="market"
            )
            db.save_change(
                first,
                cluster="alpha",
                object_id="shop",
                yaml="name: shop\n",
                base_version=None,
                base_hash="a" * 40,
                updated_by="admin",
                base_document="",
                replaces="market",
                saved_revision=None,
                draft_revision=None,
            )
            thread = threading.Thread(target=remove_market)
            thread.start()
            thread.join(0.5)
            self.assertTrue(thread.is_alive(), "the second save must wait for the first")
            first.commit()
            thread.join(5)
            self.assertFalse(thread.is_alive())
        finally:
            first.close()
            second.close()
            with self.connect() as connection:
                connection.execute("delete from proxy_draft where cluster = 'alpha'")
                connection.commit()
        self.assertEqual(len(outcome), 1)
        self.assertIn("market is being renamed to shop", outcome[0])

    def test_saving_finishes_the_draft_in_one_transaction(self) -> None:
        """B257: the saved change is written and the draft dropped, or neither."""

        common: dict[str, Any] = {
            "cluster": "alpha",
            "object_id": "shop",
            "base_version": None,
            "base_hash": "a" * 40,
            "updated_by": "admin",
            "base_document": "",
        }
        try:
            with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
                saved = db.save_change(
                    connection,
                    **common,
                    yaml="name: shop\n",
                    saved_revision=None,
                    draft_revision=None,
                )
                draft = db.save_draft(
                    connection, **common, yaml="name: shop # wip\n", expected_revision=None
                )
                #
                # Both at once: a draft over saved changes.
                #
                self.assertEqual(
                    [(row.stage, row.revision) for row in db.cluster_drafts(connection, "alpha")],
                    [("draft", draft.revision), ("saved", saved.revision)],
                )
                with self.assertRaises(db.DraftConflict):
                    db.save_change(
                        connection,
                        **common,
                        yaml="name: shop # done\n",
                        saved_revision=saved.revision + 5,
                        draft_revision=draft.revision,
                    )
                self.assertIsNotNone(db.read_draft(connection, "alpha", "shop", db.DRAFT))
                finished = db.save_change(
                    connection,
                    **common,
                    yaml="name: shop # done\n",
                    replaces="market",
                    saved_revision=saved.revision,
                    draft_revision=draft.revision,
                )
                connection.commit()
                rows = db.cluster_drafts(connection, "alpha")
            self.assertEqual([(row.stage, row.id) for row in rows], [("saved", saved.id)])
            self.assertGreater(finished.revision, draft.revision)
            self.assertEqual(finished.replaces, "market")
        finally:
            with self.connect() as connection:
                connection.execute("delete from proxy_draft where cluster = 'alpha'")
                connection.commit()

    def test_an_object_cannot_replace_itself(self) -> None:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            with self.assertRaises(psycopg.errors.CheckViolation):
                db.save_draft(
                    connection,
                    cluster="alpha",
                    object_id="shop",
                    yaml="name: shop\n",
                    base_version=None,
                    base_hash="a" * 40,
                    updated_by="admin",
                    base_document="",
                    replaces="shop",
                    expected_revision=None,
                )
            connection.rollback()

    def test_every_migration_reaches_the_declared_head(self) -> None:
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute("select version_num from alembic_version")
            declared = json.loads(
                (
                    Path(__file__).resolve().parents[1] / "src/haprion_ui/compatibility.json"
                ).read_text()
            )["requires"]["database_head"]
            self.assertEqual(cursor.fetchone(), (declared,))

    def test_healthz_reads_what_it_judges_as_the_web_and_only_the_web_passes(self) -> None:
        """B332: the web role reads the revision, and the grant is the web's alone."""

        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute("select version_num from alembic_version")
            (head,) = cursor.fetchone() or (None,)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            web = db.health(connection)
        self.assertEqual((web.web, web.revision), (True, head))
        with (
            self.connect("HAPRION_UI_TEST_WORKER_ROLE") as connection,
            self.assertRaises(psycopg.errors.InsufficientPrivilege),
        ):
            db.health(connection)

    def test_a_lost_lock_session_is_seen_and_the_lock_can_be_taken_again(self) -> None:
        """Review 2026-10-18, A1: the poller asks again before every pass."""

        role = os.environ["HAPRION_UI_TEST_POLLER_ROLE"]
        key = 0x48415052
        with (
            psycopg.connect(f"{DSN} user={role}", autocommit=True) as holder,
            psycopg.connect(f"{DSN} user={role}", autocommit=True) as other,
        ):
            self.assertTrue(db.try_singleton_lock(holder, key))
            self.assertTrue(db.holds_singleton_lock(holder, key))
            self.assertFalse(db.holds_singleton_lock(other, key))
            self.assertFalse(db.try_singleton_lock(other, key))

            with contextlib.suppress(psycopg.OperationalError), holder.cursor() as cursor:
                cursor.execute("select pg_terminate_backend(pg_backend_pid())")

            self.assertFalse(db.holds_singleton_lock(holder, key))
            self.assertTrue(db.try_singleton_lock(other, key))

    def test_an_unread_list_moves_the_time_and_keeps_the_list(self) -> None:
        """Review 26-11-01, omvända 3 P2-1: the poller's heartbeat for a cycle whose list
        helper could not be read, as the poller's own role."""

        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute("delete from cluster_list")
            connection.commit()
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            db.touch_cluster_list(connection, ["fallback"])
            connection.commit()
            db.record_cluster_list(connection, ["alpha"])
            connection.commit()
            before = _first(connection.execute("select observed_at from cluster_list"))
            time.sleep(0.01)
            db.touch_cluster_list(connection, [])
            connection.commit()
            row = connection.execute("select clusters, observed_at from cluster_list").fetchone()
        if row is None:
            self.fail("the cluster list row is gone")
        self.assertEqual(row[0], ["alpha"])
        self.assertGreater(row[1], before)

    def test_the_web_reads_the_traces_of_the_manager_s_services(self) -> None:
        """B333: the poller's cluster list and the partitions' horizon, as the web."""

        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute("select traffic_log_partition(current_date + 3)")
            cursor.execute("select metric_partition('metric_frontend', current_date + 9)")
            connection.commit()
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            db.record_cluster_list(connection, ["alpha"])
            connection.commit()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            self.assertIsNotNone(db.cluster_list_observed(connection))
            horizons = db.partition_horizons(connection, ["traffic_log", "metric_frontend", "nope"])
            today = _first(connection.execute("select current_date"))
        traffic, metric = horizons["traffic_log"], horizons["metric_frontend"]
        self.assertTrue(traffic is not None and traffic >= today + timedelta(days=3))
        self.assertTrue(metric is not None and metric >= today + timedelta(days=9))
        self.assertIsNone(horizons["nope"])

    def test_runtime_accounts_inherit_exactly_one_contract_role(self) -> None:
        expected = {
            "HAPRION_UI_TEST_WEB_ROLE": "app_web",
            "HAPRION_UI_TEST_WORKER_ROLE": "app_worker",
            "HAPRION_UI_TEST_POLLER_ROLE": "app_poller",
            "HAPRION_UI_TEST_COLLECTOR_ROLE": "app_collector",
        }
        with self.connect() as connection, connection.cursor() as cursor:
            for variable, contract in expected.items():
                cursor.execute(
                    "select parent.rolname from pg_auth_members membership "
                    "join pg_roles member on member.oid = membership.member "
                    "join pg_roles parent on parent.oid = membership.roleid "
                    "where member.rolname = %s order by parent.rolname",
                    (os.environ[variable],),
                )
                self.assertEqual(cursor.fetchall(), [(contract,)])

    def test_web_can_read_status_but_cannot_write_it(self) -> None:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection, connection.cursor() as cursor:
            cursor.execute("select cluster from cluster_status limit 0")
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                cursor.execute(
                    "insert into cluster_status (cluster, outcome) values ('alpha', 'done')"
                )

    def test_the_poller_works_out_cpu_from_the_row_it_replaces(self) -> None:
        # B239: CPU use is a rate; the previous reading is the row being replaced,
        # read as the poller, whose grants have to allow it.
        def answer(total: int, idle: int) -> dict[str, Any]:
            return {
                "nodes": [
                    {
                        "name": "node-a",
                        "status_ok": True,
                        "status": {
                            "resources": {
                                "cpu": {"total": total, "idle": idle},
                                "memory": None,
                                "load": None,
                                "cpus": 1,
                            }
                        },
                    }
                ]
            }

        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            db.record_cluster_status(
                connection, cluster="cpu-share", outcome="done", result=answer(1000, 900)
            )
            connection.commit()
            db.record_cluster_status(
                connection, cluster="cpu-share", outcome="done", result=answer(3000, 2400)
            )
            connection.commit()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            (row,) = [row for row in db.cluster_statuses(connection) if row.cluster == "cpu-share"]
            self.assertEqual(row.result["nodes"][0]["cpu_percent"], 25)
            self.assertEqual(db.cluster_statuses(connection, cluster="cpu-share"), [row])
            self.assertEqual(db.cluster_statuses(connection, cluster="no-such-cluster"), [])

    def test_the_poller_records_cluster_settings_and_web_only_reads_them(self) -> None:
        # Fas 15: the cache the Settings card reads, written only by the poller.
        result = {
            "cluster": "alpha",
            "head": "a" * 40,
            "stored": False,
            "log_targets": [],
            "metrics": None,
        }
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            db.record_cluster_settings(connection, cluster="alpha", outcome="done", result=result)
            db.record_cluster_settings(connection, cluster="alpha", outcome="done", result=result)
            connection.commit()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            (row,) = db.cluster_settings(connection)
            self.assertEqual((row.cluster, row.result), ("alpha", result))
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                db.record_cluster_settings(
                    connection, cluster="beta", outcome="done", result=result
                )
        with self.connect() as connection:
            connection.execute("delete from cluster_settings")
            connection.commit()

    def test_the_poller_records_the_regeneration_and_web_only_reads_it(self) -> None:
        # 0112: what publishing again would change, written only by the poller.
        result = {"outcome": "changed", "fingerprint": "a" * 64, "files_changed": 2}
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            db.record_cluster_regeneration(
                connection, cluster="alpha", outcome="done", result=result
            )
            self.assertEqual(db.regeneration_fingerprint(connection, "alpha"), "a" * 64)
            before = db.cluster_regeneration(connection, cluster="alpha")[0].observed_at
            # An answer that still stands keeps what is stored and moves its time.
            db.record_cluster_regeneration(
                connection,
                cluster="alpha",
                outcome="done",
                result={"published_commit": None, "fingerprint": "a" * 64, "unchanged": True},
            )
            connection.commit()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            (row,) = db.cluster_regeneration(connection)
            self.assertEqual((row.cluster, row.result), ("alpha", result))
            self.assertGreater(row.observed_at, before)
            for write in (
                lambda: db.record_cluster_regeneration(
                    connection, cluster="beta", outcome="done", result=result
                ),
                lambda: connection.execute("update cluster_regeneration set outcome = 'failed'"),
                lambda: connection.execute("delete from cluster_regeneration"),
            ):
                with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                    write()
                connection.rollback()
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            # A failed reading replaces the answer, and with it the fingerprint.
            db.record_cluster_regeneration(connection, cluster="alpha", outcome="failed", result={})
            self.assertIsNone(db.regeneration_fingerprint(connection, "alpha"))
            with self.assertRaises(psycopg.errors.CheckViolation):
                db.record_cluster_regeneration(
                    connection, cluster="alpha", outcome="odd", result={}
                )
            connection.rollback()
            with self.assertRaises(psycopg.errors.CheckViolation):
                db.record_cluster_regeneration(
                    connection, cluster="alpha", outcome="done", result={"diff": "x" * 8_500_000}
                )
            connection.rollback()
        with self.connect() as connection:
            connection.execute("delete from cluster_regeneration")
            connection.commit()

    def test_the_poller_records_the_handwritten_reading_and_web_only_reads_it(self) -> None:
        # 0124 (B529): whether core/ or manual/ holds files not published.
        result = {"state": "pending", "head": "a" * 40, "fingerprint": "b" * 64}
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            db.record_cluster_handwritten(connection, cluster="alpha", outcome="done", result={})
            before = db.cluster_handwritten(connection, cluster="alpha")[0].observed_at
            db.record_cluster_handwritten(
                connection, cluster="alpha", outcome="done", result=result
            )
            connection.commit()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            (row,) = db.cluster_handwritten(connection)
            self.assertEqual((row.cluster, row.result), ("alpha", result))
            self.assertGreater(row.observed_at, before)
            for write in (
                lambda: db.record_cluster_handwritten(
                    connection, cluster="beta", outcome="done", result=result
                ),
                lambda: connection.execute("update cluster_handwritten set outcome = 'failed'"),
                lambda: connection.execute("delete from cluster_handwritten"),
            ):
                with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                    write()
                connection.rollback()
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            with self.assertRaises(psycopg.errors.CheckViolation):
                db.record_cluster_handwritten(connection, cluster="alpha", outcome="odd", result={})
            connection.rollback()
            with self.assertRaises(psycopg.errors.CheckViolation):
                db.record_cluster_handwritten(
                    connection, cluster="alpha", outcome="done", result={"diff": "x" * 8_500_000}
                )
            connection.rollback()
        with self.connect() as connection:
            connection.execute("delete from cluster_handwritten")
            connection.commit()

    def test_the_poller_replaces_the_cluster_list_and_web_only_reads_it(self) -> None:
        # Fas 16 (B206/B211): one row, replaced by update, so no delete grant.
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            self.assertIsNone(db.cluster_list(connection))
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            db.record_cluster_list(connection, ["alpha", "beta"])
            db.record_cluster_list(connection, ["beta", "gamma"])
            connection.commit()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            self.assertEqual(db.cluster_list(connection), ("beta", "gamma"))
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                db.record_cluster_list(connection, ["alpha"])
        with self.connect() as connection:
            connection.execute("delete from cluster_list")
            connection.commit()

    def test_step_7_sees_the_pass_of_a_poller_with_no_cluster(self) -> None:
        # Fas 18 (26-10-13): platform step 7's own query, as the poller, after a
        # pass that recorded no cluster.
        step = (
            Path(__file__).resolve().parents[2] / "install/platform/07-platform-services"
        ).read_text()
        match = re.search(r'"(select count\(\*\) from cluster_list where [^"]*)"', step)
        if match is None:
            self.fail("step 7 has no cluster_list query")
        for existing in (False, True):
            with self.subTest(row_already_there=existing):
                with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
                    if existing:
                        db.record_cluster_list(connection, [])
                        connection.commit()
                    row = connection.execute("select statement_timestamp()::text").fetchone()
                    if row is None:
                        self.fail("no statement_timestamp")
                    connection.commit()
                    db.record_cluster_list(connection, [])
                    connection.commit()
                    query = match.group(1).replace("${started_at}", row[0])
                    counted = connection.execute(query).fetchone()
                    self.assertEqual(counted, (1,))
                with self.connect() as connection:
                    connection.execute("delete from cluster_list")
                    connection.commit()

    def test_a_cluster_catches_up_once_a_pass_begun_after_its_job_is_settled(self) -> None:
        # 0068: the moment the dashboard's spinner may go.
        def finished_job(ago: str) -> None:
            with self.connect() as connection:
                connection.execute(
                    "insert into job (operation, cluster, payload, idempotency_key, state, "
                    "started_at, finished_at) values ('deploy', 'passa', '{}', %s, 'done', "
                    "now() - %s::interval, now() - %s::interval)",
                    (uuid4(), ago, ago),
                )
                connection.commit()

        def catching(within: timedelta = timedelta(minutes=1)) -> list[str]:
            with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
                return db.clusters_catching_up(connection, ["passa", "passb"], within=within)

        def mark(*marks: Any) -> None:
            with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
                for one in marks:
                    one(connection, "passa")
                    connection.commit()

        def forget() -> None:
            with self.connect() as connection:
                connection.execute("delete from job where cluster = 'passa'")
                connection.execute("delete from cluster_pass")
                connection.commit()

        self.addCleanup(forget)
        finished_job("10 minutes")
        self.assertEqual(catching(), [], "a job older than the window is caught up")
        self.assertEqual(catching(timedelta(hours=1)), ["passa"], "never read since")

        finished_job("0 seconds")
        self.assertEqual(catching(), ["passa"])
        mark(db.begin_cluster_pass)
        self.assertEqual(catching(), ["passa"], "begun is not read through")
        mark(db.settle_cluster_pass)
        self.assertEqual(catching(), [])
        mark(db.begin_cluster_pass)
        self.assertEqual(catching(), [], "the next pass running takes nothing back")

        #
        # The pass that was running when the job ended: settled, yet every
        # reading in it may be from before the change.
        #
        finished_job("0 seconds")
        mark(db.settle_cluster_pass)
        self.assertEqual(catching(), ["passa"])
        mark(db.begin_cluster_pass, db.settle_cluster_pass)
        self.assertEqual(catching(), [])

        with (
            self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection,
            self.assertRaises(psycopg.errors.InsufficientPrivilege),
        ):
            db.begin_cluster_pass(connection, "passa")

    def test_the_web_reads_the_record_backwards_and_by_filter(self) -> None:
        """B275: Audit's page, the job's queuer, a drain's setter, and the names that exist."""

        from haprion_ui import auth

        request = uuid4()
        marker = f"audit-probe-{uuid4().hex[:8]}"
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            for actor, action, cluster, request_id, detail in (
                (marker, "login", None, None, {"client_ip": "192.0.2.10"}),
                (marker, "queue_job", "alpha", request, {"operation": "deploy", "job": 1}),
                (
                    marker,
                    "queue_job",
                    "alpha",
                    None,
                    {
                        "operation": "server_state",
                        "object": marker,
                        "state": "drain",
                        "servers": ["192.0.2.10:8080"],
                    },
                ),
                ("worker", "job_finished", "alpha", request, {"job": 1}),
            ):
                db.record_audit_event(
                    connection,
                    actor=actor,
                    action=action,
                    cluster=cluster,
                    request_id=request_id,
                    detail=detail,
                )
            connection.commit()
            mine = db.audit_events(connection, actor=marker)
            in_alpha = db.audit_events(connection, actor=marker, cluster="alpha")
            searched = db.audit_events(connection, search="192.0.2.10:8080")
            page = db.audit_events(connection, actor=marker, limit=1)
            older = db.audit_events(connection, actor=marker, offset=1)
            by_kind = db.audit_events(connection, actor=marker, order="what", descending=False)
            counted = db.audit_count(connection, actor=marker)
            future = db.audit_count(
                connection, actor=marker, since=datetime.now(UTC) + timedelta(days=1)
            )
            queued = db.requested_by(connection, [request, uuid4()])
            drains = db.server_state_events(connection, cluster="alpha", object_name=marker)
        self.assertEqual([event.action for event in mine], ["queue_job", "queue_job", "login"])
        self.assertEqual(len(in_alpha), 2)
        self.assertTrue(any(event.actor == marker for event in searched))
        self.assertEqual([event.action for event in older], ["queue_job", "login"])
        self.assertEqual(len(page), 1)
        self.assertEqual(counted, 3)
        self.assertEqual([event.action for event in by_kind], ["login", "queue_job", "queue_job"])
        self.assertEqual(future, 0)
        self.assertEqual(queued, {request: marker})
        self.assertEqual([event.detail["state"] for event in drains], ["drain"])

        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "insert into app_user (username, password_hash, role) values (%s, %s, 'reader')",
                (marker.upper(), auth.hash_password("a long enough password")),
            )
            connection.commit()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            self.assertIn(marker, db.account_names(connection))

    def test_the_web_keeps_the_status_endpoint_s_list(self) -> None:
        """B274: replaced whole, read back as networks."""

        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            db.set_status_access(
                connection, networks=("192.0.2.10/32", "198.51.100.0/24"), actor="admin"
            )
            connection.commit()
            first = [entry.network for entry in db.status_access(connection)]
            db.set_status_access(connection, networks=("203.0.113.0/24",), actor="admin")
            connection.commit()
            second = [entry.network for entry in db.status_access(connection)]
            #
            # An address that stays keeps who added it (26-10-12); only the
            # new one is the second saver's.
            #
            db.set_status_access(
                connection, networks=("203.0.113.0/24", "192.0.2.20/32"), actor="operator"
            )
            connection.commit()
            kept = {entry.network: entry.added_by for entry in db.status_access(connection)}
            db.set_status_access(connection, networks=(), actor="admin")
            connection.commit()
            emptied = db.status_access(connection)
        self.assertEqual(first, ["192.0.2.10/32", "198.51.100.0/24"])
        self.assertEqual(second, ["203.0.113.0/24"])
        self.assertEqual(kept, {"203.0.113.0/24": "admin", "192.0.2.20/32": "operator"})
        self.assertEqual(emptied, [])

    def test_one_name_s_sign_ins_are_counted_one_at_a_time(self) -> None:
        """Review 2026-10-22, 3-3: the lock the sign-in takes holds a second attempt for
        the same name until the first is written down, and lets another name pass."""

        import threading

        with (
            self.connect("HAPRION_UI_TEST_WEB_ROLE") as first,
            self.connect("HAPRION_UI_TEST_WEB_ROLE") as second,
            self.connect("HAPRION_UI_TEST_WEB_ROLE") as other,
        ):
            db.lock_sign_in(first, username="Operator")
            db.lock_sign_in(other, username="admin")
            done = threading.Event()

            def again() -> None:
                db.lock_sign_in(second, username="operator")
                done.set()
                second.rollback()

            waiting = threading.Thread(target=again)
            waiting.start()
            self.assertFalse(done.wait(timeout=1), "the same name went through at once")
            first.rollback()
            self.assertTrue(done.wait(timeout=10))
            waiting.join(timeout=10)
            other.rollback()

    def test_a_sign_in_s_lock_cannot_meet_the_worker_s_or_the_poller_s(self) -> None:
        """Review 26-10-29, A4: `hashtext` of a name is an int4, and the one-key form took
        it in the singleton locks' space: a name hashed to the worker's key waited 5 s."""

        from haprion_ui import poller, worker

        role = os.environ["HAPRION_UI_TEST_WORKER_ROLE"]
        with (
            psycopg.connect(f"{DSN} user={role}", autocommit=True) as held,
            self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection,
        ):
            self.assertTrue(db.try_singleton_lock(held, worker.WORKER_LOCK_KEY))
            db.lock_sign_in(connection, username="Operator")
            taken = connection.execute(
                "select classid::bigint, objsubid from pg_locks"
                " where locktype = 'advisory' and pid = pg_backend_pid()"
            ).fetchall()
            one_key, two_keys = connection.execute(
                "select pg_try_advisory_xact_lock(%(key)s::integer),"
                " pg_try_advisory_xact_lock(%(space)s::integer, %(key)s::integer)",
                {"key": worker.WORKER_LOCK_KEY, "space": db.SIGN_IN_LOCKS},
            ).fetchone() or (None, None)
            kept = connection.execute("select hashtext('app_user_keep_an_admin')").fetchone()
            connection.rollback()
        self.assertEqual(taken, [(db.SIGN_IN_LOCKS, 2)])
        self.assertEqual((one_key, two_keys), (False, True))
        # The last-admin guard keeps the one-key form, which the baseline's trigger takes as
        # well, on a fixed name whose hash is neither singleton key.
        self.assertNotIn(kept, ((worker.WORKER_LOCK_KEY,), (poller.POLLER_LOCK_KEY,)))

    def test_two_saves_of_the_status_list_at_once_both_finish(self) -> None:
        """Review 2026-10-22, 3-9: both saw the address missing, and the second met the
        unique index - a 500 for somebody saving the same list a moment later."""

        import threading

        errors: list[BaseException] = []
        with (
            self.connect("HAPRION_UI_TEST_WEB_ROLE") as first,
            self.connect("HAPRION_UI_TEST_WEB_ROLE") as second,
        ):
            db.set_status_access(first, networks=("192.0.2.30/32",), actor="admin")

            def save() -> None:
                try:
                    db.set_status_access(second, networks=("192.0.2.30/32",), actor="operator")
                    second.commit()
                except BaseException as error:  # noqa: BLE001 - reported below
                    errors.append(error)

            other = threading.Thread(target=save)
            other.start()
            other.join(timeout=1)
            self.assertTrue(other.is_alive(), "the second save should wait for the first")
            first.commit()
            other.join(timeout=10)
            listed = {entry.network: entry.added_by for entry in db.status_access(first)}
            db.set_status_access(first, networks=(), actor="admin")
            first.commit()

        self.assertEqual(errors, [])
        self.assertEqual(listed, {"192.0.2.30/32": "admin"})

    def test_worker_can_read_jobs_but_not_accounts(self) -> None:
        with (
            self.connect("HAPRION_UI_TEST_WORKER_ROLE") as connection,
            connection.cursor() as cursor,
        ):
            cursor.execute("select id from job limit 0")
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                cursor.execute("select id from app_user limit 0")

    def test_poller_can_write_metrics_but_cannot_read_jobs(self) -> None:
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute("select metric_partition('metric_frontend', current_date)")
        with (
            self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection,
            connection.cursor() as cursor,
        ):
            cursor.execute(
                "insert into metric_frontend "
                "(cluster, node, frontend, owns_vip, uptime_sec, req_tot) "
                "values ('alpha', 'node-a', 'mgd-main-http', true, 60, 1)"
            )
        with (
            self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection,
            connection.cursor() as cursor,
            self.assertRaises(psycopg.errors.InsufficientPrivilege),
        ):
            cursor.execute("select id from job limit 0")

    def test_traffic_log_roles_are_one_way_and_partitions_are_indexed(self) -> None:
        now = datetime.now(UTC).replace(microsecond=0)
        values = (
            b"x" * 32,
            "alpha",
            "node-a",
            now,
            1,
            "192.0.2.10",
            "GET",
            "service.example.com",
            "/health",
            "mgd-main-http",
            "mgd-app-primary",
            "s1",
            200,
            0,
            0,
            1,
            2,
            3,
            42,
        )
        statement = """insert into traffic_log
            (event_id, cluster, node, occurred_at, request_number, client, method, host,
             path, frontend, backend, server, status, request_time, queue_time, connect_time,
             response_time, total_time, bytes)
            values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            on conflict do nothing"""
        with self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection:
            connection.execute(statement, values)
            connection.execute(statement, values)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection, connection.cursor() as cursor:
            cursor.execute(
                "select host, path, status from traffic_log_read "
                "where cluster = 'alpha' and host = 'service.example.com'"
            )
            self.assertEqual(cursor.fetchall(), [("service.example.com", "/health", 200)])
            # A collector that knows nothing of `rule` still writes "no rule" (0050).
            cursor.execute("select rule from traffic_log_read where host = 'service.example.com'")
            self.assertEqual(cursor.fetchall(), [("",)])
            # ... and "nothing found" for the engine's fields (0051).
            cursor.execute(
                "select waf_rules, waf_score from traffic_log_read where host = 'service.example.com'"
            )
            self.assertEqual(cursor.fetchall(), [("", 0)])
            # ... and no engine transaction (0052).
            cursor.execute("select waf_id from traffic_log_read where host = 'service.example.com'")
            self.assertEqual(cursor.fetchall(), [("",)])
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                cursor.execute(statement, values)
        # The web reads the view and nothing of the table itself (the baseline, B369).
        with (
            self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection,
            connection.cursor() as cursor,
            self.assertRaises(psycopg.errors.InsufficientPrivilege),
        ):
            cursor.execute("select host from traffic_log limit 0")
        with (
            self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection,
            connection.cursor() as cursor,
            self.assertRaises(psycopg.errors.InsufficientPrivilege),
        ):
            cursor.execute("select host from traffic_log limit 0")
        with self.connect() as connection, connection.cursor() as cursor:
            suffix = _server_day(connection, now)
            cursor.execute(
                f"select count(*) from traffic_log_{suffix} where event_id = %s"  # noqa: S608 - the test's own literal
                " and occurred_at = %s",
                (b"x" * 32, now),
            )
            self.assertEqual(cursor.fetchone(), (1,), "the row is not in the partition named")
            cursor.execute(
                "select indexname from pg_indexes where tablename = %s order by indexname",
                (f"traffic_log_{suffix}",),
            )
            indexes = {row[0] for row in cursor.fetchall()}
        # The primary key orders by occurred_at already; a second index on it
        # cost a fifth of the index bytes for nothing (migration 0031).
        self.assertNotIn(f"traffic_log_{suffix}_occurred_at", indexes)
        self.assertIn(f"traffic_log_{suffix}_pkey", indexes)
        self.assertIn(f"traffic_log_{suffix}_search", indexes)
        self.assertIn(f"traffic_log_{suffix}_rule", indexes)
        # A small cluster beside a large one, in the page's order (0083).
        self.assertIn(f"traffic_log_{suffix}_cluster", indexes)
        # A client address, on the days that existed and the ones made since (0111).
        self.assertIn(f"traffic_log_{suffix}_client", indexes)
        # The insert time, for `inserted_after` without a `from` (0117).
        self.assertIn(f"traffic_log_{suffix}_inserted", indexes)

    def test_every_traffic_partition_has_a_block_range_index_on_the_insert_time(self) -> None:
        """0117: a client following the log by `inserted_after` asks mostly in vain, and the
        answer to that must not read every row of every day."""

        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                """select c.relname, i.indexdef
                     from pg_inherits h join pg_class c on c.oid = h.inhrelid
                     left join pg_indexes i on i.tablename = c.relname
                                           and i.indexname = c.relname || '_inserted'
                    where h.inhparent = 'traffic_log'::regclass"""
            )
            partitions = cursor.fetchall()
            self.assertTrue(partitions)
            for name, definition in partitions:
                self.assertIsNotNone(definition, name)
                self.assertIn("USING brin (inserted_at)", definition, name)
                # Summarized as rows arrive, not only by a vacuum that never sees the last
                # fifth of a finished day (B469).
                self.assertIn("autosummarize='on'", definition, name)
            # A partition made from now on gets it too.
            cursor.execute("select traffic_log_partition(current_date + 40)")
            made = _first(cursor)
            cursor.execute(
                "select indexdef from pg_indexes where indexname = %s", (f"{made}_inserted",)
            )
            made_definition = _first(cursor)
            self.assertIn("USING brin (inserted_at)", made_definition)
            self.assertIn("autosummarize='on'", made_definition)
            # ... and a question for rows stored after a time, which mostly has none, uses it.
            cursor.execute(
                """insert into traffic_log
                    (event_id, cluster, node, occurred_at, request_number, client, method, host,
                     path, frontend, backend, server, status, request_time, queue_time,
                     connect_time, response_time, total_time, bytes, inserted_at)
                    select sha256(n::text::bytea), 'alpha', 'node-a',
                           current_date + 40 + n * interval '1 second', n, '192.0.2.10', 'GET',
                           'service.example.com', '/', 'f', 'b', 's', 200, 0, 0, 1, 2, 3, 42,
                           current_date + 40 + n * interval '1 second'
                      from generate_series(1, 60000) as n"""
            )
            cursor.execute("analyze traffic_log")
            cursor.execute(
                "explain select event_id from traffic_log_read "
                "where cluster = 'alpha' and occurred_at >= '1970-01-01' "
                "and inserted_at > current_date + 41"
            )
            plan = "\n".join(row[0] for row in cursor.fetchall())
            self.assertIn(f"{made}_inserted", plan)
            connection.rollback()

    def test_an_index_that_exists_without_autosummarize_is_given_it_by_0117(self) -> None:
        """B472, R01: `create index if not exists` leaves an index of the name as it was."""

        path = Path(__file__).resolve().parents[1] / "migrations/versions/0117_no_pool_rollup.py"
        spec = importlib.util.spec_from_file_location("migration_0117", path)
        assert spec is not None and spec.loader is not None  # noqa: S101
        migration = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(migration)
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute("select traffic_log_partition(current_date + 41)")
            made = _first(cursor)
            cursor.execute(f'alter index "{made}_inserted" reset (autosummarize)')
            cursor.execute(
                "select reloptions from pg_class where relname = %s", (f"{made}_inserted",)
            )
            self.assertIsNone(_first(cursor))
            cursor.execute(migration.EXISTING_PARTITIONS)
            cursor.execute(
                "select reloptions from pg_class where relname = %s", (f"{made}_inserted",)
            )
            self.assertEqual(_first(cursor), ["autosummarize=on"])
            connection.rollback()

    def test_0128_indexes_the_host_expression_the_search_asks_and_the_function_holds_it(
        self,
    ) -> None:
        """R04: an expression index is used only for the same expression, byte for byte."""

        path = (
            Path(__file__).resolve().parents[1]
            / "migrations/versions/0128_traffic_search_indexes.py"
        )
        spec = importlib.util.spec_from_file_location("migration_0128", path)
        assert spec is not None and spec.loader is not None  # noqa: S101
        migration = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(migration)
        self.assertEqual(migration.HOST_PART, traffic_logs.HOST_PART)
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "select prosrc from pg_proc where oid = 'public.traffic_log_partition(date)'::regprocedure"
            )
            body = _first(cursor)
        self.assertIn(traffic_logs.HOST_PART.replace("'", "''"), body)
        self.assertEqual(body.count(traffic_logs.HOST_PART.replace("'", "''")), 2)

    def test_retention_summarizes_the_index_of_today_as_its_own_role(self) -> None:
        """B472, R01: autosummarize drops requests under a burst; the run catches up."""

        script = Path(__file__).resolve().parents[2] / "install/platform/bin/haprion-retention"
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute("select traffic_log_partition(current_date)")
            made = _first(cursor)
            cursor.execute(f'alter index "{made}_inserted" reset (autosummarize)')
            cursor.execute(
                """insert into traffic_log
                    (event_id, cluster, node, occurred_at, request_number, client, method, host,
                     path, frontend, backend, server, status, request_time, queue_time,
                     connect_time, response_time, total_time, bytes, inserted_at)
                    select sha256(('summarize' || n)::bytea), 'summarize', 'node-a',
                           current_date + n * interval '1 second', n, '192.0.2.10', 'GET',
                           'service.example.com', '/', 'f', 'b', 's', 200, 0, 0, 1, 2, 3, 42,
                           current_date + n * interval '1 second'
                      from generate_series(1, 2000) as n"""
            )
            connection.commit()
        try:
            run = subprocess.run(  # noqa: S603 - fixed interpreter, the repository's script
                [
                    "/bin/bash",
                    "-c",
                    "dry_run=0; log() { :; }; "
                    'psql_as() { psql -U "$DB_ROLE" -d "$DB_NAME" -qtAX -v ON_ERROR_STOP=1 "$@"; }; '
                    'eval "$(sed -n \'/^traffic_summarize() {/,/^}/p\' "$0")"; traffic_summarize',
                    str(script),
                ],
                env={
                    **os.environ,
                    "DB_ROLE": os.environ["HAPRION_UI_TEST_MIGRATION_ROLE"],
                    "DB_NAME": os.environ["HAPRION_UI_TEST_DATABASE_NAME"],
                    "PGHOST": os.environ["HAPRION_UI_TEST_DATABASE_SOCKET"],
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(run.returncode, 0, run.stderr)
            with self.connect() as connection, connection.cursor() as cursor:
                # Nothing is left for a second look.
                cursor.execute(
                    "select brin_summarize_new_values(%s::regclass)", (f"{made}_inserted",)
                )
                self.assertEqual(_first(cursor), 0)
        finally:
            with self.connect() as connection, connection.cursor() as cursor:
                cursor.execute("delete from traffic_log where cluster = 'summarize'")
                cursor.execute(f'alter index "{made}_inserted" set (autosummarize = on)')
                connection.commit()

    def test_the_web_reads_the_traffic_log_through_a_view_and_holds_nothing_on_the_table(
        self,
    ) -> None:
        """The view shows every column, the insert time last (0083, 0117; the baseline, B369)."""

        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "select attname from pg_attribute"
                " where attrelid = 'traffic_log_read'::regclass and attnum > 0 order by 1"
            )
            shown = [row[0] for row in cursor.fetchall()]
            cursor.execute(
                "select attname from pg_attribute where attrelid = 'traffic_log'::regclass"
                " and attnum > 0 and not attisdropped order by 1"
            )
            columns = [row[0] for row in cursor.fetchall()]
            cursor.execute(
                "select count(*) from information_schema.column_privileges"
                " where table_name = 'traffic_log' and grantee = 'app_web'"
            )
            granted = _first(cursor)
            cursor.execute("select traffic_log_partition(current_date)")
            cursor.execute(
                "select to_regclass('public.' || named)::text, named from"
                " (select 'traffic_log_' || to_char(current_date, 'YYYYMMDD') || '_cluster' as named) as today"
            )
            row = cursor.fetchone()
            connection.rollback()
        self.assertEqual(shown, sorted(columns))
        self.assertEqual(granted, 0)
        if row is None:
            self.fail("the statement returned no row")
        # Today's index, by the name the server's own date gives it.
        self.assertEqual(row[0], row[1])

    def test_a_read_can_be_asked_for_the_rows_stored_after_a_time(self) -> None:
        """T08: a row a node delivers hours late has an old `time` and a new `inserted_at`."""

        now = datetime.now(UTC).replace(microsecond=0)
        occurred = now - timedelta(hours=2)
        with self.connect() as connection:
            connection.execute("select traffic_log_partition(%s::date)", (occurred.date(),))
            for number, (event, stored) in enumerate(
                ((b"o" * 32, now - timedelta(hours=1)), (b"l" * 32, now)), start=1
            ):
                connection.execute(
                    "insert into traffic_log (event_id, cluster, node, occurred_at, "
                    "request_number, client, method, host, path, frontend, backend, server, "
                    "status, request_time, queue_time, connect_time, response_time, "
                    "total_time, bytes, inserted_at) values (%s, 'late-test', 'node-a', %s, %s, "
                    "'192.0.2.10', 'GET', 'late.example.com', '/', 'f', 'b', 's', 200, "
                    "0, 0, 0, 0, 0, 0, %s)",
                    (event, occurred, number, stored),
                )
            connection.commit()

        def forget() -> None:
            with self.connect() as connection:
                connection.execute("delete from traffic_log where cluster = 'late-test'")
                connection.commit()

        self.addCleanup(forget)
        with (
            tempfile.TemporaryDirectory() as temporary,
            self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection,
        ):
            everything = traffic_logs.read_database(
                connection, Path(temporary), ("late-test",), from_at=occurred
            )
            late = traffic_logs.read_database(
                connection,
                Path(temporary),
                ("late-test",),
                from_at=occurred,
                inserted_after=now - timedelta(minutes=30),
            )
        self.assertEqual([entry.request for entry in everything.entries], [2, 1])
        self.assertEqual([entry.request for entry in late.entries], [2])
        self.assertEqual(late.entries[0].inserted_at, now)

    def forget_estimate_rows(self, at: datetime) -> None:
        """The 5000 rows gone: they share `app` with what a later plan test asks."""

        with self.connect() as connection:
            connection.execute(
                "delete from traffic_log where occurred_at = %s and event_id in"
                " (select sha256(('estimate' || i)::bytea) from generate_series(1, 5000) as i)",
                (at,),
            )
            connection.commit()

    def test_the_planner_sees_the_search_index_statistics_for_the_web(self) -> None:
        """Through the view, the web's estimate of a search is the owner's (0083, D1).

        With column grants alone PostgreSQL hides an expression index's
        statistics from the planner, which then guessed a search matches about
        1 % of the rows and read the whole table for one that matched nothing -
        past the web's statement timeout from a week of busy traffic.
        """

        now = datetime.now(UTC).replace(microsecond=0)
        self.addCleanup(self.forget_estimate_rows, now)
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute("select traffic_log_partition((%s::timestamptz)::date)", (now,))
            cursor.execute(
                "insert into traffic_log (event_id, cluster, node, occurred_at, request_number,"
                " client, method, host, path, frontend, backend, server, status, request_time,"
                " queue_time, connect_time, response_time, total_time, bytes)"
                " select sha256(('estimate' || i)::bytea), 'alpha', 'node-a', %s, i,"
                " '192.0.2.10', 'GET', 'app' || i %% 20 || '.example.com',"
                " '/api/v1/items/' || i %% 300, 'f', 'be-' || i %% 10, 's',"
                " 200, 0, 0, 0, 0, 0, 0 from generate_series(1, 5000) as i",
                (now,),
            )
            connection.commit()
            day = _server_day(connection, now)
            cursor.execute(
                #
                # The test's own rows by their event_id: a count by cluster and
                # second, which any other row of that second joins, gave 5001
                # once (26-12-13).
                #
                f"select count(*) from traffic_log_{day} where occurred_at = %s"  # noqa: S608 - the test's own literal
                " and event_id in (select sha256(('estimate' || i)::bytea)"
                " from generate_series(1, 5000) as i)",
                (now,),
            )
            self.assertEqual(cursor.fetchone(), (5000,), "the rows are not in the partition named")
            cursor.execute(f"analyze traffic_log_{day}")
            connection.commit()

        #
        # A short term over repeated values, as hostnames and paths are: there
        # the planner's guess without statistics is furthest from the truth.
        #
        search = "(host || ' ' || path || ' ' || backend) ilike '%zzqx%'"
        partition = f"traffic_log_{day}"

        def estimate(role: str, relation: str) -> int:
            def rows(node: dict[str, Any]) -> int | None:
                if node.get("Relation Name") == partition:
                    return int(node["Plan Rows"])
                return next(
                    (
                        found
                        for child in node.get("Plans", [])
                        if (found := rows(child)) is not None
                    ),
                    None,
                )

            with self.connect(role) as connection, connection.cursor() as cursor:
                statement = f"explain (format json) select host from {relation} where {search}"  # noqa: S608 - fixed literals
                cursor.execute(statement)
                plan: Any = cursor.fetchone()
                found = rows(plan[0][0]["Plan"])
                self.assertIsNotNone(found, f"no scan of {partition}")
                return int(found or 0)

        self.assertEqual(
            estimate("HAPRION_UI_TEST_WEB_ROLE", "traffic_log_read"),
            estimate("HAPRION_UI_TEST_MIGRATION_ROLE", "traffic_log"),
        )

    def test_the_roles_carry_the_limits_the_installation_sets(self) -> None:
        """test-database sets what `02-platform-database` sets, read out of the step (review D2)."""

        step = Path(__file__).resolve().parents[2] / "install/platform/02-platform-database"
        limits = re.findall(
            r'^set_limits "\$(\w+)_USER"\s+"([^"]+)"$', step.read_text(), re.MULTILINE
        )
        self.assertEqual(
            [role for role, _ in limits],
            ["WEB", "WORKER", "POLLER", "COLLECTOR"],
            "the step's shape",
        )
        for role, timeout in limits:
            with (
                self.subTest(role=role),
                self.connect(f"HAPRION_UI_TEST_{role}_ROLE") as connection,
            ):
                self.assertEqual(
                    connection.execute("show statement_timeout").fetchone(), (timeout,)
                )
                self.assertEqual(
                    connection.execute("show idle_in_transaction_session_timeout").fetchone(),
                    ("10s",),
                )

    def test_a_log_query_past_the_web_role_limit_is_cancelled_as_the_503_page_expects(self) -> None:
        """The installation's 5 s limit, held by test-database too, stops a reading (review D2).

        `refusals.database_unavailable` turns `QueryCanceled` into the page that
        says to narrow the filter (U2, `test_database_unavailable`); this is
        the real server raising it for the log page's own query. A lock held
        by another session keeps the query waiting, so the limit is what ends
        it, whatever the table holds.
        """

        with self.connect() as holder:
            holder.execute("lock table traffic_log in access exclusive mode")
            with (
                tempfile.TemporaryDirectory() as temporary,
                self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection,
            ):
                started = datetime.now(UTC)
                with self.assertRaises(psycopg.errors.QueryCanceled):
                    traffic_logs.read_database(connection, Path(temporary), ("alpha",))
                waited = (datetime.now(UTC) - started).total_seconds()
            holder.rollback()
        self.assertGreaterEqual(waited, 4.5)
        self.assertLess(waited, 15)

    def test_a_search_finds_where_a_request_went_as_its_row_says(self) -> None:
        """Review 26-12-12, A1: the stored address by P2-2's rules, today's servers for older rows."""

        now = datetime.now(UTC).replace(microsecond=0)
        rows = (
            (b"a1-ten".ljust(32, b"."), 1, "a1-ten.example.com", "s1", "203.0.113.10:8080"),
            (b"a1-one".ljust(32, b"."), 2, "a1-one.example.com", "s2", "203.0.113.1:80"),
            (b"a1-v6".ljust(32, b"."), 3, "a1-v6.example.com", "s3", "[2001:db8::a1]:443"),
            (b"a1-old".ljust(32, b"."), 4, "a1-old.example.com", "s2", None),
        )
        with self.connect() as connection:
            connection.execute("select traffic_log_partition((%s::timestamptz)::date)", (now,))
        with self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection:
            for event, number, host, server, address in rows:
                connection.execute(
                    "insert into traffic_log (event_id, cluster, node, occurred_at, "
                    "request_number, client, method, host, path, frontend, backend, server, "
                    "status, request_time, queue_time, connect_time, response_time, "
                    "total_time, bytes, server_address) values (%s, 'alpha', 'node-a', %s, %s, "
                    "'192.0.2.10', 'GET', %s, '/', 'f', 'be-a1', %s, 200, "
                    "0, 0, 0, 0, 0, 0, %s) on conflict do nothing",
                    (event, now, number, host, server, address),
                )
        #
        # Today `s1` is another machine than the one its row went to.
        #
        today = {
            ("alpha", "be-a1", "s1"): "203.0.113.99:8080",
            ("alpha", "be-a1", "s2"): "203.0.113.1:80",
            ("alpha", "be-a1", "s3"): "[2001:db8::a1]:443",
        }

        def found(term: str) -> list[str]:
            with (
                tempfile.TemporaryDirectory() as temporary,
                self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection,
            ):
                reading = traffic_logs.read_database(
                    connection,
                    Path(temporary),
                    ("alpha",),
                    substring=term,
                    from_at=now - timedelta(minutes=1),
                    server_addresses=today,
                )
            return sorted(
                entry.host.split(".")[0]
                for entry in reading.entries
                if entry.host.startswith("a1-")
            )

        for term, wanted in (
            ("203.0.113.1", ["a1-old", "a1-one"]),
            ("203.0.113.10", ["a1-ten"]),
            ("203.0.113.99", []),
            ("203.0.113.1:80", ["a1-old", "a1-one"]),
            ("203.0.113.10:80", []),
            ("203.0.113.10:8080", ["a1-ten"]),
            ("2001:db8::a1", ["a1-v6"]),
            ("[2001:DB8::A1]:443", ["a1-v6"]),
            # A network reads today's servers only.
            ("203.0.113.0/24", ["a1-old", "a1-one", "a1-ten"]),
            ("203.0.113", ["a1-old", "a1-one", "a1-ten"]),
            # A row without an address is still one `not` finds.
            ("not 203.0.113.1", ["a1-ten", "a1-v6"]),
        ):
            with self.subTest(term=term):
                self.assertEqual(found(term), wanted)
        #
        # Each form through the day's partial trigram index (0133).
        #
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection, connection.cursor() as cursor:
            cursor.execute("set enable_seqscan = off")
            for condition in (
                "server_address like '203.0.113.1:%'",
                "server_address = '203.0.113.1:80'",
                "server_address ilike '%113.1%'",
            ):
                with self.subTest(condition=condition):
                    cursor.execute(
                        f"explain select 1 from traffic_log_read where {condition}"  # noqa: S608 - fixed literals
                    )
                    plan = "\n".join(row[0] for row in cursor.fetchall())
                    self.assertIn(
                        f"traffic_log_{_server_day(connection, now)}_server_address", plan
                    )

    def test_traffic_rule_is_bounded_and_each_day_indexes_it(self) -> None:
        now = datetime.now(UTC).replace(microsecond=0)
        with self.connect() as connection:
            suffix = _server_day(connection, now)
            with connection.cursor() as cursor:
                cursor.execute("select traffic_log_partition((%s::timestamptz)::date)", (now,))
                with self.assertRaises(psycopg.errors.CheckViolation):
                    cursor.execute(
                        "insert into traffic_log (event_id, cluster, node, occurred_at, "
                        "request_number, client, method, host, path, frontend, backend, server, "
                        "status, request_time, queue_time, connect_time, response_time, "
                        "total_time, bytes, rule) values (%s, 'alpha', 'node-a', %s, 1, "
                        "'192.0.2.10', 'GET', 'h.example.com', '/', 'f', 'b', 's', 200, "
                        "0, 0, 0, 0, 0, 0, %s)",
                        (b"r" * 32, now, "x" * 161),
                    )
            connection.rollback()
        with self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection:
            connection.execute(
                "insert into traffic_log (event_id, cluster, node, occurred_at, "
                "request_number, client, method, host, path, frontend, backend, server, "
                "status, request_time, queue_time, connect_time, response_time, "
                "total_time, bytes, rule) values (%s, 'alpha', 'node-a', %s, 1, "
                "'192.0.2.10', 'GET', 'rule.example.com', '/admin', 'mgd-main-http', 'b', 's', 403, "
                "0, 0, 0, 0, 0, 0, 'block-admin:deny') on conflict do nothing",
                (b"q" * 32, now),
            )
            # A request its client cancelled while the WAF checked it (B434).
            connection.execute(
                "insert into traffic_log (event_id, cluster, node, occurred_at, "
                "request_number, client, method, host, path, frontend, backend, server, "
                "status, request_time, queue_time, connect_time, response_time, "
                "total_time, bytes, rule) values (%s, 'alpha', 'node-a', %s, 2, "
                "'192.0.2.10', 'GET', 'cancelled.example.com', '/thumb', 'f', 'b', '<NOSRV>', 0, "
                "0, 0, -1, -1, 0, 0, 'waf-engine/interrupted:deny') on conflict do nothing",
                (b"c" * 32, now),
            )
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection, connection.cursor() as cursor:
            cursor.execute("select rule from traffic_log_read where host = 'rule.example.com'")
            self.assertEqual(cursor.fetchall(), [("block-admin:deny",)])
        #
        # The WAF page's question and the traffic page's filter (Fas 21).
        #
        with (
            tempfile.TemporaryDirectory() as temporary,
            self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection,
        ):
            hits = traffic_logs.read_database(connection, Path(temporary), ("alpha",), waf="hits")
            none = traffic_logs.read_database(connection, Path(temporary), ("alpha",), waf="none")
            #
            # Read by its host: another test's 5000 rows can share its second,
            # and the newest 500 would then leave it out (26-11-02).
            #
            cancelled = {
                waf: traffic_logs.read_database(
                    connection,
                    Path(temporary),
                    ("alpha",),
                    waf=waf,
                    substring="cancelled.example.com",
                )
                for waf in ("hits", "none")
            }
            # The Requests tab's figure counts the rows the tab lists.
            since = now - timedelta(days=7)
            counted = db.waf_request_count(connection, clusters=("alpha",), since=since)
            elsewhere = db.waf_request_count(connection, clusters=("beta",), since=since)
        self.assertEqual(counted, sum(1 for entry in hits.entries if entry.at >= since))
        self.assertGreaterEqual(counted, 1)
        self.assertEqual(elsewhere, 0)
        self.assertIn(
            ("rule.example.com", "block-admin:deny"), [(e.host, e.rule) for e in hits.entries]
        )
        # A cancelled request is no rule hit: on the traffic page, not on the WAF page.
        self.assertEqual([e.host for e in cancelled["hits"].entries], [])
        self.assertEqual([e.host for e in cancelled["none"].entries], ["cancelled.example.com"])
        #
        # One object's requests (26-10-10): its backend, or its name before any.
        #
        with (
            tempfile.TemporaryDirectory() as temporary,
            self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection,
        ):
            by_name = traffic_logs.read_database(
                connection,
                Path(temporary),
                ("alpha",),
                owned=[
                    traffic_logs.Claim("alpha", (), (), (("mgd-main-http", ("Rule.Example.com",)),))
                ],
            )
            by_backend = traffic_logs.read_database(
                connection,
                Path(temporary),
                ("alpha",),
                owned=[traffic_logs.Claim("alpha", ("b",), ("b",), ())],
            )
            nothing = traffic_logs.read_database(connection, Path(temporary), ("alpha",), owned=[])
        self.assertEqual({entry.host for entry in by_name.entries}, {"rule.example.com"})
        #
        # A subdomain object's (B278): one label under it, less the exact
        # names another object claims there.
        #
        with self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection:
            for index, host in enumerate(
                ("shop.apps.example.com:80", "grafana.apps.example.com", "a.b.apps.example.com")
            ):
                connection.execute(
                    "insert into traffic_log (event_id, cluster, node, occurred_at, "
                    "request_number, client, method, host, path, frontend, backend, server, "
                    "status, request_time, queue_time, connect_time, response_time, "
                    "total_time, bytes, rule) values (%s, 'alpha', 'node-a', %s, %s, "
                    "'192.0.2.10', 'GET', %s, '/', 'mgd-main-http', 'mgd-main-http', '', 403, "
                    "0, 0, 0, 0, 0, 0, '') on conflict do nothing",
                    (bytes([index]) * 32, now, 100 + index, host),
                )
        with (
            tempfile.TemporaryDirectory() as temporary,
            self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection,
        ):
            subdomain = traffic_logs.read_database(
                connection,
                Path(temporary),
                ("alpha",),
                owned=[
                    traffic_logs.Claim(
                        "alpha",
                        (),
                        (),
                        (("mgd-main-http", ("*.apps.example.com", "!grafana.apps.example.com")),),
                    )
                ],
            )
        self.assertEqual({entry.host for entry in subdomain.entries}, {"shop.apps.example.com:80"})
        self.assertTrue(by_backend.entries)
        self.assertTrue(all(entry.backend == "b" for entry in by_backend.entries))
        self.assertEqual(nothing.entries, ())
        self.assertTrue(all(entry.rule for entry in hits.entries))
        # No rule hit: no rule, or a request its client cancelled (B434).
        self.assertTrue(
            all(
                not entry.rule or entry.rule.startswith("waf-engine/interrupted:")
                for entry in none.entries
            )
        )
        self.assertFalse(any(e.rule.startswith("waf-engine/interrupted:") for e in hits.entries))
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "select count(*) from pg_indexes where indexname = %s",
                (f"traffic_log_{suffix}_rule",),
            )
            self.assertEqual(cursor.fetchone(), (1,))
            cursor.execute(
                f"select count(*) from traffic_log_{suffix} where event_id = %s"  # noqa: S608 - the test's own literal
                " and occurred_at = %s",
                (b"q" * 32, now),
            )
            self.assertEqual(cursor.fetchone(), (1,), "the row is not in the partition named")

    def test_waf_findings_are_bounded(self) -> None:
        now = datetime.now(UTC).replace(microsecond=0)
        insert = (
            "insert into traffic_log (event_id, cluster, node, occurred_at, "
            "request_number, client, method, host, path, frontend, backend, server, "
            "status, request_time, queue_time, connect_time, response_time, "
            "total_time, bytes, rule, waf_rules, waf_score) values (%s, 'alpha', 'node-a', %s, 1, "
            "'192.0.2.10', 'GET', %s, '/', 'f', 'b', 's', 403, "
            "0, 0, 0, 0, 0, 0, 'crs:deny', %s, %s) on conflict do nothing"
        )
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute("select traffic_log_partition((%s::timestamptz)::date)", (now,))
            connection.commit()
        for rules, score in (
            ("930120,", 5),  # a trailing comma
            ("93012", 5),  # not six digits
            ("930120;932160", 5),  # another separator
            (",".join(["930120"] * 147), 5),  # beyond the bound
            ("930120", -1),
            ("930120", 100001),
        ):
            with (
                self.subTest(rules=rules[:20], score=score),
                self.connect() as connection,
                self.assertRaises(psycopg.errors.CheckViolation),
            ):
                connection.execute(insert, (b"w" * 32, now, "waf.example.com", rules, score))
        with self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection:
            connection.execute(insert, (b"v" * 32, now, "waf.example.com", "930120,932160", 43))
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection, connection.cursor() as cursor:
            cursor.execute(
                "select waf_rules, waf_score from traffic_log_read where host = 'waf.example.com'"
            )
            self.assertEqual(cursor.fetchall(), [("930120,932160", 43)])

    def test_waf_matches_are_bounded_and_joined(self) -> None:
        now = datetime.now(UTC).replace(microsecond=0)
        insert = (
            "insert into waf_match (event_id, cluster, node, occurred_at, request_id, object, "
            "rule_id, field, matched, path, client) values "
            "(%s, 'alpha', 'node-a', %s, %s, %s, %s, %s, %s, %s, %s) on conflict do nothing"
        )
        good = (
            "shop.0b5e3c1a-7d42-4f0e-9c1b-2a6d8e4f7a90",
            "shop",
            942100,
            "ARGS:q",
            "1' OR 1=1--",
            "/search",
            "192.0.2.10",
        )
        with self.connect() as connection:
            connection.execute("select waf_match_partition((%s::timestamptz)::date)", (now,))
            connection.execute("select traffic_log_partition((%s::timestamptz)::date)", (now,))
            connection.commit()
        for index, value in (
            (0, "has space"),  # request_id
            (0, "A" * 97),
            (1, "Shop"),  # object
            (2, 0),  # rule_id
            (2, 1_000_000),
            (3, "ARGS:q\nsecond"),  # field: no control characters
            (3, "A" * 257),
            (4, "x" * 1025),  # matched
            (5, "/" * 2049),  # path
            (6, "1" * 65),  # client
        ):
            row = list(good)
            row[index] = value
            with (
                self.subTest(column=index, value=str(value)[:20]),
                self.connect() as connection,
                self.assertRaises(psycopg.errors.CheckViolation),
            ):
                connection.execute(insert, (b"w" * 32, now, *row))
        with self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection:
            connection.execute(insert, (b"m" * 32, now, *good))
            connection.execute(insert, (b"m" * 32, now, *good))  # a re-read changes nothing
            connection.execute(
                "insert into traffic_log (event_id, cluster, node, occurred_at, "
                "request_number, client, method, host, path, frontend, backend, server, "
                "status, request_time, queue_time, connect_time, response_time, "
                "total_time, bytes, rule, waf_id) values (%s, 'alpha', 'node-a', %s, 1, "
                "'192.0.2.10', 'GET', 'match.example.com', '/search', 'f', 'b', 's', 200, "
                "0, 0, 0, 0, 0, 0, 'crs:log', %s) on conflict do nothing",
                (b"t" * 32, now, good[0]),
            )
        with (
            self.connect() as connection,
            self.assertRaises(psycopg.errors.CheckViolation),
        ):
            connection.execute(
                "update traffic_log set waf_id = 'has space' where host = 'match.example.com'"
            )
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "select t.path, m.object, m.rule_id, m.field, m.matched from traffic_log t "
                "join waf_match m on m.cluster = t.cluster and m.request_id = t.waf_id "
                "where t.host = 'match.example.com'"
            )
            self.assertEqual(cursor.fetchall(), [("/search", "shop", 942100, "ARGS:q", good[4])])
        #
        # The web reads the hourly findings (0054), not the matches: what a
        # requester sent is no page's (review 2026-10-22, 3-6, 0086).
        #
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection, connection.cursor() as cursor:
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                cursor.execute("select matched from waf_match limit 0")
            connection.rollback()
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                cursor.execute(insert, (b"n" * 32, now, *good))
        with self.connect() as connection, connection.cursor() as cursor:
            old = now.date() - timedelta(days=30)
            cursor.execute("select waf_match_partition(%s::date)", (old,))
            cursor.execute(self.retention_partitions_expired("waf_match"))
            expired = [row[0] for row in cursor.fetchall()]
            self.assertIn(f"waf_match_{old:%Y%m%d}", expired)
            self.assertNotIn(f"waf_match_{now:%Y%m%d}", expired)
            connection.rollback()

    # The WAF page's question as it was asked of the matches themselves until
    # 0054: what the counts kept in advance must answer exactly.
    WAF_FINDINGS_FROM_MATCHES = (
        "select cluster, object, rule_id, field, "
        "       count(distinct request_id)::int, "
        "       count(distinct nullif(client, ''))::int, "
        "       max(occurred_at), "
        "       (array_agg(matched order by occurred_at desc))[1], "
        "       (array_agg(distinct path order by path))[1:20], "
        "       count(distinct path)::int "
        "  from waf_match "
        " where cluster = any(%s) and occurred_at >= %s "
        " group by cluster, object, rule_id, field "
        " order by cluster, object, max(occurred_at) desc"
    )

    def waf_findings_both_ways(self, since: datetime) -> tuple[list[tuple[Any, ...]], ...]:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            kept = [
                (
                    f.cluster,
                    f.object,
                    f.rule_id,
                    f.field,
                    f.requests,
                    f.clients,
                    f.last_seen,
                    f.matched,
                    f.paths,
                    f.path_count,
                )
                for f in db.waf_findings(connection, clusters=["rollup"], since=since)
            ]
        with self.connect() as connection:
            counted = connection.execute(
                self.WAF_FINDINGS_FROM_MATCHES, (["rollup"], since)
            ).fetchall()
        return kept, [tuple(row) for row in counted]

    def test_waf_findings_kept_in_advance_answer_as_the_matches_do(self) -> None:
        """0054: counted as the collector imports, with its repeats, and refilled on upgrade."""

        now = datetime.now(UTC).replace(minute=30, second=0, microsecond=0)
        rows = []
        for number, (hours_ago, request, rule, field, path, client, matched) in enumerate(
            (
                (3, "a", 942100, "ARGS:q", "/search", "192.0.2.10", "old"),
                (3, "b", 942100, "ARGS:q", "/search", "192.0.2.11", "older"),
                (1, "c", 942100, "ARGS:q", "/other", "192.0.2.10", "newest"),
                (1, "c", 920350, "", "/other", "192.0.2.10", "192.0.2.1"),
                (0, "d", 920350, "", "/health", "", "192.0.2.1"),
                (0, "e", 942100, "ARGS:id", "/search", "198.51.100.7", "1 OR 1"),
            )
        ):
            at = now - timedelta(hours=hours_ago, seconds=number)
            rows.append(
                (
                    bytes([number]) * 32,
                    "rollup",
                    "node-a",
                    at,
                    f"shop.{request}",
                    "shop",
                    rule,
                    field,
                    matched,
                    path,
                    client,
                )
            )
        copy = (
            "copy waf_match (event_id, cluster, node, occurred_at, request_id, object, "
            "rule_id, field, matched, path, client) from stdin"
        )
        with self.connect() as connection:
            for day in {row[3].date() for row in rows}:
                connection.execute("select waf_match_partition(%s::date)", (day,))
            connection.commit()
        with self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection:
            # Two imports, and the second read again from an earlier checkpoint.
            for batch in (rows[:4], rows[2:]):
                with connection.cursor() as cursor, cursor.copy(copy) as writer:
                    for row in batch:
                        writer.write_row(row)
                connection.commit()

        since = now - timedelta(days=7)
        kept, counted = self.waf_findings_both_ways(since)
        self.assertEqual(len(counted), 3)
        self.assertEqual(kept, counted)
        by_rule = {(row[2], row[3]): row for row in kept}
        self.assertEqual(by_rule[(942100, "ARGS:q")][4:6], (3, 2))
        self.assertEqual(by_rule[(942100, "ARGS:q")][7], "newest")
        self.assertEqual(by_rule[(920350, "")][5], 1)  # an empty client is no client

        script = Path(__file__).resolve().parents[2] / "install/platform/bin/haprion-retention"
        expired = subprocess.run(  # noqa: S603 - fixed interpreter, the repository's script
            [
                "/bin/bash",
                "-c",
                'eval "$(sed -n \'/^TRAFFIC_KEEP_DAYS=/p;/^where_waf_finding_expired() {/,/^}/p\' "$0")"; '
                "where_waf_finding_expired",
                str(script),
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "insert into waf_finding_path values "
                "('rollup', 'shop', 942100, 'ARGS:q', %s, '/gone', 1, %s, 'x')",
                (now - timedelta(days=30), now - timedelta(days=30)),
            )
            cursor.execute(
                f"select path from waf_finding_path where cluster = 'rollup' and {expired}"  # noqa: S608 - the script's own clause
            )
            self.assertEqual(cursor.fetchall(), [("/gone",)])
            connection.rollback()

    def test_retention_analyzes_every_partitioned_table_and_no_other(self) -> None:
        """Review 2026-10-03, D1: autovacuum never analyzes a partitioned parent."""

        script = Path(__file__).resolve().parents[2] / "install/platform/bin/haprion-retention"
        listed = subprocess.run(  # noqa: S603 - fixed interpreter, the repository's script
            [
                "/bin/bash",
                "-c",
                'eval "$(sed -n \'/^PARTITIONED_TABLES=/p\' "$0")"; printf "%s\\n" "${PARTITIONED_TABLES[@]}"',
                str(script),
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.split()
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "select relname from pg_class where relkind = 'p' "
                "and relnamespace = 'public'::regnamespace order by relname"
            )
            self.assertEqual(sorted(listed), [row[0] for row in cursor.fetchall()])
            for table in listed:
                cursor.execute(f"analyze {table}")  # the names are the schema's own, checked above
            connection.rollback()

    def test_quick_log_report_sums_leaf_statistics_and_sizes_once(self) -> None:
        script = Path(__file__).resolve().parents[2] / "install/platform/bin/haprion-retention"
        for table in ("traffic_log", "waf_match"):
            query = subprocess.run(  # noqa: S603 - fixed interpreter, repository script
                [
                    "/bin/bash",
                    "-c",
                    'eval "$(sed -n \'/^partition_report_query() {/,/^}/p\' "$0")"; '
                    'partition_report_query "$1"',
                    str(script),
                    table,
                ],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            with self.connect() as connection, connection.cursor() as cursor:
                cursor.execute(psycopg.sql.SQL("analyze {}").format(psycopg.sql.Identifier(table)))
                cursor.execute(query)
                actual = cursor.fetchone()
                cursor.execute(
                    "select coalesce(sum(greatest(child.reltuples, 0)), 0)::bigint, "
                    "count(*) filter (where child.reltuples < 0), "
                    "pg_size_pretty(coalesce(sum(pg_total_relation_size(child.oid)), 0)::bigint) "
                    "from pg_inherits join pg_class child on child.oid = inhrelid "
                    "where inhparent = %s::regclass",
                    (table,),
                )
                self.assertEqual(actual, cursor.fetchone())
                self.assertNotIn("count(*) from", query.lower())
                connection.rollback()

    def test_editor_cache_readers_select_the_cluster_before_decoding_documents(self) -> None:
        pairs = (
            (db.record_cluster_objects, db.cluster_objects),
            (db.record_cluster_network, db.cluster_networks),
            (db.record_cluster_history, db.cluster_histories),
            (db.record_cluster_certificates, db.cluster_certificates),
        )
        with self.connect() as connection:
            for writer, reader in pairs:
                for cluster in ("read-alpha", "read-beta"):
                    writer(connection, cluster=cluster, outcome="done", result={"marker": cluster})
                selected = reader(connection, cluster="read-alpha")
                self.assertEqual([row.cluster for row in selected], ["read-alpha"])
                self.assertEqual(selected[0].result, {"marker": "read-alpha"})
                self.assertEqual(reader(connection, cluster="read-absent"), [])
                self.assertTrue(
                    {"read-alpha", "read-beta"}.issubset(
                        {row.cluster for row in reader(connection)}
                    )
                )
            connection.rollback()

    def retention_partitions_expired(self, table: str) -> str:
        """The retention command's own query for a day-partitioned table's expired days."""
        script = Path(__file__).resolve().parents[2] / "install/platform/bin/haprion-retention"
        return subprocess.run(  # noqa: S603 - fixed interpreter, the repository's script
            [
                "/bin/bash",
                "-c",
                'eval "$(sed -n \'/^TRAFFIC_KEEP_DAYS=/p;/^partitions_expired() {/,/^}/p\' "$0")"; '
                'partitions_expired "$1"',
                str(script),
                table,
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout

    def test_collector_copy_is_checkpointed_and_safe_to_repeat(self) -> None:
        now = datetime.now(UTC).replace(microsecond=0)
        record = {
            "schema": 1,
            "at": int(now.timestamp()),
            "request": 77,
            "client": "192.0.2.20",
            "method": "GET",
            "host": "copy.example.com",
            "path": "/ready",
            "frontend": "mgd-main-http",
            "backend": "mgd-app-primary",
            "server": "s1",
            "status": 204,
            "request_time": 0,
            "queue_time": 0,
            "connect_time": 1,
            "response_time": 2,
            "total_time": 3,
            "bytes": 0,
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            part = root / f"alpha--node-a--{now:%Y-%m-%d}.jsonl"
            part.write_text(json.dumps(record, separators=(",", ":")) + "\n")
            target = NodeTarget("alpha", "node-a", "node-a.example.com")
            config = CollectorConfig(
                "svc-logread",
                root / "key",
                root / "known_hosts",
                root,
                root,
                (target,),
                "haprion",
                "/run/postgresql",
            )
            with self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection:
                _ingest_part(config, connection, target, part)
                checkpoint = root / f".{part.name}.database-offset"
                checkpoint.unlink()
                _ingest_part(config, connection, target, part)
            self.assertEqual(int(checkpoint.read_text()), part.stat().st_size)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection, connection.cursor() as cursor:
            cursor.execute("select count(*) from traffic_log_read where host = 'copy.example.com'")
            self.assertEqual(cursor.fetchone(), (1,))

    def test_connection_errors_are_kept_apart_and_held_to_their_limit_per_minute(self) -> None:
        """B570, B575: an error record goes to `connection_error`, at most the limit a minute
        per node over two runs, the rest counted; a timeout's lowercase ending is kept."""

        from haprion import traffic_collector

        now = datetime.now(UTC).replace(second=10, microsecond=0)

        def error(number: int) -> str:
            record = {
                "schema": 1, "node": "node-b", "event": "error", "at": int(now.timestamp()),
                "client": "192.0.2.40", "client_port": 40000 + number, "frontend": "mgd-main-https",
                "address": "192.0.2.1", "port": 443, "name": "app.example.com",
                "error": "SSL handshake failure", "error_code": 34,
                "tls_error": "error:0A0000C1:SSL routines::no shared cipher",
                "handshake_time": 0, "status": 0, "termination": "",
                "offered_versions": "03040303", "offered_ciphers": "AES128-SHA,AES256-SHA",
            }  # fmt: skip
            return json.dumps(record, separators=(",", ":")) + "\n"

        request = {
            "schema": 1, "at": int(now.timestamp()), "request": 78, "client": "192.0.2.41",
            "method": "GET", "host": "timeout.example.com", "path": "/slow",
            "frontend": "mgd-main-http", "backend": "mgd-app-primary", "server": "s1",
            "server_address": "192.0.2.60", "server_port": 8080,
            "status": 504, "request_time": 0, "queue_time": 0, "connect_time": 1,
            "response_time": -1, "total_time": 3, "bytes": 0, "termination": "sH",
        }  # fmt: skip
        limit = 3
        with (
            mock.patch.object(traffic_collector, "CONNECTION_ERRORS_PER_MINUTE", limit),
            tempfile.TemporaryDirectory() as temporary,
        ):
            root = Path(temporary)
            part = root / f"alpha--node-b--{now:%Y-%m-%d}.jsonl"
            part.write_text(
                "".join(error(n) for n in range(2))
                + json.dumps(request, separators=(",", ":"))
                + "\n"
            )
            target = NodeTarget("alpha", "node-b", "node-b.example.com")
            config = CollectorConfig(
                "svc-logread", root / "key", root / "known_hosts", root, root, (target,),
                "haprion", "/run/postgresql",
            )  # fmt: skip
            with self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection:
                window = traffic_collector._database_window(connection, "connection_error")
                self.assertEqual(_ingest_part(config, connection, target, part, None, window), 0)
                # A second run in the same minute: one more fits, two do not.
                with part.open("a") as more:
                    more.write("".join(error(n) for n in range(2, 5)))
                self.assertEqual(_ingest_part(config, connection, target, part, None, window), 0)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection, connection.cursor() as cursor:
            cursor.execute(
                "select client_port, name, tls_error, offered_versions, offered_ciphers"
                " from connection_error_read where node = 'node-b' order by client_port"
            )
            rows = cursor.fetchall()
            self.assertEqual([row[0] for row in rows], [40000, 40001, 40002])
            self.assertEqual(
                rows[0][1:],
                (
                    "app.example.com",
                    "error:0A0000C1:SSL routines::no shared cipher",
                    "03040303",
                    "AES128-SHA,AES256-SHA",
                ),
            )
            cursor.execute(
                "select kept, dropped from connection_error_minute"
                " where cluster = 'alpha' and node = 'node-b' and minute = %s",
                (now.replace(second=0),),
            )
            self.assertEqual(cursor.fetchone(), (3, 2))
            cursor.execute(
                "select termination, server_address from traffic_log_read"
                " where host = 'timeout.example.com'"
            )
            # A1: where it went, as the node logged it.
            self.assertEqual(cursor.fetchone(), ("sH", "192.0.2.60:8080"))
            cursor.execute(
                "select count(*) from traffic_log_read where frontend = 'mgd-main-https'"
            )
            self.assertEqual(cursor.fetchone(), (0,))

    def test_a_part_read_again_does_not_fill_the_minute_with_what_it_stored(self) -> None:
        """D1: stopped between the commit and the file's place, the part is read again;
        its stored errors are not counted again, so a new one still fits."""

        from haprion import traffic_collector

        now = datetime.now(UTC).replace(second=20, microsecond=0)

        def error(number: int) -> str:
            record = {
                "schema": 1, "node": "node-c", "event": "error", "at": int(now.timestamp()),
                "client": "192.0.2.50", "client_port": 41000 + number, "frontend": "mgd-main-https",
                "address": "192.0.2.1", "port": 443, "name": "app.example.com",
                "error": "SSL handshake failure", "error_code": 34, "tls_error": "",
                "handshake_time": 0, "status": 0, "termination": "",
                "offered_versions": "", "offered_ciphers": "",
            }  # fmt: skip
            return json.dumps(record, separators=(",", ":")) + "\n"

        with (
            mock.patch.object(traffic_collector, "CONNECTION_ERRORS_PER_MINUTE", 3),
            tempfile.TemporaryDirectory() as temporary,
        ):
            root = Path(temporary)
            part = root / f"alpha--node-c--{now:%Y-%m-%d}.jsonl"
            part.write_text("".join(error(n) for n in range(2)))
            target = NodeTarget("alpha", "node-c", "node-c.example.com")
            config = CollectorConfig(
                "svc-logread", root / "key", root / "known_hosts", root, root, (target,),
                "haprion", "/run/postgresql",
            )  # fmt: skip
            with self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection:
                window = traffic_collector._database_window(connection, "connection_error")
                _ingest_part(config, connection, target, part, None, window)
                # The place in the file is lost, as after a stop between the two.
                traffic_collector._database_checkpoint(config, part).unlink()
                _ingest_part(config, connection, target, part, None, window)
                # The new one twice in one part, which is one error (review 26-12-23, R50).
                with part.open("a") as more:
                    more.write(error(2) * 2)
                _ingest_part(config, connection, target, part, None, window)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection, connection.cursor() as cursor:
            cursor.execute(
                "select client_port from connection_error_read where node = 'node-c'"
                " order by client_port"
            )
            self.assertEqual([row[0] for row in cursor.fetchall()], [41000, 41001, 41002])
            cursor.execute(
                "select kept, dropped from connection_error_minute"
                " where cluster = 'alpha' and node = 'node-c' and minute = %s",
                (now.replace(second=0),),
            )
            self.assertEqual(cursor.fetchone(), (3, 0))

    def test_the_page_reads_the_connection_errors_through_its_search_and_counts_the_rest(
        self,
    ) -> None:
        """B570: the web's reading of `connection_error_read`, its search and its count."""

        from haprion import traffic_collector

        now = datetime.now(UTC).replace(second=30, microsecond=0)
        records = (
            ("198.51.100.7", "app.example.com", "SSL handshake failure", 34,
             "error:0A0000C1:SSL routines::no shared cipher", 0),
            ("203.0.113.9", "", "Connection closed during SSL handshake", 23, "", 0),
            ("203.0.113.10", "www.example.org", "SSL handshake failure", 34,
             "error:0A000102:SSL routines::unsupported protocol", 0),
            ("192.0.2.77", "", "Success", 0, "", 400),
            ("192.0.2.78", "", "Success", 0, "", 400),
            ("192.0.2.79", "", "Success", 0, "", 400),
        )  # fmt: skip
        lines = "".join(
            json.dumps(
                {
                    "schema": 1,
                    "node": "node-c",
                    "event": "error",
                    "at": int(now.timestamp()) - number,
                    "client": client,
                    "client_port": 41000 + number,
                    "frontend": "mgd-main-https",
                    "address": "192.0.2.1",
                    "port": 443,
                    "name": name,
                    "error": error,
                    "error_code": code,
                    "tls_error": tls,
                    "handshake_time": 1,
                    "status": status,
                    "termination": "",
                    "offered_versions": "",
                    "offered_ciphers": "",
                },
                separators=(",", ":"),
            )  # fmt: skip
            + "\n"
            for number, (client, name, error, code, tls, status) in enumerate(records)
        )
        with (
            mock.patch.object(traffic_collector, "CONNECTION_ERRORS_PER_MINUTE", 4),
            tempfile.TemporaryDirectory() as temporary,
        ):
            root = Path(temporary)
            part = root / f"gamma--node-c--{now:%Y-%m-%d}.jsonl"
            part.write_text(lines)
            target = NodeTarget("gamma", "node-c", "node-c.example.com")
            config = CollectorConfig(
                "svc-logread", root / "key", root / "known_hosts", root, root, (target,),
                "haprion", "/run/postgresql",
            )  # fmt: skip
            with self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection:
                window = traffic_collector._database_window(connection, "connection_error")
                self.assertEqual(_ingest_part(config, connection, target, part, None, window), 0)
            with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:

                def read(**asked: Any) -> traffic_logs.Reading:
                    return traffic_logs.read_connection_errors(
                        connection, root, ("gamma",), **asked
                    )

                def ports(**asked: Any) -> list[int]:
                    return [error.client_port for error in read(**asked).errors]

                everything = read()
                self.assertEqual(
                    [error.client_port for error in everything.errors], [41000, 41001, 41002, 41003]
                )
                self.assertEqual(everything.dropped, 2)
                self.assertEqual(
                    everything.errors[0].happened, "SSL handshake failure · no shared cipher"
                )
                self.assertEqual(everything.errors[3].happened, "400 Bad Request")
                self.assertEqual(ports(substring="203.0.113.0/24"), [41001, 41002])
                self.assertEqual(ports(substring="198.51.100.7"), [41000])
                self.assertEqual(ports(substring='"no shared cipher"'), [41000])
                self.assertEqual(ports(substring="400"), [41003])
                self.assertEqual(ports(substring="unsupported AND www.example"), [41002])
                self.assertEqual(ports(substring="NOT 203.0.113.0/24"), [41000, 41003])
                claim = traffic_logs.Claim(
                    "gamma", (), (), (("mgd-main-https", ("APP.example.com",)),)
                )
                self.assertEqual(ports(owned=[claim]), [41000])
                self.assertEqual(ports(owned=[]), [])
                first = everything.errors[0]
                self.assertEqual(
                    ports(before=(first.at, first.node, first.event)), [41001, 41002, 41003]
                )
                later = now + timedelta(minutes=2)
                self.assertEqual(read(from_at=later).dropped, 0)
                self.assertEqual(read(from_at=now - timedelta(minutes=1), to_at=now).dropped, 2)
                self.assertEqual(read(cluster="alpha").errors, ())
                #
                # Review 26-12-12, K1: the count is by node and minute, so a
                # search or an object has none, and a window that starts in a
                # minute counts that minute.
                #
                self.assertIsNone(read(substring="400").dropped)
                self.assertIsNone(read(owned=[claim]).dropped)
                minute, count = connection.execute(
                    "select minute, dropped from connection_error_minute"
                    " where cluster = 'gamma' and dropped > 0 order by minute desc limit 1"
                ).fetchone() or (now, 0)
                self.assertGreater(count, 0)
                self.assertEqual(
                    read(
                        from_at=minute + timedelta(seconds=30),
                        to_at=minute + timedelta(seconds=59),
                    ).dropped,
                    count,
                )

    def test_the_waf_engine_s_matches_are_stored_once_and_the_cursor_follows(self) -> None:
        """Fas 21 steg 4a: what the collector role may write into waf_match is
        what the parser builds, a repeat of the same journal lines stores
        nothing twice, and the page's role reads it back."""

        at = int(datetime.now(UTC).timestamp()) * 1_000_000 + 250_000
        request_id = f"shop.{uuid4()}"
        match = {
            "client": "192.0.2.30",
            "rule_id": 942100,
            "data": "Matched Data: s&1c found within ARGS:id: 1' OR 1=1--\u0007",
            "uri": "/search?id=1",
            "unique_id": request_id,
        }
        records = [
            {"at": at, "cursor": "s=ab;i=1;b=cd", "message": json.dumps({"match": match})},
            {
                "at": at + 1,
                "cursor": "s=ab;i=2;b=cd",
                "message": json.dumps({"match": match | {"rule_id": 949110}}),
            },
        ]
        raw = (
            json.dumps({"cursor": "s=ab;i=2;b=cd", "eof": True, "reset": False, "sent": 2})
            + "\n"
            + "".join(json.dumps(record) + "\n" for record in records)
        ).encode()
        target = NodeTarget("alpha", "node-a", "node-a.example.com")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = CollectorConfig(
                "svc-logread",
                root / "key",
                root / "known_hosts",
                root,
                root,
                (target,),
                "haprion",
                "/run/postgresql",
            )
            page = _parse_waf_response(raw, target)
            with self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection:
                self.assertEqual(
                    _ingest_waf_pages(config, connection, [(target, page)]), (0, 0, {})
                )
                (root / ".alpha--node-a.waf-cursor").unlink()
                self.assertEqual(
                    _ingest_waf_pages(config, connection, [(target, page)]), (0, 0, {})
                )
            self.assertEqual((root / ".alpha--node-a.waf-cursor").read_text(), "s=ab;i=2;b=cd\n")
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "select object, rule_id, field, matched, path, client, occurred_at "
                "from waf_match where cluster = 'alpha' and request_id = %s",
                (request_id,),
            )
            rows = cursor.fetchall()
        self.assertEqual(len(rows), 1, "949110 is not stored, and the repeat is not either")
        self.assertEqual(
            rows[0][:6], ("shop", 942100, "ARGS:id", "1' OR 1=1--\u0007", "/search", "192.0.2.30")
        )
        self.assertEqual(rows[0][6].microsecond, 250_000)

    def test_a_refused_batch_names_its_constraint_and_not_the_row(self) -> None:
        """Review 2026-10-04 F6: the collector's log says why PostgreSQL refused,
        without quoting the requester's text that DETAIL carries."""

        at = int(datetime.now(UTC).timestamp()) * 1_000_000
        match = {
            "rule_id": 942100,
            "data": "Matched Data: s&1c found within ARGS:id: secret-looking-value",
            "uri": "/search",
            "unique_id": f"shop.{uuid4()}",
        }
        raw = (
            json.dumps({"cursor": "s=ab;i=9;b=cd", "eof": True, "reset": False, "sent": 1})
            + "\n"
            + json.dumps(
                {"at": at, "cursor": "s=ab;i=9;b=cd", "message": json.dumps({"match": match})}
            )
            + "\n"
        ).encode()
        # A cluster name the table's check refuses; the collector takes it from its configuration.
        target = NodeTarget("Not-A-Cluster", "node-a", "node-a.example.com")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = CollectorConfig(
                "svc-logread",
                root / "key",
                root / "known_hosts",
                root,
                root,
                (target,),
                "haprion",
                "/run/postgresql",
            )
            page = _parse_waf_response(raw, target)
            with self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection:
                _, _, refused = _ingest_waf_pages(config, connection, [(target, page)])
        reason = refused[target]
        self.assertIn("waf_match_cluster_shape", reason)
        self.assertIn("(23514)", reason)
        self.assertNotIn("secret-looking-value", reason)

    def test_a_database_restored_on_its_own_gets_back_what_staging_still_holds(self) -> None:
        """Review 2026-09-30, R3, its acceptance case.

        A is imported, the dump is taken, B is imported, and only the database
        goes back to the dump - B's row is gone while staging and its position
        still say B was imported. Replaying brings B back and A stays one row.
        The restore is played by removing B's row as the owner, which is what
        the database looks like afterwards; staging is the collector's own.
        """

        now = datetime.now(UTC).replace(microsecond=0)

        def line(host: str, request: int) -> str:
            return json.dumps(
                {
                    "schema": 1,
                    "at": int(now.timestamp()),
                    "request": request,
                    "client": "192.0.2.21",
                    "method": "GET",
                    "host": host,
                    "path": "/",
                    "frontend": "mgd-main-http",
                    "backend": "mgd-app-primary",
                    "server": "s1",
                    "status": 200,
                    "request_time": 0,
                    "queue_time": 0,
                    "connect_time": 1,
                    "response_time": 2,
                    "total_time": 3,
                    "bytes": 10,
                },
                separators=(",", ":"),
            )

        def count(host: str) -> int:
            with (
                self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection,
                connection.cursor() as cursor,
            ):
                cursor.execute("select count(*) from traffic_log_read where host = %s", (host,))
                row = cursor.fetchone()
                return -1 if row is None else int(row[0])

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            part = root / f"alpha--node-r3--{now:%Y-%m-%d}.jsonl"
            target = NodeTarget("alpha", "node-r3", "node-r3.example.com")
            config = CollectorConfig(
                "svc-logread",
                root / "key",
                root / "known_hosts",
                root,
                root,
                (target,),
                "haprion",
                "/run/postgresql",
            )
            part.write_text(line("a.restore.example.com", 1) + "\n")
            with self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection:
                _ingest_part(config, connection, target, part)
            with part.open("a") as stream:
                stream.write(line("b.restore.example.com", 2) + "\n")
            with self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection:
                _ingest_part(config, connection, target, part)
            with self.connect() as connection, connection.cursor() as cursor:
                cursor.execute("delete from traffic_log where host = 'b.restore.example.com'")
            self.assertEqual(count("b.restore.example.com"), 0)

            with self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection:
                _ingest_part(config, connection, target, part)
            self.assertEqual(count("b.restore.example.com"), 0, "without the replay B stays lost")

            self.assertEqual(forget_database_positions(config), 1)
            with self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection:
                _ingest_part(config, connection, target, part)

        self.assertEqual(count("b.restore.example.com"), 1)
        self.assertEqual(count("a.restore.example.com"), 1)

    def test_an_unusable_record_is_stepped_over_rather_than_wedging_the_stream(self) -> None:
        """One bad line must not stop the good ones, this run or any later one.

        Measured on the real mirror before this was written: three lines out of
        roughly a hundred thousand could not be read - the traffic route's own
        probe record, which carries no timestamp, and two lines an rsyslog
        restart had cut in half. Each of them stopped the import of every node,
        every minute, because the checkpoint never passes the record that
        raised.
        """

        now = datetime.now(UTC).replace(microsecond=0)

        def record(host: str, at: int | None = None) -> str:
            return json.dumps(
                {
                    "schema": 1,
                    "at": int(now.timestamp()) if at is None else at,
                    "request": 91,
                    "client": "192.0.2.21",
                    "method": "GET",
                    "host": host,
                    "path": "/after",
                    "frontend": "mgd-main-http",
                    "backend": "mgd-app-primary",
                    "server": "s1",
                    "status": 200,
                    "request_time": 0,
                    "queue_time": 0,
                    "connect_time": 1,
                    "response_time": 2,
                    "total_time": 3,
                    "bytes": 0,
                },
                separators=(",", ":"),
            )

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            part = root / f"alpha--node-a--{now:%Y-%m-%d}.jsonl"
            #
            # Two more shapes the guard has to own, both found in the review of
            # 2026-09-17: a stamp datetime cannot hold (OSError, ValueError) and
            # a NUL a text column cannot hold (psycopg.DataError for the whole
            # batch). Neither is a CollectorError on its own, and either would
            # stop the import for good.
            #
            part.write_text(
                '{"schema":1,"probe":true}\n'
                + "{not json at all\n"
                + record("stamp.example.com", at=2**62)
                + "\n"
                + record("stamp.example.com", at=10**12)
                + "\n"
                + record("nul\u0000.example.com")
                + "\n"
                + record("skipped.example.com")
                + "\n"
            )
            target = NodeTarget("alpha", "node-a", "node-a.example.com")
            config = CollectorConfig(
                "svc-logread",
                root / "key",
                root / "known_hosts",
                root,
                root,
                (target,),
                "haprion",
                "/run/postgresql",
            )
            with self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection:
                skipped = _ingest_part(config, connection, target, part)
            self.assertEqual(skipped, 5)
            checkpoint = root / f".{part.name}.database-offset"
            self.assertEqual(int(checkpoint.read_text()), part.stat().st_size)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection, connection.cursor() as cursor:
            cursor.execute(
                "select count(*) from traffic_log_read where host = 'skipped.example.com'"
            )
            self.assertEqual(cursor.fetchone(), (1,))

    def test_a_record_still_being_written_is_left_for_the_next_run(self) -> None:
        """The open day grows under the reader; half a line is not damage."""

        now = datetime.now(UTC).replace(microsecond=0)
        body = {
            "schema": 1,
            "at": int(now.timestamp()),
            "request": 92,
            "client": "192.0.2.22",
            "method": "GET",
            "host": "partial.example.com",
            "path": "/tail",
            "frontend": "mgd-main-http",
            "backend": "mgd-app-primary",
            "server": "s1",
            "status": 200,
            "request_time": 0,
            "queue_time": 0,
            "connect_time": 1,
            "response_time": 2,
            "total_time": 3,
            "bytes": 0,
        }
        line = json.dumps(body, separators=(",", ":"))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            part = root / f"alpha--node-a--{now:%Y-%m-%d}.jsonl"
            part.write_text(line[:40])
            target = NodeTarget("alpha", "node-a", "node-a.example.com")
            config = CollectorConfig(
                "svc-logread",
                root / "key",
                root / "known_hosts",
                root,
                root,
                (target,),
                "haprion",
                "/run/postgresql",
            )
            checkpoint = root / f".{part.name}.database-offset"
            with self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection:
                self.assertEqual(_ingest_part(config, connection, target, part), 0)
                self.assertFalse(checkpoint.exists())
                part.write_text(line + "\n")
                self.assertEqual(_ingest_part(config, connection, target, part), 0)
            self.assertEqual(int(checkpoint.read_text()), part.stat().st_size)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection, connection.cursor() as cursor:
            cursor.execute(
                "select count(*) from traffic_log_read where host = 'partial.example.com'"
            )
            self.assertEqual(cursor.fetchone(), (1,))

    def test_the_database_names_the_days_it_can_still_store(self) -> None:
        """The mirror keeps files for longer than the database keeps rows.

        That difference is deliberate - after a restore the mirror is the only
        thing left to replay from - so the collector asks which days exist
        rather than assuming its own window matches the platform's retention.
        """

        with self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection:
            days = _database_days(connection)
        self.assertIn(f"{datetime.now(UTC):%Y%m%d}", days)
        self.assertNotIn("19990101", days)

    def test_the_queue_refuses_an_operation_the_worker_cannot_prepare(self) -> None:
        """0087 (review 2026-10-22, 6-6), for every row since the baseline (B369)."""

        insert = (
            "insert into job (operation, cluster, payload, idempotency_key, state) "
            "values (%s, %s, '{}', %s, 'pending')"
        )
        with self.connect() as connection, connection.cursor() as cursor:
            for retired in ("network_publish", "objects_publish", "cluster_settings_publish"):
                with self.subTest(operation=retired):
                    cursor.execute("savepoint refused")
                    with self.assertRaises(psycopg.errors.CheckViolation):
                        cursor.execute(insert, (retired, "beta", uuid4()))
                    cursor.execute("rollback to savepoint refused")
            cursor.execute(insert, ("dynamic_unblock", "gamma", uuid4()))
            connection.rollback()

    def test_what_nothing_reads_is_not_there(self) -> None:
        """0086 (review 2026-10-22, 3-6, 3-7): no 0023 views, no request index on the
        matches, and no web grant on them."""

        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute("select to_regclass('public.metric_listener') is not null")
            views = _first(cursor)
            cursor.execute(
                "select count(*) from pg_indexes "
                " where tablename like 'waf_match\\_%%' and indexname like '%%\\_request'"
            )
            indexes = int(_first(cursor))
            cursor.execute("select has_table_privilege('app_web', 'waf_match', 'select')")
            web = _first(cursor)
            cursor.execute(
                "select has_column_privilege('app_web', 'waf_match', 'matched', 'select')"
            )
            matched = _first(cursor)
        self.assertEqual((views, indexes > 0, web, matched), (False, False, False, False))

    def test_the_partitions_bounds_are_read_whatever_the_server_s_zone(self) -> None:
        """Review 2026-10-22, 3-4: west of UTC a day partition starts at 05:00Z, and the
        collector chose rows by the partition's name, which is the UTC day."""

        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute("set timezone = 'America/New_York'")
            cursor.execute("select waf_match_partition('2030-01-10')")
            window = _database_window(connection, "waf_match")
            connection.rollback()

        if window is None:
            self.fail("the partitions' bounds were not read")
        self.assertEqual(window[1], datetime(2030, 1, 11, 5, tzinfo=UTC))
        self.assertLess(window[0], datetime.now(UTC))

    def test_a_day_outside_the_window_is_refused_by_postgresql_not_stored(self) -> None:
        """The reason the filter above exists, stated as a measurement.

        A row whose day has no partition does not fail quietly on its own row:
        PostgreSQL refuses it, the transaction is lost, and with it every other
        node's batch in the same run.
        """

        old = datetime(1999, 1, 1, 12, tzinfo=UTC)
        record = {
            "schema": 1,
            "at": int(old.timestamp()),
            "request": 93,
            "client": "192.0.2.23",
            "method": "GET",
            "host": "expired.example.com",
            "path": "/gone",
            "frontend": "mgd-main-http",
            "backend": "mgd-app-primary",
            "server": "s1",
            "status": 200,
            "request_time": 0,
            "queue_time": 0,
            "connect_time": 1,
            "response_time": 2,
            "total_time": 3,
            "bytes": 0,
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            part = root / f"alpha--node-a--{old:%Y-%m-%d}.jsonl"
            part.write_text(json.dumps(record, separators=(",", ":")) + "\n")
            target = NodeTarget("alpha", "node-a", "node-a.example.com")
            config = CollectorConfig(
                "svc-logread",
                root / "key",
                root / "known_hosts",
                root,
                root,
                (target,),
                "haprion",
                "/run/postgresql",
            )
            with (
                self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection,
                self.assertRaises(psycopg.Error),
            ):
                _ingest_part(config, connection, target, part)

    def test_the_mirror_window_follows_the_database_with_one_margin_day(self) -> None:
        """One window, derived - not a second number kept in step by hand.

        The database's own retention decides how far back anything can be read,
        so the manager keeps that many days plus one to replay from after a
        restore. Days beyond it can be neither read nor imported.
        """

        now = datetime.now(UTC)
        with self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection:
            days = _database_days(connection)
        past = sum(1 for day in days if day <= f"{now:%Y%m%d}")
        config = CollectorConfig(
            "svc-logread",
            Path("/nonexistent/key"),
            Path("/nonexistent/known_hosts"),
            Path("/nonexistent/mirror"),
            Path("/nonexistent/staging"),
            (NodeTarget("alpha", "node-a", "node-a.example.com"),),
            os.environ["HAPRION_UI_TEST_DATABASE_NAME"],
            os.environ["HAPRION_UI_TEST_DATABASE_SOCKET"],
        )
        self.assertEqual(_mirror_window(config, now=now), past + 1)

    def test_an_unreachable_database_widens_the_window_rather_than_stopping_the_mirror(
        self,
    ) -> None:
        """Fetching is the part that cannot be caught up later.

        A node drops its own day files on its own schedule, so a run that cannot
        reach the database still has to mirror. It falls back to the wider
        window - the safe direction - and the import phase reports the failure.
        """

        config = CollectorConfig(
            "svc-logread",
            Path("/nonexistent/key"),
            Path("/nonexistent/known_hosts"),
            Path("/nonexistent/mirror"),
            Path("/nonexistent/staging"),
            (NodeTarget("alpha", "node-a", "node-a.example.com"),),
            "haprion_ui_absent",
            "/nonexistent/socket",
        )
        self.assertEqual(_mirror_window(config, now=datetime.now(UTC)), RETENTION_DAYS)

    def test_database_search_uses_boolean_terms_status_and_newest_first(self) -> None:
        with (
            tempfile.TemporaryDirectory() as temporary,
            self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection,
        ):
            reading = traffic_logs.read_database(
                connection,
                Path(temporary),
                ("alpha",),
                status="2xx",
                substring="copy AND ready NOT missing",
            )

        self.assertEqual([entry.host for entry in reading.entries], ["copy.example.com"])
        self.assertEqual(reading.entries[0].path, "/ready")

    def test_database_search_finds_the_text_as_the_files_do(self) -> None:
        """Review 2026-10-20, D1: `_` and `%` were LIKE's wildcards in the database.

        `api_v1` found `/apiXv1` there and not in the files, and `foo\\bar` found
        nothing. A term is text, the same in both readers.
        """

        now = datetime.now(UTC).replace(microsecond=0)
        paths = ["/api_v1", "/apiXv1", "/a%2fb", "/abc2f", "/foo\\bar", "/fooXbar"]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            part = root / f"alpha--node-a--{now:%Y-%m-%d}.jsonl"
            part.write_text(
                "".join(
                    json.dumps(
                        {
                            "schema": 1,
                            "at": int(now.timestamp()),
                            "request": 900 + number,
                            "client": "192.0.2.21",
                            "method": "GET",
                            "host": "literal.example.com",
                            "path": path,
                            "frontend": "mgd-main-http",
                            "backend": "mgd-app-primary",
                            "server": "s1",
                            "status": 200,
                            "request_time": 0,
                            "queue_time": 0,
                            "connect_time": 1,
                            "response_time": 2,
                            "total_time": 3,
                            "bytes": 0,
                        },
                        separators=(",", ":"),
                    )
                    + "\n"
                    for number, path in enumerate(paths)
                )
            )
            target = NodeTarget("alpha", "node-a", "node-a.example.com")
            config = CollectorConfig(
                "svc-logread",
                root / "key",
                root / "known_hosts",
                root,
                root,
                (target,),
                "haprion",
                "/run/postgresql",
            )
            with self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection:
                _ingest_part(config, connection, target, part)
            for search in ("api_v1", "%2f", "foo\\bar", "NOT api_v1", "api_v1 OR %2f"):
                with (
                    self.subTest(search=search),
                    self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection,
                ):
                    reading = traffic_logs.read_database(
                        connection,
                        root,
                        ("alpha",),
                        substring=f"literal.example.com AND ({search})",
                    )
                    expression = traffic_logs._Parser(traffic_logs._tokens(search)).parse()
                    self.assertEqual(
                        sorted(entry.path for entry in reading.entries),
                        sorted(path for path in paths if _contains(expression, path)),
                    )

    def test_a_reload_late_in_a_bucket_keeps_what_came_before_it(self) -> None:
        """2026-10-04: the 30-day graph lost a load test the figures beside it counted.

        One six-hour bucket holds a reload, a burst of traffic and a second
        reload, with the address held briefly by the other node. The graph's
        bucket must be what the stored changes sum to - the same figure the
        card's totals give - in UTC buckets, read by a session in the server's
        local zone.
        """

        day = (datetime.now(UTC) - timedelta(days=2)).replace(
            hour=0, minute=0, second=0, microsecond=0
        )

        def at(hour: int, minute: int, second: int = 0) -> datetime:
            return day + timedelta(hours=hour, minutes=minute, seconds=second)

        rows = [
            # (node, observed_at, uptime_sec, req_tot)
            ("node-a", at(11, 59, 40), 100_000, 500),
            ("node-a", at(12, 5), 10, 0),  # reloaded
            ("node-a", at(12, 44), 2_350, 1_000),
            ("node-a", at(12, 48), 2_590, 29_998),  # the burst
            ("node-b", at(13, 0), 10, 7),
            ("node-b", at(13, 0, 20), 30, 9),
            ("node-a", at(14, 5), 5, 0),  # reloaded again, later in the bucket
            ("node-a", at(17, 59), 14_000, 3),
            ("node-a", at(18, 5), 14_360, 4),
        ]
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.executemany(
                "select metric_partition('metric_frontend', (%s::timestamptz)::date)",
                [(observed,) for _node, observed, _uptime, _count in rows],
            )
            cursor.executemany(
                "insert into metric_frontend "
                "(cluster, node, frontend, observed_at, owns_vip, uptime_sec, req_tot) "
                "values ('reload', %s, 'mgd-main-https', %s, true, %s, %s)",
                rows,
            )
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            connection.execute("set timezone = 'Europe/Stockholm'")
            series = db.read_frontend_series(
                connection,
                cluster="reload",
                frontend="mgd-main-https",
                since=at(6, 0),
                until=at(23, 0),
                width=timedelta(hours=6),
            )
            totals = db.read_frontend_totals(
                connection,
                cluster="reload",
                frontend="mgd-main-https",
                since=at(12, 0),
                until=at(18, 0),
            )
        grid = {
            bucket.at: bucket.counters["req_tot"]
            for bucket in metrics.bucketed(
                series, start=at(6, 0), end=at(23, 0), bucket=timedelta(hours=6)
            )
        }
        # 1 000 + 28 998 + 3 on node-a, 2 on node-b; a reading per bucket said 3.
        self.assertEqual(grid[at(12, 0)], 30_003)
        self.assertEqual(totals.totals[0].value, 30_003)
        self.assertEqual(grid[at(6, 0)], 0)

    def test_every_backend_s_rate_in_one_question(self) -> None:
        """B641: what a cable's width is read from, over every node and pool of the clusters asked for."""

        start = datetime.now(UTC).replace(second=0, microsecond=0) - timedelta(minutes=30)
        rows = [
            # (cluster, node, backend, member, minute, req_tot, bin, bout)
            ("rate-a", "node-a", "shop", "BACKEND", 0, 100, 1_000, 9_000),
            ("rate-a", "node-a", "shop", "BACKEND", 1, 160, 4_000, 18_000),
            ("rate-a", "node-a", "shop", "BACKEND", 2, 220, 7_000, 27_000),
            ("rate-a", "node-a", "shop", "s1", 0, 1, 1, 1),
            ("rate-a", "node-a", "shop", "s1", 2, 9_999, 9_999, 9_999),
            ("rate-a", "node-b", "shop", "BACKEND", 1, 0, 0, 0),
            ("rate-a", "node-b", "shop", "BACKEND", 2, 120, 0, 12_000),
            ("rate-a", "node-a", "idle", "BACKEND", 1, 5, 5, 5),
            ("rate-a", "node-a", "idle", "BACKEND", 2, 5, 5, 5),
            ("rate-b", "node-c", "shop", "BACKEND", 0, 0, 0, 0),
            ("rate-b", "node-c", "shop", "BACKEND", 2, 777, 777, 777),
        ]
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.executemany(
                "select metric_partition('metric_backend_member', (%s::timestamptz)::date)",
                [(start,), (start + timedelta(minutes=2),)],
            )
            cursor.executemany(
                "insert into metric_backend_member "
                "(cluster, node, backend, member, observed_at, req_tot, bin, bout) "
                "values (%s, %s, %s, %s, %s, %s, %s, %s)",
                [
                    (c, n, b, m, start + timedelta(minutes=at), r, i, out)
                    for c, n, b, m, at, r, i, out in rows
                ],
            )
        until = start + timedelta(minutes=2)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            rates = db.read_backend_rates(
                connection, clusters=["rate-a", "rate-none"], since=start, until=until
            )
            self.assertEqual(
                rates,
                {
                    ("rate-a", "shop"): db.BackendRate((6_000 + 18_000 + 12_000) / 120, 2.0),
                    ("rate-a", "idle"): db.BackendRate(0.0, 0.0),
                },
            )
            self.assertEqual(
                db.read_backend_rates(
                    connection, clusters=["rate-a"], since=start, until=until, backends=["idle"]
                ),
                {("rate-a", "idle"): db.BackendRate(0.0, 0.0)},
            )
            self.assertEqual(
                db.read_backend_rates(connection, clusters=[], since=start, until=until), {}
            )

    def test_the_dashboard_sums_every_frontend_the_way_each_card_counts_one(self) -> None:
        """B220, 2026-10-01: one query for the dashboard, the card's own arithmetic.

        Two frontends in `dash-a` - one restarting part way - a frontend in
        `dash-b` that is not asked for, and a node that does not hold the VIP.
        The sum must be the two cards' figures added, so the dashboard and the
        metrics page cannot disagree about what a counter did.
        """

        start = datetime.now(UTC).replace(second=0, microsecond=0) - timedelta(minutes=30)
        rows = [
            # (cluster, node, frontend, minute, owns_vip, uptime, req_tot, bin, bout)
            ("dash-a", "node-a", "mgd-one-http", 0, True, 1000, 100, 10_000, 90_000),
            ("dash-a", "node-a", "mgd-one-http", 1, True, 1060, 160, 16_000, 150_000),
            ("dash-a", "node-a", "mgd-one-http", 2, True, 1120, 200, 20_000, 190_000),
            ("dash-a", "node-a", "mgd-two-http", 0, True, 1000, 5_000, 1_000, 2_000),
            ("dash-a", "node-a", "mgd-two-http", 1, True, 30, 40, 100, 300),
            ("dash-a", "node-a", "mgd-two-http", 2, True, 90, 70, 400, 900),
            ("dash-a", "node-b", "mgd-one-http", 1, False, 500, 9_999, 9_999, 9_999),
            ("dash-a", "node-b", "mgd-one-http", 2, False, 560, 19_999, 19_999, 19_999),
            ("dash-b", "node-c", "mgd-one-http", 0, True, 1000, 0, 0, 0),
            ("dash-b", "node-c", "mgd-one-http", 2, True, 1120, 777, 777, 777),
        ]
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.executemany(
                "select metric_partition('metric_frontend', (%s::timestamptz)::date)",
                [(start,), (start + timedelta(minutes=2),)],
            )
            cursor.executemany(
                "insert into metric_frontend "
                "(cluster, node, frontend, observed_at, owns_vip, uptime_sec, req_tot, bin, bout) "
                "values (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                [
                    (c, n, f, start + timedelta(minutes=m), o, u, r, i, out)
                    for c, n, f, m, o, u, r, i, out in rows
                ],
            )
        until = start + timedelta(minutes=3)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            summed = db.read_traffic_summary(
                connection, clusters=["dash-a"], since=start, until=until
            )
            selected = ["dash-a", "dash-b", "dash-empty"]
            grouped = db.read_traffic_summaries(
                connection, clusters=selected, since=start, until=until
            )
            for name in selected:
                self.assertEqual(
                    grouped[name],
                    db.read_traffic_summary(connection, clusters=[name], since=start, until=until),
                )
            self.assertEqual(
                db.read_traffic_summaries(connection, clusters=[], since=start, until=until), {}
            )
            cards = [
                db.read_frontend_totals(
                    connection, cluster="dash-a", frontend=name, since=start, until=until
                )
                for name in ("mgd-one-http", "mgd-two-http")
            ]
        by_label = {total.label: total for total in summed.totals}
        #
        # mgd-one: 60 + 40 requests. mgd-two restarted at minute 1, so that
        # interval carries what the new process counted (40), then 30 more.
        #
        self.assertEqual(by_label["Requests"].value, 100 + 40 + 30)
        self.assertEqual(
            by_label["Requests"].value,
            sum(next(t.value for t in card.totals if t.label == "Requests") for card in cards),
        )
        self.assertEqual(by_label["Bytes in"].value, 10_000 + 100 + 300)
        self.assertEqual(by_label["Bytes out"].value, 100_000 + 300 + 600)
        self.assertTrue(summed.restarted)

    def test_response_times_leave_out_requests_no_server_answered(self) -> None:
        now = datetime.now(UTC).replace(microsecond=0)
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute("select traffic_log_partition((%s::timestamptz)::date)", (now,))
            cursor.executemany(
                "insert into traffic_log (event_id, cluster, node, occurred_at, request_number, "
                "client, method, host, path, frontend, backend, server, status, request_time, "
                "queue_time, connect_time, response_time, total_time, bytes) values "
                "(%s, %s, 'node-a', %s, %s, '192.0.2.30', 'GET', 'rt.example.com', '/', "
                "'mgd-main-http', 'mgd-app', 's1', 200, 0, 0, 1, %s, 5, 10)",
                [
                    (os.urandom(32), "rt-only", now, number, response)
                    for number, response in enumerate((*range(1, 101), -1, -1, -1))
                ]
                + [(os.urandom(32), "rt-other", now, 500, 99_999)],
            )
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            answered, median, p95 = db.read_response_times(
                connection,
                clusters=["rt-only"],
                since=now - timedelta(minutes=1),
                until=now + timedelta(minutes=1),
            )
            selected = ["rt-only", "rt-other", "rt-empty"]
            grouped = db.read_response_times_by_cluster(
                connection,
                clusters=selected,
                since=now - timedelta(minutes=1),
                until=now + timedelta(minutes=1),
            )
            for name in selected:
                self.assertEqual(
                    grouped[name],
                    db.read_response_times(
                        connection,
                        clusters=[name],
                        since=now - timedelta(minutes=1),
                        until=now + timedelta(minutes=1),
                    ),
                )
            self.assertEqual(
                db.read_response_times_by_cluster(connection, clusters=[], since=now, until=now), {}
            )
        self.assertEqual((answered, median, p95), (100, 50, 95))


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class TheInstallCheckMatchesTheMigrations(unittest.TestCase):
    """`03-verify`'s tables and grants, held against a database at head.

    The step is a second description of the privilege surface on purpose, and
    it is written by hand from what a migration grants. Twice (2026-09-04 and
    2026-09-27, `0039`) it was not, and the gap showed as a failed production
    install after every gate had passed. Read out of the script, so what is
    proved here is the list the install compares with; the list itself is still
    written by hand, never from this test's diff.
    """

    SCRIPT = Path(__file__).resolve().parents[2] / "install/platform/03-verify"

    def expected(self) -> tuple[list[str], list[str]]:
        text = self.SCRIPT.read_text()
        tables = re.search(r"^expected_tables=\$'([^']*)'$", text, re.MULTILINE)
        grants = re.search(
            r"^expected_grants=\$\(cat <<'EOF'\n(.*?)\nEOF$", text, re.MULTILINE | re.DOTALL
        )
        if tables is None or grants is None:
            self.fail("03-verify no longer states its lists in the shape this reads")
        return tables.group(1).split("\\n"), grants.group(1).split("\n")

    def test_the_tables_and_grants_are_the_ones_the_install_step_expects(self) -> None:
        tables, grants = self.expected()
        role = os.environ["HAPRION_UI_TEST_MIGRATION_ROLE"]
        with psycopg.connect(f"{DSN} user={role}") as connection, connection.cursor() as cursor:
            cursor.execute(
                "select c.relname from pg_class c"
                "  join pg_namespace n on n.oid = c.relnamespace"
                " where n.nspname = 'public' and c.relkind in ('r', 'p')"
                "   and not c.relispartition order by 1"
            )
            actual_tables = [name for (name,) in cursor.fetchall()]
            cursor.execute(
                "select grantee, table_name, privilege_type,"
                "       string_agg(column_name, ', ' order by column_name)"
                "  from information_schema.column_privileges"
                " where table_schema = 'public' and grantee like 'app\\_%'"
                " group by grantee, table_name, privilege_type"
                " order by grantee, table_name, privilege_type"
            )
            actual_grants = ["\t".join(row) for row in cursor.fetchall()]

        self.assertEqual(actual_tables, tables)
        self.assertEqual(actual_grants, grants)

    def test_the_worker_may_run_the_claim_probe_as_the_step_runs_it(self) -> None:
        """05-05: the probe is the worker's claim, and the worker's role may run it."""

        from tests.test_verify_claim_probe import verify_probe

        role = os.environ["HAPRION_UI_TEST_WORKER_ROLE"]
        with psycopg.connect(f"{DSN} user={role}") as connection:
            connection.execute(verify_probe())
            connection.rollback()

    def test_the_table_level_grants_are_the_ones_the_step_expects(self) -> None:
        """Review 26-10-24, 05-03: `delete on job` would have passed the column matrix."""

        text = self.SCRIPT.read_text()
        listed = re.search(
            r"^expected_table_grants=\$\(cat <<'EOF'\n(.*?)\nEOF$", text, re.MULTILINE | re.DOTALL
        )
        if listed is None:
            self.fail("03-verify no longer states its table grants in the shape this reads")
        role = os.environ["HAPRION_UI_TEST_MIGRATION_ROLE"]
        with psycopg.connect(f"{DSN} user={role}") as connection, connection.cursor() as cursor:
            cursor.execute(
                "select grantee, table_name, privilege_type"
                "  from information_schema.table_privileges"
                " where table_schema = 'public' and grantee like 'app\\_%'"
                "   and privilege_type in ('DELETE', 'TRUNCATE', 'TRIGGER', 'REFERENCES')"
                " order by grantee, table_name, privilege_type"
            )
            actual = ["\t".join(row) for row in cursor.fetchall()]
        self.assertEqual(actual, listed.group(1).split("\n"))
        evidence = {"job", "audit_event", "login_attempt", "login_unlock"}
        self.assertEqual([line for line in actual if line.split("\t")[1] in evidence], [])

    def test_the_functions_the_roles_may_call_are_the_ones_the_step_expects(self) -> None:
        text = self.SCRIPT.read_text()
        listed = re.search(r"^expected_routines=\$'([^']*)'$", text, re.MULTILINE)
        if listed is None:
            self.fail("03-verify no longer states its function list in the shape this reads")
        expected = [line.replace("\\t", "\t") for line in listed.group(1).split("\\n")]
        role = os.environ["HAPRION_UI_TEST_MIGRATION_ROLE"]
        with psycopg.connect(f"{DSN} user={role}") as connection, connection.cursor() as cursor:
            cursor.execute(
                "select grantee, routine_name, privilege_type"
                "  from information_schema.routine_privileges"
                " where routine_schema = 'public' and grantee like 'app\\_%'"
                " order by grantee, routine_name, privilege_type"
            )
            actual = ["\t".join(row) for row in cursor.fetchall()]
            cursor.execute(
                "select p.proname from pg_proc p join pg_namespace n on n.oid = p.pronamespace"
                " where n.nspname = 'public' and p.prosecdef"
                "   and has_function_privilege('public', p.oid, 'EXECUTE')"
            )
            open_to_all = cursor.fetchall()
        self.assertEqual(actual, expected)
        self.assertEqual(open_to_all, [])

    PROBE = (
        r'^(refuse|allow) "\$(WEB_USER|WORKER_USER|POLLER_USER)"\s+"([^"]+)" \\\n'
        r'\s+"((?:[^"\\]|\\.)*)"'
    )
    ROLES = {
        "WEB_USER": "HAPRION_UI_TEST_WEB_ROLE",
        "WORKER_USER": "HAPRION_UI_TEST_WORKER_ROLE",
        "POLLER_USER": "HAPRION_UI_TEST_POLLER_ROLE",
    }

    def probe_cluster(self, text: str) -> str:
        """The cluster the probes write for, made by the script's own line as it makes it."""

        (line,) = [line for line in text.splitlines() if line.startswith("PROBE_CLUSTER=")]
        library = self.SCRIPT.parent.parent / "lib.sh"
        return subprocess.run(  # noqa: S603 - a fixed shell, the script's own line
            ["/bin/bash", "-c", f'source "{library}"; {line}; printf %s "$PROBE_CLUSTER"'],
            check=True,
            capture_output=True,
            text=True,
        ).stdout

    def run_probe(self, role: str, statement: str) -> bool:
        """Whether the database refused the statement for the role."""

        with psycopg.connect(f"{DSN} user={role}") as connection:
            try:
                connection.execute(statement)
                refused = False
            except psycopg.Error:
                refused = True
            connection.rollback()
        return refused

    def test_what_the_step_says_the_roles_cannot_do_they_cannot_and_what_they_can_they_can(
        self,
    ) -> None:
        text = self.SCRIPT.read_text()
        probes = re.findall(self.PROBE, text, re.MULTILINE)
        self.assertGreater(len(probes), 5)
        # The worker's and the poller's are run as well as the web's: the claim and
        # the search index replacement otherwise run only when someone installs.
        self.assertEqual({who for _, who, _, _ in probes}, set(self.ROLES))
        #
        # `allow` reads its expected answer as $4 under `set -u`: a call with
        # three arguments stops the install step at that line (2026-09-27).
        #
        calls = re.findall(
            r'^allow "[^"]+"\s+"[^"]+" \\\n\s+"(?:[^"\\]|\\.)*"( \\\n\s+"[^"]*")?',
            text,
            re.MULTILINE,
        )
        self.assertTrue(calls)
        self.assertNotIn("", calls, "an allow call without its expected answer")
        #
        # The cluster the probes write for, made by the script's own line, as
        # the script makes it (a fixed `alpha` met a restored queued job). A
        # statement still naming a shell variable is a probe this test would
        # run unexpanded, refused for the wrong reason.
        #
        cluster = self.probe_cluster(text)
        for kind, who, description, statement in probes:
            statement = statement.replace('\\"', '"').replace("${PROBE_CLUSTER}", cluster)
            self.assertNotIn("${", statement, description)
            with self.subTest(who=who, description=description):
                refused = self.run_probe(os.environ[self.ROLES[who]], statement)
                self.assertEqual(refused, kind == "refuse")

    def test_a_refusal_that_inserts_is_refused_for_the_grant_and_nothing_else(self) -> None:
        """Review 26-11-06, S-1: a key, a foreign key or a unique name refused these too.

        With the web role given INSERT, the probe must go through. Were it written
        with a row, the provider's key, a missing account 1 or an existing token
        name would still refuse it, and the probe could not see the grant.
        """

        text = self.SCRIPT.read_text()
        cluster = self.probe_cluster(text)
        tables = {
            "cannot add a provider": "oidc_provider",
            "cannot backdate a session": "app_session",
            "cannot backdate an API token": "api_token",
            "cannot add a feature switch": "feature_switch",
        }
        statements = {
            description: statement.replace('\\"', '"').replace("${PROBE_CLUSTER}", cluster)
            for kind, who, description, statement in re.findall(self.PROBE, text, re.MULTILINE)
            if kind == "refuse" and who == "WEB_USER" and description in tables
        }
        self.assertEqual(set(statements), set(tables))
        web = os.environ["HAPRION_UI_TEST_WEB_ROLE"]
        for description, statement in statements.items():
            table = tables[description]
            with self.subTest(description=description):
                self.assertTrue(self.run_probe(web, statement), "refused without the grant")
                #
                # The grant is given inside a transaction of the server's own
                # superuser and rolled back with it, so the roles' real grants
                # are untouched (a REVOKE would remove the web's column grants too).
                #
                with psycopg.connect(DSN) as admin:
                    admin.execute(f"grant insert on {table} to app_web")
                    admin.execute("set local role app_web")
                    try:
                        admin.execute(statement)
                        refused = False
                    except psycopg.Error:
                        refused = True
                    admin.rollback()
                self.assertFalse(refused, "still refused with the grant given")


def _contains(expression: Any, text: str) -> bool:
    """What a search means, said plainly, for the database's answer to be held to."""

    if isinstance(expression, traffic_logs._Term):
        return expression.value in text
    if isinstance(expression, traffic_logs._Not):
        return not _contains(expression.value, text)
    if isinstance(expression, traffic_logs._And):
        return _contains(expression.left, text) and _contains(expression.right, text)
    return _contains(expression.left, text) or _contains(expression.right, text)


def _server_day(connection: psycopg.Connection[Any], at: datetime) -> str:
    """`at`'s day where the server keeps it, as a partition is named: YYYYMMDD.

    test-database runs the server where its date and UTC's differ for the whole
    run, so a day named by its UTC date is another partition than the row's.
    """

    return str(_first(connection.execute("select to_char(%s::timestamptz, 'YYYYMMDD')", (at,))))


def _first(cursor: psycopg.Cursor) -> Any:
    """The first column of the row the last statement returned, which it must have."""

    row = cursor.fetchone()
    if row is None:
        raise AssertionError("the statement returned no row")
    return row[0]


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class TheMetricTablesKeepWhatTheReaderReads(unittest.TestCase):
    """The metric tables as migrated, held to the lists the node, reader and rollup use.

    Read from the catalogue rather than from a migration's text, so a later
    migration that adds or drops a counter is held here too (the baseline, B369).
    """

    def connect(self) -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ['HAPRION_UI_TEST_MIGRATION_ROLE']}")

    def columns(self, table: str) -> list[tuple[str, str, str, str | None]]:
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "select column_name, data_type, is_nullable, column_default"
                "  from information_schema.columns where table_name = %s order by ordinal_position",
                (table,),
            )
            return [(name, kind, nullable, default) for name, kind, nullable, default in cursor]

    def counters(self, table: str) -> list[str]:
        """The cumulative counters: bigint, and none of uptime, deltas or another source's."""

        other = {"uptime_sec", "floor_uptime_sec", *metrics.DNS_COUNTERS, *metrics.SYSLOG_COUNTERS}
        return [
            name
            for name, kind, _nullable, _default in self.columns(table)
            if kind == "bigint" and not name.startswith("delta_") and name not in other
        ]

    def deltas(self, table: str) -> tuple[str, ...]:
        return tuple(
            name.removeprefix("delta_")
            for name, *_ in self.columns(table)
            if name.startswith("delta_")
        )

    def test_the_tables_store_exactly_what_the_reader_keeps(self) -> None:
        for table in ("metric_frontend", "metric_backend_member"):
            with self.subTest(table=table):
                self.assertEqual(tuple(self.counters(table)), METRIC_COUNTERS)
        names = [name for name, *_ in self.columns("metric_backend_member")]
        self.assertEqual(tuple(n for n in names if n in metrics.DNS_COUNTERS), metrics.DNS_COUNTERS)
        self.assertEqual(
            tuple(n for n in names if n in metrics.SYSLOG_COUNTERS), metrics.SYSLOG_COUNTERS
        )
        self.assertNotIn("dns_latency_us", names)

    def test_the_differences_stored_are_the_ones_the_readers_sum(self) -> None:
        self.assertEqual(self.deltas("metric_frontend"), db.STORED_DELTAS)
        self.assertEqual(self.deltas("metric_frontend_hour_delta"), db.STORED_DELTAS)
        self.assertEqual(self.deltas("metric_backend_member"), db.BACKEND_DELTAS)
        self.assertEqual(self.deltas("metric_backend_hour_delta"), db.BACKEND_DELTAS)
        self.assertEqual(
            (*db.STORED_DELTAS, *metrics.DNS_COUNTERS, *metrics.SYSLOG_COUNTERS), db.BACKEND_DELTAS
        )
        with self.connect() as connection, connection.cursor() as cursor:
            for function, deltas in (
                ("metric_frontend_delta", db.STORED_DELTAS),
                ("metric_backend_member_delta", db.BACKEND_DELTAS),
            ):
                cursor.execute("select pg_get_functiondef(%s::regproc)", (function,))
                body = _first(cursor)
                for counter in deltas:
                    with self.subTest(function=function, counter=counter):
                        self.assertIn(f"delta_{counter}", body)

    def test_every_counter_is_nullable_and_has_no_default(self) -> None:
        """Null is "not applicable"; zero is a measurement. See the node script."""

        for table in ("metric_frontend", "metric_backend_member"):
            for name, kind, nullable, default in self.columns(table):
                if kind == "bigint":
                    with self.subTest(table=table, column=name):
                        self.assertEqual((nullable, default), ("YES", None))

    def test_the_samples_are_partitioned_by_day_with_no_default_partition(self) -> None:
        with self.connect() as connection, connection.cursor() as cursor:
            for table, key in (
                ("metric_frontend", "RANGE (observed_at)"),
                ("metric_backend_member", "RANGE (observed_at)"),
            ):
                cursor.execute("select pg_get_partkeydef(%s::regclass)", (table,))
                self.assertEqual(_first(cursor), key)
                cursor.execute(
                    "select count(*) from pg_inherits i join pg_class c on c.oid = i.inhrelid"
                    " where i.inhparent = %s::regclass"
                    "   and pg_get_expr(c.relpartbound, c.oid) = 'DEFAULT'",
                    (table,),
                )
                self.assertEqual(_first(cursor), 0)
            with self.assertRaisesRegex(psycopg.errors.RaiseException, "not a metric table"):
                cursor.execute("select metric_partition('job', current_date)")

    def test_one_poll_is_one_instant_and_a_cache_keeps_the_statement_clock(self) -> None:
        """`executemany` sends a statement per row; the rows of one poll are one reading."""

        observed = {
            table: next(d for name, _k, _n, d in self.columns(table) if name == "observed_at")
            for table in ("metric_frontend", "metric_backend_member", "cluster_status")
        }
        self.assertEqual(observed["metric_frontend"], "transaction_timestamp()")
        self.assertEqual(observed["metric_backend_member"], "transaction_timestamp()")
        self.assertNotEqual(observed["cluster_status"], "transaction_timestamp()")

    def test_the_poller_writes_samples_and_never_their_time_and_nobody_changes_one(self) -> None:
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "select table_name, column_name, grantee, privilege_type"
                "  from information_schema.column_privileges"
                " where table_name in ('metric_frontend', 'metric_backend_member')"
                "   and grantee like 'app\\_%%'"
            )
            granted = set(cursor.fetchall())
            cursor.execute(
                "select table_name, privilege_type from information_schema.table_privileges"
                " where table_name like 'metric\\_%%' and grantee like 'app\\_%%'"
                "   and privilege_type in ('DELETE', 'UPDATE', 'TRUNCATE')"
            )
            changed = cursor.fetchall()
        self.assertEqual(changed, [])
        writes = {(t, c, g, k) for t, c, g, k in granted if k != "SELECT"}
        self.assertTrue(writes)
        self.assertEqual({(g, k) for _t, _c, g, k in writes}, {("app_poller", "INSERT")})
        self.assertEqual({t for t, *_ in writes}, {"metric_frontend", "metric_backend_member"})
        self.assertNotIn("observed_at", {c for _t, c, *_ in writes})

    def test_there_is_no_hourly_pool_rollup(self) -> None:
        """0117: nothing read it, and the retention command rolled it up every night for a year.

        The cards read the hourly sums (`*_hour_delta`, 31 days) and the raw
        samples (7 days).
        """

        with self.connect() as connection, connection.cursor() as cursor:
            for table in ("metric_backend_hour", "metric_rollup_state"):
                cursor.execute("select to_regclass(%s)", (table,))
                self.assertIsNone(_first(cursor), table)
            cursor.execute("select count(*) from pg_proc where proname = 'metric_month_partition'")
            self.assertEqual(_first(cursor), 0)
            cursor.execute(
                "select count(*) from pg_class where relname like 'metric\\_backend\\_hour\\_2%'"
            )
            self.assertEqual(_first(cursor), 0, "a monthly partition of the rollup is left behind")


@unittest.skipUnless(DSN, "integration database is not configured")
class VirtualPatchesInTheDatabase(unittest.TestCase):
    """B628, 0139: the poller's rows, and a match kept under its patch's name."""

    def connect(self, role_variable: str) -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[role_variable]}")

    def setUp(self) -> None:
        self.now = datetime.now(UTC).replace(minute=0, second=0, microsecond=0) - timedelta(
            minutes=30
        )
        self.addCleanup(self.forget)
        with self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection:
            connection.execute("select waf_match_partition((%s::timestamptz)::date)", (self.now,))
            connection.execute("select traffic_log_partition((%s::timestamptz)::date)", (self.now,))
            connection.commit()

    def forget(self) -> None:
        with self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection:
            for table in ("waf_match", "waf_finding_path", "waf_finding_client", "traffic_log"):
                connection.execute(f"delete from {table} where cluster = 'service-demo'")  # noqa: S608 - fixed names
            connection.execute("delete from vpatch_state")
            connection.execute("delete from vpatch_source_state")
            connection.execute("delete from vpatch_rule")
            connection.commit()

    def match(
        self, connection: psycopg.Connection, *, rule: int, patch: str, client: str = "192.0.2.1"
    ) -> None:
        connection.execute(
            "insert into waf_match (event_id, cluster, node, occurred_at, request_id, object, "
            "rule_id, field, matched, path, client, patch) values "
            "(%s, 'service-demo', 'node-a', %s, %s, 'shop', %s, 'REQUEST_URI', '/x', '/x', %s, %s)",
            (os.urandom(32), self.now, f"shop.v.{uuid4()}", rule, client, patch),
        )

    def source(self, name: str = "cves", **changed: Any) -> db.VpatchSource:
        fields: dict[str, Any] = {
            "source": name,
            "url": "https://hub.example.com/",
            "every_hours": 4,
            "attempted_at": self.now,
            "fetched_at": self.now,
            "failed_at": None,
            "failure": "",
            "error": "",
            "version": "17.8",
            "taken_at": self.now,
            "patches": 2,
            "alone": 1,
            "held_at": None,
            "held_version": "",
            "held_patches": 0,
        }
        return db.VpatchSource(**fields | changed)

    def state(self, **changed: Any) -> db.VpatchState:
        fields: dict[str, Any] = {
            "enabled": True,
            "failed_at": None,
            "error": "",
            "version": "17.8",
            "taken_at": self.now,
            "patches": 2,
            "rules": 3,
            "seen_at": self.now,
            "sources": (self.source(), self.source("wordpress", every_hours=12)),
        }
        return db.VpatchState(**fields | changed)

    def test_the_poller_s_reading_is_the_web_s_and_patches_left_out_stay(self) -> None:
        rules = [
            db.VpatchRule("vpatch-env-access", "Environment File - Exposure", "Access to .env", []),
            db.VpatchRule(
                "vpatch-CVE-2026-0001", "Shop - RCE", "One thing", ["CVE-2026-0001"], self.now
            ),
        ]
        failed = self.source(failed_at=self.now, failure="source", error="x", held_at=self.now)
        later = self.state(failed_at=self.now, error="not together", sources=(failed,))
        with (
            self.connect("HAPRION_UI_TEST_POLLER_ROLE") as poller_connection,
            self.connect("HAPRION_UI_TEST_WEB_ROLE") as web,
        ):
            self.assertIsNone(db.vpatch_state(web))
            web.rollback()
            db.record_vpatch(poller_connection, self.state(), rules)
            poller_connection.commit()
            self.assertEqual(db.vpatch_state(web), self.state())
            web.rollback()
            db.record_vpatch(poller_connection, later, None)
            poller_connection.commit()
            self.assertEqual(db.vpatch_state(poller_connection), later)
            self.assertEqual(db.vpatch_state(web), later)
            self.assertEqual(db.vpatch_rules(web), rules[::-1])
            db.record_vpatch(poller_connection, self.state(version="17.9"), rules[:1])
            poller_connection.commit()
            self.assertEqual([rule.name for rule in db.vpatch_rules(web)], ["vpatch-env-access"])

    def test_a_patch_s_matches_are_one_finding_by_its_name_beside_the_rule_set_s(self) -> None:
        with self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection:
            self.match(connection, rule=0, patch="vpatch-CVE-2026-0001")
            self.match(connection, rule=0, patch="vpatch-CVE-2026-0001", client="192.0.2.2")
            self.match(connection, rule=0, patch="vpatch-env-access")
            self.match(connection, rule=942100, patch="")
            for index, (rule, waf_id) in enumerate(
                (("vpatch:deny", f"shop.v.{uuid4()}"), ("crs:deny", f"shop.p1.{uuid4()}"))
            ):
                connection.execute(
                    "insert into traffic_log (event_id, cluster, node, occurred_at, request_number, "
                    "client, method, host, path, frontend, backend, server, status, request_time, "
                    "queue_time, connect_time, response_time, total_time, bytes, rule, waf_id) values "
                    "(%s, 'service-demo', 'node-a', %s, %s, '192.0.2.1', 'GET', 'shop.example.com', '/x', "
                    "'f', 'b', 's', 403, 0, 0, 0, 0, 0, 0, %s, %s)",
                    (os.urandom(32), self.now, index, rule, waf_id),
                )
            connection.commit()
        since = self.now - timedelta(hours=1)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as web:
            found = db.waf_findings(web, clusters=["service-demo"], since=since)
            verdicts = db.waf_verdicts(web, clusters=["service-demo"], since=since)
            asked: dict[str, Any] = {
                "cluster": "service-demo", "object_": "shop", "rule_id": 0, "field": "request_uri",
                "since": since,
            }  # fmt: skip
            self.assertEqual(db.waf_finding_matched(web, **asked, patch="vpatch-env-access"), "/x")
            self.assertEqual(db.waf_finding_matched(web, **asked, patch="vpatch-other"), "")
        self.assertEqual(
            sorted((row.rule_id, row.patch, row.requests, row.clients) for row in found),
            [
                (0, "vpatch-CVE-2026-0001", 2, 2),
                (0, "vpatch-env-access", 1, 1),
                (942100, "", 1, 1),
            ],
        )
        self.assertEqual(verdicts, {("service-demo", "shop"): (2, 1)})

    def test_many_patches_do_not_push_a_rule_out_of_the_list(self) -> None:
        with self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection:
            self.match(connection, rule=942100, patch="")
            for number in range(3):
                self.match(connection, rule=0, patch=f"vpatch-CVE-2026-000{number}")
            connection.commit()
        with (
            self.connect("HAPRION_UI_TEST_WEB_ROLE") as web,
            mock.patch("haprion_ui.db.waf.WAF_FINDING_LIMIT", 2),
        ):
            found = db.waf_findings(
                web, clusters=["service-demo"], since=self.now - timedelta(hours=1)
            )
        self.assertEqual([row.rule_id for row in found if not row.patch], [942100])
        self.assertEqual(sum(bool(row.patch) for row in found), 2)
        self.assertTrue(found.truncated)

    def test_a_match_is_a_rule_s_or_a_patch_s_never_neither_or_both(self) -> None:
        for rule, patch in ((0, ""), (942100, "vpatch-env-access"), (0, "env-access")):
            with (
                self.subTest(rule=rule, patch=patch),
                self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection,
                self.assertRaises(psycopg.errors.CheckViolation) as refused,
            ):
                self.match(connection, rule=rule, patch=patch)
            self.assertIn("waf_match_rule_id_range", str(refused.exception))


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class TheQueueCarriesCertificateJobs(unittest.TestCase):
    """Migration 0024: a job whose scope is a certificate rather than a cluster.

    The constraints are the point. A cluster operation without a cluster and a
    certificate operation with one are both refused by the database, so a
    process that has been talked into queueing a job whose cluster column means
    nothing fails before a worker ever claims the row.
    """

    def connect(self, role_variable: str = "HAPRION_UI_TEST_MIGRATION_ROLE") -> psycopg.Connection:
        role = os.environ[role_variable]
        return psycopg.connect(f"{DSN} user={role}")

    def setUp(self) -> None:
        self.connection = self.connect()
        self.addCleanup(self.connection.close)
        with self.connection.cursor() as cursor:
            cursor.execute("delete from job")
        self.connection.commit()

    def queue(self, operation: str, cluster: str | None, **payload: Any) -> db.Job:
        return db.queue_job(
            self.connection,
            operation=operation,
            cluster=cluster,
            payload=payload,
            idempotency_key=uuid4(),
        )

    def finish(self, job: db.Job) -> None:
        with self.connection.cursor() as cursor:
            cursor.execute(
                "update job set state = 'done', outcome = 'done', finished_at = now() "
                " where id = %(id)s",
                {"id": job.id},
            )
        self.connection.commit()

    def test_a_certificate_job_is_queued_with_no_cluster(self) -> None:
        job = self.queue("cert_publish", None, certificates=["example.com"])

        self.assertIsNone(job.cluster)
        self.assertEqual(job.operation, "cert_publish")

    def test_a_certificate_job_carrying_a_cluster_is_refused(self) -> None:
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.queue("cert_publish", "alpha")

    def test_a_profile_s_apply_jobs_are_found_behind_any_number_of_newer_jobs(self) -> None:
        """2026-09-18: the form read the newest twenty of every kind and lost the apply job."""

        # One certificate job at a time: each is finished before the next is
        # queued, the way the worker leaves them.
        applied = self.queue("dns_profile_apply", None, profile="cf-main", revision=1)
        self.finish(applied)
        for index in range(25):
            self.finish(self.queue("cert_publish", None, certificates=[f"cert-{index}.example"]))

        recent = db.recent_jobs(self.connection)
        self.assertNotIn(applied.id, [job.id for job in recent])
        found = db.operation_jobs(self.connection, "dns_profile_apply")
        self.assertEqual([job.id for job in found], [applied.id])
        self.assertEqual(db.operation_jobs(self.connection, "ndes_profile_apply"), [])

    def test_a_cluster_s_job_in_flight_is_read_behind_any_number_of_newer_jobs(self) -> None:
        """Review 2026-10-22, 1B-4: a pending deploy older than the newest twenty was not
        in the list every page reads the busy badge from - the cluster looked idle and
        its buttons were refused by the queue."""

        from haprion_ui import jobs

        deploying = self.queue("deploy", "alpha")
        for index in range(25):
            self.finish(self.queue("cert_publish", None, certificates=[f"cert-{index}.example"]))

        recent = db.recent_jobs(self.connection)

        self.assertIn(deploying.id, [job.id for job in recent])
        self.assertEqual(len(recent), 21)
        self.assertIn("alpha", jobs.in_flight(recent, writes=True))
        self.assertEqual([job.id for job in db.recent_jobs(self.connection, cluster="beta")], [])

    def leave_no_jobs(self) -> None:
        """Jobs in flight would be another test's busy cluster."""

        with self.connection.cursor() as cursor:
            cursor.execute("delete from job")
        self.connection.commit()

    def test_the_api_lists_a_cluster_s_jobs_by_state_and_reads_one_by_its_id(self) -> None:
        """B416: the web role reads exactly `limit` rows, in a state, of the clusters named."""

        self.addCleanup(self.leave_no_jobs)
        first = self.queue("deploy", "alpha")
        self.finish(first)
        second = self.queue("deploy", "alpha")
        other = self.queue("deploy", "beta")
        certificate = self.queue("cert_publish", None, certificates=["example.com"])
        self.finish(certificate)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as web:
            everything = db.listed_jobs(web, limit=10)
            self.assertEqual(
                [job.id for job in everything], [certificate.id, other.id, second.id, first.id]
            )
            self.assertEqual(
                [job.id for job in db.listed_jobs(web, clusters=["alpha"], limit=10)],
                [second.id, first.id],
            )
            self.assertEqual(
                [job.id for job in db.listed_jobs(web, clusters=["alpha", "beta"], limit=2)],
                [other.id, second.id],
            )
            self.assertEqual(
                [job.id for job in db.listed_jobs(web, state="done", limit=10)],
                [certificate.id, first.id],
            )
            self.assertEqual(db.listed_jobs(web, clusters=["gamma"], limit=10), [])
            found = db.job_by_id(web, second.id)
            self.assertEqual(
                (found and found.id, found and found.cluster, found and found.state),
                (second.id, "alpha", "pending"),
            )
            self.assertIsNone(db.job_by_id(web, certificate.id + 1000))

    def ran(self, job: db.Job, *, began: timedelta, took: timedelta, state: str = "done") -> None:
        """Set a job as having run `began` ago for `took`, ending in `state`."""

        with self.connection.cursor() as cursor:
            cursor.execute(
                "update job set state = %(state)s, outcome = %(state)s, "
                "       started_at = now() - %(began)s, "
                "       finished_at = now() - %(began)s + %(took)s "
                " where id = %(id)s",
                {"id": job.id, "state": state, "began": began, "took": took},
            )
        self.connection.commit()

    def test_a_receiver_s_fetch_moves_only_forward_and_the_web_reads_it(self) -> None:
        """B498, 0118: the poller writes the newest fetch; an older one changes only seen_at."""

        def clear() -> None:
            with self.connection.cursor() as cursor:
                cursor.execute("delete from receiver_fetch")
            self.connection.commit()

        self.addCleanup(clear)
        early = datetime(2026, 11, 8, 6, 0, tzinfo=UTC)
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as poller_connection:
            db.record_receiver_fetches(
                poller_connection, {"lb-02.example.net": early}, seen_at=early
            )
            db.record_receiver_fetches(
                poller_connection,
                {"lb-02.example.net": early - timedelta(days=1), "192.0.2.40": early},
                seen_at=early + timedelta(minutes=1),
            )
            poller_connection.commit()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as web:
            found = db.receiver_fetches(web)

        self.assertEqual(found, {"lb-02.example.net": early, "192.0.2.40": early})

    def test_an_acceptance_on_protection_review_is_the_web_s(self) -> None:
        """0122 (B517, 12): accept, accept again, undo, forget; the view's one row; the web's alone."""

        def clear() -> None:
            with self.connection.cursor() as cursor:
                cursor.execute("delete from protection_review_ack")
                cursor.execute("delete from protection_review_view")
            self.connection.commit()

        self.addCleanup(clear)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as web:
            self.assertEqual(db.review_state(web), ({}, db.ReviewView()))
            db.accept_review(
                web, cluster="alpha", subject="shop", weaknesses=["waf-off"], actor="admin"
            )
            db.accept_review(
                web,
                cluster="alpha",
                subject="shop",
                weaknesses=["no-rate-limit", "waf-off"],
                actor="operator",
            )
            db.accept_review(
                web, cluster="alpha", subject="old", weaknesses=["advanced"], actor="admin"
            )
            db.set_review_view(
                web,
                db.ReviewView(show_clean=False, hidden_clusters=frozenset({"beta"})),
                actor="admin",
            )
            db.set_review_view(
                web,
                db.ReviewView(show_clean=False, hidden_clusters=frozenset({"beta", "gamma"})),
                actor="admin",
            )
            db.forget_review_acks(web, {("alpha", "old")})
            web.commit()
            acks, view = db.review_state(web)
            self.assertFalse(db.undo_review(web, cluster="alpha", subject="old"))
            with self.assertRaises(psycopg.errors.CheckViolation):
                db.accept_review(web, cluster="alpha", subject="x", weaknesses=[], actor="admin")
            web.rollback()
            self.assertTrue(db.undo_review(web, cluster="alpha", subject="shop"))
            web.commit()
            self.assertEqual(db.review_state(web)[0], {})

        self.assertEqual(list(acks), [("alpha", "shop")])
        self.assertEqual(acks["alpha", "shop"].weaknesses, {"no-rate-limit", "waf-off"})
        self.assertEqual(acks["alpha", "shop"].accepted_by, "operator")
        self.assertEqual(view, db.ReviewView(False, frozenset({"beta", "gamma"})))
        for role in ("HAPRION_UI_TEST_POLLER_ROLE", "HAPRION_UI_TEST_WORKER_ROLE"):
            with (
                self.connect(role) as other,
                self.assertRaises(psycopg.errors.InsufficientPrivilege),
            ):
                db.review_state(other)

    def test_the_sources_the_fetches_are_read_from_keep_their_first_reading(self) -> None:
        """0121: the poller writes a source once and moves only read_at; the web reads it."""

        def clear() -> None:
            with self.connection.cursor() as cursor:
                cursor.execute("delete from receiver_witness")
            self.connection.commit()

        self.addCleanup(clear)
        first = datetime(2026, 11, 8, 6, 0, tzinfo=UTC)
        later = first + timedelta(hours=1)
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as poller_connection:
            db.record_receiver_witnesses(poller_connection, ["journal"], read_at=first)
            db.record_receiver_witnesses(
                poller_connection, ["journal", "access_log"], read_at=later
            )
            poller_connection.commit()
            with self.assertRaises(psycopg.errors.CheckViolation):
                db.record_receiver_witnesses(poller_connection, ["somewhere"], read_at=later)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as web:
            found = db.receiver_witnesses(web)
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                db.record_receiver_witnesses(web, ["journal"], read_at=later)

        self.assertEqual(found, {"journal": first, "access_log": later})

    def test_a_blocklist_is_saved_by_the_web_fenced_on_its_revision(self) -> None:
        """B500, 0119: insert, the next revision with the box kept or replaced, and a stale save refused."""

        def clear() -> None:
            with self.connection.cursor() as cursor:
                cursor.execute("delete from blocklist")
                cursor.execute("delete from blocklist_state")
                cursor.execute("delete from job")
            self.connection.commit()

        self.addCleanup(clear)
        fields: dict[str, Any] = {
            "name": "community",
            "description": "",
            "url": "https://lists.example.com/community.txt",
            "auth": "bearer",
            "username": "",
            "every_hours": 24,
            "excepts": ("192.0.2.10/32", "partner-sites"),
            "key_id": "0123456789abcdef",
            "ciphertext": b"b" * 64,
            "keep_secret": False,
            "actor": "admin",
        }
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as web:
            first = db.save_blocklist(web, previous=None, revision=1, **fields)
            web.commit()
            with self.assertRaises(db.BlocklistChanged):
                db.save_blocklist(web, previous=None, revision=2, **fields)
            kept = db.save_blocklist(
                web,
                previous=1,
                revision=2,
                **{**fields, "every_hours": 8, "ciphertext": None, "keep_secret": True},
            )
            with self.assertRaises(db.BlocklistChanged):
                db.save_blocklist(web, previous=1, revision=3, **{**fields, "every_hours": 12})
            job = db.queue_job(
                web,
                operation="blocklist_apply",
                cluster=None,
                payload={"name": "community", "revision": kept.revision},
                idempotency_key=uuid4(),
            )
            web.commit()
            latest = db.latest_blocklist_jobs(web)
            listed = db.blocklists(web)

        self.assertEqual((first.revision, kept.revision, kept.every_hours), (1, 2, 8))
        self.assertEqual(kept.excepts, ["192.0.2.10/32", "partner-sites"])
        self.assertEqual(list(latest), ["community"])
        self.assertEqual(latest["community"].id, job.id)
        self.assertEqual([row.name for row in listed], ["community"])
        with self.connect("HAPRION_UI_TEST_WORKER_ROLE") as worker:
            sealed = db.sealed_blocklist(worker, "community")
        self.assertEqual(sealed.ciphertext if sealed else None, b"b" * 64)
        #
        # B501, 0120: the box is as old as the save that sealed it. The row moved to revision 2
        # and the box kept stays at 1; a save that seals again moves it to that save's revision.
        #
        self.assertEqual(sealed.secret_revision if sealed else None, 1)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as web:
            db.save_blocklist(web, previous=2, revision=3, **{**fields, "ciphertext": b"c" * 64})
            web.commit()
        with self.connect("HAPRION_UI_TEST_WORKER_ROLE") as worker:
            sealed = db.sealed_blocklist(worker, "community")
        self.assertEqual(
            (sealed.revision, sealed.secret_revision, sealed.ciphertext) if sealed else None,
            (3, 3, b"c" * 64),
        )

    def test_a_bmc_install_is_queued_with_no_cluster(self) -> None:
        """B526, B536, 0126: the web queues *Install now*; a BMC is the manager's, never a cluster's."""

        def clear() -> None:
            with self.connection.cursor() as cursor:
                cursor.execute("delete from job")
            self.connection.commit()

        self.addCleanup(clear)
        payload = {"id": "bmc-01.example.net", "by": "install_now"}
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as web:
            job = db.queue_job(
                web, operation="bmc_install", cluster=None, payload=payload, idempotency_key=uuid4()
            )
            web.commit()
            with self.assertRaises(psycopg.errors.CheckViolation):
                db.queue_job(
                    web,
                    operation="bmc_install",
                    cluster="alpha",
                    payload=payload,
                    idempotency_key=uuid4(),
                )
            web.rollback()
        self.assertEqual((job.operation, job.cluster), ("bmc_install", None))

    def test_path_list_match_through_the_helper_and_poller(self) -> None:
        from haprion.cli import path_list_apply_helper

        from haprion_ui import operations, path_list_form, worker

        def clear() -> None:
            for statement in (
                "delete from job",
                "delete from path_list",
                "delete from list_file",
                "delete from list_file_read",
            ):
                self.connection.execute(statement)
            self.connection.commit()

        self.addCleanup(clear)
        with (
            self.connect("HAPRION_UI_TEST_WEB_ROLE") as web,
            self.connect("HAPRION_UI_TEST_WORKER_ROLE") as runner,
            self.connect("HAPRION_UI_TEST_POLLER_ROLE") as reader,
            tempfile.TemporaryDirectory() as directory,
        ):
            for match in ("prefix", "contains"):
                old = db.path_list(web, "scanners")
                form = path_list_form.from_posted(
                    dict(name="scanners", paths="/x", match=match), old
                )
                job = path_list_form.save(
                    web, path_list_form.checked(form), existing=old, actor="admin", key=uuid4()
                )
                stored = db.path_lists(web)
                revision = stored[0].revision
                self.assertGreater(revision, old.revision if old else 0)
                self.assertEqual(path_list_form.from_row(stored[0]).match, match)

                def card() -> path_list_form.Row:
                    files = {f.name: f for f in db.list_files(web, "path_list")}
                    return path_list_form.rows(
                        db.path_lists(web),
                        {},
                        {},
                        files,
                        writes=True,
                        read_at=db.list_files_read_at(web),
                    )[0]

                if old:
                    self.assertEqual(card().status, "Not applied")
                prepared = operations.prepare(
                    operation=job.operation,
                    cluster=None,
                    request_id=job.request_id,
                    payload=job.payload,
                    path_list_lookup=partial(worker._path_list_row, runner),
                )
                errors = io.StringIO()
                self.assertEqual(
                    path_list_apply_helper.main(
                        [],
                        input_stream=io.BytesIO(prepared.request.encode()),
                        output_stream=io.StringIO(),
                        error_stream=errors,
                        require_secure=False,
                        require_root=False,
                        directory=Path(directory),
                        users_reader=lambda _: [],
                    ),
                    0,
                    errors.getvalue(),
                )
                listing = path_lists.listing(directory=Path(directory), known=["scanners"])
                pool = mock.Mock()
                pool.connection.return_value = contextlib.nullcontext(reader)
                with mock.patch.object(
                    poller,
                    "_judge",
                    return_value={
                        "outcome": "done",
                        "result": {"path_lists": listing, "blocklists": []},
                    },
                ):
                    poller.record_list_files(pool, None, asked=str(uuid4()), at=datetime.now(UTC))
                self.assertEqual(db.list_files(web, "path_list")[0].match, match)
                self.assertEqual((card().match, card().status), (match, ""))
                self.connection.execute("delete from job")
                self.connection.commit()
            for conn, sql, error in (
                (
                    runner,
                    "update path_list set match='prefix'",
                    psycopg.errors.InsufficientPrivilege,
                ),
                (reader, "select match from path_list", psycopg.errors.InsufficientPrivilege),
                (web, "update list_file set match='prefix'", psycopg.errors.InsufficientPrivilege),
                (web, "update path_list set match='exact'", psycopg.errors.CheckViolation),
                (reader, "update list_file set match='exact'", psycopg.errors.CheckViolation),
            ):
                with self.assertRaises(error):
                    conn.execute(sql)
                conn.rollback()

    def test_a_path_list_is_saved_by_the_web_and_removed_by_the_worker(self) -> None:
        """B532, 0125: insert, the next revision fenced on the one seen, the job, the worker's read and delete."""

        def clear() -> None:
            with self.connection.cursor() as cursor:
                cursor.execute("delete from path_list")
                cursor.execute("delete from job")
            self.connection.commit()

        self.addCleanup(clear)
        fields: dict[str, Any] = {
            "name": "scanners",
            "description": "What scanners ask for",
            "paths": ["/.env", "/wp-login.php"],
            "actor": "admin",
        }
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as web:
            first = db.save_path_list(web, previous=None, **fields)
            web.commit()
            with self.assertRaises(db.PathListChanged):
                db.save_path_list(web, previous=None, **fields)
            second = db.save_path_list(
                web, previous=first.revision, **{**fields, "paths": ["/.git"]}
            )
            with self.assertRaises(db.PathListChanged):
                db.save_path_list(web, previous=first.revision, **fields)
            db.queue_job(
                web,
                operation="path_list_apply",
                cluster=None,
                payload={"name": "scanners", "revision": second.revision},
                idempotency_key=uuid4(),
            )
            web.commit()
            self.assertEqual([row.name for row in db.path_lists(web)], ["scanners"])
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                web.execute("delete from path_list")
            web.rollback()
            with self.assertRaises(psycopg.errors.CheckViolation):
                db.save_path_list(web, previous=None, **{**fields, "name": "Bad"})
            web.rollback()
            with self.assertRaises(psycopg.errors.CheckViolation):
                db.save_path_list(web, previous=None, **{**fields, "name": "empty", "paths": []})
            web.rollback()
        self.assertGreater(second.revision, first.revision)
        self.assertEqual(second.paths, ["/.git"])
        # Review 26-11-24, PWA01: the poller sends the names it has, and may read nothing more.
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as poller_connection:
            self.assertEqual(db.path_list_names(poller_connection), ["scanners"])
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                db.path_lists(poller_connection)
            poller_connection.rollback()
        with self.connect("HAPRION_UI_TEST_WORKER_ROLE") as worker:
            applied = db.applied_path_list(worker, "scanners")
            self.assertEqual(applied.paths if applied else None, ["/.git"])
            self.assertFalse(db.delete_path_list(worker, "scanners", first.revision))
            self.assertTrue(db.delete_path_list(worker, "scanners", second.revision))
            worker.commit()
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                worker.execute("update path_list set description = ''")
            worker.rollback()

    def test_settings_keeps_at_most_the_lists_apply_takes_of_each_kind(self) -> None:
        """Review 26-11-24, PWA03: no limit here, 64 in `apply`'s file; counted one save at a time."""

        def clear() -> None:
            with self.connection.cursor() as cursor:
                cursor.execute("delete from path_list")
                cursor.execute("delete from blocklist")
            self.connection.commit()

        self.addCleanup(clear)
        clear()
        blocklist: dict[str, Any] = {
            "description": "",
            "url": "https://lists.example.com/community.txt",
            "auth": "none",
            "username": "",
            "every_hours": 24,
            "excepts": (),
            "key_id": None,
            "ciphertext": None,
            "keep_secret": False,
            "actor": "admin",
        }

        def path_list(web: psycopg.Connection, name: str) -> db.PathList:
            return db.save_path_list(
                web, name=name, previous=None, description="", paths=["/x"], actor="admin"
            )

        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as web:
            for number in range(path_lists.MAX_LISTS):
                path_list(web, f"list-{number:02d}")
            for number in range(blocklists.MAX_LISTS):
                db.save_blocklist(
                    web, name=f"list-{number:02d}", previous=None, revision=1, **blocklist
                )
            web.commit()
            with self.assertRaises(db.PathListsFull):
                path_list(web, "one-more")
            web.rollback()
            with self.assertRaises(db.PathListsFull):
                db.take_in_path_list(
                    web, name="one-more", description="", paths=["/x"], revision=1, actor="admin"
                )
            web.rollback()
            with self.assertRaises(db.BlocklistsFull):
                db.save_blocklist(web, name="one-more", previous=None, revision=1, **blocklist)
            web.rollback()
            before = db.path_list(web, "list-00")
            changed = db.save_path_list(
                web,
                name="list-00",
                previous=before.revision if before else None,
                description="",
                paths=["/y"],
                actor="admin",
            )
            self.assertEqual(changed.paths, ["/y"])
            web.commit()
        with self.connection.cursor() as cursor:
            cursor.execute("delete from path_list where name = 'list-00'")
        self.connection.commit()
        #
        # One save at a time: the last place, taken and not yet committed,
        # holds the next save until it is.
        #
        with (
            self.connect("HAPRION_UI_TEST_WEB_ROLE") as first,
            self.connect("HAPRION_UI_TEST_WEB_ROLE") as second,
        ):
            path_list(first, "last")
            second.execute("set lock_timeout = '200ms'")
            with self.assertRaises(psycopg.errors.LockNotAvailable):
                path_list(second, "racing")
            second.rollback()
            first.commit()
            with self.assertRaises(db.PathListsFull):
                path_list(second, "racing")
            second.rollback()

    def test_a_list_without_authorization_keeps_its_secret_revision_through_every_save(
        self,
    ) -> None:
        """A save that seals nothing is not a new source: an Except change must not fetch at once."""

        from haprion import blocklist_refresh, blocklist_store, blocklists

        def clear() -> None:
            with self.connection.cursor() as cursor:
                cursor.execute("delete from blocklist")
            self.connection.commit()

        self.addCleanup(clear)
        fields: dict[str, Any] = {
            "name": "firehol",
            "description": "",
            "url": "https://lists.example.com/firehol.txt",
            "auth": "none",
            "username": "",
            "every_hours": 24,
            "excepts": (),
            "key_id": None,
            "ciphertext": None,
            "keep_secret": False,
            "actor": "admin",
        }

        def stored(worker: psycopg.Connection) -> blocklist_store.Stored:
            row = db.sealed_blocklist(worker, "firehol")
            if row is None:
                self.fail("the list was not saved")
            return blocklist_store.Stored(
                blocklists.definition(
                    name=row.name,
                    url=row.url,
                    every_hours=row.every_hours,
                    authorization=row.auth,
                    username=row.username,
                    excepts=row.excepts,
                ),
                "",
                row.revision,
                row.secret_revision,
            )

        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as web:
            db.save_blocklist(web, previous=None, revision=1, **fields)
            web.commit()
            db.save_blocklist(
                web, previous=1, revision=2, **{**fields, "excepts": ("192.0.2.10/32",)}
            )
            web.commit()
        with self.connect("HAPRION_UI_TEST_WORKER_ROLE") as worker:
            after = stored(worker)
        self.assertEqual((after.revision, after.secret_revision), (2, 1))

        fetched = blocklist_store.ListState(
            attempted_at="2026-11-13T06:00:00+00:00",
            fetched_at="2026-11-13T06:00:00+00:00",
            source=blocklist_store.source_key(after.definition, 1),
        )
        self.assertFalse(
            blocklist_refresh.due(after, fetched, datetime(2026, 11, 13, 7, 0, tzinfo=UTC))
        )

        # A new source is still a new key: the URL, and the authorization with a sealed box.
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as web:
            db.save_blocklist(
                web,
                previous=2,
                revision=3,
                **{
                    **fields,
                    "auth": "bearer",
                    "key_id": "0123456789abcdef",
                    "ciphertext": b"b" * 64,
                },
            )
            web.commit()
        with self.connect("HAPRION_UI_TEST_WORKER_ROLE") as worker:
            sealed = stored(worker)
        self.assertEqual((sealed.revision, sealed.secret_revision), (3, 3))
        self.assertNotEqual(sealed.source, after.source)

    def test_the_poller_writes_the_blocklists_state_whole_and_the_web_reads_it(self) -> None:
        """B500, 0119: a list the timer no longer keeps state for goes."""

        def clear() -> None:
            with self.connection.cursor() as cursor:
                cursor.execute("delete from blocklist_state")
            self.connection.commit()

        self.addCleanup(clear)
        at = datetime(2026, 11, 12, 6, 0, tzinfo=UTC)

        def state(name: str) -> db.BlocklistState:
            return db.BlocklistState(name, at, at, None, "", 10, 0, at)

        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as poller_connection:
            db.record_blocklist_states(poller_connection, [state("community"), state("drop")])
            db.record_blocklist_states(
                poller_connection, [replace(state("community"), entries=12, error="x" * 600)]
            )
            poller_connection.commit()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as web:
            found = db.blocklist_states(web)

        self.assertEqual([(row.name, row.entries) for row in found], [("community", 12)])
        self.assertEqual(len(found[0].error), 500)
        self.assertIsNone(found[0].held_at)
        #
        # A version held for growing too far (A3, 0134), and the moment it
        # was held, read back as the same moment the refresh wrote.
        #
        held = replace(state("community"), held_at=at, held_entries=9000, held_reach="y" * 600)
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as poller_connection:
            db.record_blocklist_states(poller_connection, [held])
            poller_connection.commit()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as web:
            (found_held,) = db.blocklist_states(web)
        self.assertEqual((found_held.held_at, found_held.held_entries), (at, 9000))
        self.assertEqual(len(found_held.held_reach), 500)

    def test_the_poller_writes_the_list_files_whole_and_the_web_reads_them(self) -> None:
        """B534, 0125: a file the reading no longer has goes; the web only reads."""

        def clear() -> None:
            with self.connection.cursor() as cursor:
                cursor.execute("delete from list_file")
                cursor.execute("delete from list_file_read")
            self.connection.commit()

        self.addCleanup(clear)
        at = datetime(2026, 11, 24, 6, 0, tzinfo=UTC)
        later = at + timedelta(minutes=1)

        def entry(kind: str, name: str, **fields: Any) -> db.ListFile:
            base: dict[str, Any] = {
                "revision": 1,
                "digest": "a" * 64,
                "description": None,
                "paths": None,
            }
            return db.ListFile(kind, name, seen_at=at, **{**base, **fields})

        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as poller_connection:
            self.assertIsNone(db.list_files_read_at(poller_connection))
            db.record_list_files(
                poller_connection,
                [
                    entry("path_list", "scanners"),
                    entry("path_list", "taken", description="", paths=["/.env"]),
                    entry("blocklist", "scanners"),
                    entry("blocklist", "gone", revision=0, digest=""),
                ],
                read_at=at,
            )
            db.record_list_files(
                poller_connection,
                [
                    entry("path_list", "scanners", revision=5),
                    entry("path_list", "taken", description="", paths=["/.env"]),
                    entry("blocklist", "scanners"),
                ],
                read_at=later,
            )
            poller_connection.commit()
            with self.assertRaises(psycopg.Error):
                poller_connection.execute(
                    "insert into list_file values ('other', 'x', 1, '', null, null, now())"
                )
            poller_connection.rollback()
            with self.assertRaises(psycopg.errors.CheckViolation):
                poller_connection.execute(
                    "insert into list_file_read (only_row, read_at) values (false, now())"
                )
            poller_connection.rollback()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as web:
            paths = db.list_files(web, "path_list")
            blocks = db.list_files(web, "blocklist")
            self.assertEqual(db.list_files_read_at(web), later)
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                web.execute("delete from list_file")
            web.rollback()
            for write in (
                "insert into list_file_read (only_row, read_at) values (true, now())",
                "update list_file_read set read_at = now()",
                "delete from list_file_read",
            ):
                with (
                    self.subTest(write=write),
                    self.assertRaises(psycopg.errors.InsufficientPrivilege),
                ):
                    web.execute(write)
                web.rollback()

        self.assertEqual(
            [(f.name, f.revision, f.paths) for f in paths],
            [("scanners", 5, None), ("taken", 1, ["/.env"])],
        )
        self.assertEqual([f.name for f in blocks], ["scanners"])

    def test_a_path_list_file_is_taken_in_at_its_own_revision(self) -> None:
        """B534, 0125: the web inserts the row a file on the manager has none for."""

        def clear() -> None:
            with self.connection.cursor() as cursor:
                cursor.execute("delete from path_list where name = 'taken'")
            self.connection.commit()

        self.addCleanup(clear)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as web:
            row = db.take_in_path_list(
                web, name="taken", description="Kept", paths=["/.env"], revision=4, actor="admin"
            )
            web.commit()
            self.assertEqual((row.revision, row.paths), (4, ["/.env"]))
            with self.assertRaises(db.PathListChanged):
                db.take_in_path_list(
                    web, name="taken", description="", paths=["/x"], revision=9, actor="admin"
                )
            web.rollback()

    def test_the_traffic_cards_read_the_deploys_that_overlap_their_window(self) -> None:
        """B496, 8: the deploy jobs of the clusters asked, started and not over before the window."""

        self.addCleanup(self.leave_no_jobs)
        earlier = self.queue("deploy", "alpha")
        self.ran(earlier, began=timedelta(hours=3), took=timedelta(minutes=2))
        across = self.queue("deploy", "alpha")
        self.ran(across, began=timedelta(minutes=65), took=timedelta(minutes=10), state="failed")
        published = self.queue("changes_publish", "alpha", deploy=True)
        self.ran(published, began=timedelta(minutes=30), took=timedelta(minutes=1))
        only_published = self.queue("changes_publish", "alpha")
        self.ran(only_published, began=timedelta(minutes=20), took=timedelta(minutes=1))
        certificates = self.queue("cert_deploy", "alpha")
        self.ran(certificates, began=timedelta(minutes=15), took=timedelta(minutes=1))
        other = self.queue("deploy", "beta")
        self.ran(other, began=timedelta(minutes=10), took=timedelta(minutes=1))
        waiting = self.queue("deploy", "alpha")
        self.connection.commit()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as web:
            with web.cursor() as cursor:
                cursor.execute("select now()")
                row = cursor.fetchone()
            now = row[0] if row else datetime.now(UTC)
            found = db.deploy_jobs(
                web, clusters=["alpha"], since=now - timedelta(hours=1), until=now
            )
            both = db.deploy_jobs(
                web, clusters=["alpha", "beta"], since=now - timedelta(hours=1), until=now
            )
            kept = db.kept_job_ids(web, [earlier.id, waiting.id, waiting.id + 1000])

        self.assertEqual([job.id for job in found], [across.id, published.id])
        self.assertEqual([job.id for job in both], [across.id, published.id, other.id])
        self.assertEqual(db.deploy_jobs(self.connection, clusters=[], since=now, until=now), [])
        self.assertEqual(kept, frozenset({earlier.id, waiting.id}))

    def test_a_profile_s_evidence_is_found_behind_any_number_of_other_profiles_jobs(
        self,
    ) -> None:
        """Review 2026-09-26: 500 newer applies for another profile hid this one's."""

        applied = self.queue("dns_profile_apply", None, profile="cf-main", revision=1)
        self.finish(applied)
        refused = self.queue("dns_profile_apply", None, profile="cf-main", revision=1, remove=True)
        self.finish(refused)
        for index in range(501):
            self.finish(self.queue("dns_profile_apply", None, profile="cf-other", revision=index))

        found = db.profile_jobs(self.connection, "dns_profile_apply")
        mine = [job.id for job in found if job.payload.get("profile") == "cf-main"]
        self.assertEqual(mine, [refused.id, applied.id])
        others = [job for job in found if job.payload.get("profile") == "cf-other"]
        self.assertEqual(len(others), 1)
        self.assertNotIn(
            applied.id, [j.id for j in db.operation_jobs(self.connection, "dns_profile_apply")]
        )

    def test_profile_jobs_are_the_rows_the_old_subquery_gave(self) -> None:
        """Review 26-12-01, D1: the per-job subquery became one pass per profile; same rows, same order.

        The old query stands here as the reference. The jobs cover a profile
        with and without an apply, a refused removal after an apply, two jobs
        at one instant, a job naming no profile and another operation's jobs.
        """

        start = datetime(2026, 12, 1, 8, 0, tzinfo=UTC)
        plan: list[tuple[str, dict[str, Any], int]] = [
            ("dns_profile_apply", {"profile": "cf-main", "revision": 1}, 0),
            ("dns_profile_apply", {"profile": "cf-main", "revision": 2}, 10),
            ("dns_profile_apply", {"profile": "cf-main", "revision": 2, "remove": True}, 20),
            ("dns_profile_apply", {"profile": "cf-tied", "revision": 1}, 30),
            ("dns_profile_apply", {"profile": "cf-tied", "revision": 2}, 30),
            ("dns_profile_apply", {"profile": "cf-never", "revision": 1, "remove": True}, 40),
            ("dns_profile_apply", {"revision": 1}, 50),
            ("ndes_profile_apply", {"profile": "cf-main", "revision": 9}, 60),
        ]
        for operation, payload, minutes in plan:
            job = self.queue(operation, None, **payload)
            self.finish(job)
            with self.connection.cursor() as cursor:
                cursor.execute(
                    "update job set created_at = %(at)s where id = %(id)s",
                    {"at": start + timedelta(minutes=minutes), "id": job.id},
                )
        self.connection.commit()
        with self.connection.cursor() as cursor:
            cursor.execute(
                "select id from job "
                " where operation = 'dns_profile_apply' "
                "   and created_at >= coalesce(("
                "       select max(applied.created_at) from job applied "
                "        where applied.operation = job.operation "
                "          and applied.payload->>'profile' = job.payload->>'profile' "
                "          and coalesce(applied.payload->>'remove', 'false') <> 'true'"
                "   ), '-infinity') "
                " order by created_at desc, id desc"
            )
            reference = [row[0] for row in cursor.fetchall()]

        found = [job.id for job in db.profile_jobs(self.connection, "dns_profile_apply")]

        self.assertEqual(found, reference)
        self.assertEqual(len(found), 6)

    def test_a_receiver_job_is_queued_with_no_cluster(self) -> None:
        """Migration 0032: `cert_receiver` is on the list, and clusterless."""

        job = self.queue("cert_receiver", None, receiver="lb-02.example.net", action="remove")

        self.assertIsNone(job.cluster)
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.queue("cert_receiver", "alpha", receiver="lb-02.example.net", action="remove")

    def test_an_import_job_is_queued_with_no_cluster(self) -> None:
        """Migration 0033: `cert_import` is on the list, and clusterless."""

        job = self.queue("cert_import", None, id="shop.example", key_id="0" * 16, ciphertext="AA==")

        self.assertIsNone(job.cluster)
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.queue(
                "cert_import", "alpha", id="shop.example", key_id="0" * 16, ciphertext="AA=="
            )

    def test_a_signing_request_job_is_queued_with_no_cluster(self) -> None:
        """Migration 0034: `cert_request` is on the list, and clusterless."""

        job = self.queue("cert_request", None, id="shop.example", domains=["shop.example"])

        self.assertIsNone(job.cluster)
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.queue("cert_request", "alpha", id="shop.example", domains=["shop.example"])

    def test_a_cluster_job_without_a_cluster_is_refused(self) -> None:
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.queue("deploy", None)

    def test_only_one_certificate_job_may_be_in_flight_at_a_time(self) -> None:
        """The queue agreeing with the publisher, which takes one lock for all of them."""

        self.queue("cert_publish", None, certificates=["example.com"])

        with self.assertRaises(db.CertificateBusy):
            self.queue("cert_issue", None, domain="new.example")

    def test_a_certificate_job_does_not_make_a_cluster_busy(self) -> None:
        """It holds no cluster's slot, so a deploy may still be queued beside it."""

        self.queue("cert_publish", None, certificates=["example.com"])

        job = self.queue("deploy", "alpha")

        self.assertEqual(job.cluster, "alpha")

    def test_a_retry_of_a_certificate_job_is_the_job_it_already_queued(self) -> None:
        """`null = null` is null, so the retry lookup has to compare the absence too."""

        key = uuid4()
        payload = {"certificates": ["example.com"]}
        first = db.queue_job(
            self.connection,
            operation="cert_publish",
            cluster=None,
            payload=payload,
            idempotency_key=key,
        )

        second = db.queue_job(
            self.connection,
            operation="cert_publish",
            cluster=None,
            payload=payload,
            idempotency_key=key,
        )

        self.assertEqual(second.id, first.id)

    def test_a_drawn_payload_s_second_click_finds_the_job_its_key_queued(self) -> None:
        """Review 26-10-24, 02-06: other bytes under the key meet the first job as busy."""

        key = uuid4()
        first = db.queue_job(
            self.connection,
            operation="cert_import",
            cluster=None,
            payload={"id": "example.com", "box": "first"},
            idempotency_key=key,
        )
        with self.assertRaises((db.CertificateBusy, db.RequestConflict)):
            db.queue_job(
                self.connection,
                operation="cert_import",
                cluster=None,
                payload={"id": "example.com", "box": "second"},
                idempotency_key=key,
            )

        found = db.job_for_key(self.connection, key, operation="cert_import", cluster=None)
        self.assertEqual(found.id if found else None, first.id)
        self.assertIsNone(
            db.job_for_key(self.connection, key, operation="cert_publish", cluster=None)
        )
        self.assertIsNone(
            db.job_for_key(self.connection, key, operation="cert_import", cluster="alpha")
        )
        self.assertIsNone(
            db.job_for_key(self.connection, uuid4(), operation="cert_import", cluster=None)
        )


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class AProfileIdMayHoldADot(unittest.TestCase):
    """Migration 0101 (B380): `.` and `_` in a DNS or NDES profile ID, nothing more."""

    def connect(self) -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ['HAPRION_UI_TEST_MIGRATION_ROLE']}")

    def insert(self, table: str, profile_id: str) -> None:
        provider = "ndes" if table == "ndes_provider_profile" else "cloudflare"
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                f"insert into {table} (id, name, provider_id, schema_version, key_id, "  # noqa: S608 - the test's own table names
                "ciphertext, created_by, updated_by) values (%(id)s, %(id)s, %(provider)s, 1, "
                "'0123456789abcdef', %(blob)s, 'a', 'a')",
                {"id": profile_id, "provider": provider, "blob": b"x" * 48},
            )
            connection.rollback()

    def test_both_tables_take_a_server_s_name_and_refuse_a_leading_dot(self) -> None:
        for table in ("dns_provider_profile", "ndes_provider_profile"):
            with self.subTest(table=table):
                self.insert(table, "cs2.example.com")
                self.insert(table, "cs2_example-com")
                with self.assertRaises(psycopg.errors.CheckViolation):
                    self.insert(table, ".hidden")


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class TheQueueNoLongerTakesABlockClient(unittest.TestCase):
    """Migration 0109 (B419): no new `block_client` job; the ones already run stay history."""

    def connect(self) -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ['HAPRION_UI_TEST_MIGRATION_ROLE']}")

    def test_a_new_one_is_refused_and_the_constraint_leaves_old_rows_alone(self) -> None:
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "select convalidated from pg_constraint where conname = 'job_operation_allowed'"
            )
            self.assertFalse(_first(cursor))
            with self.assertRaises(psycopg.errors.CheckViolation):
                cursor.execute(
                    "insert into job (operation, cluster, payload, idempotency_key) "
                    "values ('block_client', 'alpha', '{}', %s)",
                    (uuid4(),),
                )
            connection.rollback()


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class TheProfileTableHoldsABoxNobodyHereCanOpen(unittest.TestCase):
    """Migration 0025: sealed DNS provider profiles and the job that applies them.

    The grants are the point. The web writes boxes and reads metadata; the
    worker reads a box to hand it to root; the poller sees nothing. Whether
    the box can be opened is not a question this database can answer, which
    is the whole design.
    """

    def connect(self, role_variable: str) -> psycopg.Connection:
        role = os.environ[role_variable]
        return psycopg.connect(f"{DSN} user={role}")

    def setUp(self) -> None:
        with self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection:
            with connection.cursor() as cursor:
                cursor.execute("delete from job")
                cursor.execute("delete from dns_provider_profile")
            connection.commit()

    def test_a_profile_whose_job_is_refused_is_not_stored(self) -> None:
        """Review 2026-10-22, 3-1: `connection.transaction()` on a connection just taken
        from the pool was the outermost transaction and committed the profile; the
        refused job's rollback undid nothing, and the profile stood with no apply job -
        the gap B147 closed. The page's own sequence, against PostgreSQL."""

        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            db.queue_job(
                connection,
                operation="cert_publish",
                cluster=None,
                payload={"certificates": ["example.com"]},
                idempotency_key=uuid4(),
            )
            connection.commit()

        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            db.create_dns_profile(
                connection,
                profile_id="probe",
                name="Probe",
                provider_id="cloudflare",
                revision=1,
                key_id="0123456789abcdef",
                ciphertext=b"x" * 48,
                actor="operator",
            )
            self.assertEqual(
                connection.info.transaction_status, psycopg.pq.TransactionStatus.INTRANS
            )
            with self.assertRaises(db.CertificateBusy):
                db.queue_job(
                    connection,
                    operation="dns_profile_apply",
                    cluster=None,
                    payload={"profile": "probe", "revision": 1},
                    idempotency_key=uuid4(),
                )
            connection.rollback()

        with self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection:
            self.assertIsNone(db.dns_profile(connection, "probe"))

    def test_the_web_creates_replaces_and_lists_without_seeing_the_box(self) -> None:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            created = db.create_dns_profile(
                connection,
                profile_id="cf-main",
                name="Cloudflare main",
                provider_id="cloudflare",
                revision=1,
                key_id="0123456789abcdef",
                ciphertext=b"x" * 48,
                actor="operator",
            )
            self.assertEqual(created.revision, 1)
            with self.assertRaises(db.ProfileExists):
                db.create_dns_profile(
                    connection,
                    profile_id="cf-main",
                    name="again",
                    provider_id="cloudflare",
                    revision=1,
                    key_id="0123456789abcdef",
                    ciphertext=b"y" * 48,
                    actor="operator",
                )
            replaced = db.replace_dns_profile(
                connection,
                profile_id="cf-main",
                previous=1,
                revision=2,
                key_id="fedcba9876543210",
                ciphertext=b"z" * 48,
                actor="admin",
                name=None,
            )
            self.assertEqual(
                (replaced.revision, replaced.key_id, replaced.name),
                (2, "fedcba9876543210", "Cloudflare main"),
            )
            self.assertEqual(replaced.updated_by, "admin")
            with self.assertRaises(db.ProfileMissing):
                db.replace_dns_profile(
                    connection,
                    profile_id="cf-main",
                    previous=1,
                    revision=2,
                    key_id="fedcba9876543210",
                    ciphertext=b"w" * 48,
                    actor="admin",
                )
            self.assertEqual([row.id for row in db.dns_profiles(connection)], ["cf-main"])
            self.assertIsNone(db.dns_profile(connection, "missing"))
            with (
                connection.cursor() as cursor,
                self.assertRaises(psycopg.errors.InsufficientPrivilege),
            ):
                cursor.execute("select ciphertext from dns_provider_profile")
            connection.rollback()
            with (
                connection.cursor() as cursor,
                self.assertRaises(psycopg.errors.InsufficientPrivilege),
            ):
                cursor.execute("update dns_provider_profile set provider_id = 'hetzner-cloud'")
            connection.rollback()
            with (
                connection.cursor() as cursor,
                self.assertRaises(psycopg.errors.InsufficientPrivilege),
            ):
                cursor.execute("delete from dns_provider_profile")
            connection.rollback()

    def test_the_worker_reads_the_box_and_the_poller_reads_nothing(self) -> None:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            db.create_dns_profile(
                connection,
                profile_id="cf-main",
                name="Cloudflare main",
                provider_id="cloudflare",
                revision=1,
                key_id="0123456789abcdef",
                ciphertext=b"x" * 48,
                actor="operator",
            )
            connection.commit()
        with self.connect("HAPRION_UI_TEST_WORKER_ROLE") as connection:
            sealed = db.sealed_profile(connection, "cf-main")
            self.assertIsNotNone(sealed)
            self.assertEqual(bytes(sealed.ciphertext if sealed else b""), b"x" * 48)
            with (
                connection.cursor() as cursor,
                self.assertRaises(psycopg.errors.InsufficientPrivilege),
            ):
                cursor.execute("select created_by from dns_provider_profile")
            connection.rollback()
            self.assertTrue(db.delete_dns_profile(connection, "cf-main", 1))
            self.assertFalse(db.delete_dns_profile(connection, "cf-main", 1))
            connection.commit()
        with (
            self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection,
            connection.cursor() as cursor,
            self.assertRaises(psycopg.errors.InsufficientPrivilege),
        ):
            cursor.execute("select id from dns_provider_profile")

    def test_the_apply_job_is_a_certificate_job(self) -> None:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            job = db.queue_job(
                connection,
                operation="dns_profile_apply",
                cluster=None,
                payload={"profile": "cf-main", "revision": 1},
                idempotency_key=uuid4(),
            )
            self.assertIsNone(job.cluster)
            with self.assertRaises(db.CertificateBusy):
                db.queue_job(
                    connection,
                    operation="cert_issue",
                    cluster=None,
                    payload={"domain": "example.com"},
                    idempotency_key=uuid4(),
                )
            connection.rollback()
            with self.assertRaises(psycopg.errors.CheckViolation):
                db.queue_job(
                    connection,
                    operation="dns_profile_apply",
                    cluster="alpha",
                    payload={},
                    idempotency_key=uuid4(),
                )


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class CertificateDeletion(unittest.TestCase):
    """Migration 0026: the queue may carry `cert_delete`, in the certificate slot."""

    def connect(self, role_variable: str) -> psycopg.Connection:
        role = os.environ[role_variable]
        return psycopg.connect(f"{DSN} user={role}")

    def setUp(self) -> None:
        with self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection:
            with connection.cursor() as cursor:
                cursor.execute("delete from job")
            connection.commit()

    def test_the_delete_job_is_a_clusterless_certificate_job(self) -> None:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            job = db.queue_job(
                connection,
                operation="cert_delete",
                cluster=None,
                payload={"certificates": ["old.example.com"]},
                idempotency_key=uuid4(),
            )
            self.assertIsNone(job.cluster)
            with self.assertRaises(db.CertificateBusy):
                db.queue_job(
                    connection,
                    operation="cert_publish",
                    cluster=None,
                    payload={},
                    idempotency_key=uuid4(),
                )
            connection.rollback()

    def test_cert_scep_is_a_clusterless_certificate_job(self) -> None:
        # Migration 0029: the enrollment job in the same slot as the others.
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            job = db.queue_job(
                connection,
                operation="cert_scep",
                cluster=None,
                payload={"id": "web.example.com", "resume": True},
                idempotency_key=uuid4(),
            )
            self.assertIsNone(job.cluster)
            connection.rollback()
            with (
                connection.cursor() as cursor,
                self.assertRaises(psycopg.errors.CheckViolation),
            ):
                cursor.execute(
                    "insert into job (operation, cluster, payload, idempotency_key) "
                    "values ('cert_scep', 'alpha', '{}', %(key)s)",
                    {"key": uuid4()},
                )
            connection.rollback()
            with self.assertRaises(psycopg.errors.CheckViolation):
                db.queue_job(
                    connection,
                    operation="cert_delete",
                    cluster="alpha",
                    payload={},
                    idempotency_key=uuid4(),
                )

    def test_the_worker_cannot_read_drafts_so_the_draft_check_is_the_web_s(self) -> None:
        """What took the worker down on 2026-09-13: the run-time draft check.

        The grant is the design, not the bug. The worker publishes from the
        payload and never from the table, so the last look at the drafts is
        the moment the web queues the job; `db.live_drafts` is a web-only
        read and must fail here.
        """

        with (
            self.connect("HAPRION_UI_TEST_WORKER_ROLE") as connection,
            self.assertRaises(psycopg.errors.InsufficientPrivilege),
        ):
            db.live_drafts(connection, ["alpha"])
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            self.assertEqual(db.live_drafts(connection, ["alpha"]), [])


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class NdesDatabase(unittest.TestCase):
    def connect(self, role_variable: str = "HAPRION_UI_TEST_MIGRATION_ROLE") -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[role_variable]}")

    def setUp(self) -> None:
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute("delete from job")
            cursor.execute("delete from ndes_provider_profile")
            connection.commit()

    def create(self) -> None:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            db.create_ndes_profile(
                connection,
                profile_id="internal-ca",
                name="internal-ca",
                provider_id="ndes",
                revision=1,
                key_id="0123456789abcdef",
                ciphertext=b"x" * 48,
                actor="admin",
                endpoint="https://ca.example.com/certsrv/mscep/mscep.dll",
            )
            connection.commit()

    def test_web_can_write_list_and_replace_but_cannot_read_ciphertext(self) -> None:
        self.create()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            listed = db.ndes_profiles(connection)[0]
            self.assertEqual(listed.id, "internal-ca")
            self.assertEqual(listed.endpoint, "https://ca.example.com/certsrv/mscep/mscep.dll")
            self.assertIsNotNone(db.ndes_profile(connection, "internal-ca"))
            replaced = db.replace_ndes_profile(
                connection,
                profile_id="internal-ca",
                previous=1,
                revision=2,
                key_id="0123456789abcdef",
                ciphertext=b"y" * 48,
                actor="admin",
                endpoint="https://ca2.example.com/certsrv/mscep/mscep.dll",
            )
            self.assertEqual(replaced.revision, 2)
            self.assertEqual(replaced.endpoint, "https://ca2.example.com/certsrv/mscep/mscep.dll")
            connection.commit()
            with self.assertRaises(db.ProfileMissing):
                db.replace_ndes_profile(
                    connection,
                    profile_id="internal-ca",
                    previous=1,
                    revision=2,
                    key_id="0123456789abcdef",
                    ciphertext=b"z" * 48,
                    actor="admin",
                    endpoint="https://ca.example.com/certsrv/mscep/mscep.dll",
                )
            with (
                connection.cursor() as cursor,
                self.assertRaises(psycopg.errors.CheckViolation),
            ):
                cursor.execute("update ndes_provider_profile set endpoint = 'http://plain'")
            connection.rollback()
            for sql in (
                "select ciphertext from ndes_provider_profile",
                "delete from ndes_provider_profile",
                "update ndes_provider_profile set provider_id = 'cloudflare'",
            ):
                with (
                    connection.cursor() as cursor,
                    self.assertRaises(psycopg.errors.InsufficientPrivilege),
                ):
                    cursor.execute(sql)
                connection.rollback()

    def test_worker_reads_only_sealed_binding_and_poller_has_no_access(self) -> None:
        self.create()
        with self.connect("HAPRION_UI_TEST_WORKER_ROLE") as connection:
            row = db.sealed_ndes_profile(connection, "internal-ca")
            self.assertIsNotNone(row)
            self.assertEqual(row.ciphertext if row else None, b"x" * 48)
            # The removal job's last step: exactly the fenced row, nothing else.
            self.assertFalse(db.delete_ndes_profile(connection, "internal-ca", 7))
            self.assertTrue(db.delete_ndes_profile(connection, "internal-ca", 1))
            connection.rollback()
            with (
                connection.cursor() as cursor,
                self.assertRaises(psycopg.errors.InsufficientPrivilege),
            ):
                cursor.execute("select created_by from ndes_provider_profile")
            connection.rollback()
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            with (
                connection.cursor() as cursor,
                self.assertRaises(psycopg.errors.InsufficientPrivilege),
            ):
                cursor.execute("select id from ndes_provider_profile")
            connection.rollback()

    def test_ndes_apply_uses_the_shared_certificate_slot(self) -> None:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            job = db.queue_job(
                connection,
                operation="ndes_profile_apply",
                cluster=None,
                payload={"profile": "internal-ca", "revision": 1},
                idempotency_key=uuid4(),
            )
            self.assertIsNone(job.cluster)
            with self.assertRaises(db.CertificateBusy):
                db.queue_job(
                    connection,
                    operation="cert_publish",
                    cluster=None,
                    payload={},
                    idempotency_key=uuid4(),
                )
            connection.rollback()


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class JobsFromBeforeTheBoot(unittest.TestCase):
    """0082, review 2026-10-20 R1: a restored manager's old jobs wait for an admin."""

    BOOT = datetime(2000, 1, 2, tzinfo=UTC)

    def connect(self, role: str = "HAPRION_UI_TEST_MIGRATION_ROLE") -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[role]}")

    def setUp(self) -> None:
        self.ids: list[int] = []
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            for cluster in ("helda", "heldb", "heldc"):
                job = db.queue_job(
                    connection,
                    operation="deploy",
                    cluster=cluster,
                    payload={},
                    idempotency_key=uuid4(),
                )
                self.ids.append(job.id)
            connection.commit()
        with self.connect() as connection:
            connection.execute(
                "update job set created_at = '2000-01-01T00:00:00Z' where id = any(%s)", (self.ids,)
            )
            connection.commit()
        self.addCleanup(self.remove)

    def remove(self) -> None:
        with self.connect() as connection:
            connection.execute("delete from job where id = any(%s)", (self.ids,))
            connection.commit()

    def test_held_jobs_wait_and_an_admin_s_answer_lets_the_worker_end_them(self) -> None:
        run, discard, waiting = self.ids
        with self.connect("HAPRION_UI_TEST_WORKER_ROLE") as connection:
            held = db.hold_jobs_queued_before(connection, boot=self.BOOT)
            connection.commit()
            self.assertTrue({run, discard, waiting} <= set(held))
            claimed = db.claim_job(connection, worker_id="w", lease_seconds=60)
            connection.rollback()
            self.assertTrue(claimed is None or claimed.id not in self.ids)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            self.assertTrue(
                db.decide_held_job(connection, job_id=run, decision="run", actor="admin")
            )
            self.assertTrue(
                db.decide_held_job(connection, job_id=discard, decision="discard", actor="admin")
            )
            self.assertFalse(
                db.decide_held_job(connection, job_id=run, decision="discard", actor="admin")
            )
            connection.commit()
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                connection.execute("update job set held_since = null where id = %s", (waiting,))
        taken = {}
        with self.connect("HAPRION_UI_TEST_WORKER_ROLE") as connection:
            for _ in range(2):
                claimed = db.claim_job(connection, worker_id="w", lease_seconds=60)
                connection.commit()
                if claimed is None:
                    self.fail("an answered job was not taken")
                taken[claimed.id] = claimed.held_decision
        self.assertEqual(taken, {run: "run", discard: "discard"})

    def test_the_queue_says_a_held_job_holds_the_cluster(self) -> None:
        """Review 26-10-29, Q07/R05: "try again when it has finished" of a job that never will."""

        held, *_ = self.ids
        with self.connect("HAPRION_UI_TEST_WORKER_ROLE") as connection:
            db.hold_jobs_queued_before(connection, boot=self.BOOT)
            connection.commit()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            with self.assertRaises(db.ClusterBusy) as refused:
                db.queue_job(
                    connection,
                    operation="deploy",
                    cluster="helda",
                    payload={"other": True},
                    idempotency_key=uuid4(),
                )
            connection.rollback()
        active = refused.exception.active
        self.assertEqual(active.id if active else None, held)
        self.assertTrue(active is not None and active.waits_for_decision)

    def test_an_answer_holds_until_the_next_boot_not_beyond(self) -> None:
        """Logic review 26-10-22, L2: a job answered Run and still running when
        a backup was taken came back from it and ran again on the old answer."""

        run = self.ids[0]
        with self.connect("HAPRION_UI_TEST_WORKER_ROLE") as connection:
            db.hold_jobs_queued_before(connection, boot=self.BOOT)
            connection.commit()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            self.assertTrue(
                db.decide_held_job(connection, job_id=run, decision="run", actor="admin")
            )
            connection.commit()
        with self.connect("HAPRION_UI_TEST_WORKER_ROLE") as connection:
            #
            # The worker started again on the same boot: the answer stands.
            #
            self.assertNotIn(run, db.hold_jobs_queued_before(connection, boot=self.BOOT))
            connection.commit()
            #
            # The machine booted again - restored from an image taken while
            # the job waited or ran: asked again.
            #
            later = datetime.now(UTC) + timedelta(days=1)
            self.assertIn(run, db.hold_jobs_queued_before(connection, boot=later))
            connection.commit()
            claimed = db.claim_job(connection, worker_id="w", lease_seconds=60)
            connection.rollback()
            self.assertTrue(claimed is None or claimed.id not in self.ids)
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                connection.execute(
                    "update job set held_decision = 'run', held_decided_by = 'w' where id = %s",
                    (run,),
                )
        with self.connect() as connection:
            row = connection.execute(
                "select held_decision, held_decided_by from job where id = %s", (run,)
            ).fetchone()
        self.assertEqual(row, (None, None))

    def test_a_job_queued_after_the_boot_is_not_held(self) -> None:
        with self.connect("HAPRION_UI_TEST_WORKER_ROLE") as connection:
            held = db.hold_jobs_queued_before(connection, boot=datetime(1999, 1, 1, tzinfo=UTC))
            connection.rollback()
        self.assertFalse(set(held) & set(self.ids))

    def test_after_restore_holds_every_job_and_ends_every_session(self) -> None:
        script = (
            Path(__file__).resolve().parents[2] / "install/platform/bin/haprion-backup"
        ).read_text()
        statement = re.search(r"<<'SQL'\n(.*?)\nSQL\n", script, re.DOTALL)
        if statement is None:
            self.fail("haprion-backup after-restore has no statement")
        body = statement[1].replace("begin;\n", "").replace("commit;", "")
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(body)
            cursor.execute(
                "select count(*) from job where id = any(%s) and held_since is null", (self.ids,)
            )
            self.assertEqual(cursor.fetchone(), (0,))
            #
            # An answer given before the dump is cleared too (0085).
            #
            cursor.execute(
                "update job set held_decision = 'run', held_decided_by = 'admin' where id = %s",
                (self.ids[0],),
            )
            cursor.execute(body)
            cursor.execute("select held_decision from job where id = %s", (self.ids[0],))
            self.assertEqual(cursor.fetchone(), (None,))
            cursor.execute("select count(*) from app_session where revoked_at is null")
            self.assertEqual(cursor.fetchone(), (0,))
            cursor.execute(
                "select action from audit_event where actor = 'haprion-backup' order by id desc limit 2"
            )
            self.assertEqual(
                sorted(row[0] for row in cursor.fetchall()), ["all_sessions_revoked", "jobs_held"]
            )
            connection.rollback()


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class ARestoreRunReadsItsHold(unittest.TestCase):
    """Review 26-10-29, C06: the restore page reads whether its job is held, as the web."""

    def test_the_web_reads_the_hold_of_a_run_s_jobs(self) -> None:
        run = "r260101-0000cccc"
        with psycopg.connect(f"{DSN} user={os.environ['HAPRION_UI_TEST_MIGRATION_ROLE']}") as owner:
            job = db.queue_job(
                owner,
                operation="node_restore_prepare",
                cluster="alpha",
                payload={"run": run},
                idempotency_key=uuid4(),
            )
            owner.execute("update job set held_since = now() where id = %s", (job.id,))
            owner.commit()
            try:
                with psycopg.connect(f"{DSN} user={os.environ['HAPRION_UI_TEST_WEB_ROLE']}") as web:
                    (read,) = db.restore_jobs(web, run)
                    listed = [
                        found
                        for found in db.operation_jobs(web, "node_restore_prepare")
                        if found.id == job.id
                    ]
                self.assertTrue(read.waits_for_decision)
                self.assertTrue(listed[0].waits_for_decision)
            finally:
                owner.execute("delete from job where id = %s", (job.id,))
                owner.commit()

    def test_the_web_reads_when_a_run_s_job_lost_its_worker(self) -> None:
        """Review 26-10-29, B2: the restore page said working for a job no worker held."""

        run = "r260101-0000dddd"
        with psycopg.connect(f"{DSN} user={os.environ['HAPRION_UI_TEST_MIGRATION_ROLE']}") as owner:
            job = db.queue_job(
                owner,
                operation="node_restore",
                cluster="alpha",
                payload={"run": run},
                idempotency_key=uuid4(),
            )
            owner.execute(
                "update job set state = 'running', claim_token = %s, worker_id = 'w', "
                "started_at = now() - interval '1 hour', lease_until = now() - interval '50 minutes' "
                " where id = %s",
                (uuid4(), job.id),
            )
            owner.commit()
            try:
                with psycopg.connect(f"{DSN} user={os.environ['HAPRION_UI_TEST_WEB_ROLE']}") as web:
                    (read,) = db.restore_jobs(web, run)
                    (listed,) = [
                        found
                        for found in db.operation_jobs(web, "node_restore")
                        if found.id == job.id
                    ]
                for found in (read, listed):
                    self.assertIsNotNone(found.lease_lapsed_since)
                    self.assertFalse(found.worker_busy)
            finally:
                owner.execute("delete from job where id = %s", (job.id,))
                owner.commit()


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class TheBackupsHashCheck(unittest.TestCase):
    """Review 2026-10-20, R2: the restore check's query against the real schema."""

    HASH = "$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA"

    def test_an_oidc_account_first_is_passed_over_for_the_local_one(self) -> None:
        script = (
            Path(__file__).resolve().parents[2] / "install/platform/bin/haprion-backup"
        ).read_text()
        query = re.search(r'"(select password_hash from app_user[^"]*)"', script)
        if query is None:
            self.fail("haprion-backup no longer reads a password hash")
        reader = re.search(r"^archive_local_hash\(\) \{\n.*?^\}\n", script, re.M | re.S)
        if reader is None:
            self.fail("haprion-backup no longer reads the archive's hash")
        with (
            psycopg.connect(
                f"{DSN} user={os.environ['HAPRION_UI_TEST_MIGRATION_ROLE']}"
            ) as connection,
            connection.cursor() as cursor,
        ):
            cursor.execute("truncate app_user cascade")
            cursor.execute(
                "insert into app_user (username, password_hash, role, source)"
                " values ('sso-admin', null, 'admin', 'oidc')"
            )
            cursor.execute(
                "insert into app_user (username, password_hash, role, break_glass)"
                " values ('admin', %s, 'admin', true)",
                (self.HASH,),
            )
            cursor.execute("select id from app_user where source = 'local'")
            local = _first(cursor)
            # What `pg_restore --data-only --table=app_user` prints, from this
            # transaction: the COPY header with the column names, the rows, `\.`.
            # A generated column is in neither, as in pg_dump's own.
            cursor.execute(
                "select column_name from information_schema.columns"
                " where table_name = 'app_user' and is_generated = 'NEVER'"
                " order by ordinal_position"
            )
            names = ", ".join(name for (name,) in cursor.fetchall())
            with cursor.copy("copy app_user to stdout") as copy:
                rows = b"".join(bytes(block) for block in copy)
            with tempfile.TemporaryDirectory() as scratch:
                listing = Path(scratch) / "app_user.copy"
                listing.write_bytes(
                    f"COPY public.app_user ({names}) FROM stdin;\n".encode() + rows + b"\\.\n"
                )
                read = subprocess.run(  # noqa: S603 - fixed program
                    [
                        "/bin/bash",
                        "-c",
                        f'pg_restore() {{ cat "{listing}"; }}\n{reader[0]}archive_local_hash x\n',
                    ],
                    capture_output=True,
                    text=True,
                    check=True,
                )
            self.assertEqual(read.stdout, f"{local}\t{self.HASH}\n")
            cursor.execute(query[1].replace("${id}", str(local)))
            self.assertEqual(cursor.fetchall(), [(self.HASH,)])
            connection.rollback()


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class AccountsFromTheWeb(unittest.TestCase):
    """Migration 0039: the web writes accounts inside grants and a guard (B187)."""

    HASH = "$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA"

    def connect(self, role_variable: str = "HAPRION_UI_TEST_MIGRATION_ROLE") -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[role_variable]}")

    def setUp(self) -> None:
        with self.connect() as connection, connection.cursor() as cursor:
            # Not `delete`: since 0041 the last active admin cannot be deleted,
            # and truncate is the owner's reset, which fires no row trigger.
            cursor.execute("truncate app_user cascade")
            cursor.execute("delete from login_attempt")
            cursor.execute("delete from login_unlock")
            for name, role in (("alice", "admin"), ("bob", "admin"), ("carol", "reader")):
                cursor.execute(
                    "insert into app_user (username, password_hash, role) values (%s, %s, %s)",
                    (name, self.HASH, role),
                )
            connection.commit()

    def tearDown(self) -> None:
        with self.connect() as connection, connection.cursor() as cursor:
            # Not `delete`: since 0041 the last active admin cannot be deleted,
            # and truncate is the owner's reset, which fires no row trigger.
            cursor.execute("truncate app_user cascade")
            cursor.execute("delete from login_attempt")
            cursor.execute("delete from login_unlock")
            connection.commit()

    def web(self, statement: str, parameters: tuple[Any, ...] = ()) -> None:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            connection.execute(statement, parameters)
            connection.commit()

    def test_the_web_creates_and_changes_an_account_but_never_its_dates_or_its_row(self) -> None:
        self.web(
            "insert into app_user (username, password_hash, role) values ('dave', %s, 'reader')",
            (self.HASH,),
        )
        self.web("update app_user set role = 'admin' where username = 'dave'")
        for statement in (
            "insert into app_user (username, password_hash, role, created_at) "
            "values ('eve', '" + self.HASH + "', 'reader', now() - interval '1 year')",
            "update app_user set updated_at = now() - interval '1 year' where username = 'dave'",
            "update app_user set username = 'mallory' where username = 'dave'",
        ):
            with (
                self.subTest(statement=statement),
                self.assertRaises(psycopg.errors.InsufficientPrivilege),
            ):
                self.web(statement)

    def test_an_update_moves_updated_at_whoever_writes_it(self) -> None:
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "update app_user set updated_at = now() - interval '1 year' where username = 'carol'"
            )
            connection.commit()
        self.web("update app_user set disabled = true where username = 'carol'")
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "select updated_at > now() - interval '1 minute' from app_user "
                "where username = 'carol'"
            )
            self.assertEqual(cursor.fetchone(), (True,))

    def test_the_web_changes_its_own_password_and_ends_only_the_other_sessions(self) -> None:
        """U3's one statement pair, under the web's grants and nothing more."""

        kept, other = auth.token_hash("kept"), auth.token_hash("other")
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            user_id = connection.execute(
                "select id from app_user where username = 'carol'"
            ).fetchone()[0]  # type: ignore[index]
            for token in (kept, other):
                db.create_session(
                    connection,
                    token_hash=token,
                    user_id=user_id,
                    expires_at=datetime.now(UTC) + timedelta(hours=1),
                )
            connection.commit()
            #
            # Only over the hash the current password was tried against (review
            # 26-12-23, R30): one an admin has reset since stays.
            #
            stale = db.change_password(
                connection,
                user_id=user_id,
                proven=self.HASH + "y",
                password_hash=self.HASH + "x",
                keep=kept,
            )
            self.assertIsNone(stale)
            ended = db.change_password(
                connection,
                user_id=user_id,
                proven=self.HASH,
                password_hash=self.HASH + "x",
                keep=kept,
            )
            connection.commit()
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "select token_hash, revoked_at is not null from app_session "
                "where user_id = %s order by revoked_at nulls first",
                (user_id,),
            )
            sessions = cursor.fetchall()
            cursor.execute(
                "select password_hash, updated_at > now() - interval '1 minute' "
                "from app_user where id = %s",
                (user_id,),
            )
            account = cursor.fetchone()
            cursor.execute("delete from app_session where user_id = %s", (user_id,))
            connection.commit()

        self.assertEqual(ended, 1)
        self.assertEqual(sessions, [(kept, False), (other, True)])
        self.assertEqual(account, (self.HASH + "x", True))

    def web_connection(self) -> Any:
        return self.connect("HAPRION_UI_TEST_WEB_ROLE")

    def test_settings_lists_accounts_and_reads_a_lock_from_any_one_address(self) -> None:
        with self.web_connection() as connection:
            for address in ("192.0.2.1", "192.0.2.1", "192.0.2.2"):
                db.record_login_attempt(
                    connection, username="carol", client_ip=address, succeeded=False
                )
            db.record_login_attempt(
                connection, username="bob", client_ip="192.0.2.1", succeeded=True
            )
            connection.commit()
            rows = db.account_rows(connection, window_minutes=15, max_failures=2)
            self.assertEqual([r.username for r in rows], ["alice", "bob", "carol"])
            by_name = {r.username: r for r in rows}
            self.assertTrue(by_name["carol"].locked)
            self.assertFalse(by_name["bob"].locked)
            self.assertIsNotNone(by_name["bob"].last_sign_in)
            self.assertIsNone(by_name["alice"].last_sign_in)

            db.unlock_account(connection, username="Carol", actor="alice")
            connection.commit()
            carol = db.account_row(connection, "carol", window_minutes=15, max_failures=2)
            self.assertIsNotNone(carol)
            self.assertFalse(getattr(carol, "locked", True))

    def test_the_web_s_account_verbs_under_its_own_grants(self) -> None:
        with self.web_connection() as connection:
            self.assertTrue(
                db.create_account(
                    connection, username="dave", password_hash=self.HASH, role="reader"
                )
            )
            self.assertFalse(
                db.create_account(
                    connection, username="DAVE", password_hash=self.HASH, role="admin"
                )
            )
            dave = db.account_row(connection, "dave", window_minutes=15, max_failures=10)
            assert dave is not None  # noqa: S101 - the row was just created
            db.set_role(connection, user_id=dave.id, role="admin")
            self.assertEqual(db.set_disabled(connection, user_id=dave.id, disabled=True), 0)
            db.set_disabled(connection, user_id=dave.id, disabled=False)
            self.assertEqual(
                db.renew_sign_in(connection, user_id=dave.id, password_hash=self.HASH + "y"), 0
            )
            connection.commit()
            dave = db.account_row(connection, "dave", window_minutes=15, max_failures=10)
            self.assertEqual(
                (getattr(dave, "role", None), getattr(dave, "disabled", None)), ("admin", False)
            )

    def test_the_last_admin_refusal_reaches_the_web_as_last_admin(self) -> None:
        with self.web_connection() as connection:
            rows = {
                r.username: r
                for r in db.account_rows(connection, window_minutes=15, max_failures=10)
            }
            db.set_disabled(connection, user_id=rows["bob"].id, disabled=True)
            with self.assertRaises(db.LastAdmin):
                db.set_role(connection, user_id=rows["alice"].id, role="reader")
            # The savepoint leaves the transaction usable for what comes after.
            db.record_audit_event(connection, actor="alice", action="probe", detail={})
            connection.commit()

    def test_the_last_active_admin_is_neither_disabled_nor_demoted(self) -> None:
        self.web("update app_user set disabled = true where username = 'bob'")
        for statement in (
            "update app_user set disabled = true where username = 'alice'",
            "update app_user set role = 'reader' where username = 'alice'",
        ):
            with (
                self.subTest(statement=statement),
                self.assertRaises(psycopg.errors.CheckViolation),
            ):
                self.web(statement)
        # The migration role is held to the same rule: the CLI's disable.
        with self.connect() as connection, self.assertRaises(psycopg.errors.CheckViolation):
            connection.execute("update app_user set disabled = true where username = 'alice'")
        # A reader, and enabling bob, pass.
        self.web("update app_user set disabled = true where username = 'carol'")
        self.web("update app_user set disabled = false where username = 'bob'")
        self.web("update app_user set role = 'reader' where username = 'alice'")

    def test_two_admins_disabling_each_other_at_once_cannot_both_pass(self) -> None:
        import threading

        first = self.connect("HAPRION_UI_TEST_WEB_ROLE")
        second = self.connect("HAPRION_UI_TEST_WEB_ROLE")
        outcome: list[BaseException | None] = []
        try:
            first.execute("update app_user set disabled = true where username = 'alice'")

            def other() -> None:
                try:
                    second.execute("update app_user set disabled = true where username = 'bob'")
                    second.commit()
                    outcome.append(None)
                except psycopg.Error as exc:
                    second.rollback()
                    outcome.append(exc)

            thread = threading.Thread(target=other)
            thread.start()
            thread.join(0.5)
            self.assertTrue(thread.is_alive(), "the second change must wait for the first")
            first.commit()
            thread.join(5)
            self.assertEqual(len(outcome), 1)
            self.assertIsInstance(outcome[0], psycopg.errors.CheckViolation)
        finally:
            first.close()
            second.close()

    def sign_in_then_change(self, read: Any, change: Any) -> tuple[int, bool]:
        """A sign-in reads bob under a share lock and makes its session; `change`
        runs on another connection meanwhile. Returns how many sessions the
        change ended, and whether it had to wait for the sign-in."""

        import threading

        sign_in = self.connect("HAPRION_UI_TEST_WEB_ROLE")
        other = self.connect("HAPRION_UI_TEST_WEB_ROLE")
        ended: list[int] = []
        try:
            bob = read(sign_in)
            if bob is None:
                self.fail("no account")

            def run() -> None:
                ended.append(change(other, bob.id))
                other.commit()

            thread = threading.Thread(target=run)
            thread.start()
            thread.join(0.5)
            waited = thread.is_alive()
            db.create_session(
                sign_in,
                token_hash=auth.token_hash("made-meanwhile"),
                user_id=bob.id,
                expires_at=datetime.now(UTC) + timedelta(hours=1),
            )
            sign_in.commit()
            thread.join(5)
            self.assertFalse(thread.is_alive())
        finally:
            sign_in.close()
            other.close()
        return ended[0], waited

    def test_a_password_change_waits_for_a_sign_in_that_read_the_account(self) -> None:
        """Review 26-11-05, A02: the session made with the old password survived the reset."""

        ended, waited = self.sign_in_then_change(
            lambda connection: db.account_by_username(connection, "bob", share_lock=True),
            lambda connection, user_id: db.change_password(
                connection, user_id=user_id, proven=self.HASH, password_hash=self.HASH, keep=b""
            ),
        )
        self.assertTrue(waited, "the change must wait for the sign-in")
        self.assertEqual(ended, 1)

    def test_a_disable_waits_for_a_sign_in_that_read_the_account(self) -> None:
        ended, waited = self.sign_in_then_change(
            lambda connection: db.account_by_username(connection, "bob", share_lock=True),
            lambda connection, user_id: db.set_disabled(connection, user_id=user_id, disabled=True),
        )
        self.assertTrue(waited, "the change must wait for the sign-in")
        self.assertEqual(ended, 1)

    def test_a_disable_waits_for_a_provider_sign_in_that_read_the_account(self) -> None:
        self.web(
            "insert into app_user (username, role, source, oidc_issuer, oidc_subject) "
            "values ('dora', 'reader', 'oidc', 'https://id.example/', 's1')"
        )
        ended, waited = self.sign_in_then_change(
            lambda connection: db.account_by_oidc(
                connection, issuer="https://id.example/", subject="s1", share_lock=True
            ),
            lambda connection, user_id: db.set_disabled(connection, user_id=user_id, disabled=True),
        )
        self.assertTrue(waited, "the change must wait for the sign-in")
        self.assertEqual(ended, 1)

    def test_the_saved_changes_lock_of_a_cluster_waits_for_the_one_holding_it(self) -> None:
        """Review 26-11-05, XY02: two saves of one cluster check and write one at a time."""

        import threading

        first = self.connect("HAPRION_UI_TEST_WEB_ROLE")
        second = self.connect("HAPRION_UI_TEST_WEB_ROLE")
        got: list[str] = []

        def take(cluster: str) -> None:
            db.lock_cluster_changes(second, cluster)
            got.append(cluster)
            second.commit()

        try:
            db.lock_cluster_changes(first, "alpha")
            same = threading.Thread(target=take, args=("alpha",))
            same.start()
            same.join(0.5)
            self.assertTrue(same.is_alive(), "the second save must wait for the first")
            first.commit()
            same.join(5)
            self.assertEqual(got, ["alpha"])
            db.lock_cluster_changes(first, "alpha")
            other = threading.Thread(target=take, args=("beta",))
            other.start()
            other.join(5)
            self.assertEqual(got, ["alpha", "beta"], "another cluster is not held up")
        finally:
            first.close()
            second.close()

    def test_two_provider_sign_ins_of_one_account_changing_its_role_do_not_deadlock(self) -> None:
        """Review 26-11-05, AA04: both read the row under a share lock and then
        updated it, each waiting for the other's lock."""

        import threading

        self.web(
            "insert into app_user (username, role, source, oidc_issuer, oidc_subject) "
            "values ('dora', 'reader', 'oidc', 'https://id.example/', 's1')"
        )
        first = self.connect("HAPRION_UI_TEST_WEB_ROLE")
        second = self.connect("HAPRION_UI_TEST_WEB_ROLE")
        failures: list[BaseException] = []

        def sign_in(connection: Any) -> None:
            try:
                account = db.account_by_oidc(
                    connection, issuer="https://id.example/", subject="s1", share_lock=True
                )
                if account is None:
                    self.fail("no account")
                time.sleep(0.3)
                db.set_role(connection, user_id=account.id, role="admin")
                connection.commit()
            except psycopg.Error as exc:
                connection.rollback()
                failures.append(exc)

        try:
            threads = [threading.Thread(target=sign_in, args=(c,)) for c in (first, second)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(10)
                self.assertFalse(thread.is_alive())
        finally:
            first.close()
            second.close()
        self.assertEqual(failures, [])

    def test_a_provider_sign_in_and_an_apply_of_one_account_do_not_deadlock(self) -> None:
        """Review 26-11-05, V01: the sign-in held the row and then wanted the guard's lock;
        `haprion-user apply` held the lock and then wanted the row."""

        import threading

        from haprion_ui import account_apply

        self.web(
            "insert into app_user (username, role, source, oidc_issuer, oidc_subject) "
            "values ('dora', 'admin', 'oidc', 'https://id.example/', 's1')"
        )
        self.addCleanup(self.forget_cli_audit)
        sign_in_connection = self.connect("HAPRION_UI_TEST_WEB_ROLE")
        apply_connection = self.connect("HAPRION_UI_TEST_WEB_ROLE")
        failures: list[BaseException] = []
        holding = threading.Event()

        def sign_in() -> None:
            try:
                account = db.account_by_oidc(
                    sign_in_connection, issuer="https://id.example/", subject="s1", share_lock=True
                )
                if account is None:
                    self.fail("no account")
                holding.set()
                time.sleep(0.5)
                db.set_role(sign_in_connection, user_id=account.id, role="reader")
                sign_in_connection.commit()
            except psycopg.Error as exc:
                sign_in_connection.rollback()
                failures.append(exc)

        def apply() -> None:
            try:
                holding.wait(5)
                db.lock_accounts(apply_connection)
                the_plan = account_apply.plan(
                    [account_apply.Wanted("dora", "reader", disabled=True)],
                    account_apply.stored_accounts(apply_connection),
                    prune=False,
                )
                account_apply.write(apply_connection, the_plan, actor="tester")
                apply_connection.commit()
            except psycopg.Error as exc:
                apply_connection.rollback()
                failures.append(exc)

        try:
            threads = [threading.Thread(target=sign_in), threading.Thread(target=apply)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(15)
                self.assertFalse(thread.is_alive())
        finally:
            sign_in_connection.close()
            apply_connection.close()
        self.assertEqual(failures, [])
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute("select role, disabled from app_user where username = 'dora'")
            self.assertEqual(cursor.fetchone(), ("reader", True))

    def forget_cli_audit(self) -> None:
        """The apply's audit rows, which later tests of the account tool count."""

        with self.connect() as connection:
            connection.execute("delete from audit_event where detail->>'via' = 'cli'")
            connection.commit()

    def locked_from(self, connection: Any, name: str, address: str, limit: int = 10) -> bool:
        return db.login_locked(
            connection,
            username=name,
            client_ip=address,
            window_minutes=15,
            max_failures=limit,
        )

    def test_an_ipv6_source_is_its_prefix_and_an_account_counts_every_source(self) -> None:
        """B305 (security review S02): each address of a prefix was its own budget,
        and an account guessed at from many sources was never stopped."""

        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            for address in ("2001:db8:1:2::a", "2001:db8:1:2::b", "2001:db8:1:3::a"):
                db.record_login_attempt(
                    connection, username="dave", client_ip=address, succeeded=False
                )
            db.record_login_attempt(
                connection, username="dave", client_ip="192.0.2.8", succeeded=False
            )
            connection.commit()

            self.assertTrue(self.locked_from(connection, "dave", "2001:db8:1:2::ffff", 2))
            self.assertFalse(self.locked_from(connection, "dave", "2001:db8:1:2::ffff", 3))
            self.assertFalse(self.locked_from(connection, "dave", "2001:db8:1:3::1", 2))
            self.assertFalse(self.locked_from(connection, "dave", "192.0.2.8", 2))
            self.assertFalse(self.locked_from(connection, "dave", "192.0.2.9", 1))
            # The account's budget is the limit times the factor, from anywhere.
            for address in (f"198.51.100.{n}" for n in range(1, 7)):
                db.record_login_attempt(
                    connection, username="dave", client_ip=address, succeeded=False
                )
            connection.commit()
            self.assertTrue(self.locked_from(connection, "Dave", "203.0.113.1", 1))
            db.record_login_attempt(
                connection, username="dave", client_ip="192.0.2.9", succeeded=True
            )
            connection.commit()
            self.assertFalse(self.locked_from(connection, "dave", "203.0.113.1", 1))

    def test_a_name_no_account_has_is_stored_as_a_digest_and_locks_as_a_known_one_does(
        self,
    ) -> None:
        """0114: a password typed in the user field is not kept, and the lock is the same."""

        typed = "Hunter2-Pass"
        with self.web_connection() as connection:
            for name in ("carol", typed):
                for _ in range(3):
                    db.record_login_attempt(
                        connection, username=name, client_ip="192.0.2.1", succeeded=False
                    )
            connection.commit()
            for name in ("carol", typed, typed.upper()):
                self.assertTrue(self.locked_from(connection, name, "192.0.2.1", 3), name)
                self.assertFalse(self.locked_from(connection, name, "192.0.2.1", 4), name)
                self.assertFalse(self.locked_from(connection, name, "192.0.2.2", 3), name)
            self.assertFalse(self.locked_from(connection, "other-typed", "192.0.2.1", 1))
        with self.connect() as connection:
            stored = [
                name
                for (name,) in connection.execute(
                    "select distinct username_normalised from login_attempt order by 1"
                )
            ]
        self.assertEqual(len(stored), 2)
        self.assertIn("carol", stored)
        digest = next(name for name in stored if name != "carol")
        self.assertTrue(digest.startswith(chr(31)))
        self.assertLessEqual(len(digest), 64)
        self.assertNotIn("hunter", digest.lower())
        self.assertFalse(any("hunter" in name.lower() for name in stored))

    def test_a_row_written_the_way_the_release_before_wrote_it_is_stored_without_the_name(
        self,
    ) -> None:
        """0115: a rollback leaves the database at the head, and the old code writes the typed name."""

        typed = "Hunter2-Pass"
        with self.web_connection() as connection:
            for name in ("carol", typed.lower()):
                connection.execute(
                    "insert into login_attempt (username_normalised, client_ip, succeeded) "
                    "values (%s, '192.0.2.1', false)",
                    (name,),
                )
            insert = "insert into audit_event (actor, action, detail) values (%s, %s, %s)"
            connection.execute(insert, (typed.lower(), "login_failed", '{"probe": "0115"}'))
            connection.execute(insert, ("CAROL", "login_failed", '{"probe": "0115"}'))
            connection.execute(insert, ("hunter2-other", "settings_changed", '{"probe": "0115"}'))
            connection.execute(insert, (None, "login_failed", '{"probe": "0115"}'))
            connection.commit()
        with self.connect() as connection:
            attempts = [
                name
                for (name,) in connection.execute(
                    "select username_normalised from login_attempt order by id"
                )
            ]
            events = connection.execute(
                "select actor, action, detail from audit_event"
                " where detail->>'probe' = '0115' order by id"
            ).fetchall()
        self.assertEqual(attempts[0], "carol")
        self.assertTrue(attempts[1].startswith(chr(31)))
        self.assertNotIn("hunter2", attempts[1])
        self.assertEqual(
            events,
            [
                (None, "login_failed", {"probe": "0115", "unknown_user": True}),
                ("CAROL", "login_failed", {"probe": "0115"}),
                ("hunter2-other", "settings_changed", {"probe": "0115"}),
                (None, "login_failed", {"probe": "0115"}),
            ],
        )

    def test_a_row_the_current_code_writes_passes_the_insert_unchanged(self) -> None:
        with self.web_connection() as connection:
            db.record_login_attempt(
                connection, username="Hunter2-Pass", client_ip="192.0.2.1", succeeded=False
            )
            digest = connection.execute("select throttle_name('Hunter2-Pass')").fetchone()
            connection.execute(
                "insert into login_attempt (username_normalised, client_ip, succeeded) "
                "values (%s, '192.0.2.1', false)",
                (digest[0] if digest else "",),
            )
            connection.commit()
        with self.connect() as connection:
            stored = connection.execute(
                "select distinct username_normalised from login_attempt"
            ).fetchall()
        self.assertEqual(stored, [(digest[0] if digest else "",)])

    def test_the_web_cannot_read_the_key_the_digest_is_made_with(self) -> None:
        with self.web_connection() as connection:
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                connection.execute("select key from throttle_key")
            connection.rollback()
            first = connection.execute("select throttle_name('nobody')").fetchone()
            again = connection.execute("select throttle_name('NOBODY')").fetchone()
        self.assertEqual(first, again)

    def test_the_sign_in_lock_is_the_same_for_repeated_attempts_at_an_unknown_name(self) -> None:
        with self.web_connection() as connection:
            db.lock_sign_in(connection, username="Hunter2-Pass")
            first = connection.execute(
                "select classid::bigint, objid::bigint from pg_locks"
                " where locktype = 'advisory' and pid = pg_backend_pid()"
            ).fetchall()
            connection.rollback()
            db.lock_sign_in(connection, username="hunter2-pass")
            again = connection.execute(
                "select classid::bigint, objid::bigint from pg_locks"
                " where locktype = 'advisory' and pid = pg_backend_pid()"
            ).fetchall()
            connection.rollback()
            db.lock_sign_in(connection, username="another-typed-name")
            other = connection.execute(
                "select classid::bigint, objid::bigint from pg_locks"
                " where locktype = 'advisory' and pid = pg_backend_pid()"
            ).fetchall()
            connection.rollback()
        self.assertEqual(len(first), 1)
        self.assertEqual(first, again)
        self.assertNotEqual(first, other)

    def test_settings_reads_the_same_lock_as_the_sign_in_for_a_prefix_and_an_account(
        self,
    ) -> None:
        """Review 26-10-30, E1: the list counted per exact address and had no
        account budget, so a name the sign-in refused showed as Active."""

        with self.web_connection() as connection:
            db.create_account(connection, username="dave", password_hash=self.HASH, role="reader")
            for n in range(1, 11):
                db.record_login_attempt(
                    connection, username="carol", client_ip=f"2001:db8::{n:x}", succeeded=False
                )
            for n in range(1, 101):
                db.record_login_attempt(
                    connection, username="dave", client_ip=f"198.51.100.{n}", succeeded=False
                )
            connection.commit()
            self.assertTrue(self.locked_from(connection, "carol", "2001:db8::ff"))
            self.assertTrue(self.locked_from(connection, "dave", "203.0.113.7"))
            rows = {
                r.username: r
                for r in db.account_rows(connection, window_minutes=15, max_failures=10)
            }
            self.assertTrue(rows["carol"].locked)
            self.assertTrue(rows["dave"].locked)
            self.assertFalse(rows["alice"].locked)
            # An unlock clears both, in the list and at the sign-in.
            for name in ("carol", "dave"):
                db.unlock_account(connection, username=name, actor="alice")
            connection.commit()
            for name, address in (("carol", "2001:db8::ff"), ("dave", "203.0.113.7")):
                self.assertFalse(self.locked_from(connection, name, address))
            rows = {
                r.username: r
                for r in db.account_rows(connection, window_minutes=15, max_failures=10)
            }
            self.assertFalse(rows["carol"].locked)
            self.assertFalse(rows["dave"].locked)

    def test_what_the_lock_does_not_count(self) -> None:
        """Review 26-10-30, cosmetic: the E1 test held only the cases that lock."""

        with self.web_connection() as connection:
            for name in ("erin", "frank", "gina"):
                db.create_account(connection, username=name, password_hash=self.HASH, role="reader")
            # Nine failures, each from another IPv4 address: no prefix reaches ten.
            for n in range(1, 10):
                db.record_login_attempt(
                    connection, username="erin", client_ip=f"198.51.100.{n}", succeeded=False
                )
            # Ten from one address, then a sign-in that worked from it.
            for _ in range(10):
                db.record_login_attempt(
                    connection, username="frank", client_ip="192.0.2.7", succeeded=False
                )
            connection.commit()
            self.assertTrue(self.locked_from(connection, "frank", "192.0.2.7"))
            db.record_login_attempt(
                connection, username="frank", client_ip="192.0.2.7", succeeded=True
            )
            connection.commit()
        # Ten from one address, all older than the window.
        with self.connect() as connection:
            connection.execute(
                "insert into login_attempt (at, username_normalised, client_ip, succeeded) "
                "select now() - interval '1 hour', 'gina', '192.0.2.9', false "
                "from generate_series(1, 10)"
            )
            connection.commit()
        with self.web_connection() as connection:
            for name, address in (
                ("erin", "198.51.100.1"),
                ("frank", "192.0.2.7"),
                ("gina", "192.0.2.9"),
            ):
                self.assertFalse(self.locked_from(connection, name, address), name)
            rows = {
                r.username: r
                for r in db.account_rows(connection, window_minutes=15, max_failures=10)
            }
            for name in ("erin", "frank", "gina"):
                self.assertFalse(rows[name].locked, name)

    def test_an_unlock_is_a_row_the_throttle_counts_from(self) -> None:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            for _ in range(3):
                db.record_login_attempt(
                    connection, username="Carol", client_ip="192.0.2.7", succeeded=False
                )
            connection.commit()
            self.assertTrue(self.locked_from(connection, "carol", "192.0.2.7", 3))
            connection.execute(
                "insert into login_unlock (username_normalised, actor) values ('carol', 'alice')"
            )
            connection.commit()
            self.assertFalse(self.locked_from(connection, "carol", "192.0.2.7", 1))
        for statement in (
            "delete from login_attempt",
            "delete from login_unlock",
            "update login_unlock set actor = 'x'",
            "insert into login_unlock (username_normalised, actor, at) "
            "values ('carol', 'alice', now() + interval '1 day')",
        ):
            with (
                self.subTest(statement=statement),
                self.assertRaises(psycopg.errors.InsufficientPrivilege),
            ):
                self.web(statement)


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class FeatureSwitchesFromTheWeb(unittest.TestCase):
    """Migrations 0040, 0042, 0049, 0051: switches the web flips and nothing more (B193, B204, B224, B231)."""

    def connect(self, role_variable: str = "HAPRION_UI_TEST_MIGRATION_ROLE") -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[role_variable]}")

    def tearDown(self) -> None:
        with self.connect() as connection:
            connection.execute(
                "update feature_switch set enabled = (name = 'cluster_colours'), "
                "remembered = '{}', updated_by = null"
            )
            connection.commit()

    def test_every_switch_exists_and_starts_where_its_migration_put_it(self) -> None:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            switches = db.feature_switches(connection)

        self.assertEqual(
            {name: switch.enabled for name, switch in switches.items()},
            {
                "cert_receivers": False,
                "node_backups": False,
                "cluster_colours": True,
                "advanced_config": False,
                "virtual_patching": False,
                "waf_engine": False,
                "update_check": False,
            },
        )

    def test_the_web_flips_a_switch_once_and_remembers_what_it_is_given(self) -> None:
        with self.connect() as connection:
            connection.execute("update feature_switch set enabled = true")
            connection.commit()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            first = db.set_feature_switch(
                connection,
                name="node_backups",
                enabled=False,
                remembered={"schedules": {"alpha": {"time": "04:00"}}},
                actor="operator",
            )
            again = db.set_feature_switch(
                connection, name="node_backups", enabled=False, remembered={}, actor="operator"
            )
            connection.commit()
            switch = db.feature_switches(connection)["node_backups"]

        self.assertEqual((first, again), (True, False))
        self.assertFalse(switch.enabled)
        self.assertEqual(switch.remembered, {"schedules": {"alpha": {"time": "04:00"}}})
        self.assertEqual(switch.updated_by, "operator")
        self.assertLess(datetime.now(UTC) - switch.updated_at, timedelta(minutes=1))

    def test_the_web_cannot_add_remove_rename_or_date_a_switch(self) -> None:
        for statement in (
            "insert into feature_switch (name) values ('cert_receivers')",
            "delete from feature_switch",
            "update feature_switch set name = 'node_backups' where name = 'cert_receivers'",
            "update feature_switch set updated_at = now() - interval '1 year'",
        ):
            with (
                self.subTest(statement=statement),
                self.assertRaises(psycopg.errors.InsufficientPrivilege),
                self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection,
            ):
                connection.execute(statement)

    def test_the_worker_does_not_read_the_switches_and_the_poller_only_whether_one_is_on(
        self,
    ) -> None:
        # The poller asks whether the update check is on (0081, B342), and
        # nothing else: not what a switch remembers, nor who flipped it.
        for role, statement in (
            ("HAPRION_UI_TEST_WORKER_ROLE", "select enabled from feature_switch"),
            ("HAPRION_UI_TEST_POLLER_ROLE", "select remembered from feature_switch"),
            ("HAPRION_UI_TEST_POLLER_ROLE", "select updated_by from feature_switch"),
            ("HAPRION_UI_TEST_POLLER_ROLE", "update feature_switch set enabled = true"),
        ):
            with (
                self.subTest(role=role, statement=statement),
                self.assertRaises(psycopg.errors.InsufficientPrivilege),
                self.connect(role) as connection,
            ):
                connection.execute(statement)
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            self.assertFalse(db.switch_enabled(connection, "update_check"))


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class OidcAccounts(unittest.TestCase):
    """Migration 0041: two kinds of account, break-glass, deletion and the provider row (B195-B199)."""

    HASH = "$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA"
    SECRET = b"sealed"

    def connect(self, role_variable: str = "HAPRION_UI_TEST_MIGRATION_ROLE") -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[role_variable]}")

    def setUp(self) -> None:
        self.reset()
        with self.connect() as connection, connection.cursor() as cursor:
            for name, role, break_glass in (
                ("alice", "admin", True),
                ("bob", "admin", False),
                ("carol", "reader", False),
            ):
                cursor.execute(
                    "insert into app_user (username, password_hash, role, break_glass) "
                    "values (%s, %s, %s, %s)",
                    (name, self.HASH, role, break_glass),
                )
            connection.commit()

    def tearDown(self) -> None:
        self.reset()

    def reset(self) -> None:
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute("update oidc_provider set enabled = false")
            cursor.execute(
                "update oidc_provider set issuer = null, client_id = null, "
                "client_secret_sealed = null, key_id = null, admin_group = null, "
                "reader_group = null, verified_revision = null"
            )
            cursor.execute("truncate app_user cascade")
            cursor.execute("truncate oidc_login")
            connection.commit()

    def web(self, statement: str, parameters: tuple[Any, ...] = ()) -> None:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            connection.execute(statement, parameters)
            connection.commit()

    def one(self, statement: str, parameters: tuple[Any, ...] = ()) -> Any:
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(statement, parameters)
            row = cursor.fetchone()
            return None if row is None else row[0]

    def configure_and_verify(self) -> None:
        """A complete provider, verified at its current revision, still off."""

        self.web(
            "update oidc_provider set issuer = 'https://auth.example/application/o/app/', "
            "client_id = 'client', client_secret_sealed = %s, key_id = 'k1', "
            "admin_group = 'haproxy-admins', updated_by = 'alice'",
            (self.SECRET,),
        )
        self.web("update oidc_provider set verified_revision = revision")

    def test_the_web_deletes_an_account_and_its_sessions_go_with_it(self) -> None:
        carol = self.one("select id from app_user where username = 'carol'")
        with self.connect() as connection:
            connection.execute(
                "insert into app_session (token_hash, user_id, expires_at) "
                "values (%s, %s, now() + interval '1 hour')",
                (auth.token_hash("carol"), carol),
            )
            connection.commit()

        self.web("delete from app_user where username = 'carol'")

        self.assertIsNone(self.one("select id from app_user where username = 'carol'"))
        self.assertEqual(
            self.one("select count(*) from app_session where user_id = %s", (carol,)), 0
        )

    def test_the_last_active_admin_cannot_be_deleted(self) -> None:
        self.web("delete from app_user where username = 'bob'")
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.web("delete from app_user where username = 'alice'")
        self.assertEqual(self.one("select count(*) from app_user where role = 'admin'"), 1)

    def test_a_disabled_admin_can_be_deleted_while_another_is_active(self) -> None:
        self.web("update app_user set disabled = true where username = 'bob'")
        self.web("delete from app_user where username = 'bob'")
        self.assertIsNone(self.one("select id from app_user where username = 'bob'"))

    def test_an_account_s_hash_follows_its_kind(self) -> None:
        for statement, parameters in (
            (
                "insert into app_user (username, role, source) values ('dave', 'reader', 'local')",
                (),
            ),
            (
                "insert into app_user (username, password_hash, role, source) "
                "values ('dave', %s, 'reader', 'oidc')",
                (self.HASH,),
            ),
            (
                "insert into app_user (username, role, source, break_glass) "
                "values ('dave', 'admin', 'oidc', true)",
                (),
            ),
            (
                "insert into app_user (username, role, source, oidc_issuer) "
                "values ('dave', 'reader', 'oidc', 'https://auth.example/')",
                (),
            ),
            (
                "insert into app_user (username, password_hash, role, oidc_issuer, oidc_subject) "
                "values ('dave', %s, 'reader', 'https://auth.example/', 'sub')",
                (self.HASH,),
            ),
        ):
            with (
                self.subTest(statement=statement),
                self.assertRaises(psycopg.errors.CheckViolation),
            ):
                self.web(statement, parameters)

    def test_an_oidc_account_is_one_per_provider_identity(self) -> None:
        insert = (
            "insert into app_user (username, role, source, oidc_issuer, oidc_subject) "
            "values (%s, 'reader', 'oidc', 'https://auth.example/', 'sub-1')"
        )
        self.web(insert, ("dave",))
        with self.assertRaises(psycopg.errors.UniqueViolation):
            self.web(insert, ("erin",))
        # Prepared by an admin, before its first sign-in: neither half yet.
        self.web("insert into app_user (username, role, source) values ('frank', 'reader', 'oidc')")

    def test_the_web_cannot_turn_a_local_account_into_a_provider_one(self) -> None:
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            self.web("update app_user set source = 'oidc' where username = 'carol'")

    def test_a_setting_raises_the_revision_and_a_verify_does_not(self) -> None:
        before = self.one("select revision from oidc_provider")
        self.configure_and_verify()
        after = self.one("select revision from oidc_provider")
        self.assertEqual(after, before + 1)
        self.assertEqual(self.one("select verified_revision from oidc_provider"), after)

        self.web("update oidc_provider set enabled = true")
        self.assertEqual(self.one("select revision from oidc_provider"), after)

    def test_the_provider_is_on_only_when_complete_and_verified(self) -> None:
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.web("update oidc_provider set enabled = true")
        # Complete, and never verified: the case a check passing on null let through.
        self.web(
            "update oidc_provider set issuer = 'https://auth.example/', client_id = 'client', "
            "client_secret_sealed = %s, key_id = 'k1', admin_group = 'haproxy-admins'",
            (self.SECRET,),
        )
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.web("update oidc_provider set enabled = true")

        self.configure_and_verify()
        # Not together with a change: the new text is a revision nobody verified.
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.web(
                "update oidc_provider set enabled = true, button_text = 'Sign in with authentik'"
            )
        self.assertFalse(self.one("select enabled from oidc_provider"))

    def test_turning_on_needs_an_active_break_glass_admin(self) -> None:
        self.configure_and_verify()
        self.web("update app_user set break_glass = false where username = 'alice'")
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.web("update oidc_provider set enabled = true")

        self.web("update app_user set break_glass = true where username = 'bob'")
        self.web("update oidc_provider set enabled = true")
        self.assertTrue(self.one("select enabled from oidc_provider"))

    def test_while_on_the_last_break_glass_admin_stays(self) -> None:
        self.configure_and_verify()
        self.web("update oidc_provider set enabled = true")
        for statement in (
            "update app_user set break_glass = false where username = 'alice'",
            "update app_user set disabled = true where username = 'alice'",
            "update app_user set role = 'reader' where username = 'alice'",
            "delete from app_user where username = 'alice'",
        ):
            with (
                self.subTest(statement=statement),
                self.assertRaises(psycopg.errors.CheckViolation),
            ):
                self.web(statement)
        # Bob is no break-glass account, so he may go.
        self.web("delete from app_user where username = 'bob'")

    def test_a_sign_in_in_progress_is_used_once_and_never_rewritten(self) -> None:
        state = "s" * 43
        self.web(
            "insert into oidc_login (state, nonce, verifier, mode, pre_session_hash) "
            "values (%s, %s, %s, 'sign_in', %s)",
            (state, "n" * 43, "v" * 43, auth.token_hash("pre")),
        )
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            used = connection.execute(
                "update oidc_login set used_at = now() "
                "where state = %s and used_at is null returning state",
                (state,),
            ).fetchall()
            again = connection.execute(
                "update oidc_login set used_at = now() "
                "where state = %s and used_at is null returning state",
                (state,),
            ).fetchall()
            connection.commit()
        self.assertEqual((len(used), len(again)), (1, 0))
        for statement in (
            "update oidc_login set nonce = 'x'",
            "delete from oidc_login",
        ):
            with (
                self.subTest(statement=statement),
                self.assertRaises(psycopg.errors.InsufficientPrivilege),
            ):
                self.web(statement)


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class AccountToolHarness(unittest.TestCase):
    """The account tool against the real schema: as root, as the migration role."""

    HASH = OidcAccounts.HASH

    def connect(self, role_variable: str = "HAPRION_UI_TEST_MIGRATION_ROLE") -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[role_variable]}")

    def setUp(self) -> None:
        from haprion_ui import admin

        self.admin = admin
        with self.connect() as connection:
            connection.execute("truncate app_user cascade")
            connection.commit()
        for patch in (
            mock.patch("os.geteuid", return_value=0),
            mock.patch.object(
                admin,
                "load_environment",
                return_value=admin.Environment(database="test", role="test"),
            ),
            mock.patch.object(admin, "connect", side_effect=lambda _e: self.connect()),
            mock.patch.dict(os.environ, {"SUDO_USER": "operator"}),
            # The web's throttle is read from its file; none here, so the defaults.
            mock.patch.object(admin, "UI_CONFIG_PATH", Path("/nonexistent/ui.toml")),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def tearDown(self) -> None:
        with self.connect() as connection:
            connection.execute("truncate app_user cascade")
            connection.commit()

    def run_tool(self, *argv: str) -> tuple[int, str]:
        #
        # Both streams, as a terminal shows them: the tests read the sentence
        # wherever it went. `apply --json` is read from stdout alone.
        #
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = self.admin.main(list(argv))
        if "--json" in argv:
            return code, out.getvalue()
        return code, out.getvalue() + err.getvalue()

    def account(self, name: str) -> tuple[Any, ...] | None:
        with self.connect() as connection:
            return connection.execute(
                "select role, source, break_glass, password_hash from app_user where username = %s",
                (name,),
            ).fetchone()

    def add(self, name: str, role: str = "admin", **fields: Any) -> None:
        columns = {"username": name, "password_hash": self.HASH, "role": role, **fields}
        with self.connect() as connection:
            connection.execute(
                f"insert into app_user ({', '.join(columns)}) "  # noqa: S608 - our own names
                f"values ({', '.join(['%s'] * len(columns))})",
                tuple(columns.values()),
            )
            connection.commit()


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class TheAccountToolAgainstARealDatabase(AccountToolHarness):
    """`haprion-user`'s verbs from 0041 (B196, B197), through `main`, on the real schema."""

    def test_init_admin_makes_a_break_glass_admin_once_with_the_typed_password(self) -> None:
        with mock.patch.object(self.admin, "read_new_password", return_value="long enough pw"):
            code, output = self.run_tool("init-admin")

        self.assertEqual(code, 0)
        role, source, break_glass, password_hash = self.account("admin") or ()
        self.assertEqual((role, source, break_glass), ("admin", "local", True))
        self.assertTrue(auth.verify_password(password_hash, "long enough pw"))
        self.assertNotIn("long enough pw", output)

        with mock.patch.object(self.admin, "read_new_password") as asked:
            again, output = self.run_tool("init-admin")
        self.assertEqual(again, 0)
        self.assertIn("accounts exist", output)
        asked.assert_not_called()
        with self.connect() as connection:
            self.assertEqual(connection.execute("select count(*) from app_user").fetchone(), (1,))

    def test_init_admin_does_nothing_where_any_account_exists(self) -> None:
        self.add("operator", role="reader")
        with mock.patch.object(self.admin, "read_new_password") as asked:
            code, output = self.run_tool("init-admin")
        self.assertEqual(code, 0)
        self.assertIsNone(self.account("admin"))
        asked.assert_not_called()

    def test_init_admin_without_a_terminal_makes_no_account(self) -> None:
        with mock.patch("sys.stdin.isatty", return_value=False):
            code, output = self.run_tool("init-admin")
        self.assertNotEqual(code, 0)
        self.assertIn("terminal", output)
        self.assertIsNone(self.account("admin"))

    def test_add_makes_break_glass_accounts_unless_told_not_to(self) -> None:
        with mock.patch.object(self.admin, "read_new_password", return_value="long enough pw"):
            self.run_tool("add", "alice", "--role", "admin")
            self.run_tool("add", "bob", "--role", "reader", "--no-break-glass")
        self.assertTrue((self.account("alice") or ())[2])
        self.assertFalse((self.account("bob") or ())[2])

    def test_add_refuses_a_name_a_version_could_not_record(self) -> None:
        # Review 2026-09-29 F1: refused before a password is asked for.
        with mock.patch.object(self.admin, "read_new_password") as asked:
            code, output = self.run_tool("add", "ada\u00a0admin", "--role", "admin")
        self.assertNotEqual(code, 0)
        self.assertIn("invisible characters", output)
        asked.assert_not_called()
        self.assertIsNone(self.account("ada\u00a0admin"))

    def test_add_refuses_a_name_the_users_page_could_not_open(self) -> None:
        # Review 26-11-05, A04: the same rule as the page's form.
        for name in ("ops/team", ".."):
            with (
                self.subTest(name=name),
                mock.patch.object(self.admin, "read_new_password") as asked,
            ):
                code, output = self.run_tool("add", name, "--role", "admin")
            self.assertNotEqual(code, 0)
            self.assertIn("no slash", output)
            asked.assert_not_called()
            self.assertIsNone(self.account(name))

    def test_delete_says_what_without_yes_and_does_it_with(self) -> None:
        self.add("alice")
        self.add("bob", role="reader")

        code, output = self.run_tool("delete", "bob")
        self.assertEqual(code, 64)
        self.assertIn("repeat with --yes", output)
        self.assertIsNotNone(self.account("bob"))

        self.assertEqual(self.run_tool("delete", "bob", "--yes")[0], 0)
        self.assertIsNone(self.account("bob"))

    def test_delete_refuses_the_last_active_admin(self) -> None:
        self.add("alice")
        code, output = self.run_tool("delete", "alice", "--yes")
        self.assertEqual(code, exit_codes.REFUSED)
        self.assertIn("last active admin", output)
        self.assertIsNotNone(self.account("alice"))

    def test_the_last_admin_is_refused_with_one_exit_and_one_sentence(self) -> None:
        self.add("alice", role="admin")
        answers = [
            self.run_tool("role", "alice", "reader"),
            self.run_tool("disable", "alice"),
            self.run_tool("delete", "alice", "--yes"),
        ]

        for code, output in answers:
            self.assertEqual(code, 65)
            self.assertIn("the last active admin cannot be demoted, disabled or deleted", output)
        self.assertEqual(self.run_tool("disable", "ghost")[0], 66)

    def test_break_glass_marks_and_unmarks_a_local_account_only(self) -> None:
        self.add("alice")
        self.add("bob", role="reader", source="oidc", password_hash=None)

        self.assertEqual(self.run_tool("break-glass", "alice")[0], 0)
        self.assertTrue((self.account("alice") or ())[2])
        self.assertEqual(self.run_tool("break-glass", "alice", "--off")[0], 0)
        self.assertFalse((self.account("alice") or ())[2])

        code, output = self.run_tool("break-glass", "bob")
        self.assertEqual(code, 65)
        self.assertIn("only local accounts", output)

    def test_reset_refuses_a_provider_account_before_asking_for_a_password(self) -> None:
        self.add("bob", role="reader", source="oidc", password_hash=None)
        with mock.patch.object(self.admin, "read_new_password") as asked:
            code, output = self.run_tool("reset", "bob")
        self.assertEqual(code, 65)
        self.assertIn("has no password", output)
        asked.assert_not_called()

    def test_apply_hands_admin_over_whichever_account_the_file_names_first(self) -> None:
        """Review 26-11-05, A03: the guard fires per row, and the first order was refused."""

        from haprion_ui import account_apply
        from haprion_ui.account_apply import Wanted

        # (what, bob before the file, the file's two entries leaving first)
        handovers: dict[str, tuple[dict[str, Any], tuple[Wanted, Wanted]]] = {
            "role": (
                {"role": "reader"},
                (Wanted("alice", "reader", break_glass=True), Wanted("bob", "admin")),
            ),
            "disabled": (
                {"disabled": True},
                (Wanted("alice", "admin", disabled=True), Wanted("bob", "admin", disabled=False)),
            ),
            # With sign-in through the provider on, the break-glass admin is guarded too.
            "break_glass": (
                {"break_glass": False},
                (
                    Wanted("alice", "admin", break_glass=False),
                    Wanted("bob", "admin", break_glass=True),
                ),
            ),
        }

        def reset() -> None:
            with self.connect() as connection:
                connection.execute("truncate app_user cascade")
                connection.execute(
                    "update oidc_provider set enabled = false, issuer = null, "
                    "client_id = null, client_secret_sealed = null, key_id = null, "
                    "admin_group = null"
                )
                connection.commit()

        self.addCleanup(reset)
        for what, (bob, (leaving, arriving)) in handovers.items():
            for order in ((leaving, arriving), (arriving, leaving)):
                with self.subTest(what=what, first=order[0].username):
                    reset()
                    self.add("alice", break_glass=True)
                    self.add("bob", **{"break_glass": True, **bob})
                    if what == "break_glass":
                        with self.connect() as connection:
                            connection.execute(
                                "update oidc_provider set issuer = 'https://auth.example/', "
                                "client_id = 'client', client_secret_sealed = '\\x00', "
                                "key_id = 'k1', admin_group = 'g'"
                            )
                            connection.execute(
                                "update oidc_provider set verified_revision = revision"
                            )
                            connection.execute("update oidc_provider set enabled = true")
                            connection.commit()
                    with self.connect() as connection:
                        stored = account_apply.stored_accounts(connection)
                        the_plan = account_apply.plan(order, stored, prune=False)
                        account_apply.write(connection, the_plan, actor="operator")
                        rows = connection.execute(
                            "select username, role, disabled, break_glass from app_user order by 1"
                        ).fetchall()
                        # Not kept: its audit rows would be other tests' to count.
                        connection.rollback()
                    self.assertEqual(
                        [(r[0], r[1], r[2]) for r in rows],
                        [
                            (w.username, w.role, bool(w.disabled))
                            for w in sorted(order, key=lambda w: w.username)
                        ],
                    )

    def test_list_names_each_account_s_kind(self) -> None:
        self.add("alice", break_glass=True)
        self.add("bob", role="reader", source="oidc", password_hash=None)
        self.add("carol", role="reader")
        output = self.run_tool("list")[1]
        self.assertRegex(output, r"alice\s+admin\s+break-glass")
        self.assertRegex(output, r"bob\s+reader\s+sso")
        self.assertRegex(output, r"carol\s+reader\s+local")

    def test_list_shows_the_lock_the_sign_in_and_the_users_page_use(self) -> None:
        #
        # Review 26-10-30, R3: one rule (`db.account_rows`), not a third copy.
        #
        self.add("alice")
        self.add("carol", role="reader")
        with self.connect() as connection:
            connection.execute(
                "insert into login_attempt (username_normalised, client_ip, succeeded) "
                "select 'alice', '192.0.2.7', false from generate_series(1, 10)"
            )
            connection.commit()
        output = self.run_tool("list")[1]
        self.assertRegex(output, r"alice\s+admin\s+local\s+locked")
        self.assertRegex(output, r"carol\s+reader\s+local\s+active")
        out = self.run_tool("list", "--json")[1]
        accounts = {a["username"]: a["locked"] for a in json.loads(out)["result"]["accounts"]}
        self.assertEqual(accounts, {"alice": True, "carol": False})
        self.assertEqual(self.run_tool("unlock", "alice")[0], 0)
        self.assertRegex(self.run_tool("list")[1], r"alice\s+admin\s+local\s+active")

    def test_unlock_of_a_name_no_account_has_says_so_and_stores_nothing(self) -> None:
        """Review 26-11-05, A07: it said "unlocked" and kept the typed name in clear text."""

        def rows() -> tuple[list[Any], list[Any]]:
            with self.connect() as connection:
                return (
                    connection.execute(
                        "select username_normalised from login_unlock order by id"
                    ).fetchall(),
                    connection.execute(
                        "select detail->>'account' from audit_event "
                        "where action = 'throttle_cleared' order by id"
                    ).fetchall(),
                )

        self.add("alice")
        before = rows()
        code, output = self.run_tool("unlock", "alise")
        self.assertEqual(code, 66)
        self.assertIn("no such account: alise", output)
        self.assertEqual(rows(), before)

        # A known name, typed in any case, is kept as the account's own.
        self.assertEqual(self.run_tool("unlock", "ALICE")[0], 0)
        unlocks, audited = rows()
        self.assertEqual(unlocks[len(before[0]) :], [("alice",)])
        self.assertEqual(audited[len(before[1]) :], [("alice",)])


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class TheProviderRowFromTheWeb(unittest.TestCase):
    """O4's database functions, under the web role's grants (B197)."""

    def connect(self, role_variable: str = "HAPRION_UI_TEST_MIGRATION_ROLE") -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[role_variable]}")

    SETTINGS: dict[str, Any] = {
        "issuer": "https://id.example.com/",
        "client_id": "c",
        "client_secret_sealed": b"sealed",
        "key_id": "0123456789abcdef",
        "admin_group": "haproxy-admins",
    }

    def setUp(self) -> None:
        OidcAccounts.reset(self)  # type: ignore[arg-type]
        with self.connect() as connection:
            connection.execute(
                "insert into app_user (username, password_hash, role, break_glass) "
                "values ('alice', %s, 'admin', true)",
                (OidcAccounts.HASH,),
            )
            connection.commit()

    def tearDown(self) -> None:
        OidcAccounts.reset(self)  # type: ignore[arg-type]

    def web(self) -> psycopg.Connection:
        return self.connect("HAPRION_UI_TEST_WEB_ROLE")

    def row(self, connection: psycopg.Connection) -> db.OidcProvider:
        provider = db.oidc_provider(connection)
        if provider is None:
            self.fail("no provider row")
        return provider

    def test_the_row_reads_back_with_its_secret_as_bytes(self) -> None:
        with self.web() as connection:
            db.save_oidc_provider(connection, settings=self.SETTINGS, actor="alice")
            connection.commit()
            provider = self.row(connection)
        self.assertEqual(provider.client_secret_sealed, b"sealed")
        self.assertEqual(provider.updated_by, "alice")
        self.assertFalse(provider.verified)

    def test_verify_is_recorded_only_at_the_revision_it_passed(self) -> None:
        with self.web() as connection:
            db.save_oidc_provider(connection, settings=self.SETTINGS, actor="alice")
            provider = self.row(connection)
            self.assertFalse(db.record_oidc_verified(connection, revision=provider.revision - 1))
            self.assertTrue(db.record_oidc_verified(connection, revision=provider.revision))
            connection.commit()
            verified = self.row(connection)
        self.assertTrue(verified.verified)

    def test_on_needs_verified_settings_and_says_so(self) -> None:
        with self.web() as connection:
            db.save_oidc_provider(connection, settings=self.SETTINGS, actor="alice")
            with self.assertRaisesRegex(db.ProviderRefused, "Verify the settings first"):
                db.set_oidc_enabled(connection, enabled=True, actor="alice")
            provider = self.row(connection)
            db.record_oidc_verified(connection, revision=provider.revision)
            db.set_oidc_enabled(connection, enabled=True, actor="alice")
            connection.commit()
            self.assertTrue(self.row(connection).enabled)

    def test_on_needs_a_break_glass_admin_and_says_so(self) -> None:
        with self.connect() as connection:
            connection.execute("update app_user set break_glass = false")
            connection.commit()
        with self.web() as connection:
            db.save_oidc_provider(connection, settings=self.SETTINGS, actor="alice")
            provider = self.row(connection)
            db.record_oidc_verified(connection, revision=provider.revision)
            with self.assertRaisesRegex(db.ProviderRefused, "break-glass"):
                db.set_oidc_enabled(connection, enabled=True, actor="alice")

    def test_off_ends_the_provider_s_sessions_and_only_those(self) -> None:
        # They lived on for up to `oidc_absolute_hours` after Off (review
        # 26-10-24, 09-05); a password account keeps its own.
        with self.web() as connection:
            db.save_oidc_provider(connection, settings=self.SETTINGS, actor="alice")
            db.record_oidc_verified(connection, revision=self.row(connection).revision)
            db.set_oidc_enabled(connection, enabled=True, actor="alice")
            db.create_oidc_account(
                connection,
                username="carol",
                role="admin",
                issuer=self.SETTINGS["issuer"],
                subject="s1",
            )
            carol = db.account_by_oidc(connection, issuer=self.SETTINGS["issuer"], subject="s1")
            alice = db.account_by_username(connection, "alice")
            if carol is None or alice is None:
                self.fail("no accounts")
            later = datetime.now(UTC) + timedelta(hours=1)
            for user, token in ((carol, "sso-1"), (carol, "sso-2"), (alice, "local")):
                db.create_session(
                    connection, token_hash=auth.token_hash(token), user_id=user.id, expires_at=later
                )
            connection.commit()

            ended = db.set_oidc_enabled(connection, enabled=False, actor="alice")
            connection.commit()

            def revoked(token: str) -> bool:
                session = db.session_by_hash(connection, auth.token_hash(token))
                if session is None:
                    self.fail(f"no session {token}")
                return session.revoked_at is not None

            self.assertEqual(ended, 2)
            self.assertEqual(
                [revoked("sso-1"), revoked("sso-2"), revoked("local")], [True, True, False]
            )
            self.assertEqual(db.set_oidc_enabled(connection, enabled=False, actor="alice"), 0)

    def turned_on(self, connection: psycopg.Connection) -> None:
        db.save_oidc_provider(connection, settings=self.SETTINGS, actor="alice")
        db.record_oidc_verified(connection, revision=self.row(connection).revision)
        db.set_oidc_enabled(connection, enabled=True, actor="alice")
        connection.commit()

    def test_off_waits_for_a_sign_in_that_read_the_rule_and_ends_its_session(self) -> None:
        """Review 26-11-05, A01: the callback's session was made after the end and lived on."""

        import threading

        with self.web() as connection:
            self.turned_on(connection)
        sign_in, admin = self.web(), self.web()
        ended: list[int] = []
        try:
            current = db.oidc_provider(sign_in, share_lock=True)
            self.assertTrue(current is not None and current.enabled)

            def turn_off() -> None:
                ended.append(db.set_oidc_enabled(admin, enabled=False, actor="alice"))
                admin.commit()

            thread = threading.Thread(target=turn_off)
            thread.start()
            thread.join(0.5)
            self.assertTrue(thread.is_alive(), "turning it off must wait for the sign-in")
            db.create_oidc_account(
                sign_in,
                username="mallory",
                role="admin",
                issuer=self.SETTINGS["issuer"],
                subject="s1",
            )
            account = db.account_by_oidc(sign_in, issuer=self.SETTINGS["issuer"], subject="s1")
            if account is None:
                self.fail("no account")
            db.create_session(
                sign_in,
                token_hash=auth.token_hash("mallory"),
                user_id=account.id,
                expires_at=datetime.now(UTC) + timedelta(hours=1),
            )
            sign_in.commit()
            thread.join(5)
        finally:
            sign_in.close()
            admin.close()
        self.assertEqual(ended, [1])
        self.assertEqual(self.live_sessions(), set())

    def test_a_new_issuer_while_on_ends_the_old_issuers_sessions(self) -> None:
        """Review 26-11-05, A05: its accounts cannot sign in again (B402's rule)."""

        with self.web() as connection:
            self.turned_on(connection)
            for subject, token in (("s1", "old-1"), ("s2", "old-2")):
                db.create_oidc_account(
                    connection,
                    username=f"user-{subject}",
                    role="reader",
                    issuer=self.SETTINGS["issuer"],
                    subject=subject,
                )
                account = db.account_by_oidc(
                    connection, issuer=self.SETTINGS["issuer"], subject=subject
                )
                if account is None:
                    self.fail("no account")
                db.create_session(
                    connection,
                    token_hash=auth.token_hash(token),
                    user_id=account.id,
                    expires_at=datetime.now(UTC) + timedelta(hours=1),
                )
            alice = db.account_by_username(connection, "alice")
            if alice is None:
                self.fail("no account")
            db.create_session(
                connection,
                token_hash=auth.token_hash("local"),
                user_id=alice.id,
                expires_at=datetime.now(UTC) + timedelta(hours=1),
            )
            connection.commit()

            # The same issuer, other settings: nobody is turned away.
            same = db.save_oidc_provider(
                connection,
                settings={**self.SETTINGS, "button_text": "Sign in"},
                actor="alice",
                verified=True,
            )
            self.assertEqual(same, 0)
            other = db.save_oidc_provider(
                connection,
                settings={**self.SETTINGS, "issuer": "https://other.example.com/"},
                actor="alice",
                verified=True,
            )
            connection.commit()

        self.assertEqual(other, 2)
        self.assertEqual(self.live_sessions(), self.alive("alice", "local"))

    def test_a_new_issuer_ends_the_saving_admin_s_own_session_signed_in_the_old_way(self) -> None:
        """Review 26-11-05, AA03: `keep` spares the admin only for the local
        sign-in rule. An admin the old issuer signed in cannot sign in again
        either, so a session spared here could never be renewed."""

        with self.web() as connection:
            self.turned_on(connection)
            db.create_oidc_account(
                connection,
                username="user-s1",
                role="admin",
                issuer=self.SETTINGS["issuer"],
                subject="s1",
            )
            account = db.account_by_oidc(connection, issuer=self.SETTINGS["issuer"], subject="s1")
            if account is None:
                self.fail("no account")
            db.create_session(
                connection,
                token_hash=auth.token_hash("old-admin"),
                user_id=account.id,
                expires_at=datetime.now(UTC) + timedelta(hours=1),
            )
            connection.commit()
            ended = db.save_oidc_provider(
                connection,
                settings={**self.SETTINGS, "issuer": "https://other.example.com/"},
                actor="user-s1",
                verified=True,
                keep=auth.token_hash("old-admin"),
            )
            connection.commit()

        self.assertEqual(ended, 1)
        self.assertEqual(self.live_sessions(), set())

    def add_sessions(self, tokens: dict[str, str]) -> None:
        """Accounts bob (local admin, not break-glass) and carol (local reader) with sessions."""

        with self.connect() as connection:
            for name, role in (("bob", "admin"), ("carol", "reader")):
                connection.execute(
                    "insert into app_user (username, password_hash, role) values (%s, %s, %s)",
                    (name, OidcAccounts.HASH, role),
                )
            for token, name in tokens.items():
                connection.execute(
                    "insert into app_session (token_hash, user_id, expires_at) "
                    "select %s, id, now() + interval '1 hour' from app_user where username = %s",
                    (auth.token_hash(token), name),
                )
            connection.commit()

    def put_back_the_rule(self) -> None:
        with self.connect() as connection:
            connection.execute("update oidc_provider set local_login = 'break_glass_only'")
            connection.commit()

    def live_sessions(self) -> set[str]:
        with self.connect() as connection:
            rows = connection.execute(
                "select u.username || ':' || encode(s.token_hash, 'hex') "
                "  from app_session s join app_user u on u.id = s.user_id "
                " where s.revoked_at is null"
            ).fetchall()
        return {row[0] for row in rows}

    def alive(self, name: str, *tokens: str) -> set[str]:
        return {f"{name}:{auth.token_hash(token).hex()}" for token in tokens}

    def test_on_ends_the_sessions_of_the_local_accounts_it_turns_away(self) -> None:
        """Review 26-10-30, E2 (B402): they lived on for the absolute lifetime."""

        self.add_sessions({"b1": "bob", "b2": "bob", "c1": "carol"})
        with self.connect() as connection:
            connection.execute(
                "insert into app_session (token_hash, user_id, expires_at) "
                "select %s, id, now() + interval '1 hour' from app_user where username = 'alice'",
                (auth.token_hash("a1"),),
            )
            connection.commit()
        with self.web() as connection:
            db.save_oidc_provider(connection, settings=self.SETTINGS, actor="alice")
            db.record_oidc_verified(connection, revision=self.row(connection).revision)
            ended = db.set_oidc_enabled(
                connection, enabled=True, actor="alice", keep=auth.token_hash("b2")
            )
            connection.commit()

        self.assertEqual(ended, 2)
        self.assertEqual(self.live_sessions(), self.alive("alice", "a1") | self.alive("bob", "b2"))

    def test_on_with_every_local_account_allowed_ends_nothing(self) -> None:
        self.add_sessions({"b1": "bob"})
        self.addCleanup(self.put_back_the_rule)
        with self.web() as connection:
            db.save_oidc_provider(
                connection, settings={**self.SETTINGS, "local_login": "all"}, actor="alice"
            )
            db.record_oidc_verified(connection, revision=self.row(connection).revision)
            self.assertEqual(db.set_oidc_enabled(connection, enabled=True, actor="alice"), 0)
            connection.commit()

        self.assertEqual(self.live_sessions(), self.alive("bob", "b1"))

    def test_choosing_break_glass_only_while_on_ends_the_sessions_it_turns_away(self) -> None:
        self.add_sessions({"b1": "bob", "c1": "carol", "c2": "carol"})
        self.addCleanup(self.put_back_the_rule)
        with self.web() as connection:
            db.save_oidc_provider(
                connection, settings={**self.SETTINGS, "local_login": "all"}, actor="alice"
            )
            db.record_oidc_verified(connection, revision=self.row(connection).revision)
            db.set_oidc_enabled(connection, enabled=True, actor="alice")
            connection.commit()
            self.assertEqual(len(self.live_sessions()), 3)

            ended = db.save_oidc_provider(
                connection,
                settings={"local_login": "break_glass_only"},
                actor="alice",
                verified=True,
                keep=auth.token_hash("c2"),
            )
            connection.commit()

        self.assertEqual(ended, 2)
        self.assertEqual(self.live_sessions(), self.alive("carol", "c2"))

    def test_taking_break_glass_away_while_on_ends_that_account_s_sessions(self) -> None:
        self.add_sessions({"b1": "bob", "b2": "bob", "c1": "carol"})
        with self.connect() as connection:
            connection.execute("update app_user set break_glass = true where username <> 'alice'")
            connection.commit()
        self.addCleanup(self.put_back_the_rule)
        with self.web() as connection:
            db.save_oidc_provider(
                connection,
                settings={**self.SETTINGS, "local_login": "break_glass_only"},
                actor="alice",
            )
            db.record_oidc_verified(connection, revision=self.row(connection).revision)
            self.assertEqual(db.set_oidc_enabled(connection, enabled=True, actor="alice"), 0)
            bob = db.account_by_username(connection, "bob")
            carol = db.account_by_username(connection, "carol")
            if bob is None or carol is None:
                self.fail("no accounts")

            self.assertEqual(db.set_break_glass(connection, user_id=bob.id, break_glass=True), 0)
            ended = db.set_break_glass(
                connection, user_id=bob.id, break_glass=False, keep=auth.token_hash("b2")
            )
            connection.commit()

        self.assertEqual(ended, 1)
        self.assertEqual(self.live_sessions(), self.alive("bob", "b2") | self.alive("carol", "c1"))

    def test_while_on_a_change_saves_only_as_verified(self) -> None:
        with self.web() as connection:
            db.save_oidc_provider(connection, settings=self.SETTINGS, actor="alice")
            provider = self.row(connection)
            db.record_oidc_verified(connection, revision=provider.revision)
            db.set_oidc_enabled(connection, enabled=True, actor="alice")
            connection.commit()

            with self.assertRaises(db.ProviderRefused):
                db.save_oidc_provider(connection, settings={"button_text": "Other"}, actor="alice")
            other = {"button_text": "Other"}
            # What was verified was these on top of another revision (26-12-23, R31).
            with self.assertRaisesRegex(db.ProviderRefused, "by someone else"):
                db.save_oidc_provider(
                    connection,
                    settings=other,
                    actor="alice",
                    verified=True,
                    revision=provider.revision - 1,
                )
            db.save_oidc_provider(
                connection,
                settings=other,
                actor="alice",
                verified=True,
                revision=provider.revision,
            )
            connection.commit()
            after = self.row(connection)
        self.assertEqual((after.enabled, after.button_text, after.verified), (True, "Other", True))
        self.assertEqual(after.revision, provider.revision + 1)


# Three dotted words, the shape of an id_token and nothing more.
DOTTED_FIXTURE = "header.payload.signature"


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class SigningInThroughTheProviderInTheDatabase(unittest.TestCase):
    """O5's database functions, under the web role's grants (B195-B199)."""

    def connect(self, role_variable: str = "HAPRION_UI_TEST_MIGRATION_ROLE") -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[role_variable]}")

    def setUp(self) -> None:
        OidcAccounts.reset(self)  # type: ignore[arg-type]
        with self.connect() as connection:
            connection.execute(
                "insert into app_user (username, password_hash, role, break_glass) "
                "values ('admin', %s, 'admin', true)",
                (OidcAccounts.HASH,),
            )
            connection.commit()

    def tearDown(self) -> None:
        OidcAccounts.reset(self)  # type: ignore[arg-type]

    def web(self) -> psycopg.Connection:
        return self.connect("HAPRION_UI_TEST_WEB_ROLE")

    def test_an_account_is_created_found_by_identity_and_never_twice(self) -> None:
        with self.web() as connection:
            self.assertTrue(
                db.create_oidc_account(
                    connection,
                    username="alice",
                    role="admin",
                    issuer="https://id.example/",
                    subject="s1",
                )
            )
            self.assertFalse(
                db.create_oidc_account(
                    connection,
                    username="alice2",
                    role="admin",
                    issuer="https://id.example/",
                    subject="s1",
                )
            )
            self.assertFalse(
                db.create_oidc_account(
                    connection,
                    username="ADMIN",
                    role="reader",
                    issuer="https://id.example/",
                    subject="s2",
                )
            )
            connection.commit()
            found = db.account_by_oidc(connection, issuer="https://id.example/", subject="s1")
        if found is None:
            self.fail("no account for the identity")
        self.assertEqual(
            (found.username, found.source, found.password_hash), ("alice", "oidc", None)
        )

    def test_0079_takes_the_setting_and_the_binding_away(self) -> None:
        """B297: no `auto_create`, no binding by the web; the revision still moves."""

        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "select count(*) from information_schema.columns "
                "where table_name = 'oidc_provider' and column_name = 'auto_create'"
            )
            self.assertEqual(_first(cursor), 0)
            cursor.execute("select revision from oidc_provider")
            before = _first(cursor)
            cursor.execute("update oidc_provider set button_text = 'Sign in elsewhere'")
            cursor.execute("select revision from oidc_provider")
            self.assertEqual(_first(cursor), before + 1)
            connection.rollback()
            cursor.execute(
                "insert into app_user (username, role, source, oidc_issuer, oidc_subject) "
                "values ('carol', 'reader', 'oidc', 'https://id.example/', 's1')"
            )
            connection.commit()
        with self.web() as connection:
            connection.execute("update app_user set role = 'admin' where username = 'carol'")
            connection.rollback()
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                connection.execute(
                    "update app_user set oidc_subject = 's2' where username = 'carol'"
                )

    def test_a_sign_in_in_progress_is_used_once_and_expires(self) -> None:
        pre = auth.token_hash("pre")
        with self.web() as connection:
            for state in ("a" * 43, "b" * 43):
                db.start_oidc_login(
                    connection,
                    state=state,
                    nonce="n" * 43,
                    verifier="v" * 43,
                    mode="sign_in",
                    pre_session_hash=pre,
                )
            connection.commit()
            used = db.use_oidc_login(connection, state="a" * 43)
            again = db.use_oidc_login(connection, state="a" * 43)
            connection.commit()
        if used is None:
            self.fail("the sign-in was not found")
        self.assertEqual((used.nonce, used.mode, used.pre_session_hash), ("n" * 43, "sign_in", pre))
        self.assertIsNone(again)
        with self.connect() as connection:
            connection.execute("update oidc_login set created_at = now() - interval '11 minutes'")
            connection.commit()
        with self.web() as connection:
            self.assertIsNone(db.use_oidc_login(connection, state="b" * 43))

    def test_a_session_keeps_the_id_token_and_says_its_account_s_kind(self) -> None:
        with self.web() as connection:
            db.create_oidc_account(
                connection,
                username="alice",
                role="admin",
                issuer="https://id.example/",
                subject="s1",
            )
            account = db.account_by_oidc(connection, issuer="https://id.example/", subject="s1")
            if account is None:
                self.fail("no account")
            digest = auth.token_hash("session")
            db.create_session(
                connection,
                token_hash=digest,
                user_id=account.id,
                expires_at=datetime.now(UTC) + timedelta(hours=1),
                **{"id_token": DOTTED_FIXTURE},
            )
            connection.commit()
            session = db.session_by_hash(connection, digest)
            self.assertEqual(db.session_id_token(connection, digest), DOTTED_FIXTURE)
        if session is None:
            self.fail("no session")
        self.assertEqual(session.source, "oidc")


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class WhenAnExceptionReachedTheNodes(unittest.TestCase):
    """The first finished deploy carrying an exception (26-10-11), read as web."""

    def connect(self, role_variable: str) -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[role_variable]}")

    def job(
        self,
        operation: str,
        cluster: str,
        created: str,
        state: str = "done",
        result: dict[str, Any] | None = None,
        **payload: Any,
    ) -> None:
        with (
            self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection,
            connection.cursor() as cursor,
        ):
            cursor.execute(
                "insert into job (operation, cluster, payload, idempotency_key, state, created_at, "
                "started_at, finished_at, result) values (%(operation)s, %(cluster)s, %(payload)s, "
                "%(key)s, %(state)s, %(created)s, %(created)s, "
                "%(created)s::timestamptz + interval '4 seconds', %(result)s) "
                "returning id",
                {
                    "operation": operation,
                    "cluster": cluster,
                    "payload": json.dumps(payload),
                    "key": uuid4(),
                    "state": state,
                    "created": created,
                    "result": None if result is None else json.dumps(result),
                },
            )
            job = _first(cursor)
            connection.commit()
        self.addCleanup(self.forget, job)

    def forget(self, job: Any) -> None:
        with (
            self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection,
            connection.cursor() as cursor,
        ):
            cursor.execute("delete from job where id = %s", (job,))
            connection.commit()

    def test_a_publish_that_was_done_in_a_job_whose_deploy_was_not(self) -> None:
        # Review 26-10-13, D1: Publish & deploy ending partial has published,
        # and the deploy after it carries the exception.
        self.job(
            "changes_publish",
            "ex-c",
            "2026-10-02 15:01Z",
            state="partial",
            result={"outcome": "partial", "publish": {"outcome": "done"}},
            deploy=True,
        )
        self.job("deploy", "ex-c", "2026-10-02 15:03Z")
        made = datetime(2026, 10, 2, 15, 0, tzinfo=UTC)

        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            found = db.deploys_carrying(connection, cluster="ex-c", moments=[made])

        self.assertEqual(found, {made: datetime(2026, 10, 2, 15, 3, 4, tzinfo=UTC)})

    def test_the_latest_deploy_when_a_deploy_has_carried_it(self) -> None:
        self.job("deploy", "ex-a", "2026-10-02 13:00Z")  # before
        #
        # Saved at 14:00 and deployed before it was published: that deploy
        # rolled out the version before the exception (review 26-10-11, F1).
        #
        self.job("deploy", "ex-a", "2026-10-02 14:00:30Z")
        self.job("changes_publish", "ex-a", "2026-10-02 14:01Z")  # a publish alone
        self.job("deploy", "ex-a", "2026-10-02 14:02Z", state="failed")
        self.job("deploy", "ex-b", "2026-10-02 14:03Z")  # another cluster
        self.job("deploy", "ex-a", "2026-10-02 14:04Z")
        # The exception was removed, then restored by a revert and deployed.
        self.job("changes_publish", "ex-a", "2026-10-02 14:10Z", deploy=True)
        self.job("revert", "ex-a", "2026-10-02 14:13Z")
        self.job("deploy", "ex-a", "2026-10-02 14:14Z")
        self.job("deploy", "ex-a", "2026-10-02 14:15Z", state="failed")
        self.job("changes_publish", "ex-a", "2026-10-02 14:16Z")
        made = datetime(2026, 10, 2, 14, 0, tzinfo=UTC)
        published_and_deployed = datetime(2026, 10, 2, 14, 9, tzinfo=UTC)
        never_published = datetime(2026, 10, 2, 14, 30, tzinfo=UTC)

        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            found = db.deploys_carrying(
                connection, cluster="ex-a", moments=[made, published_and_deployed, never_published]
            )
            self.assertEqual(db.deploys_carrying(connection, cluster="ex-a", moments=[]), {})

        reached = {("ex-a", moment): done for moment, done in found.items()}
        exception = waf.ObjectException(942100, "", (), "admin", made.isoformat())
        missing = replace(exception, at=never_published.isoformat())
        during_removal = SimpleNamespace(
            cluster="ex-a", last_seen=datetime(2026, 10, 2, 14, 12, tzinfo=UTC)
        )
        after_revert = SimpleNamespace(
            cluster="ex-a", last_seen=datetime(2026, 10, 2, 14, 17, tzinfo=UTC)
        )
        self.assertEqual(waf._ineffective(during_removal, [exception], reached), [])
        self.assertEqual(waf._ineffective(after_revert, [exception, missing], reached), [exception])

        self.assertEqual(
            found,
            {
                made: datetime(2026, 10, 2, 14, 14, 4, tzinfo=UTC),
                published_and_deployed: datetime(2026, 10, 2, 14, 14, 4, tzinfo=UTC),
            },
        )


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class AnObservedMatchIsKeptApart(unittest.TestCase):
    """B557: a match above the object's blocking level is counted apart, and stays what it was."""

    def connect(self, role_variable: str) -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[role_variable]}")

    def setUp(self) -> None:
        # Inside one hour, which the rollup counts by (as WhatAnExceptionLetThroughIsNoFinding).
        self.now = datetime.now(UTC).replace(minute=0, second=0, microsecond=0) - timedelta(
            minutes=30
        )
        self.addCleanup(self.forget)
        with self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection:
            connection.execute("select waf_match_partition((%s::timestamptz)::date)", (self.now,))
            connection.execute("select traffic_log_partition((%s::timestamptz)::date)", (self.now,))
            # A row from before 0129, which names no `observed`: it was blocking.
            connection.execute(
                "insert into waf_match (event_id, cluster, node, occurred_at, request_id, "
                "object, rule_id, field, matched, path, client) values "
                "(%s, 'ob-a', 'node-a', %s, %s, 'shop', 942100, 'ARGS:id', 'x', '/s', '192.0.2.9')",
                (os.urandom(32), self.now, f"shop.{uuid4()}"),
            )
            connection.commit()
        matches = (
            # (rule, client, observed): one rule, seen by the observed level and the blocking one
            (942430, "192.0.2.1", True),
            (942430, "192.0.2.2", True),
            (942430, "192.0.2.3", False),
        )
        records = (
            ("crs:observe", "192.0.2.1"),
            ("crs:observe", "192.0.2.2"),
            ("crs:deny", "192.0.2.3"),
        )
        with self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection:
            for index, (rule, client, observed) in enumerate(matches):
                connection.execute(
                    "insert into waf_match (event_id, cluster, node, occurred_at, request_id, "
                    "object, rule_id, field, matched, path, client, observed) values "
                    "(%s, 'ob-a', 'node-a', %s, %s, 'shop', %s, 'ARGS:q', 'x', '/s', %s, %s)",
                    (
                        os.urandom(32),
                        self.now + timedelta(seconds=index),
                        f"shop.p{2 if not observed else 1}.{uuid4()}",
                        rule,
                        client,
                        observed,
                    ),
                )
            for index, (verdict, client) in enumerate(records):
                connection.execute(
                    "insert into traffic_log (event_id, cluster, node, occurred_at, request_number, "
                    "client, method, host, path, frontend, backend, server, status, request_time, "
                    "queue_time, connect_time, response_time, total_time, bytes, rule, waf_id) values "
                    "(%s, 'ob-a', 'node-a', %s, %s, %s, 'GET', 'shop.example.com', '/s', 'f', 'b', "
                    "'s', %s, 0, 0, 0, 0, 0, 0, %s, %s)",
                    (
                        os.urandom(32),
                        self.now + timedelta(seconds=index),
                        index,
                        client,
                        403 if verdict == "crs:deny" else 200,
                        verdict,
                        f"shop.p1.{uuid4()}",
                    ),
                )
            connection.commit()

    def forget(self) -> None:
        with self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection:
            for table in ("waf_match", "waf_finding_path", "waf_finding_client", "traffic_log"):
                connection.execute(f"delete from {table} where cluster = 'ob-a'")  # noqa: S608 - fixed names
            connection.commit()

    def test_findings_keep_the_observed_and_the_blocking_apart(self) -> None:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            findings = db.waf_findings(
                connection, clusters=["ob-a"], since=self.now - timedelta(days=1)
            )
        self.assertEqual(
            sorted((f.rule_id, f.observed, f.requests, f.clients) for f in findings),
            [(942100, False, 1, 1), (942430, False, 1, 1), (942430, True, 2, 2)],
        )

    def test_allow_reads_what_a_finding_matched_by_its_identity(self) -> None:
        """Review 26-12-12, S1: the value is read for the dialog, not carried in its link."""

        since = self.now - timedelta(days=1)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:

            def matched(**asked: Any) -> str:
                cluster = "ob-a"  # this class's own, as its rows above name it
                wanted: dict[str, Any] = {
                    "cluster": cluster,
                    "object_": "shop",
                    "rule_id": 942430,
                    "field": "ARGS:q",
                    "since": since,
                }
                return db.waf_finding_matched(connection, **{**wanted, **asked})

            self.assertEqual(matched(), "x")
            self.assertEqual(matched(field="ARGS:other"), "")
            self.assertEqual(matched(object_="other"), "")
            self.assertEqual(matched(since=self.now + timedelta(days=1)), "")

    def test_the_requests_tab_shows_the_observed_or_the_rest(self) -> None:
        with (
            tempfile.TemporaryDirectory() as temporary,
            self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection,
        ):
            read = {
                waf: [
                    entry.rule
                    for entry in traffic_logs.read_database(
                        connection, Path(temporary), ("ob-a",), waf=waf
                    ).entries
                ]
                for waf in ("observed", "blocking", "hits")
            }
        self.assertEqual(
            {waf: sorted(rules) for waf, rules in read.items()},
            {
                "observed": ["crs:observe", "crs:observe"],
                "blocking": ["crs:deny"],
                "hits": ["crs:deny", "crs:observe", "crs:observe"],
            },
        )

    def test_the_requests_tab_counts_the_rows_its_show_lists(self) -> None:
        # Review 2026-12-06 R04: the figure ignored Show.
        since = self.now - timedelta(days=1)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            counted = {
                waf: db.waf_request_count(connection, clusters=["ob-a"], since=since, waf=waf)
                for waf in ("hits", "blocking", "observed")
            }
            #
            # One proxy's (26-12-31): the rows its list has, and none for a proxy that owns nothing.
            #
            own = [traffic_logs.Claim("ob-a", ("b",), ("b",), ())]
            other = [traffic_logs.Claim("ob-a", ("c",), ("b", "c"), ())]
            named = [traffic_logs.Claim("ob-a", ("c",), ("c",), (("f", ("shop.example.com",)),))]
            for owned, expected in ((own, 3), (other, 0), (named, 3), ([], 0)):
                with self.subTest(owned=owned), tempfile.TemporaryDirectory() as temporary:
                    count = db.waf_request_count(
                        connection, clusters=["ob-a"], since=since, owned=owned
                    )
                    listed = traffic_logs.read_database(
                        connection, Path(temporary), ("ob-a",), waf="hits", owned=owned
                    ).entries
                    self.assertEqual((count, len(listed)), (expected, expected))
        self.assertEqual(counted, {"hits": 3, "blocking": 1, "observed": 2})

    def test_the_requests_a_patch_named_are_listed_and_counted_alone(self) -> None:
        with self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection:
            for index, rule in enumerate(("vpatch:deny", "vpatch:log")):
                connection.execute(
                    "insert into traffic_log (event_id, cluster, node, occurred_at, request_number, "
                    "client, method, host, path, frontend, backend, server, status, request_time, "
                    "queue_time, connect_time, response_time, total_time, bytes, rule, waf_id) values "
                    "(%s, 'ob-a', 'node-a', %s, %s, '192.0.2.4', 'GET', 'shop.example.com', '/.env', "
                    "'f', 'b', 's', 200, 0, 0, 0, 0, 0, 0, %s, %s)",
                    (os.urandom(32), self.now, 10 + index, rule, f"shop.v.{uuid4()}"),
                )
            connection.commit()
        with (
            tempfile.TemporaryDirectory() as temporary,
            self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection,
        ):
            read = traffic_logs.read_database(
                connection, Path(temporary), ("ob-a",), waf="patches"
            ).entries
            counted = db.waf_request_count(
                connection, clusters=["ob-a"], since=self.now - timedelta(days=1), waf="patches"
            )
        self.assertEqual(sorted(entry.rule for entry in read), ["vpatch:deny", "vpatch:log"])
        self.assertEqual(counted, 2)

    def test_a_card_s_figure_and_its_link_are_the_same_requests(self) -> None:
        """26-12-22: the link lists what `waf_verdicts` counts, and nothing beside it."""

        beside = (
            ("vpatch:deny", f"shop.v.{uuid4()}"),
            ("admin-post:deny", ""),  # an access rule's
            ("crs:deny", f"other.p1.{uuid4()}"),  # another object's
        )
        with self.connect("HAPRION_UI_TEST_COLLECTOR_ROLE") as connection:
            for index, (rule, waf_id) in enumerate(beside):
                connection.execute(
                    "insert into traffic_log (event_id, cluster, node, occurred_at, request_number, "
                    "client, method, host, path, frontend, backend, server, status, request_time, "
                    "queue_time, connect_time, response_time, total_time, bytes, rule, waf_id) values "
                    "(%s, 'ob-a', 'node-a', %s, %s, '192.0.2.4', 'GET', 'shop.example.com', '/.env', "
                    "'f', 'b', 's', 403, 0, 0, 0, 0, 0, 0, %s, %s)",
                    (os.urandom(32), self.now, 20 + index, rule, waf_id),
                )
            connection.commit()
        since = self.now - timedelta(days=1)
        with (
            tempfile.TemporaryDirectory() as temporary,
            self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection,
        ):
            listed = traffic_logs.read_database(
                connection,
                Path(temporary),
                ("ob-a",),
                waf="judged",
                waf_object="shop",
                from_at=since,
            ).entries
            counted = db.waf_verdicts(connection, clusters=["ob-a"], since=since)
            crs_alone = traffic_logs.read_database(
                connection, Path(temporary), ("ob-a",), waf="crs"
            ).entries
        self.assertEqual({entry.rule for entry in crs_alone}, {"crs:deny"})
        self.assertEqual(sorted(entry.rule for entry in listed), ["crs:deny", "vpatch:deny"])
        self.assertEqual(counted[("ob-a", "shop")][0], len(listed))

    def test_observed_requests_are_counted_from_the_record_apart_from_the_refused(self) -> None:
        since = self.now - timedelta(days=1)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            observed = db.waf_observed(connection, clusters=["ob-a"], since=since)
            judged = db.waf_verdicts(connection, clusters=["ob-a"], since=since)
        self.assertEqual(
            (observed, judged), ({("ob-a", "shop"): (2, 2)}, {("ob-a", "shop"): (1, 1)})
        )


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class WhatAnExceptionLetThroughIsNoFinding(unittest.TestCase):
    """B273: the counters share the rollup with the rule set's matches, and are read apart.

    And each exception within what it covers (review 26-10-11): a counter's
    number passes to the next exception on the rule when one is removed, and
    the one that stayed showed the removed one's week.
    """

    def connect(self, role_variable: str) -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[role_variable]}")

    def setUp(self) -> None:
        #
        # Inside one hour, which the rollup counts by: from "now" two equal
        # matches minutes apart fell either side of an hour when the suite ran
        # just after one, and were kept as two (26-10-21).
        #
        self.now = datetime.now(UTC).replace(minute=0, second=0, microsecond=0) - timedelta(
            minutes=30
        )
        rows = (
            # (rule, field, path, client)
            (190002, "", "/api", "192.0.2.5"),
            (942100, "ARGS:q", "/search", "192.0.2.1"),
            (342100, "ARGS:q", "/", "192.0.2.2"),
            (342100, "ARGS:q", "/", "192.0.2.2"),
            (342100, "ARGS:q", "//", "192.0.2.3"),
            (342100, "ARGS:q", "/x", "192.0.2.4"),
            (342100, "ARGS:z", "/", "192.0.2.2"),
        )
        with self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection:
            connection.execute("select waf_match_partition(%s::date)", (self.now.date(),))
            for index, (rule, field, path, client) in enumerate(rows):
                connection.execute(
                    "insert into waf_match (event_id, cluster, node, occurred_at, request_id, "
                    "object, rule_id, field, matched, path, client) values "
                    "(%s, 'ct-a', 'node-a', %s, %s, 'shop', %s, %s, 'x', %s, %s)",
                    (
                        os.urandom(32),
                        self.now - timedelta(minutes=len(rows) - index),
                        f"shop.{uuid4()}",
                        rule,
                        field,
                        path,
                        client,
                    ),
                )
            connection.commit()
        self.addCleanup(self.forget)

    def forget(self) -> None:
        with (
            self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection,
            connection.cursor() as cursor,
        ):
            cursor.execute("delete from waf_match where cluster = 'ct-a'")
            cursor.execute("delete from waf_finding_path where cluster = 'ct-a'")
            cursor.execute("delete from waf_finding_client where cluster = 'ct-a'")
            cursor.execute("delete from waf_exception where cluster = 'ct-a'")
            connection.commit()

    def counted(self, *scopes: db.CounterScope) -> dict[db.CounterScope, db.WafCounted]:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            return db.waf_counted(connection, scopes=scopes, since=self.now - timedelta(days=1))

    def test_findings_are_the_rule_set_s_and_the_counters_are_apart(self) -> None:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            findings = db.waf_findings(
                connection, clusters=["ct-a"], since=self.now - timedelta(days=1)
            )
        # Newest first; the installation's own rule (1900xx) is a finding too.
        self.assertEqual([row.rule_id for row in findings], [942100, 190002])

    def test_findings_cut_at_the_limit_keep_the_newest_and_say_so(self) -> None:
        # Review 26-11-01, c-P3-5: the cut was by the alphabet, and silent.
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            since = self.now - timedelta(days=1)
            whole = db.waf_findings(connection, clusters=["ct-a"], since=since)
            with mock.patch("haprion_ui.db.waf.WAF_FINDING_LIMIT", 1):
                cut = db.waf_findings(connection, clusters=["ct-a"], since=since)
        self.assertFalse(whole.truncated)
        self.assertEqual(([row.rule_id for row in cut], cut.truncated), ([942100], True))

    def test_another_proxy_s_findings_cannot_push_out_the_chosen_one_s(self) -> None:
        with self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection:
            connection.execute(
                "insert into waf_match (event_id, cluster, node, occurred_at, request_id, "
                "object, rule_id, field, matched, path, client) values "
                "(%s, 'ct-a', 'node-a', %s, %s, 'other', 942100, 'ARGS:q', 'x', '/o', '192.0.2.9')",
                (os.urandom(32), self.now + timedelta(minutes=1), f"other.{uuid4()}"),
            )
            connection.commit()
        since = self.now - timedelta(days=1)
        with (
            self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection,
            mock.patch("haprion_ui.db.waf.WAF_FINDING_LIMIT", 1),
        ):
            for name, kept, more in (
                ("", "other", True),
                ("other", "other", False),
                ("shop", "shop", True),
            ):
                cut = db.waf_findings(connection, clusters=["ct-a"], since=since, name=name)
                self.assertEqual(([row.object for row in cut], cut.truncated), ([kept], more), name)

    def test_observed_findings_cannot_push_out_the_blocking_ones(self) -> None:
        # Review 2026-12-06 R02: the cut was over every finding, so an observed
        # level's noise, newer than a blocking finding, took its place.
        with self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection:
            for index, rule in enumerate((942431, 942432)):
                connection.execute(
                    "insert into waf_match (event_id, cluster, node, occurred_at, request_id, "
                    "object, rule_id, field, matched, path, client, observed) values "
                    "(%s, 'ct-a', 'node-a', %s, %s, 'shop', %s, 'ARGS:q', 'x', '/o', "
                    "'192.0.2.9', true)",
                    (os.urandom(32), self.now + timedelta(minutes=index), f"shop.{uuid4()}", rule),
                )
            connection.commit()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            since = self.now - timedelta(days=1)
            with mock.patch("haprion_ui.db.waf.WAF_FINDING_LIMIT", 1):
                cut = db.waf_findings(connection, clusters=["ct-a"], since=since)
        self.assertEqual(
            ([(row.rule_id, row.observed) for row in cut], cut.truncated_blocking),
            ([(942100, False), (942432, True)], True),
        )
        self.assertTrue(cut.truncated_observed)

    def test_what_counts_towards_a_refusal_comes_before_what_was_only_observed(self) -> None:
        # Seen 26-12-22 in use: what was refused is what the page is opened for, so an observed
        # finding never stands above it, however new. Within each, the newest first.
        with self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection:
            for rule, patch, minutes, observed in (
                (942431, "", 0, True),
                (942432, "", 10, True),
                (0, "vpatch-env-access", 20, False),
            ):
                connection.execute(
                    "insert into waf_match (event_id, cluster, node, occurred_at, request_id, "
                    "object, rule_id, patch, field, matched, path, client, observed) values "
                    "(%s, 'ct-a', 'node-a', %s, %s, 'shop', %s, %s, 'ARGS:q', 'x', '/o', "
                    "'192.0.2.9', %s)",
                    (
                        os.urandom(32),
                        self.now - timedelta(minutes=minutes),
                        f"shop.{uuid4()}",
                        rule,
                        patch,
                        observed,
                    ),
                )
            connection.commit()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            found = db.waf_findings(
                connection, clusters=["ct-a"], since=self.now - timedelta(days=1)
            )
        self.assertEqual(
            [(row.patch or row.rule_id, row.observed) for row in found],
            [
                (942100, False),
                (190002, False),
                ("vpatch-env-access", False),
                (942431, True),
                (942432, True),
            ],
        )

    def test_each_exception_counts_within_its_field_and_paths(self) -> None:
        root = db.CounterScope("ct-a", "shop", 342100, "ARGS:q", ("/",))
        other = db.CounterScope("ct-a", "shop", 342100, "ARGS:q", ("/x",))
        field = db.CounterScope("ct-a", "shop", 342100, "ARGS:q", ())
        anything = db.CounterScope("ct-a", "shop", 342100, "", ())
        found = self.counted(root, other, field, anything)
        # The root also as `//`, which the counter counts.
        self.assertEqual((found[root].requests, found[root].clients), (3, 2))
        # The removed exception's matches on `/` stay off the one on `/x`.
        self.assertEqual((found[other].requests, found[other].clients), (1, 1))
        self.assertEqual((found[field].requests, found[field].clients), (4, 3))
        self.assertEqual((found[anything].requests, found[anything].clients), (5, 3))
        self.assertIsNotNone(found[root].last_seen)
        self.assertEqual(self.counted(), {})

    def insert_matches(self, rule: int, field: str, *paths: str) -> None:
        with self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection:
            for index, path in enumerate(paths):
                connection.execute(
                    "insert into waf_match (event_id, cluster, node, occurred_at, request_id, "
                    "object, rule_id, field, matched, path, client) values "
                    "(%s, 'ct-a', 'node-a', %s, %s, 'shop', %s, %s, 'x', %s, %s)",
                    (
                        os.urandom(32),
                        self.now - timedelta(minutes=30 + index),
                        f"shop.{uuid4()}",
                        rule,
                        field,
                        path,
                        f"192.0.2.{100 + index}",
                    ),
                )
            connection.commit()

    def test_a_path_with_a_star_is_read_alike_by_every_reader(self) -> None:
        """P2-3: `*` is one non-empty segment in the counts, the clients, the last seen and Edit's parts."""

        covered = (
            "/api/assets/1/thumbnail",
            "/api/assets/22/thumbnail",
            "/api/assets/x_y%/thumbnail",
        )
        apart = ("/api/assets/1/2/thumbnail", "/api/assets/thumbnail", "/api/assets/1/thumbnails")
        self.insert_matches(342200, "ARGS:q", *covered, *apart)
        for patterns in (
            ("/api/assets/*/thumbnail",),
            ("/api/assets/*/thumbnail", "/zzz"),
        ):
            scope = db.CounterScope("ct-a", "shop", 342200, "ARGS:q", patterns)
            with self.subTest(patterns=patterns):
                found = self.counted(scope)[scope]
                self.assertEqual((found.requests, found.clients), (3, 3))
                self.assertIsNotNone(found.last_seen)
                self.assertEqual(
                    sorted(path for _field, path, _n in self.parts(scope)), sorted(covered)
                )

    def test_a_field_spelt_two_ways_is_one_finding_shown_as_the_commoner(self) -> None:
        """Follow-up: the page's rows group on the field's key, as the engine and the exceptions do."""

        self.insert_matches(942300, "ARGS:redirectUri", "/a", "/b", "/c")
        self.insert_matches(942300, "ARGS:redirecturi", "/d")
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            found = [
                row
                for row in db.waf_findings(
                    connection, clusters=["ct-a"], since=self.now - timedelta(days=1)
                )
                if row.rule_id == 942300
            ]
        self.assertEqual(
            [(row.field, row.requests, row.clients, row.path_count) for row in found],
            [("ARGS:redirectUri", 4, 3, 4)],
        )

    def keep(self, *scopes: db.CounterScope, published: tuple[str, ...] = ("shop",)) -> None:
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            db.waf_hold_exceptions(connection, cluster="ct-a", scopes=scopes, published=published)
            db.waf_keep_counted(
                connection,
                scopes=scopes,
                since=self.now - timedelta(days=2),
                until=self.now + timedelta(days=2),
            )
            connection.commit()

    def let_through(self, scope: db.CounterScope) -> db.WafCounted:
        return self.counted(scope)[scope]

    def hours_go(self) -> None:
        """What the retention does to the counts per hour once their days are over."""

        with self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection:
            connection.execute("delete from waf_finding_path where cluster = 'ct-a'")
            connection.execute("delete from waf_finding_client where cluster = 'ct-a'")
            connection.commit()

    def match(
        self, path: str, client: str, *, object_: str = "shop", counter: int = 342100
    ) -> None:
        with self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection:
            connection.execute(
                "insert into waf_match (event_id, cluster, node, occurred_at, request_id, object, "
                "rule_id, field, matched, path, client) values "
                "(%s, 'ct-a', 'node-a', %s, %s, %s, %s, 'ARGS:q', 'x', %s, %s)",
                (os.urandom(32), self.now, f"shop.{uuid4()}", object_, counter, path, client),
            )
            connection.commit()

    def test_what_an_exception_let_through_outlives_its_hours(self) -> None:
        """0147: an exception last used long ago still says how often, by how many and when."""

        made = self.now - timedelta(days=800)
        whole = db.CounterScope("ct-a", "shop", 342100, "ARGS:q", (), made)
        root = db.CounterScope("ct-a", "shop", 342100, "ARGS:q", ("/",), made)
        before = self.counted(whole, root)
        self.assertEqual((before[whole].requests, before[whole].clients), (4, 3))
        self.assertEqual(before[whole].recent, 4)

        self.keep(whole, root)
        # Kept and still in the hours is counted once, however often it is kept.
        self.keep(whole, root)
        self.assertEqual(self.counted(whole, root), before)

        self.hours_go()
        self.keep(whole, root)
        after = self.counted(whole, root)
        for scope in (whole, root):
            self.assertEqual(
                (after[scope].requests, after[scope].clients, after[scope].last_seen),
                (before[scope].requests, before[scope].clients, before[scope].last_seen),
            )
            # Nothing the window holds: *Edit* has nothing to narrow it to.
            self.assertEqual(after[scope].recent, 0)

        # Used again: a client that came back is still one client.
        with self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection:
            connection.execute(
                "update waf_exception_day set day = day - 700, last_seen = last_seen - "
                "interval '700 days' where exception_id in "
                "(select id from waf_exception where cluster = 'ct-a')"
            )
            connection.commit()
        self.match("/", "192.0.2.2")
        self.match("/", "192.0.2.99")
        found = self.counted(whole)[whole]
        self.assertEqual((found.requests, found.clients, found.recent), (6, 4, 2))
        self.assertEqual(found.last_seen, self.now)

    def test_a_changed_exception_starts_again_and_the_changed_back_one_does_not(self) -> None:
        first = db.CounterScope("ct-a", "shop", 342100, "ARGS:q", (), self.now - timedelta(days=9))
        changed = replace(first, at=self.now + timedelta(hours=2))
        self.keep(first)
        self.hours_go()
        found = self.counted(first, changed)
        self.assertEqual((found[first].requests, found[changed].requests), (4, 0))
        # Two that name the same are kept as one, not refused as two writes of one day.
        self.keep(first, replace(first, field="args:q"))
        # Its own whichever counter counts it, and however its key and paths are written.
        self.assertEqual(replace(first, counter=442100, field="args:Q").kept_as, first.kept_as)
        self.assertEqual(
            replace(first, paths=("/b", "/a")).kept_as, replace(first, paths=("/a", "/b")).kept_as
        )

    def test_a_renamed_proxy_keeps_what_its_exceptions_let_through(self) -> None:
        old = db.CounterScope("ct-a", "shop", 342100, "ARGS:q", (), self.now - timedelta(days=9))
        new = replace(old, object="store")
        self.keep(old)
        # The nodes log the old name until the rename is deployed, and the new one after: both, the same day.
        self.keep(new, published=("store",))
        self.match("/late", "192.0.2.50")
        self.match("/new", "192.0.2.51", object_="store")
        seen = self.let_through(new)
        self.assertEqual((seen.requests, seen.clients), (6, 5))
        self.keep(new, published=("store",))
        self.keep(new, published=("store",))
        self.hours_go()
        kept = self.let_through(new)
        self.assertEqual((kept.requests, kept.clients), (6, 5))
        self.assertEqual(self.let_through(old).requests, 0)
        # And back again.
        self.keep(old)
        self.assertEqual(self.let_through(old).requests, 6)

    def test_a_name_another_proxy_has_taken_is_not_read_as_the_renamed_one_s(self) -> None:
        old = db.CounterScope("ct-a", "shop", 342100, "ARGS:q", (), self.now - timedelta(days=9))
        new = replace(old, object="store")
        self.keep(old)
        self.keep(new, published=("store",))
        # The name is another proxy's now, whose exception has the same counter.
        self.match("/another", "192.0.2.60")
        self.keep(new, published=("store", "shop"))
        found = self.let_through(new)
        self.assertEqual((found.requests, found.clients), (4, 3))
        # And is not the renamed one's again when that proxy goes too.
        self.keep(new, published=("store",))
        found = self.let_through(new)
        self.assertEqual((found.requests, found.clients), (4, 3))

    def test_edit_offers_what_was_let_through_under_the_name_before(self) -> None:
        old = db.CounterScope("ct-a", "shop", 342100, "ARGS:q", (), self.now - timedelta(days=9))
        self.keep(old)
        before = self.parts(old)
        new = replace(old, object="store")
        self.keep(new, published=("store",))
        self.assertEqual(self.parts(new), before)
        self.assertEqual(self.let_through(new).recent, sum(count for _, _, count in before))

    def test_what_two_counters_counted_the_same_day_adds_up(self) -> None:
        first = db.CounterScope("ct-a", "shop", 342100, "ARGS:q", (), self.now - timedelta(days=9))
        moved = replace(first, counter=442100)
        self.keep(first)
        self.match("/y", "192.0.2.70", counter=442100)
        self.keep(moved)
        self.keep(moved)
        found = self.let_through(moved)
        self.assertEqual((found.requests, found.clients), (5, 4))

    def test_a_copy_takes_over_nothing_when_the_original_goes(self) -> None:
        old = db.CounterScope("ct-a", "shop", 342100, "ARGS:q", (), self.now - timedelta(days=9))
        copy = replace(old, object="copy")
        self.keep(old, copy, published=("shop", "copy"))
        self.keep(copy, published=("copy",))
        self.assertEqual(self.let_through(copy).requests, 0)

    def test_an_exception_without_a_time_is_not_moved(self) -> None:
        old = db.CounterScope("ct-a", "shop", 342100, "ARGS:q", ())
        new = replace(old, object="store")
        self.keep(old)
        self.keep(new, published=("store",))
        self.assertEqual(self.let_through(new).requests, 0)

    def test_the_clients_counted_have_an_end_and_the_figure_does_not_fall(self) -> None:
        scope = db.CounterScope("ct-a", "shop", 342100, "ARGS:q", ())
        with mock.patch("haprion_ui.db.waf.WAF_KEPT_CLIENTS", 2):
            self.keep(scope)
            self.keep(scope)
            live = self.let_through(scope)
            self.hours_go()
            kept = self.let_through(scope)
        self.assertEqual((live.requests, live.clients), (4, 2))
        self.assertEqual((kept.requests, kept.clients), (4, 2))

    def test_one_older_than_the_counts_says_where_they_begin(self) -> None:
        with self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection:
            row = connection.execute("select at from waf_exception_start").fetchone()
        self.assertIsNotNone(row)
        begins = (row or (self.now,))[0]
        for made, said in (
            (begins - timedelta(days=30), begins),
            (None, begins),
            (begins + timedelta(minutes=1), None),
        ):
            scope = db.CounterScope("ct-a", "shop", 342100, "ARGS:q", (), made)
            with self.subTest(made=made):
                self.assertEqual(self.let_through(scope).counted_from, said)

    def test_an_exception_counts_from_when_it_was_made(self) -> None:
        """P3-8: what an edited or merged exception shows starts at 0, not at the week's start."""

        old = db.CounterScope("ct-a", "shop", 342100, "ARGS:q", (), self.now - timedelta(hours=5))
        new = db.CounterScope("ct-a", "shop", 342100, "ARGS:q", (), self.now + timedelta(hours=1))
        found = self.counted(old, new)
        self.assertEqual(found[old].requests, 4)
        self.assertEqual((found[new].requests, found[new].clients), (0, 0))
        self.assertIsNone(found[new].last_seen)
        self.assertEqual(self.parts(new), [])
        self.assertEqual(len(self.parts(old)), 2)

    def test_a_field_is_one_whatever_the_case_of_its_key(self) -> None:
        """B602: a chain's counter logs the key in lower case, the exception may spell it as the request did."""

        with self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection:
            for index, field in enumerate(("ARGS:MyParam", "ARGS:myparam")):
                connection.execute(
                    "insert into waf_match (event_id, cluster, node, occurred_at, request_id, "
                    "object, rule_id, field, matched, path, client) values "
                    "(%s, 'ct-a', 'node-a', %s, %s, 'shop', 331130, %s, 'x', '/m', %s)",
                    (
                        os.urandom(32),
                        self.now - timedelta(minutes=30 + index),
                        f"shop.{uuid4()}",
                        field,
                        f"192.0.2.{20 + index}",
                    ),
                )
            connection.commit()
        for spelling in ("ARGS:MyParam", "ARGS:myparam", "ARGS:MYPARAM"):
            scope = db.CounterScope("ct-a", "shop", 331130, spelling, ())
            with self.subTest(spelling=spelling):
                found = self.counted(scope)
                self.assertEqual((found[scope].requests, found[scope].clients), (2, 2))
                self.assertEqual(self.parts(scope), [("ARGS:MyParam", "/m", 2)])
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            self.assertEqual(
                db.waf_finding_matched(
                    connection,
                    cluster="ct-a",
                    object_="shop",
                    rule_id=331130,
                    field="ARGS:MYPARAM",
                    since=self.now - timedelta(days=1),
                ),
                "x",
            )

    def parts(self, scope: db.CounterScope) -> list[tuple[str, str, int]]:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            found = db.waf_counted_parts(
                connection, scope=scope, since=self.now - timedelta(days=1)
            )
        return [(part.field, part.path, part.requests) for part in found]

    def test_edit_reads_what_a_counter_let_through_per_field_and_path(self) -> None:
        """B597: the root is one path, the busiest first, within what the exception covers."""

        everything = db.CounterScope("ct-a", "shop", 342100, "", ())
        self.assertEqual(
            self.parts(everything),
            [("ARGS:q", "/", 3), ("ARGS:q", "/x", 1), ("ARGS:z", "/", 1)],
        )
        field = db.CounterScope("ct-a", "shop", 342100, "ARGS:q", ())
        self.assertEqual(self.parts(field), [("ARGS:q", "/", 3), ("ARGS:q", "/x", 1)])
        paths = db.CounterScope("ct-a", "shop", 342100, "", ("/x",))
        self.assertEqual(self.parts(paths), [("ARGS:q", "/x", 1)])
        pattern = db.CounterScope("ct-a", "shop", 342100, "ARGS:q", ("/*",))
        self.assertEqual(self.parts(pattern), [("ARGS:q", "/x", 1)])
        self.assertEqual(self.parts(db.CounterScope("ct-a", "shop", 342999, "", ())), [])

    def test_the_cap_follows_the_field_key_and_the_total_is_all_the_counter_saw(self) -> None:
        """O1-P3-5 and S-2: groups on `waf_field_key` before the cap; what the cap leaves out is counted."""

        wide = [f"/item/{n}/view" for n in range(300)]
        self.insert_matches(343000, "ARGS:Wide", *wide)
        self.insert_matches(343000, "ARGS:wide", *wide)
        self.insert_matches(343000, "ARGS:z", *[f"/other/{n}" for n in range(400)])
        scope = db.CounterScope("ct-a", "shop", 343000, "", ())
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            found = db.waf_counted_parts(
                connection, scope=scope, since=self.now - timedelta(days=1)
            )
        self.assertEqual(len(found), db.WAF_COUNTED_PARTS)
        self.assertEqual({part.field for part in found[:300]}, {"ARGS:Wide"})
        self.assertEqual([part.requests for part in found[:300]], [2] * 300)
        self.assertEqual(sum(part.requests for part in found) + found.unlisted, 1000)
        self.assertEqual(found.unlisted, 200)
        self.assertEqual(self.counted(scope)[scope].requests, 1000)
        # A scope narrower than the cap is whole.
        narrow = db.CounterScope("ct-a", "shop", 343000, "ARGS:wide", ())
        self.assertEqual(len(self.parts(narrow)), 300)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            self.assertEqual(
                db.waf_counted_parts(
                    connection, scope=narrow, since=self.now - timedelta(days=1)
                ).unlisted,
                0,
            )

    def test_only_a_counter_s_clients_carry_their_path(self) -> None:
        with (
            self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection,
            connection.cursor() as cursor,
        ):
            cursor.execute(
                "select rule_id, path from waf_finding_client where cluster = 'ct-a' "
                "order by rule_id, path"
            )
            kept = cursor.fetchall()
        self.assertIn((942100, ""), kept)
        self.assertEqual(
            sorted(path for rule, path in kept if rule == 342100), ["/", "/", "//", "/x"]
        )


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class TheSearchIndex(unittest.TestCase):
    """B222: the poller writes the rows, the web searches them, through the trigram index."""

    def connect(self, role_variable: str) -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[role_variable]}")

    def write(self, cluster: str, source: str, entries: list[Any]) -> None:
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            db.replace_search_entries(connection, cluster=cluster, source=source, entries=entries)
            connection.commit()

    def search(self, query: str, *, page: int = 1) -> Any:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            return db.search(connection, query, clusters=["si-a", "si-b"], page=page)

    def objects(self, cluster: str, *names: str) -> list[Any]:
        return search_index.object_entries(
            cluster,
            {
                "objects": [
                    {
                        "name": name,
                        "hostnames": [f"{name}.example.com"],
                        "vip": {"name": "main", "address": "192.0.2.20", "default": True},
                        "source": {"name": None, "address": "192.0.2.25"},
                        "servers": [f"198.51.100.{index}:8080"],
                    }
                    for index, name in enumerate(names, start=10)
                ]
            },
        )

    def setUp(self) -> None:
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            db.prune_search_entries(connection, [])
            connection.commit()

    def test_a_backend_is_found_with_what_matched(self) -> None:
        self.write("si-a", "objects", self.objects("si-a", "shop", "api"))

        found = self.search("198.51.100.11")
        self.assertEqual(found.total, 1)
        hit = found.groups[0].hits[0]
        self.assertEqual(
            (hit.title, hit.matched, hit.href),
            ("api", "Backend 198.51.100.11:8080", "/proxies/si-a/api"),
        )

    def test_a_word_is_found_as_typed_whatever_the_databases_locale(self) -> None:
        """Y06: the database folds both sides, as the traffic log's `ilike` does; Python's
        `lower()` on the query alone found nothing in a locale that folds ASCII only."""

        self.write("si-a", "objects", self.objects("si-a", "Été"))

        self.assertEqual(self.search("Été").total, 1)

    def test_the_objects_that_name_a_server_in_one_cluster(self) -> None:
        """26-10-18: the object page's *Also in*, read by the web role from the same rows."""

        self.write("si-a", "objects", self.objects("si-a", "shop", "api"))
        self.write("si-b", "objects", self.objects("si-b", "shop"))
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            rows = db.backend_rows(
                connection, cluster="si-a", addresses=["198.51.100.10:8080", "192.0.2.1:80"]
            )
            nothing = db.backend_rows(connection, cluster="si-a", addresses=[])

        self.assertEqual(rows, [("198.51.100.10:8080", "shop", "/proxies/si-a/shop")])
        self.assertEqual(nothing, [])

    def test_an_unchanged_reading_leaves_its_rows_alone(self) -> None:
        """Review 2026-10-03, D5: the same rows are not deleted and inserted again."""

        def versions() -> list[Any]:
            with self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection:
                rows = connection.execute(
                    "select value, xmin::text from search_entry where cluster = 'si-a' order by value"
                ).fetchall()
            return rows

        self.write("si-a", "objects", self.objects("si-a", "shop", "api"))
        before = versions()
        self.write("si-a", "objects", list(reversed(self.objects("si-a", "shop", "api"))))
        self.assertEqual(versions(), before, "rewritten although nothing changed")

        self.write("si-a", "objects", self.objects("si-a", "shop"))
        self.assertNotIn("api", [value for value, _ in versions()])
        self.assertEqual(self.search("api").total, 0)

    def test_like_characters_in_a_query_are_text(self) -> None:
        self.write("si-a", "objects", self.objects("si-a", "a_b", "axb"))

        self.assertEqual([h.title for h in self.search("a_b").groups[0].hits], ["a_b"])
        self.assertEqual(self.search("%").total, 0)

    def test_a_reading_replaces_its_own_rows_and_no_others(self) -> None:
        self.write("si-a", "objects", self.objects("si-a", "shop"))
        self.write(
            "si-a",
            "network",
            search_index.network_entries(
                "si-a", {"default_vip": "main", "vips": [{"name": "main", "address": "192.0.2.20"}]}
            ),
        )
        self.write("si-a", "objects", self.objects("si-a", "api"))

        self.assertEqual(self.search("shop").total, 0)
        self.assertEqual(self.search("api").total, 1)
        groups = {g.label: [h.title for h in g.hits] for g in self.search("192.0.2.20").groups}
        self.assertEqual(groups, {"Proxies": ["api"], "Addresses": ["VIP main (default)"]})

    def test_pages_of_a_hundred_in_the_order_shown(self) -> None:
        names = [f"site{n:03d}" for n in range(250)]
        self.write("si-b", "objects", self.objects("si-b", *names))

        first, third = self.search("site"), self.search("site", page=3)
        self.assertEqual((first.total, first.pages), (250, 3))
        self.assertEqual(first.groups[0].hits[0].title, "site000")
        self.assertEqual([h.title for h in third.groups[0].hits][-1], "site249")
        self.assertEqual(len(third.groups[0].hits), 50)

    def test_a_removed_cluster_leaves_nothing_behind(self) -> None:
        self.write("si-a", "objects", self.objects("si-a", "shop"))
        self.write("si-b", "objects", self.objects("si-b", "shop"))
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            db.prune_search_entries(connection, ["si-b"])
            connection.commit()

        self.assertEqual([h.cluster for h in self.search("shop").groups[0].hits], ["si-b"])

    def test_the_web_cannot_write_the_index(self) -> None:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection, connection.cursor() as cursor:
            for statement in (
                "delete from search_entry",
                "insert into search_entry (cluster, source, kind, title, value, href) "
                "values ('si-a', 'objects', 'proxy', 'x', 'x', '/')",
            ):
                with (
                    self.subTest(statement=statement),
                    self.assertRaises(psycopg.errors.InsufficientPrivilege),
                ):
                    cursor.execute(statement)
                connection.rollback()

    def test_the_query_uses_the_trigram_index(self) -> None:
        with (
            self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection,
            connection.cursor() as cursor,
        ):
            cursor.execute("set enable_seqscan = off")
            cursor.execute("explain select 1 from search_entry where lower(value) like '%192.0.2%'")
            plan = "\n".join(row[0] for row in cursor.fetchall())
        self.assertIn("search_entry_value", plan)


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class WhenAPoolWasLastAsked(unittest.TestCase):
    """0143: the newest request of every pool, kept as its rows are written, without a time limit."""

    @staticmethod
    def connect(role: str) -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[f'HAPRION_UI_TEST_{role}_ROLE']}")

    def setUp(self) -> None:
        self.cluster = f"asked-{uuid4().hex[:8]}"
        with self.connect("MIGRATION") as connection:
            connection.execute("select traffic_log_partition(current_date)")
            connection.execute("select metric_partition('metric_backend_member', current_date)")
            (self.noon,) = connection.execute(
                "select current_date::timestamptz + interval '12 hours'"
            ).fetchall()[0]

    def log(self, *rows: tuple[int, str, str, str, str]) -> None:
        """(minute, client, backend, server, termination), one batch as the collector writes it."""

        with (
            self.connect("COLLECTOR") as connection,
            connection.cursor() as cursor,
            cursor.copy(
                "copy traffic_log (event_id, cluster, node, occurred_at, request_number, client,"
                " method, host, path, frontend, backend, server, status, request_time, queue_time,"
                " connect_time, response_time, total_time, bytes, termination) from stdin"
            ) as copy,
        ):
            for minute, client, backend, server, termination in rows:
                copy.write_row(
                    (os.urandom(32), self.cluster, "node-a", self.noon + timedelta(minutes=minute))
                    + (minute, client, "GET", "shop.example.com", "/", "mgd-main-http", backend)
                    + (server, 200, 0, 0, 0, 0, 0, 10, termination)
                )

    def sample(self, minute: int, backend: str, member: str = "BACKEND", **counters: int) -> None:
        names = ("observed_at", "cluster", "node", "backend", "member", "uptime_sec", *counters)
        at = self.noon + timedelta(minutes=minute)
        # The poller takes the clock's own time; the owner may say when.
        with self.connect("MIGRATION") as connection:
            connection.execute(
                psycopg.sql.SQL("insert into metric_backend_member ({}) values ({})").format(
                    psycopg.sql.SQL(", ").join(map(psycopg.sql.Identifier, names)),
                    psycopg.sql.SQL(", ").join(psycopg.sql.Placeholder() * len(names)),
                ),
                (at, self.cluster, "node-a", backend, member, 1000 + minute, *counters.values()),
            )

    def known(self, backend: str, source: str) -> tuple[int | None, int | None, str | None] | None:
        """(minute counted from, minute of the last request, client)."""

        def minute(at: datetime | None) -> int | None:
            return None if at is None else int((at - self.noon).total_seconds() // 60)

        with self.connect("WEB") as connection:
            found = db.read_pool_requests(connection, cluster=self.cluster).get(backend, [])
        rows = [
            (minute(one.counted_from), minute(one.last_at), one.client)
            for one in found
            if one.source == source
        ]
        return max(rows, key=lambda row: -1 if row[1] is None else row[1]) if rows else None

    def test_the_newest_request_that_got_through_is_kept_with_its_visitor(self) -> None:
        self.log(
            (1, "192.0.2.1", "web", "s1", "--"),
            (5, "192.0.2.5", "web", "s1", "--"),
            (3, "192.0.2.3", "web", "s1", "--"),
            # Refused in the frontend, and in the pool by a limit or a dynamic block.
            (8, "192.0.2.8", "mgd-main-http", "<NOSRV>", "PR"),
            (9, "192.0.2.9", "web", "<NOSRV>", "PR"),
            (9, "192.0.2.9", "limited", "<NOSRV>", "PR"),
            # The maintenance page, which the frontend answers with before any pool.
            (8, "192.0.2.8", "mgd-main-http", "<NOSRV>", "LR"),
            # Nothing answered, and a redirect: somebody did ask.
            (6, "192.0.2.6", "down", "<NOSRV>", "SC"),
            (7, "192.0.2.7", "redirecting", "<NOSRV>", "LR"),
        )

        self.assertEqual(self.known("web", "log"), (1, 5, "192.0.2.5"))
        self.assertEqual(self.known("down", "log"), (6, 6, "192.0.2.6"))
        self.assertEqual(self.known("redirecting", "log"), (7, 7, "192.0.2.7"))
        self.assertIsNone(self.known("limited", "log"))
        self.assertIsNone(self.known("mgd-main-http", "log"))

        # A node's older day, fetched late, moves nothing but the day counted from.
        self.log((0, "192.0.2.77", "web", "s1", "--"))
        self.assertEqual(self.known("web", "log"), (0, 5, "192.0.2.5"))

    def test_a_monitor_s_failed_check_does_not_take_the_visitor_s_place(self) -> None:
        """0145: its answered checks are not in the log, the failed ones are."""

        self.log((1, "192.0.2.1", "web", "s1", "--"), (2, "192.0.2.200", "web", "s1", "--"))
        self.assertEqual(self.known("web", "log"), (1, 2, "192.0.2.200"), "nobody is named yet")
        with self.connect("POLLER") as connection:
            db.record_cluster_settings(
                connection,
                cluster=self.cluster,
                outcome="done",
                result={"not_logged_from": ["192.0.2.200/29", "2001:db8::/64"]},
            )
        self.log(
            (3, "192.0.2.3", "web", "s1", "--"),
            (4, "192.0.2.201", "web", "s1", "--"),
            (5, "2001:db8::7", "web", "s1", "--"),
            (5, "192.0.2.201", "watched", "s1", "--"),
        )
        self.assertEqual(self.known("web", "log"), (1, 3, "192.0.2.3"))
        self.assertIsNone(self.known("watched", "log"))

        # A reading that failed names nobody, and stops nothing.
        with self.connect("POLLER") as connection:
            db.record_cluster_settings(
                connection, cluster=self.cluster, outcome="failed", result={}
            )
        self.log((6, "192.0.2.6", "web", "s1", "--"))
        self.assertEqual(self.known("web", "log"), (1, 6, "192.0.2.6"))

    def test_the_time_stays_when_the_log_s_day_is_dropped(self) -> None:
        self.log((5, "192.0.2.5", "web", "s1", "--"))
        with self.connect("MIGRATION") as connection:
            connection.execute("delete from traffic_log where cluster = %s", (self.cluster,))
        self.assertEqual(self.known("web", "log"), (5, 5, "192.0.2.5"))

    def test_the_counters_say_when_a_pool_was_used_and_not_when_it_refused(self) -> None:
        quiet = {"req_tot": 5, "bin": 100, "bout": 100, "econ": 1, "hrsp_2xx": 5, "hrsp_4xx": 0}
        for pool, member, counters, raised in (
            ("served", "s1", quiet, {"req_tot": 6, "bin": 120, "bout": 130}),
            ("tcp", "s1", {"bin": 10, "bout": 10}, {"bin": 11}),
            ("checked", "s1", quiet, {}),
            ("refused", "BACKEND", quiet, {"req_tot": 9, "bin": 300, "hrsp_4xx": 4}),
            ("redirect", "BACKEND", {"hrsp_3xx": 1}, {"hrsp_3xx": 2}),
            ("unanswered", "BACKEND", quiet, {"req_tot": 9, "econ": 2}),
            ("dns", "BACKEND", {"dns_queries": 5, "dns_refused": 1}, {"dns_queries": 6}),
            (
                "dns-refused",
                "BACKEND",
                {"dns_queries": 5, "dns_refused": 1},
                {"dns_queries": 7, "dns_refused": 3},
            ),
            ("syslog", "BACKEND", {"syslog_messages": 5}, {"syslog_messages": 6}),
        ):
            with self.subTest(pool):
                self.sample(1, pool, member, **counters)
                self.assertEqual(self.known(pool, "counter"), (1, None, None))
                self.sample(2, pool, member, **{**counters, **raised})
                # The same again: nothing new asked.
                self.sample(3, pool, member, **{**counters, **raised})
                last = None if pool in ("checked", "refused", "dns-refused") else 2
                self.assertEqual(self.known(pool, "counter"), (1, last, None))

    def rename(self, role: str, renamed: dict[str, str], *introduced: str, keep: bool) -> None:
        with self.connect(role) as connection:
            db.record_backend_renames(
                connection,
                cluster=self.cluster,
                renamed=renamed,
                introduced=introduced,
                keep_recorded=keep,
            )

    def test_a_renamed_pool_keeps_its_time_when_its_old_name_is_given_out_again(self) -> None:
        self.log((5, "192.0.2.5", "old", "s1", "--"))
        self.rename("WORKER", {"old": "new"}, "new", keep=False)
        # Still deployed under the old name for a moment.
        self.log((6, "192.0.2.6", "old", "s1", "--"))
        self.assertEqual(self.known("new", "log"), (5, 6, "192.0.2.6"))

        self.rename("WORKER", {}, "old", keep=False)
        self.assertIsNone(self.known("old", "log"), "the newcomer has not been asked")
        self.log((9, "192.0.2.9", "old", "s1", "--"))
        # The poller sees the same publish a minute later and takes nothing back.
        self.rename("POLLER", {"old": "new"}, "new", "old", keep=True)

        self.assertEqual(self.known("old", "log"), (9, 9, "192.0.2.9"))
        self.assertEqual(self.known("new", "log"), (5, 6, "192.0.2.6"), "and loses nothing")

    def test_what_came_under_an_earlier_name_goes_to_the_pool_whatever_it_is_called_now(
        self,
    ) -> None:
        self.log((1, "192.0.2.1", "a", "s1", "--"))
        self.rename("WORKER", {"a": "b"}, "b", keep=False)
        self.log((2, "192.0.2.2", "a", "s1", "--"))
        self.rename("WORKER", {"b": "c"}, "c", keep=False)
        self.log((3, "192.0.2.3", "a", "s1", "--"), (4, "192.0.2.4", "b", "s1", "--"))
        self.assertEqual(self.known("c", "log"), (1, 4, "192.0.2.4"))

        # Given out in the publish that renames the pool once more.
        self.rename("WORKER", {"c": "d"}, "d", "a", "b", keep=False)
        self.assertEqual(self.known("d", "log"), (1, 4, "192.0.2.4"))
        for name in ("a", "b"):
            self.assertIsNone(self.known(name, "log"), name)

    def test_two_pools_that_change_names_keep_their_own_times(self) -> None:
        self.log((1, "192.0.2.1", "a", "s1", "--"), (2, "192.0.2.2", "b", "s1", "--"))
        self.rename("WORKER", {"a": "b", "b": "a"}, "a", "b", keep=False)
        self.rename("POLLER", {"a": "b", "b": "a"}, "a", "b", keep=True)
        self.assertEqual(self.known("b", "log"), (1, 1, "192.0.2.1"))
        self.assertEqual(self.known("a", "log"), (2, 2, "192.0.2.2"))
        with self.connect("WEB") as connection:
            found = db.read_pool_requests(connection, cluster=self.cluster)
        self.assertEqual({name: len(known) for name, known in found.items()}, {"a": 1, "b": 1})

        # One of them goes and its name comes back for a new pool.
        self.rename("WORKER", {}, "a", keep=False)
        self.assertEqual(self.known("b", "log"), (1, 1, "192.0.2.1"))

    def test_a_name_that_passed_between_pools_in_one_publish_is_not_followed_on(self) -> None:
        self.rename("WORKER", {"a": "b", "b": "c"}, "b", "c", keep=False)
        self.log((3, "192.0.2.3", "a", "s1", "--"))
        self.rename("WORKER", {}, "a", keep=False)
        self.assertEqual(self.known("b", "log"), (3, 3, "192.0.2.3"))
        self.assertIsNone(self.known("c", "log"))

    def test_two_publishes_written_down_together_are_two(self) -> None:
        with self.connect("WORKER") as connection:
            for renamed, introduced in (({"a": "b"}, ["b"]), ({"b": "c"}, ["c"]), ({}, ["a"])):
                if not renamed:
                    # After both renames, so that neither of them took it along.
                    self.log((3, "192.0.2.3", "a", "s1", "--"))
                db.record_backend_renames(
                    connection, cluster=self.cluster, renamed=renamed, introduced=introduced
                )
        self.assertEqual(self.known("c", "log"), (3, 3, "192.0.2.3"))
        self.assertIsNone(self.known("a", "log"))
        self.assertIsNone(self.known("b", "log"))

    def test_a_pool_that_gets_its_old_name_back_keeps_both_names_times(self) -> None:
        self.log((1, "192.0.2.1", "a", "s1", "--"))
        self.rename("WORKER", {"a": "b"}, "b", keep=False)
        self.log((2, "192.0.2.2", "a", "s1", "--"), (3, "192.0.2.3", "b", "s1", "--"))
        self.rename("WORKER", {"b": "a"}, "a", keep=False)
        self.assertEqual(self.known("a", "log"), (1, 3, "192.0.2.3"))

    def test_two_pools_that_change_names_with_each_other_keep_their_own_times(self) -> None:
        self.log((5, "192.0.2.5", "a", "s1", "--"), (7, "192.0.2.7", "b", "s1", "--"))
        self.rename("POLLER", {"a": "b", "b": "c"}, "b", "c", keep=True)

        with self.connect("MIGRATION") as connection:
            rows = connection.execute(
                "select backend, client from pool_last_request where cluster = %s order by 1",
                (self.cluster,),
            ).fetchall()
        self.assertEqual(rows, [("a", "192.0.2.5"), ("b", "192.0.2.5"), ("c", "192.0.2.7")])

    def test_only_the_triggers_and_the_rename_write_it(self) -> None:
        for role in ("WEB", "WORKER", "POLLER", "COLLECTOR"):
            for statement in ("insert into pool_last_request default values",) + (
                "delete from pool_last_request",
                "update pool_last_request set client = null",
            ):
                with (
                    self.subTest(role=role, statement=statement),
                    self.connect(role) as connection,
                    self.assertRaises(psycopg.errors.InsufficientPrivilege),
                ):
                    connection.execute(statement)
        for role in ("WEB", "COLLECTOR"):
            with (
                self.subTest(role=role),
                self.connect(role) as connection,
                self.assertRaises(psycopg.errors.InsufficientPrivilege),
            ):
                connection.execute(
                    "select pool_last_request_follow('alpha', '{}', '{}', '{}', '{}')"
                )


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class WhoADynamicBlockWouldHaveStopped(unittest.TestCase):
    """*Check against recent traffic*: the limits on screen counted against the log (26-12-24)."""

    POOLS = ("mgd-shop-web", "mgd-shop-api")
    CLUSTER = "trial"
    noon: ClassVar[datetime]
    rows: ClassVar[list[tuple[Any, ...]]]

    @classmethod
    def setUpClass(cls) -> None:
        #
        # Noon of the server's own day, so no row leaves the day's partition.
        #
        with psycopg.connect(
            f"{DSN} user={os.environ['HAPRION_UI_TEST_MIGRATION_ROLE']}"
        ) as connection:
            connection.execute("select traffic_log_partition(current_date)")
            (cls.noon,) = connection.execute(
                "select current_date::timestamptz + interval '12 hours'"
            ).fetchall()[0]
        cls.rows = []

        def log(
            client: str,
            seconds: Iterable[float],
            *,
            status: int = 200,
            backend: str = "mgd-shop-web",
            answered: int = 5,
            cluster: str = cls.CLUSTER,
        ) -> None:
            for second in seconds:
                at = cls.noon + timedelta(seconds=second)
                cls.rows.append(
                    (os.urandom(32), cluster, "node-a", at, len(cls.rows), client, "GET")
                    + ("shop.example.com", "/", "mgd-main-http", backend, "s1", status)
                    + (0, 0, 0, answered, answered, 10)
                )

        # Six in ten seconds across two whole periods of the clock.
        log("192.0.2.1", [7, 8, 9, 11, 12, 13])
        # Five in ten seconds is the limit itself, and twenty over a minute is under it.
        log("192.0.2.2", [0, 1, 2, 3, 4])
        log("192.0.2.3", range(0, 60, 3))
        # The two pools of one object share its counter.
        log("192.0.2.4", [20, 21, 22])
        log("192.0.2.4", [23, 24, 25], backend="mgd-shop-api")
        # Refused before any pool, another object's, and another cluster's.
        log("192.0.2.5", [30] * 9, backend="mgd-main-http")
        log("192.0.2.6", [30] * 9, backend="mgd-other-web")
        log("192.0.2.7", [30] * 9, cluster="another")
        # Never blocked: by address, by the group's network, and over IPv6.
        log("192.0.2.8", [30] * 9)
        log("198.51.100.77", [30] * 9)
        log("2001:db8::7", [30] * 9)
        # Four errors of the servers and a request after them; HAProxy's own refusals and a
        # 500 are none, and four errors nobody asks anything after have stopped nobody.
        log("203.0.113.1", [40, 41, 42, 43], status=404)
        log("203.0.113.1", [44])
        log("203.0.113.4", [40, 41, 42, 43], status=404)
        log("203.0.113.2", [40, 41, 42, 43], status=429, answered=-1)
        log("203.0.113.3", [40, 41, 42, 43], status=500)
        log("2001:db8:1::9", [50] * 8)
        with psycopg.connect(
            f"{DSN} user={os.environ['HAPRION_UI_TEST_COLLECTOR_ROLE']}"
        ) as connection:
            connection.cursor().executemany(
                """insert into traffic_log
                (event_id, cluster, node, occurred_at, request_number, client, method, host,
                 path, frontend, backend, server, status, request_time, queue_time, connect_time,
                 response_time, total_time, bytes)
                values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                cls.rows,
            )

    def trial(self, limits: str, **options: Any) -> block_trial.Trial:
        proxy = load_proxy(
            "shop",
            f"""
schema: 1
name: shop
hostnames: [shop.example.com]
listen: {{protocol: http}}
never_blocked: [192.0.2.8, office, "2001:db8::/64"]
dynamic_block: {{window: 10s, block_for: 30m, {limits}}}
routes: [{{path: /, backend: web}}]
backends:
  web:
    balance: roundrobin
    health: {{type: disabled}}
    servers: [{{host: 198.51.100.10, port: 80}}]
""".encode(),
        )
        with psycopg.connect(f"{DSN} user={os.environ['HAPRION_UI_TEST_WEB_ROLE']}") as connection:
            return block_trial.run(
                connection,
                options.get("cluster", self.CLUSTER),
                proxy,
                options.get("pools", self.POOLS),
                {"office": ("198.51.100.0/24",)},
            )

    def test_only_an_address_over_the_limit_in_some_window_is_named(self) -> None:
        found = self.trial("max_requests: 5")

        self.assertEqual(
            [(row.address, row.requests) for row in found.addresses],
            [("2001:db8:1::9", 8), ("192.0.2.1", 6), ("192.0.2.4", 6)],
        )
        self.assertEqual((found.found, found.more), (3, 0))
        self.assertEqual(found.verdict, "3 addresses would have been blocked")
        # The sixth request is the one that goes over.
        self.assertEqual(found.addresses[1].at, self.noon + timedelta(seconds=13))
        self.assertEqual(found.since, self.noon)

    def test_an_error_is_a_4xx_a_server_gave(self) -> None:
        found = self.trial("max_errors: 3")

        self.assertEqual(
            [(row.address, row.errors) for row in found.addresses], [("203.0.113.1", 4)]
        )
        self.assertEqual(found.addresses[0].at, self.noon + timedelta(seconds=44))
        self.assertEqual((found.by_requests, found.by_errors), (False, True))
        self.assertEqual(found.verdict, "1 address would have been blocked")

    def test_either_limit_is_enough(self) -> None:
        found = self.trial("max_requests: 7, max_errors: 3")

        self.assertEqual({row.address for row in found.addresses}, {"2001:db8:1::9", "203.0.113.1"})

    def test_the_quick_count_finds_what_counting_every_window_finds(self) -> None:
        """The two-period sieve may only leave out an address no window convicts."""

        rows = [row for row in self.rows if row[1] == self.CLUSTER and row[10] in self.POOLS]
        for limit in range(1, 10):
            expected = {}
            for client in {row[5] for row in rows}:
                if client in ("192.0.2.8", "198.51.100.77", "2001:db8::7"):
                    continue
                times = sorted(row[3] for row in rows if row[5] == client)
                most = max(
                    sum(at - timedelta(seconds=10) <= earlier <= at for earlier in times)
                    for at in times
                )
                if most > limit:
                    expected[client] = most
            with self.subTest(limit=limit):
                found = self.trial(f"max_requests: {limit}")
                self.assertEqual({row.address: row.requests for row in found.addresses}, expected)

    def test_a_log_without_the_proxy_says_so(self) -> None:
        self.assertIn("holds no request", self.trial("max_requests: 5", cluster="empty").problem)
        self.assertIn("not published", self.trial("max_requests: 5", pools=()).problem)

    def test_a_count_that_takes_too_long_is_said_and_not_a_failed_page(self) -> None:
        with (
            mock.patch.object(block_trial, "TIMEOUT", "1ms"),
            mock.patch.object(block_trial, "REACH", "select pg_sleep(1), null"),
        ):
            self.assertIn("too large", self.trial("max_requests: 5").problem)


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class AnUnchangedObjectsListing(unittest.TestCase):
    """B222: confirmed rather than rewritten, and the confirmation is a fresh reading."""

    def test_the_poller_reads_back_its_fingerprint_and_confirms_without_rewriting(self) -> None:
        poller = f"{DSN} user={os.environ['HAPRION_UI_TEST_POLLER_ROLE']}"
        listing = {"commit": "a" * 40, "fingerprint": "f" * 64, "objects": [{"name": "shop"}]}
        with psycopg.connect(poller) as connection:
            db.record_cluster_objects(connection, cluster="fp-a", outcome="done", result=listing)
            connection.commit()
            #
            # D11-03: a listing whose search rows were never written (or whose
            # write failed) is not "unchanged"; it is read again.
            #
            self.assertIsNone(db.objects_fingerprint(connection, "fp-a"))
            db.replace_search_entries(
                connection,
                cluster="fp-a",
                source="objects",
                entries=search_index.entries_for("objects", "fp-a", listing) or [],
            )
            connection.commit()
            self.assertEqual(db.objects_fingerprint(connection, "fp-a"), "f" * 64)
            self.assertIsNone(db.objects_fingerprint(connection, "fp-none"))
            before = next(r for r in db.cluster_objects(connection) if r.cluster == "fp-a")

            db.record_cluster_objects(
                connection,
                cluster="fp-a",
                outcome="done",
                result={
                    "commit": "a" * 40,
                    "fingerprint": "f" * 64,
                    "unchanged": True,
                    "objects": [],
                },
            )
            connection.commit()
            after = next(r for r in db.cluster_objects(connection) if r.cluster == "fp-a")

        self.assertEqual(after.result, listing)
        self.assertGreater(after.observed_at, before.observed_at)

    def test_the_poller_reads_whose_the_pools_are_without_the_documents(self) -> None:
        poller = f"{DSN} user={os.environ['HAPRION_UI_TEST_POLLER_ROLE']}"
        shop = {"name": "shop", "runtime_backends": ["web"], "servers": ["app.example.net:8443"]}
        with psycopg.connect(poller) as connection:
            for cluster, objects in (("fp-b", [{**shop, "document": "x"}, "odd"]), ("fp-c", None)):
                db.record_cluster_objects(
                    connection, cluster=cluster, outcome="done", result={"objects": objects}
                )
            self.assertEqual(db.object_pools(connection, "fp-b"), [shop])
            self.assertEqual(db.object_pools(connection, "fp-c"), [])
            self.assertEqual(db.object_pools(connection, "fp-none"), [])


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class TheStoredDifferencesAnswerAsThePairingDid(unittest.TestCase):
    """Migration 0048: the figures summed from stored differences, against the old pairing.

    The old queries are kept in `metric_totals_reference`. Both run
    over the same rows - a restart, a counter that goes backwards without one,
    an unknown counter, a frontend whose holder moves and one whose ownership
    is unknown - and must agree exactly, for ranges inside the raw rows and
    ending in the past. The hourly half before them is read from 0055's sums
    since then, against the same reference (`TheHourlySumsAnswerAsTheReadersDid`).
    """

    CLUSTER = "deltas"
    BACKEND = "mgd-shop-web"
    FRONTEND = "mgd-main-https"
    now: datetime
    start: datetime
    raw_from: datetime

    def connect(self, role_variable: str = "HAPRION_UI_TEST_MIGRATION_ROLE") -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[role_variable]}")

    @classmethod
    def setUpClass(cls) -> None:
        cls.now = datetime.now(UTC).replace(microsecond=0)
        cls.start = cls.now - timedelta(days=12)
        cls.raw_from = cls.now - timedelta(days=6, minutes=17)
        with psycopg.connect(
            f"{DSN} user={os.environ['HAPRION_UI_TEST_MIGRATION_ROLE']}"
        ) as connection:
            cursor = connection.cursor()
            day = cls.start.date() - timedelta(days=1)
            while day <= cls.now.date() + timedelta(days=1):
                cursor.execute("select metric_partition('metric_backend_member', %s::date)", (day,))
                cursor.execute("select metric_partition('metric_frontend', %s::date)", (day,))
                day += timedelta(days=1)
            cls._backend(cursor)
            cls._frontend(cursor)

    @classmethod
    def _readings(cls, node: str) -> list[tuple[datetime, int, int | None]]:
        """Every 20 minutes for twelve days: (moment, uptime, req_tot).

        Node b restarts on day 8 and again in the raw half; node a's counter
        goes backwards on day 9 without a restart (a `clear counters`), and one
        reading on each node reports no counter at all.
        """

        found = []
        uptime, total = 1000, 0
        at = cls.start + (timedelta(minutes=7) if node == "b" else timedelta())
        index = 0
        while at <= cls.now:
            index += 1
            uptime += 1200
            total += 3 + index % 5
            if node == "b" and index in (560, 790):
                uptime, total = 300, 4
            if node == "a" and index == 650:
                total = 2
            counter: int | None = None if index == 700 else total
            found.append((at, uptime, counter))
            at += timedelta(minutes=20)
        return found

    @classmethod
    def _backend(cls, cursor: psycopg.Cursor[Any]) -> None:
        for node in ("a", "b"):
            for at, uptime, total in cls._readings(node):
                if at >= cls.raw_from - timedelta(hours=3):
                    cursor.execute(
                        "insert into metric_backend_member (cluster, node, backend, member, "
                        "observed_at, uptime_sec, req_tot, hrsp_2xx, hrsp_5xx, econ) "
                        "values (%s, %s, %s, 'BACKEND', %s, %s, %s, %s, %s, %s)",
                        (
                            cls.CLUSTER,
                            node,
                            cls.BACKEND,
                            at,
                            uptime,
                            total,
                            None if total is None else total - total // 7,
                            None if total is None else total // 9,
                            1,
                        ),
                    )

    @classmethod
    def _frontend(cls, cursor: psycopg.Cursor[Any]) -> None:
        for node in ("a", "b"):
            for index, (at, uptime, total) in enumerate(cls._readings(node)):
                if at < cls.now - timedelta(days=8):
                    continue
                #
                # The address moves between the nodes every few hours, and for
                # a while nobody can say who holds it.
                #
                held = (index // 9) % 2 == (0 if node == "a" else 1)
                owns: bool | None = None if 300 <= index < 305 else held
                cursor.execute(
                    "insert into metric_frontend (cluster, node, frontend, observed_at, owns_vip, "
                    "uptime_sec, req_tot, hrsp_2xx, bin, bout) "
                    "values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    (
                        cls.CLUSTER,
                        node,
                        cls.FRONTEND,
                        at,
                        owns,
                        uptime,
                        total,
                        None if total is None else total // 2,
                        None if total is None else total * 900,
                        None if total is None else total * 5000,
                    ),
                )

    def ranges(self) -> list[tuple[str, datetime, datetime, datetime]]:
        """(name, since, until, raw_from) - inside the raw half, across it, in the past."""

        now, raw_from = self.now, self.raw_from
        return [
            ("last day", now - timedelta(days=1), now, raw_from),
            ("raw week", raw_from, now, raw_from),
            ("thirty days", now - timedelta(days=30), now, raw_from),
            (
                "marked across the boundary",
                now - timedelta(days=9),
                now - timedelta(days=3),
                raw_from,
            ),
            ("marked in the rollup", now - timedelta(days=11), now - timedelta(days=8), raw_from),
            (
                "marked over a restart",
                now - timedelta(days=2, hours=5),
                now - timedelta(days=1),
                raw_from,
            ),
            (
                "boundary moved back",
                now - timedelta(days=10),
                now,
                now - timedelta(days=6, hours=2),
            ),
        ]

    def test_a_backend_s_figures_are_the_same_as_the_pairing_gave(self) -> None:
        from tests import metric_totals_reference as reference

        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            for name, since, until, _raw_from in self.ranges():
                if until <= self.raw_from:
                    continue
                #
                # The reference reads raw rows from `raw_from` on; from the
                # range's own start, it pairs only raw rows, as the reader does.
                #
                arguments = {
                    "cluster": self.CLUSTER,
                    "backend": self.BACKEND,
                    **db._history(self.BACKEND, ()),
                    "member": "BACKEND",
                    "since": since,
                    "until": until,
                    "raw_from": since,
                }
                with self.subTest(range=name):
                    expected = connection.execute(reference.backend_totals(), arguments).fetchone()
                    actual = connection.execute(db._backend_totals(), arguments).fetchone()
                    self.assertEqual(actual, expected)
                    self.assertGreater(
                        expected[0] if expected else 0,
                        0,
                        "a range that measured nothing proves nothing",
                    )

    def test_a_frontend_s_figures_and_the_dashboard_s_are_the_same_as_the_pairing_gave(
        self,
    ) -> None:
        from haprion_ui import metrics
        from tests import metric_totals_reference as reference

        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            for name, since, until, _raw_from in self.ranges():
                one = {
                    "cluster": self.CLUSTER,
                    "frontend": self.FRONTEND,
                    "since": since,
                    "until": until,
                }
                every = {"clusters": [self.CLUSTER], "since": since, "until": until}
                with self.subTest(range=name):
                    self.assertEqual(
                        connection.execute(db._frontend_totals(), one).fetchone(),
                        connection.execute(reference.frontend_totals(), one).fetchone(),
                    )
                    self.assertEqual(
                        connection.execute(
                            db._frontend_totals(metrics.SUMMARY_COUNTERS, every_frontend=True),
                            every,
                        ).fetchone(),
                        connection.execute(
                            reference.frontend_totals(
                                metrics.SUMMARY_COUNTERS, every_frontend=True
                            ),
                            every,
                        ).fetchone(),
                    )

    def test_the_poller_writes_a_sample_and_may_not_write_what_is_derived_from_it(self) -> None:
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            connection.execute(
                "insert into metric_backend_member (cluster, node, backend, member, uptime_sec, req_tot) "
                "values (%s, 'a', %s, 'BACKEND', 10000000, 999999)",
                (self.CLUSTER, self.BACKEND),
            )
            connection.commit()
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                connection.execute(
                    "insert into metric_backend_member (cluster, node, backend, member, delta_req_tot) "
                    "values (%s, 'a', %s, 'BACKEND', 5)",
                    (self.CLUSTER, self.BACKEND),
                )
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            row = connection.execute(
                "select previous_at is not null, restarted, delta_req_tot from metric_backend_member "
                "where cluster = %s and req_tot = 999999",
                (self.CLUSTER,),
            ).fetchone()
        self.assertEqual(row, (True, False, 999999 - self._readings("a")[-1][2]))  # type: ignore[operator]


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class TheHourlySumsAnswerAsTheReadersDid(unittest.TestCase):
    """Migration 0055: long windows read hourly sums, against the reads they replaced.

    33 days of samples every 20 minutes on two nodes: a backend and a frontend
    whose every sample the trigger summed, with every raw row kept, so the facit
    is the raw readers themselves.

    Each carries a restart, a counter that goes backwards without one, an
    unknown counter and three hours with no sample, once in the older half and
    once in the last week; the frontend's address moves every three hours.
    """

    CLUSTER = "hours"
    GROWN = "mgd-grown-web"
    FRONTEND = "mgd-grown-https"
    COLUMNS = (
        "req_tot",
        "hrsp_2xx",
        "hrsp_3xx",
        "hrsp_4xx",
        "hrsp_5xx",
        "econ",
        "wretr",
        "bin",
        "bout",
    )
    RESTARTS = (600, 2000)
    BACKWARDS = (900, 2100)
    UNKNOWN = (1200, 2200)
    GAPS = (range(1500, 1509), range(2250, 2259))
    now: datetime
    start: datetime
    migration: Any

    @classmethod
    def connect(cls, role_variable: str = "HAPRION_UI_TEST_MIGRATION_ROLE") -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[role_variable]}")

    @classmethod
    def setUpClass(cls) -> None:
        cls.now = datetime.now(UTC).replace(microsecond=0)
        cls.start = cls.now - timedelta(days=33)
        with cls.connect() as connection:
            cursor = connection.cursor()
            day = cls.start.date() - timedelta(days=1)
            while day <= cls.now.date() + timedelta(days=1):
                cursor.execute("select metric_partition('metric_backend_member', %s::date)", (day,))
                cursor.execute("select metric_partition('metric_frontend', %s::date)", (day,))
                day += timedelta(days=1)
            cls._backend(cursor, cls.GROWN)
            cls._frontend(cursor)
            connection.commit()

    @classmethod
    def _readings(cls, node: str) -> list[tuple[datetime, int, dict[str, int | None]]]:
        found = []
        uptime, total = 1000, 0
        for index in range(33 * 72 + 1):
            at = cls.start + timedelta(minutes=20 * index + (7 if node == "b" else 0))
            if at > cls.now:
                break
            uptime += 1200
            total += 3 + index % 5
            if node == "b" and index in cls.RESTARTS:
                uptime, total = 300, 4
            if node == "a" and index in cls.BACKWARDS:
                total = 2
            if any(index in gap for gap in cls.GAPS):
                continue
            values: dict[str, int | None] = {
                "req_tot": total,
                "hrsp_2xx": total - total // 7,
                "hrsp_3xx": total // 20,
                "hrsp_4xx": total // 11,
                "hrsp_5xx": total // 9,
                "econ": total // 13,
                "wretr": total // 17,
                "bin": total * 900,
                "bout": total * 5000,
            }
            if index in cls.UNKNOWN:
                values["req_tot"] = None
            found.append((at, uptime, values))
        return found

    @classmethod
    def _counted(cls) -> tuple[psycopg.sql.Composable, psycopg.sql.Composable]:
        return (
            psycopg.sql.SQL(", ").join(psycopg.sql.Identifier(name) for name in cls.COLUMNS),
            psycopg.sql.SQL(", ").join(psycopg.sql.Placeholder() for _name in cls.COLUMNS),
        )

    @classmethod
    def _backend(cls, cursor: psycopg.Cursor[Any], backend: str) -> None:
        columns, marks = cls._counted()
        for node in ("a", "b"):
            cursor.executemany(
                psycopg.sql.SQL(
                    "insert into metric_backend_member (cluster, node, backend, member, "
                    "observed_at, uptime_sec, {columns}) "
                    "values (%s, %s, %s, 'BACKEND', %s, %s, {marks})"
                ).format(columns=columns, marks=marks),
                [
                    (cls.CLUSTER, node, backend, at, uptime, *values.values())
                    for at, uptime, values in cls._readings(node)
                ],
            )

    @classmethod
    def _frontend(cls, cursor: psycopg.Cursor[Any]) -> None:
        columns, marks = cls._counted()
        for node in ("a", "b"):
            cursor.executemany(
                psycopg.sql.SQL(
                    "insert into metric_frontend (cluster, node, frontend, observed_at, "
                    "owns_vip, uptime_sec, {columns}) values (%s, %s, %s, %s, %s, %s, {marks})"
                ).format(columns=columns, marks=marks),
                [
                    (
                        cls.CLUSTER,
                        node,
                        cls.FRONTEND,
                        at,
                        (index // 9) % 2 == (0 if node == "a" else 1),
                        uptime,
                        *values.values(),
                    )
                    for index, (at, uptime, values) in enumerate(cls._readings(node))
                ],
            )

    def ranges(self) -> list[tuple[str, datetime, datetime]]:
        """Figures' ranges: the two long windows, and marks mid-hour across every case."""

        now = self.now
        return [
            ("thirty days", now - timedelta(days=30), now),
            ("seven days", now - timedelta(days=7), now),
            (
                "marked across the raw rows' start",
                now - timedelta(days=12, minutes=-17),
                now - timedelta(days=3, minutes=23),
            ),
            (
                "marked in the older half",
                now - timedelta(days=21, minutes=-5),
                now - timedelta(days=15, minutes=41),
            ),
            (
                "marked over a restart",
                now - timedelta(days=6, minutes=-13),
                now - timedelta(days=4, minutes=31),
            ),
            (
                "two days over the gap",
                now - timedelta(days=2, minutes=29),
                now - timedelta(minutes=11),
            ),
        ]

    def windows(self) -> list[tuple[datetime, timedelta]]:
        """The drawings that read hourly sums: 30 days in six hours, 7 days in hours."""

        return [
            (self.now - timedelta(days=30), timedelta(hours=6)),
            (self.now - timedelta(days=7), timedelta(hours=1)),
        ]

    def backend_hours(self) -> psycopg.sql.Composed:
        return db._hour_totals(
            "metric_backend_hour_delta",
            "metric_backend_member",
            db.BACKEND_HOUR_SCOPE,
            db.BACKEND_SCOPE,
        )

    def test_the_grown_series_figures_are_the_raw_readers(self) -> None:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            for name, since, until in self.ranges():
                backend = {
                    "cluster": self.CLUSTER,
                    "backend": self.GROWN,
                    **db._history(self.GROWN, ()),
                    "member": "BACKEND",
                    "since": since,
                    "after": since,
                    "until": until,
                }
                frontend = {
                    "cluster": self.CLUSTER,
                    "frontend": self.FRONTEND,
                    "since": since,
                    "after": since,
                    "until": until,
                }
                with self.subTest(range=name):
                    expected = connection.execute(db._backend_totals(), backend).fetchone()
                    self.assertEqual(
                        connection.execute(self.backend_hours(), backend).fetchone(), expected
                    )
                    self.assertGreater(expected[0] if expected else 0, 0)
                    expected = connection.execute(db._frontend_totals(), frontend).fetchone()
                    self.assertEqual(
                        connection.execute(
                            db._hour_totals(
                                "metric_frontend_hour_delta",
                                "metric_frontend",
                                db.FRONTEND_SCOPE,
                                db.FRONTEND_HELD,
                            ),
                            frontend,
                        ).fetchone(),
                        expected,
                    )
                    self.assertGreater(expected[0] if expected else 0, 0)

    def test_the_grown_series_drawings_are_the_raw_readers(self) -> None:
        def ordered(found: list[metrics.Interval]) -> list[metrics.Interval]:
            return sorted(found, key=lambda interval: (interval.started_at, interval.ended_at))

        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            for since, width in self.windows():
                arguments = {
                    "cluster": self.CLUSTER,
                    "backend": self.GROWN,
                    **db._history(self.GROWN, ()),
                    "member": "BACKEND",
                    "frontend": self.FRONTEND,
                    "width": width,
                    "after": since,
                    "until": self.now,
                }
                with self.subTest(width=width):
                    raw = connection.execute(
                        db._bucketed_changes("metric_backend_member", db.BACKEND_SCOPE), arguments
                    ).fetchall()
                    expected = ordered(db._changed_intervals(raw, db.BACKEND_DELTAS))
                    self.assertTrue(expected)
                    self.assertEqual(
                        ordered(
                            db.read_backend_series(
                                connection,
                                cluster=self.CLUSTER,
                                backend=self.GROWN,
                                since=since,
                                until=self.now,
                                width=width,
                            )
                        ),
                        expected,
                    )
                    raw = connection.execute(
                        db._bucketed_changes("metric_frontend", db.FRONTEND_HELD), arguments
                    ).fetchall()
                    expected = ordered(db._changed_intervals(raw, db.STORED_DELTAS))
                    self.assertTrue(expected)
                    self.assertEqual(
                        ordered(
                            db.read_frontend_series(
                                connection,
                                cluster=self.CLUSTER,
                                frontend=self.FRONTEND,
                                since=since,
                                until=self.now,
                                width=width,
                            )
                        ),
                        expected,
                    )

    def test_retention_deletes_the_hours_past_the_longest_window(self) -> None:
        script = Path(__file__).resolve().parents[2] / "install/platform/bin/haprion-retention"
        expired = subprocess.run(  # noqa: S603 - fixed interpreter, the repository's script
            [
                "/bin/bash",
                "-c",
                'eval "$(sed -n \'/^METRIC_HOUR_KEEP_DAYS=/p;/^where_metric_hour_expired() {/,/^}/p\' "$0")"; '
                "where_metric_hour_expired",
                str(script),
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        self.assertIn("interval '31 days'", expired)  # the longest window a card draws, and a day
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                psycopg.sql.SQL(
                    "select distinct backend from metric_backend_hour_delta "
                    "where cluster = %s and {expired}"
                ).format(expired=psycopg.sql.SQL(expired)),
                (self.CLUSTER,),
            )
            self.assertEqual(cursor.fetchall(), [(self.GROWN,)])
            connection.rollback()

    def test_the_poller_s_own_insert_is_summed_without_a_grant_on_the_sums(self) -> None:
        backend = "mgd-poller-web"
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            for total in (10, 25):
                connection.execute(
                    "insert into metric_backend_member (cluster, node, backend, member, "
                    "uptime_sec, req_tot) values (%s, 'a', %s, 'BACKEND', 100, %s)",
                    (self.CLUSTER, backend, total),
                )
                connection.commit()
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                connection.execute("select 1 from metric_backend_hour_delta limit 1")
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            row = connection.execute(
                "select sum(samples), sum(delta_req_tot) from metric_backend_hour_delta "
                "where cluster = %s and backend = %s",
                (self.CLUSTER, backend),
            ).fetchone()
        self.assertEqual(row, (1, 15))

    def test_one_statement_of_many_samples_is_summed_as_one_sample_at_a_time(self) -> None:
        backend = "mgd-burst-web"
        top = self.now.replace(minute=0, second=0) - timedelta(hours=2)
        moments = [top - timedelta(minutes=40) + timedelta(minutes=20 * step) for step in range(5)]
        with self.connect() as connection:
            connection.execute(
                psycopg.sql.SQL(
                    "insert into metric_backend_member (cluster, node, backend, member, "
                    "observed_at, uptime_sec, req_tot) values {rows}"
                ).format(
                    rows=psycopg.sql.SQL(", ").join(
                        [psycopg.sql.SQL("(%s, %s, %s, 'BACKEND', %s, %s, %s)")] * 10
                    )
                ),
                [
                    value
                    for step, at in enumerate(moments)
                    for node in ("a", "b")
                    for value in (self.CLUSTER, node, backend, at, 5000 + step, 100 * step)
                ],
            )
            connection.commit()
        with self.connect() as connection:
            order = (
                "select * from metric_backend_hour_delta where cluster = %s and backend = %s "
                "order by node, hour, crossing"
            )
            written = connection.execute(order, (self.CLUSTER, backend)).fetchall()
            self.assertEqual(sum(row[9] for row in written), 8)
            connection.rollback()

    def test_two_inserts_adding_to_one_hour_at_once_lose_neither(self) -> None:
        import threading
        import time

        backend = "mgd-together-web"
        top = self.now.replace(minute=0, second=0) - timedelta(hours=3)
        with self.connect() as connection:
            connection.execute(
                "insert into metric_backend_member (cluster, node, backend, member, observed_at, "
                "uptime_sec, req_tot) values (%s, 'a', %s, 'BACKEND', %s, 100, 10)",
                (self.CLUSTER, backend, top + timedelta(minutes=1)),
            )
            connection.commit()

        insert = (
            "insert into metric_backend_member (cluster, node, backend, member, observed_at, "
            "uptime_sec, req_tot) values (%s, 'a', %s, 'BACKEND', %s, %s, %s)"
        )
        first = self.connect()
        second = self.connect()
        failed: list[BaseException] = []
        try:
            first.execute(insert, (self.CLUSTER, backend, top + timedelta(minutes=21), 1300, 25))

            def add_second() -> None:
                try:
                    second.execute(
                        insert, (self.CLUSTER, backend, top + timedelta(minutes=41), 2500, 47)
                    )
                    second.commit()
                except BaseException as error:  # noqa: BLE001 - handed to the test thread
                    failed.append(error)

            thread = threading.Thread(target=add_second)
            thread.start()
            with self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as watcher:
                for _ in range(100):
                    waiting = watcher.execute(
                        "select count(*) from pg_stat_activity "
                        "where wait_event_type = 'Lock' and pid = %s",
                        (second.info.backend_pid,),
                    ).fetchone()
                    if waiting and waiting[0]:
                        break
                    time.sleep(0.05)
                else:
                    self.fail("the second insert never waited for the first")
            first.commit()
            thread.join(10)
            self.assertFalse(thread.is_alive())
            self.assertEqual(failed, [])
        finally:
            first.close()
            second.close()

        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            row = connection.execute(
                "select samples, delta_req_tot from metric_backend_hour_delta "
                "where cluster = %s and backend = %s and not crossing",
                (self.CLUSTER, backend),
            ).fetchone()
        #
        # Both were paired with the committed sample before them (0048 reads
        # what is committed), so each adds its own difference from it.
        #
        self.assertEqual(row, (2, (25 - 10) + (47 - 10)))


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class MetricsListsWhatTheNodesServeNow(unittest.TestCase):
    """2026-10-06: only the names HAProxy runs now, as the exporter shows.

    A pool renamed (B250) or removed keeps its rows until retention, but its card
    is gone with the deploy that took it away. Measured against the cluster's
    newest poll rather than the clock, so a stopped poller leaves the page as it
    last was.
    """

    def connect(self, role_variable: str = "HAPRION_UI_TEST_MIGRATION_ROLE") -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[role_variable]}")

    def write(self, cluster: str, rows: list[tuple[str, datetime]]) -> None:
        with self.connect() as connection, connection.cursor() as cursor:
            for _name, at in rows:
                cursor.execute("select metric_partition('metric_backend_member', %s::date)", (at,))
                cursor.execute("select metric_partition('metric_frontend', %s::date)", (at,))
            for name, at in rows:
                cursor.execute(
                    "insert into metric_backend_member (cluster, node, backend, member, "
                    "observed_at, uptime_sec, req_tot) values (%s, 'a', %s, 'BACKEND', %s, 1, 1)",
                    (cluster, name, at),
                )
                cursor.execute(
                    "insert into metric_frontend (cluster, node, frontend, observed_at, "
                    "owns_vip, uptime_sec, req_tot) values (%s, 'a', %s, %s, true, 1, 1)",
                    (cluster, f"fe-{name}", at),
                )

    def listed(self, cluster: str, now: datetime) -> tuple[list[str], list[str]]:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            since = now - timedelta(days=7)
            backends = db.read_cluster_backends(connection, cluster=cluster, since=since, until=now)
            frontends = db.read_cluster_frontends(
                connection, cluster=cluster, since=since, until=now
            )
        return backends, [name for name, _held in frontends]

    def test_a_renamed_pool_is_gone_once_the_new_name_is_served(self) -> None:
        now = datetime.now(UTC).replace(microsecond=0)
        self.write(
            "renamed",
            [
                ("mgd-shop-web", now - timedelta(hours=2)),
                ("mgd-shop-web", now - timedelta(minutes=3)),
                ("web", now - timedelta(seconds=40)),
                #
                # Two polls within the minute (review 26-12-23, R48).
                #
                ("gone", now - timedelta(seconds=40)),
                ("web", now - timedelta(seconds=20)),
                ("db", now - timedelta(seconds=20)),
            ],
        )

        self.assertEqual(self.listed("renamed", now), (["db", "web"], ["fe-db", "fe-web"]))

    def test_a_stopped_poller_leaves_the_last_poll_listed(self) -> None:
        now = datetime.now(UTC).replace(microsecond=0)
        self.write(
            "stopped",
            [
                ("old", now - timedelta(days=2)),
                ("web", now - timedelta(hours=5)),
                ("db", now - timedelta(hours=5)),
            ],
        )

        self.assertEqual(self.listed("stopped", now), (["db", "web"], ["fe-db", "fe-web"]))


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class ARenamedBackendKeepsItsHistory(unittest.TestCase):
    """Migration 0056: the card under a backend's new name reads its earlier names too.

    `old` serves until 10:20 of an hour, `new` from 10:40 of the same hour, on
    the same node - the hour where an edge read matched by node alone would
    count each name's raw rows twice. A later `old` is somebody else's backend
    after the name was given out again, and must not be drawn in.
    """

    CLUSTER = "aliased"
    now: datetime
    rename_hour: datetime
    reused_at: datetime
    rows: list[tuple[str, datetime, int, int]]

    def connect(self, role_variable: str = "HAPRION_UI_TEST_MIGRATION_ROLE") -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[role_variable]}")

    @classmethod
    def setUpClass(cls) -> None:
        cls.now = datetime.now(UTC).replace(minute=0, second=0, microsecond=0)
        cls.rename_hour = cls.now - timedelta(hours=30)
        cls.reused_at = cls.now - timedelta(hours=5)
        rows: list[tuple[str, datetime, int, int]] = []
        at, uptime, total = cls.now - timedelta(days=3), 100, 0
        while at <= cls.rename_hour + timedelta(minutes=20):
            total += 7
            rows.append(("old", at, uptime, total))
            at += timedelta(minutes=10)
            uptime += 600
        at, uptime, total = cls.rename_hour + timedelta(minutes=40), 5, 0
        while at <= cls.now - timedelta(minutes=10):
            total += 3
            rows.append(("new", at, uptime, total))
            at += timedelta(minutes=10)
            uptime += 600
        at, uptime, total = cls.reused_at + timedelta(minutes=10), 5, 0
        while at <= cls.now - timedelta(minutes=10):
            total += 1000
            rows.append(("old", at, uptime, total))
            at += timedelta(minutes=10)
            uptime += 600
        cls.rows = rows
        with (
            psycopg.connect(
                f"{DSN} user={os.environ['HAPRION_UI_TEST_MIGRATION_ROLE']}"
            ) as connection,
            connection.cursor() as cursor,
        ):
            day = (cls.now - timedelta(days=4)).date()
            while day <= cls.now.date() + timedelta(days=1):
                cursor.execute("select metric_partition('metric_backend_member', %s::date)", (day,))
                day += timedelta(days=1)
            for name, at, uptime, total in rows:
                cursor.execute(
                    "insert into metric_backend_member (cluster, node, backend, member, "
                    "observed_at, uptime_sec, req_tot) values (%s, 'a', %s, 'BACKEND', %s, %s, %s)",
                    (cls.CLUSTER, name, at, uptime, total),
                )

    def test_each_read_reaches_its_own_backend_through_the_index(self) -> None:
        """26-11-14: the names stood only inside an `exists`, which the read index could not use.

        Every card read its whole cluster's rows for the window and kept its
        own: 0.76 s a page for 21 backends in production, 0.05 s for 7. With
        sequential scans off, the plan must name the backend in an index
        condition - the raw rows' read index and the hours' key both begin
        (cluster, backend, ...) - whatever the amount of data.
        """

        from haprion_ui.db import traffic

        since = self.now - timedelta(hours=12)
        arguments = {
            "cluster": self.CLUSTER,
            "member": "BACKEND",
            "width": timedelta(minutes=10),
            "since": since,
            "until": self.now,
            "after": since,
            **traffic._history("new", [db.EarlierName("old", self.reused_at)]),
        }
        queries = {
            "series": traffic._bucketed_changes("metric_backend_member", traffic.BACKEND_SCOPE),
            "totals": traffic._backend_totals(),
            "hours": traffic._hour_series(
                "metric_backend_hour_delta",
                "metric_backend_member",
                traffic.BACKEND_HOUR_SCOPE,
                traffic.BACKEND_SCOPE,
            ),
        }
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection, connection.cursor() as cursor:
            cursor.execute("set enable_seqscan = off")
            for name, query in queries.items():
                with self.subTest(name):
                    cursor.execute(psycopg.sql.SQL("explain ") + query, arguments)
                    plan = "\n".join(row[0] for row in cursor.fetchall())
                    conditions = [line for line in plan.splitlines() if "Index Cond" in line]
                    self.assertTrue(any("backend = ANY" in line for line in conditions), plan)

    def totals(self, backend: str, since: datetime, earlier: list[db.EarlierName]) -> int:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            measured = db.read_backend_totals(
                connection,
                cluster=self.CLUSTER,
                backend=backend,
                since=since,
                until=self.now,
                earlier=earlier,
            )
        return measured.totals[0].value

    def series(self, backend: str, since: datetime, earlier: list[db.EarlierName]) -> int:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            found = db.read_backend_series(
                connection,
                cluster=self.CLUSTER,
                backend=backend,
                since=since,
                until=self.now,
                width=timedelta(hours=1),
                earlier=earlier,
            )
        return sum(interval.counters.get("req_tot") or 0 for interval in found)

    def expected(self, since: datetime, *, names: tuple[str, ...], old_until: datetime) -> int:
        """Each name's own stored differences, summed by hand from the raw rows."""

        total = 0
        for name in names:
            readings = [row for row in self.rows if row[0] == name]
            for (_n, at_before, up_before, before), (_m, at, up, value) in zip(
                readings, readings[1:], strict=False
            ):
                if at_before < since or at > self.now:
                    continue
                if name == "old" and at >= old_until:
                    continue
                if at - at_before > timedelta(hours=2):
                    continue
                total += value if up < up_before else value - before
        return total

    def test_a_name_taken_again_within_the_hour_keeps_what_it_did_before(self) -> None:
        """Review 26-12-23, R49: the whole hour of the rename was left out of the long windows."""

        cluster = "aliased-soon"
        hour = self.rename_hour
        rows = [
            *(("old", hour + timedelta(minutes=minute), 100 + minute * 60, 7 * minute)
              for minute in range(5, 25, 5)),
            *(("new", hour + timedelta(minutes=minute), minute * 60, 3 * minute)
              for minute in range(25, 60, 5)),
            *(("old", hour + timedelta(minutes=minute), minute, 1000 * minute)
              for minute in range(40, 60, 5)),
        ]  # fmt: skip
        with self.connect() as connection, connection.cursor() as cursor:
            for name, at, uptime, total in rows:
                cursor.execute(
                    "insert into metric_backend_member (cluster, node, backend, member, "
                    "observed_at, uptime_sec, req_tot) values (%s, 'a', %s, 'BACKEND', %s, %s, %s)",
                    (cluster, name, at, uptime, total),
                )
        read: dict[str, Any] = {
            "cluster": cluster,
            "backend": "new",
            "since": self.now - timedelta(days=3),
            "until": self.now,
            "earlier": [db.EarlierName("old", hour + timedelta(minutes=35))],
        }
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            total = db.read_backend_totals(connection, **read).totals[0].value
            series = db.read_backend_series(connection, width=timedelta(hours=1), **read)
        self.assertEqual(total, 7 * 15 + 3 * 30)
        self.assertEqual(sum(one.counters.get("req_tot") or 0 for one in series), total)

    def test_the_new_name_reads_the_old_ones_history_and_counts_it_once(self) -> None:
        earlier = [db.EarlierName("old", self.reused_at)]
        for since in (
            self.now - timedelta(days=3),
            self.rename_hour + timedelta(minutes=5),
            self.now - timedelta(hours=20),
        ):
            with self.subTest(since=since):
                want = self.expected(since, names=("old", "new"), old_until=self.reused_at)
                self.assertGreater(want, 0)
                self.assertEqual(self.totals("new", since, earlier), want)
                self.assertEqual(self.series("new", since, earlier), want)

    def test_without_the_alias_the_new_name_starts_empty(self) -> None:
        since = self.now - timedelta(days=3)
        alone = self.totals("new", since, [])

        self.assertEqual(alone, self.expected(since, names=("new",), old_until=self.now))
        self.assertLess(alone, self.totals("new", since, [db.EarlierName("old", self.reused_at)]))

    def test_a_name_given_out_again_keeps_its_newcomer_out(self) -> None:
        since = self.now - timedelta(days=3)
        closed = self.totals("new", since, [db.EarlierName("old", self.reused_at)])
        open_ = self.totals("new", since, [db.EarlierName("old")])

        self.assertGreater(open_ - closed, 1000)

    def test_the_worker_writes_renames_and_the_web_reads_them_back_as_a_chain(self) -> None:
        """B253: the worker writes them once a publish is done; the web reads them."""

        with self.connect("HAPRION_UI_TEST_WORKER_ROLE") as connection:
            db.record_backend_renames(
                connection, cluster="chain", renamed={"a": "b"}, introduced=["b"]
            )
            db.record_backend_renames(
                connection, cluster="chain", renamed={"b": "c"}, introduced=["c"]
            )
            db.record_backend_renames(connection, cluster="chain", renamed={}, introduced=["a"])
            connection.commit()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            found = db.read_backend_aliases(connection, cluster="chain")

        names = {item.name: item.until for item in found["c"]}
        self.assertEqual(set(names), {"a", "b"})
        self.assertIsNotNone(names["a"], "a was given out again")
        self.assertIsNone(names["b"])


#
# The latency column 0057 added and summed per hour. Nothing read it after
# B253, and 0059 takes it away; 0057's own downgrade and upgrade still name it.
#
LATENCY_0057 = "dns_latency_us"


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class TheLatencyIsGoneAndTheWorkerAloneRecordsRenames(unittest.TestCase):
    """Migration 0059 (B253): dnsdist's latency dropped, and the alias table the worker's to write."""

    @staticmethod
    def connect(role_variable: str = "HAPRION_UI_TEST_MIGRATION_ROLE") -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[role_variable]}")

    @staticmethod
    def latency_columns(cursor: psycopg.Cursor) -> set[tuple[str, str]]:
        cursor.execute(
            "select table_name, column_name from information_schema.columns "
            "where column_name like 'dns_latency%%' "
            "  and table_name in ('metric_backend_member', 'metric_backend_hour_delta')"
        )
        return {(row[0], row[1]) for row in cursor.fetchall()}

    def test_no_latency_column_is_left(self) -> None:
        with self.connect() as connection, connection.cursor() as cursor:
            self.assertEqual(self.latency_columns(cursor), set())

    def test_the_web_reads_renames_and_may_not_write_them(self) -> None:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            db.read_backend_aliases(connection, cluster="none")
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                db.record_backend_renames(
                    connection, cluster="web-tries", renamed={"a": "b"}, introduced=[]
                )


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class ThePollerFollowsRenamesTheWebDidNotMake(unittest.TestCase):
    """Migration 0104 (B411): the poller writes the alias table, and keeps what the worker wrote."""

    @staticmethod
    def connect(role_variable: str) -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[role_variable]}")

    def test_a_rename_the_poller_writes_is_read_back_as_a_chain(self) -> None:
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            db.record_backend_renames(
                connection, cluster="cli", renamed={"a": "b"}, introduced=["b"], keep_recorded=True
            )
            db.record_backend_renames(
                connection, cluster="cli", renamed={"b": "c"}, introduced=["c"], keep_recorded=True
            )
            connection.commit()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            found = db.read_backend_aliases(connection, cluster="cli")
        self.assertEqual({item.name for item in found["c"]}, {"a", "b"})

    def test_a_pair_the_worker_wrote_is_not_written_again(self) -> None:
        with self.connect("HAPRION_UI_TEST_WORKER_ROLE") as connection:
            db.record_backend_renames(
                connection, cluster="twice", renamed={"a": "b"}, introduced=["b"]
            )
            db.record_backend_renames(connection, cluster="twice", renamed={}, introduced=["a"])
            connection.commit()
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            db.record_backend_renames(
                connection,
                cluster="twice",
                renamed={"a": "b"},
                introduced=["b"],
                keep_recorded=True,
            )
            connection.commit()
            row = connection.execute(
                "select reused_at is not null from metric_backend_alias "
                " where cluster = 'twice' and old_name = 'a'"
            ).fetchone()
        self.assertEqual(row, (True,), "a name given out again stays closed")

    @staticmethod
    def listing(commit: str, parent: str | None, pool: str) -> dict[str, Any]:
        document = (
            "schema: 1\nname: shop\nhostnames: [shop.example.com]\n"
            f"listen:\n  protocol: http\nroutes:\n  - path: /\n    backend: {pool}\n"
            f"backends:\n  {pool}:\n    balance: roundrobin\n    servers:\n"
            "      - host: 198.51.100.10\n        port: 8080\n"
        )
        return {
            "commit": commit,
            "parent": parent,
            "objects": [{"name": "shop", "document": document, "readable": True}],
        }

    def poll(self, cluster: str, *steps: tuple[str, str | None, str]) -> None:
        for commit, parent, pool in steps:
            with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
                poller.record_objects(
                    connection,
                    cluster=cluster,
                    outcome="done",
                    result=self.listing(commit * 40, None if parent is None else parent * 40, pool),
                )
                connection.commit()

    def aliases(self, cluster: str) -> dict[str, set[str]]:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            found = db.read_backend_aliases(connection, cluster=cluster)
        return {name: {item.name for item in earlier} for name, earlier in found.items()}

    def test_a_rename_and_its_revert_are_one_chain_without_a_cut(self) -> None:
        self.poll("revert", ("a", None, "front"), ("b", "a", "back"), ("c", "b", "front"))

        self.assertEqual(self.aliases("revert"), {"back": {"front"}, "front": {"back"}})

    def test_two_publishes_between_readings_record_no_pair(self) -> None:
        self.poll("net", ("a", None, "front"), ("c", "b", "back"))

        self.assertEqual(self.aliases("net"), {})

    def test_an_sql_error_in_the_comparison_does_not_lose_the_reading(self) -> None:
        def broken(connection: Any, _cluster: str) -> str:
            connection.execute("select * from no_such_table")
            return "never"

        with (
            self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection,
            mock.patch.object(db, "objects_head", broken),
        ):
            poller.record_objects(
                connection,
                cluster="sqlfail",
                outcome="done",
                result=self.listing("b" * 40, "a" * 40, "front"),
            )
            connection.commit()
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            stored = db.objects_head(connection, "sqlfail")
        self.assertEqual(stored, "b" * 40)

    def test_a_rename_the_database_refuses_does_not_lose_the_reading(self) -> None:
        self.poll("long", ("a", None, "front"))
        long = "n" * 129
        with (
            self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection,
            mock.patch.object(pending, "backend_renames", return_value=({"front": long}, [long])),
            mock.patch.object(poller, "_backend_name", return_value=True),
        ):
            poller.record_objects(
                connection,
                cluster="long",
                outcome="done",
                result=self.listing("b" * 40, "a" * 40, "back"),
            )
            connection.commit()
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            stored = db.objects_head(connection, "long")
        self.assertEqual(stored, "b" * 40)
        self.assertEqual(self.aliases("long"), {})


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class ADnsPoolIsCountedAsABackendIs(unittest.TestCase):
    """Migration 0057: dnsdist's counters in the backend rows (Fas 19a B4).

    Three days of a pool's own row and two servers every ten minutes, with a
    dnsdist restart in the middle, read back over the raw rows (a short range)
    and over the hourly sums (a long one), against the same differences summed
    by hand. The poller's own write goes through its grants and the trigger
    that reads the previous row as the poller.
    """

    CLUSTER = "resolving"
    POOL = "resolver"
    RESTART = 200
    now: datetime
    rows: list[tuple[str, datetime, int, dict[str, int]]]

    @staticmethod
    def connect(role_variable: str = "HAPRION_UI_TEST_MIGRATION_ROLE") -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[role_variable]}")

    @classmethod
    def setUpClass(cls) -> None:
        cls.now = datetime.now(UTC).replace(minute=0, second=0, microsecond=0)
        rows: list[tuple[str, datetime, int, dict[str, int]]] = []
        at, uptime, step = cls.now - timedelta(days=3), 100, 0
        totals = {"BACKEND": [0, 0, 0, 0], "s1": [0, 0], "s2": [0, 0]}
        while at <= cls.now - timedelta(minutes=10):
            if step == cls.RESTART:
                uptime = 5
                totals = {key: [0] * len(value) for key, value in totals.items()}
            pool = totals["BACKEND"]
            for index, step_size in enumerate((10, 2, 1, 8)):
                pool[index] += step_size
            rows.append(
                (
                    "BACKEND",
                    at,
                    uptime,
                    dict(zip(metrics.DNS_COUNTERS, pool, strict=True)),
                )
            )
            for member, (asked, answered) in (("s1", (6, 5)), ("s2", (3, 3))):
                served = totals[member]
                served[0] += asked
                served[1] += answered
                rows.append(
                    (
                        member,
                        at,
                        uptime,
                        {"dns_queries": served[0], "dns_answered": served[1]},
                    )
                )
            at += timedelta(minutes=10)
            uptime += 600
            step += 1
        cls.rows = rows
        columns = metrics.DNS_COUNTERS
        with cls.connect() as connection, connection.cursor() as cursor:
            day = (cls.now - timedelta(days=4)).date()
            while day <= cls.now.date() + timedelta(days=1):
                cursor.execute("select metric_partition('metric_backend_member', %s::date)", (day,))
                day += timedelta(days=1)
            for member, at, uptime, counted in rows:
                cursor.execute(
                    "insert into metric_backend_member (cluster, node, backend, member, "
                    "observed_at, uptime_sec, dns_queries, dns_tcp, dns_refused, dns_answered) "
                    "values (%s, 'a', %s, %s, %s, %s, %s, %s, %s, %s)",
                    (
                        cls.CLUSTER,
                        cls.POOL,
                        member,
                        at,
                        uptime,
                        *(counted.get(name) for name in columns),
                    ),
                )
            #
            # An HAProxy backend beside it, which must not be listed as dns.
            #
            cursor.execute(
                "insert into metric_backend_member (cluster, node, backend, member, "
                "observed_at, uptime_sec, req_tot) values (%s, 'a', 'web', 'BACKEND', %s, 1, 1)",
                (cls.CLUSTER, cls.now - timedelta(minutes=10)),
            )

    def expected(self, member: str, name: str, since: datetime) -> int:
        """The stored differences of one counter, summed by hand from the rows."""

        readings = [row for row in self.rows if row[0] == member]
        total = 0
        for (_m, at_before, up_before, before), (_n, at, up, value) in zip(
            readings, readings[1:], strict=False
        ):
            if at_before < since or at > self.now:
                continue
            total += value[name] if up < up_before else value[name] - before[name]
        return total

    def ranges(self) -> tuple[datetime, ...]:
        # A day or less reads the raw rows; longer reads the hourly sums, and
        # one starting inside an hour reads that hour's raw rows at its edge.
        return (
            self.now - timedelta(hours=20),
            self.now - timedelta(days=3),
            self.now - timedelta(days=2, minutes=25),
        )

    def test_the_pool_s_figures_are_its_stored_differences(self) -> None:
        for since in self.ranges():
            with self.subTest(since=since), self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
                found = metrics.dns_measurement(
                    db.read_backend_totals(
                        connection,
                        cluster=self.CLUSTER,
                        backend=self.POOL,
                        since=since,
                        until=self.now,
                        counters=metrics.DNS_SUMMED,
                    )
                )
                figures = {total.label: total.value for total in found.totals}
                asked = self.expected("BACKEND", "dns_queries", since)
                refused = self.expected("BACKEND", "dns_refused", since)
                answered = self.expected("BACKEND", "dns_answered", since)
                self.assertGreater(asked, 0)
                self.assertEqual(
                    figures,
                    {
                        "Queries": asked,
                        "Answered": answered,
                        "Refused": refused,
                        "Unanswered": asked - refused - answered,
                        "Over TCP": self.expected("BACKEND", "dns_tcp", since),
                    },
                )

    def test_the_line_is_drawn_from_the_same_differences(self) -> None:
        for since in self.ranges():
            with self.subTest(since=since), self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
                drawn = db.read_backend_series(
                    connection,
                    cluster=self.CLUSTER,
                    backend=self.POOL,
                    since=since,
                    until=self.now,
                    width=timedelta(hours=1),
                )
                self.assertEqual(
                    sum(interval.counters.get("dns_queries") or 0 for interval in drawn),
                    self.expected("BACKEND", "dns_queries", since),
                )

    def test_the_pool_is_listed_as_dns_and_not_among_the_backends(self) -> None:
        since = self.now - timedelta(days=7)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            dns = db.read_cluster_backends(
                connection, cluster=self.CLUSTER, since=since, until=self.now, kind="dns"
            )
            backends = db.read_cluster_backends(
                connection, cluster=self.CLUSTER, since=since, until=self.now
            )
        self.assertEqual((dns, backends), ([self.POOL], ["web"]))

    def test_the_poller_writes_a_node_s_counters_and_the_trigger_pairs_them(self) -> None:
        def reading(queries: int, answered: int) -> dict[str, Any]:
            return {
                "nodes": [
                    {
                        "name": "a",
                        "status": {
                            "vip": {"owner": True},
                            "dns_listener": {
                                "version": "2.1.2",
                                "active": True,
                                "counters": {
                                    "uptime_sec": 60 + queries,
                                    "pools": [
                                        {
                                            "pool": "polled",
                                            "queries": queries,
                                            "tcp_queries": 1,
                                            "refused": 0,
                                            "answered": answered,
                                        }
                                    ],
                                    "servers": [
                                        {
                                            "pool": "polled",
                                            "server": "s1",
                                            "status": "UP",
                                            "queries": queries,
                                            "answered": answered,
                                            "latency_us": 420,
                                        }
                                    ],
                                },
                            },
                        },
                    }
                ]
            }

        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute("select metric_partition('metric_backend_member', current_date)")
        for queries, answered in ((10, 9), (25, 22)):
            with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
                written = db.record_metric_samples(
                    connection, cluster="polled", result=reading(queries, answered)
                )
                self.assertEqual(written, 2)
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "select member, delta_dns_queries, delta_dns_answered, status "
                "  from metric_backend_member where cluster = 'polled' "
                " order by observed_at desc, member limit 2"
            )
            #
            # An older node still sends its latency; nothing keeps it (B253),
            # and since 0059 there is no column to keep it in.
            #
            self.assertEqual(cursor.fetchall(), [("BACKEND", 15, 13, None), ("s1", 15, 13, "UP")])


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class ASyslogPoolIsCountedAsABackendIs(unittest.TestCase):
    """Migration 0061: IPVS's counters in the backend rows (Fas 19b B3).

    Three days of a pool's own row and two receivers every ten minutes. IPVS
    reports no uptime, and halfway the second receiver is taken out and put
    back by keepalived, so its counters start again from nought: that interval
    has no figure, the ones around it do, and the pool's own row - the virtual
    server, which keepalived does not touch - counts straight through. Read
    back over the raw rows and over the hourly sums against the same
    differences summed by hand.
    """

    CLUSTER = "logging"
    POOL = "receivers"
    READDED = 200
    now: datetime
    rows: list[tuple[str, datetime, dict[str, int]]]

    @staticmethod
    def connect(role_variable: str = "HAPRION_UI_TEST_MIGRATION_ROLE") -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[role_variable]}")

    @classmethod
    def setUpClass(cls) -> None:
        cls.now = datetime.now(UTC).replace(minute=0, second=0, microsecond=0)
        rows: list[tuple[str, datetime, dict[str, int]]] = []
        at, step = cls.now - timedelta(days=3), 0
        totals = {"BACKEND": [0, 0], "s1": [0, 0], "s2": [0, 0]}
        while at <= cls.now - timedelta(minutes=10):
            if step == cls.READDED:
                totals["s2"] = [0, 0]
            for member, (messages, size) in (("s1", (7, 700)), ("s2", (5, 450))):
                totals[member][0] += messages
                totals[member][1] += size
                totals["BACKEND"][0] += messages
                totals["BACKEND"][1] += size
            for member in ("BACKEND", "s1", "s2"):
                rows.append(
                    (member, at, dict(zip(metrics.SYSLOG_COUNTERS, totals[member], strict=True)))
                )
            at += timedelta(minutes=10)
            step += 1
        cls.rows = rows
        with cls.connect() as connection, connection.cursor() as cursor:
            day = (cls.now - timedelta(days=4)).date()
            while day <= cls.now.date() + timedelta(days=1):
                cursor.execute("select metric_partition('metric_backend_member', %s::date)", (day,))
                day += timedelta(days=1)
            for member, at, counted in rows:
                cursor.execute(
                    "insert into metric_backend_member (cluster, node, backend, member, "
                    "observed_at, status, syslog_messages, syslog_bytes) "
                    "values (%s, 'a', %s, %s, %s, %s, %s, %s)",
                    (
                        cls.CLUSTER,
                        cls.POOL,
                        member,
                        at,
                        None if member == "BACKEND" else "UP",
                        counted["syslog_messages"],
                        counted["syslog_bytes"],
                    ),
                )
            #
            # An HAProxy backend and a dns pool beside it, neither listed as syslog.
            #
            cursor.execute(
                "insert into metric_backend_member (cluster, node, backend, member, "
                "observed_at, uptime_sec, req_tot) values (%s, 'a', 'web', 'BACKEND', %s, 1, 1)",
                (cls.CLUSTER, cls.now - timedelta(minutes=10)),
            )
            cursor.execute(
                "insert into metric_backend_member (cluster, node, backend, member, "
                "observed_at, uptime_sec, dns_queries) "
                "values (%s, 'a', 'resolver', 'BACKEND', %s, 1, 1)",
                (cls.CLUSTER, cls.now - timedelta(minutes=10)),
            )

    def expected(self, member: str, name: str, since: datetime) -> int:
        """The stored differences of one counter, by hand: a fall is no figure."""

        readings = [row for row in self.rows if row[0] == member]
        total = 0
        for (_m, at_before, before), (_n, at, value) in zip(readings, readings[1:], strict=False):
            if at_before < since or at > self.now or value[name] < before[name]:
                continue
            total += value[name] - before[name]
        return total

    def ranges(self) -> tuple[datetime, ...]:
        return (
            self.now - timedelta(hours=20),
            self.now - timedelta(days=3),
            self.now - timedelta(days=2, minutes=25),
        )

    def test_the_pool_s_figures_are_its_stored_differences(self) -> None:
        for since in self.ranges():
            with self.subTest(since=since), self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
                found = metrics.measured(
                    metrics.SYSLOG_FIGURES,
                    db.read_backend_totals(
                        connection,
                        cluster=self.CLUSTER,
                        backend=self.POOL,
                        since=since,
                        until=self.now,
                        counters=metrics.summed(metrics.SYSLOG_FIGURES),
                    ),
                )
                figures = {total.label: total.value for total in found.totals}
                self.assertGreater(figures["Messages"], 0)
                self.assertEqual(
                    figures,
                    {
                        "Messages": self.expected("BACKEND", "syslog_messages", since),
                        "Bytes": self.expected("BACKEND", "syslog_bytes", since),
                    },
                )

    def test_a_receiver_put_back_has_no_figure_for_the_interval_it_fell_in(self) -> None:
        since = self.now - timedelta(days=3)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            found = db.read_backend_totals(
                connection,
                cluster=self.CLUSTER,
                backend=self.POOL,
                member="s2",
                since=since,
                until=self.now,
                counters=metrics.SYSLOG_CARD_COUNTERS,
            )
        messages = found.totals[0].value
        self.assertEqual(messages, self.expected("s2", "syslog_messages", since))
        #
        # One interval of five messages fewer than the pool's share - the one
        # the receiver was put back in - and not a negative one.
        #
        intervals = len([row for row in self.rows if row[0] == "s2"]) - 1
        self.assertEqual(messages, 5 * (intervals - 1))

    def test_the_line_is_drawn_from_the_same_differences(self) -> None:
        for since in self.ranges():
            with self.subTest(since=since), self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
                drawn = db.read_backend_series(
                    connection,
                    cluster=self.CLUSTER,
                    backend=self.POOL,
                    since=since,
                    until=self.now,
                    width=timedelta(hours=1),
                )
                self.assertEqual(
                    sum(interval.counters.get("syslog_messages") or 0 for interval in drawn),
                    self.expected("BACKEND", "syslog_messages", since),
                )

    def test_each_kind_of_pool_is_listed_apart(self) -> None:
        since = self.now - timedelta(days=7)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            listed = {
                kind: db.read_cluster_backends(
                    connection, cluster=self.CLUSTER, since=since, until=self.now, kind=kind
                )
                for kind in ("haproxy", "dns", "syslog")
            }
        self.assertEqual(listed, {"haproxy": ["web"], "dns": ["resolver"], "syslog": [self.POOL]})

    def test_the_poller_writes_a_node_s_counters_and_the_trigger_pairs_them(self) -> None:
        def reading(messages: int) -> dict[str, Any]:
            receiver = {
                "address": "192.0.2.71",
                "port": 514,
                "server": "s1",
                "status": "UP",
                "packets": messages,
                "bytes": messages * 100,
            }
            down = dict(receiver, address="192.0.2.72", server="s2", status="DOWN")
            down.update(packets=None, bytes=None)
            return {
                "nodes": [
                    {
                        "name": "a",
                        "status": {
                            "vip": {"owner": True},
                            "ipvs": {
                                "services": [
                                    {
                                        "protocol": "udp",
                                        "address": "192.0.2.20",
                                        "port": 514,
                                        "packets": messages,
                                        "bytes": messages * 100,
                                        "object": "logs",
                                        "pool": "polled",
                                        "receivers": [receiver, down],
                                    }
                                ]
                            },
                        },
                    }
                ]
            }

        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute("select metric_partition('metric_backend_member', current_date)")
        for messages in (10, 25):
            with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
                written = db.record_metric_samples(
                    connection, cluster="polling", result=reading(messages)
                )
                self.assertEqual(written, 3)
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "select member, delta_syslog_messages, delta_syslog_bytes, status "
                "  from metric_backend_member where cluster = 'polling' "
                " order by observed_at desc, member limit 3"
            )
            self.assertEqual(
                cursor.fetchall(),
                [("BACKEND", 15, 1500, None), ("s1", 15, 1500, "UP"), ("s2", None, None, "DOWN")],
            )


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class AReloadThatKeepsTheCountersIsNoRestart(unittest.TestCase):
    """Migration 0065: `shm-stats-file` keeps the counters while the uptime starts again (N3).

    Each series is a run of samples as the poller writes them, uptime, one
    counter and whether the node said its counters were kept, with what the
    trigger must store for each: whether it is a restart and the difference.
    The figures are the ones measured on 3.4.6 in kind: a reload takes the
    uptime from minutes to seconds and leaves a kept counter where it was.
    """

    CLUSTER = "kept"
    #
    # (member, kept, [(uptime, req_tot, restarted, delta), ...]); the first
    # sample has nothing to pair with.
    #
    SERIES: tuple[tuple[str, bool | None, list[tuple[int, int, bool | None, int | None]]], ...] = (
        #
        # A server on a node with the file: a reload keeps the count, so the
        # difference is only what came after; a real stop and start releases
        # the file, the count falls, and that is a restart again.
        #
        (
            "s1",
            True,
            [
                (100, 50, None, None),
                (160, 70, False, 20),
                (5, 75, False, 5),
                (2, 3, True, 3),
                (62, 9, False, 6),
            ],
        ),
        #
        # The pool's own row, which has no GUID and starts again on every reload.
        #
        ("BACKEND", False, [(100, 50, None, None), (160, 70, False, 20), (5, 4, True, 4)]),
        #
        # A node or poller from before: today's rule, unchanged.
        #
        ("s2", None, [(100, 50, None, None), (5, 8, True, 8)]),
    )

    @staticmethod
    def connect(role_variable: str = "HAPRION_UI_TEST_MIGRATION_ROLE") -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[role_variable]}")

    def setUp(self) -> None:
        self.start = datetime.now(UTC).replace(minute=0, second=0, microsecond=0) - timedelta(
            hours=2
        )
        with self.connect() as connection:
            for table in ("metric_backend_member", "metric_frontend"):
                for at in (self.start, self.start + timedelta(hours=3)):
                    connection.execute(
                        "select metric_partition(%s, (%s::timestamptz)::date)", (table, at)
                    )
                connection.execute(
                    psycopg.sql.SQL("delete from {} where cluster = %s").format(
                        psycopg.sql.Identifier(table)
                    ),
                    (self.CLUSTER,),
                )

    def stored(self, table: str, where: str, value: str) -> list[tuple[bool | None, int | None]]:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            rows = connection.execute(
                psycopg.sql.SQL(
                    "select restarted, delta_req_tot from {} where cluster = %s and {} = %s "
                    "order by observed_at"
                ).format(psycopg.sql.Identifier(table), psycopg.sql.Identifier(where)),
                (self.CLUSTER, value),
            ).fetchall()
        return [(row[0], row[1]) for row in rows]

    def test_the_backend_rows_count_what_came_after_a_kept_reload(self) -> None:
        with self.connect() as connection:
            for member, kept, samples in self.SERIES:
                for step, (uptime, count, _restarted, _delta) in enumerate(samples):
                    connection.execute(
                        "insert into metric_backend_member (cluster, node, backend, member, "
                        "observed_at, uptime_sec, counters_kept, req_tot) "
                        "values (%s, 'a', 'web', %s, %s, %s, %s, %s)",
                        (
                            self.CLUSTER,
                            member,
                            self.start + timedelta(minutes=step),
                            uptime,
                            kept,
                            count,
                        ),
                    )
        for member, _kept, samples in self.SERIES:
            with self.subTest(member=member):
                self.assertEqual(
                    self.stored("metric_backend_member", "member", member),
                    [(restarted, delta) for _uptime, _count, restarted, delta in samples],
                )

    def test_a_frontend_counts_the_same_way(self) -> None:
        _member, kept, samples = self.SERIES[0]
        with self.connect() as connection:
            for step, (uptime, count, _restarted, _delta) in enumerate(samples):
                connection.execute(
                    "insert into metric_frontend (cluster, node, frontend, owns_vip, "
                    "observed_at, uptime_sec, counters_kept, req_tot) "
                    "values (%s, 'a', 'mgd-vip-https', true, %s, %s, %s, %s)",
                    (self.CLUSTER, self.start + timedelta(minutes=step), uptime, kept, count),
                )
        self.assertEqual(
            self.stored("metric_frontend", "frontend", "mgd-vip-https"),
            [(restarted, delta) for _uptime, _count, restarted, delta in samples],
        )

    def test_a_reload_is_summed_into_the_hour_as_traffic_not_as_a_restart(self) -> None:
        """0055's sums read `restarted`; a kept reload leaves the hour clean."""

        with self.connect() as connection:
            for step, (uptime, count) in enumerate(((100, 50), (160, 70), (5, 75))):
                connection.execute(
                    "insert into metric_backend_member (cluster, node, backend, member, "
                    "observed_at, uptime_sec, counters_kept, req_tot) "
                    "values (%s, 'a', 'web', 's3', %s, %s, true, %s)",
                    (self.CLUSTER, self.start + timedelta(minutes=step), uptime, count),
                )
        with self.connect() as connection:
            row = connection.execute(
                "select sum(delta_req_tot), bool_or(restarted) from metric_backend_hour_delta "
                "where cluster = %s and member = 's3'",
                (self.CLUSTER,),
            ).fetchone()
        self.assertEqual(row, (25, False))

    def test_a_pool_left_out_after_a_reload_is_a_gap_not_a_peak(self) -> None:
        """B548: below HAProxy 3.4.8 the poller sends a pool's row without counters just after
        a reload; the row it would have sent carried the process before last's figures."""

        readings = ((100, 50), (160, 70), (5, None), (65, None), (125, 9000), (185, 9010))
        with self.connect() as connection:
            for step, (uptime, count) in enumerate(readings):
                connection.execute(
                    "insert into metric_backend_member (cluster, node, backend, member, "
                    "observed_at, uptime_sec, counters_kept, req_tot) "
                    "values (%s, 'a', 'web', 'BACKEND', %s, %s, true, %s)",
                    (self.CLUSTER, self.start + timedelta(minutes=step), uptime, count),
                )
        deltas = [
            delta for _restarted, delta in self.stored("metric_backend_member", "member", "BACKEND")
        ]
        self.assertEqual(deltas, [None, 20, None, None, None, 10])

    def test_the_poller_may_say_whether_the_counters_were_kept(self) -> None:
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            connection.execute(
                "insert into metric_backend_member (cluster, node, backend, member, "
                "uptime_sec, counters_kept, req_tot) values (%s, 'p', 'web', 's1', 1, true, 1)",
                (self.CLUSTER,),
            )
            connection.execute(
                "insert into metric_frontend (cluster, node, frontend, owns_vip, "
                "uptime_sec, counters_kept, req_tot) values (%s, 'p', 'fe', true, 1, true, 1)",
                (self.CLUSTER,),
            )


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class WhatTheNodesDidIsWrittenByThePollerAndReadByTheWeb(unittest.TestCase):
    """Migration 0071: *Events → Nodes* through the roles' own grants (26-10-12).

    Three readings as the poller: a starting point that writes nothing, a
    server going down twelve seconds before the second, and the VIP moving
    with the standby gone silent. The web reads them back a page at a time.
    """

    CLUSTER = "eventful"

    @staticmethod
    def connect(role_variable: str) -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[role_variable]}")

    @staticmethod
    def reading(holder: str, status: str, *, other_ok: bool = True) -> dict[str, Any]:
        def entry(name: str) -> dict[str, Any]:
            ok = name == holder or other_ok
            return {
                "name": name,
                "status_ok": ok,
                "status": {
                    "vip": {"owner": name == holder},
                    "servers": [
                        {
                            "backend": "shop",
                            "server": "s1",
                            "status": status if name == holder else "DOWN",
                            "last_change_sec": 12,
                            "check_status": "L4CON",
                        }
                    ],
                }
                if ok
                else None,
            }

        return {"nodes": [entry("node-a"), entry("node-b")]}

    def test_three_readings_and_a_page(self) -> None:
        written = []
        for result in (
            self.reading("node-a", "UP"),
            self.reading("node-a", "DOWN"),
            self.reading("node-b", "DOWN", other_ok=False),
        ):
            with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
                written.append(
                    db.record_node_events(connection, cluster=self.CLUSTER, result=result).events
                )
                connection.commit()

        self.assertEqual(written, [0, 1, 2])
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            self.assertEqual(db.node_event_count(connection, cluster=self.CLUSTER), 3)
            page = db.node_event_page(connection, cluster=self.CLUSTER, limit=2, order="what")
            self.assertEqual(len(page), 2)
            events = db.node_event_page(connection, cluster=self.CLUSTER, search="s1")
            (down,) = events
            self.assertEqual(
                (down.event, down.node, down.subject), ("server_down", "node-a", "shop/s1")
            )
            self.assertEqual(down.detail, {"check_status": "L4CON"})
            #
            # The traffic graph's own reading: no silent node, oldest first.
            #
            now = datetime.now(UTC)
            marked = db.traffic_events(
                connection, clusters=[self.CLUSTER], since=now - timedelta(hours=1), until=now
            )
            self.assertEqual([one.event for one in marked], ["server_down", "vip_moved"])
            for clusters, since in (([], timedelta(hours=1)), ([self.CLUSTER], timedelta(0))):
                self.assertEqual(
                    db.traffic_events(connection, clusters=clusters, since=now - since, until=now),
                    [],
                )
            with connection.cursor() as cursor:
                cursor.execute(
                    "select event, node, detail from node_event "
                    " where cluster = %s and event <> 'server_down' order by event",
                    (self.CLUSTER,),
                )
                self.assertEqual(
                    cursor.fetchall(),
                    [("node_silent", "node-a", {}), ("vip_moved", "node-b", {"from": "node-a"})],
                )
        with (
            self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection,
            connection.cursor() as cursor,
        ):
            cursor.execute(
                "select extract(epoch from (max(at) filter (where event = 'vip_moved') "
                "                         - max(at) filter (where event = 'server_down')))"
                "  from node_event where cluster = %s",
                (self.CLUSTER,),
            )
            #
            # Dated by HAProxy's own count, not by the reading.
            #
            self.assertGreaterEqual(float(_first(cursor)), 12)

    def test_an_outage_between_two_readings_is_a_row_and_a_missed_reading_forgets_the_count(
        self,
    ) -> None:
        """0146: the count is kept with the state, and goes when a reading has none."""

        cluster = "dipped"

        def record(downs: int | None) -> int:
            result = self.reading("node-a", "UP")
            holder = result["nodes"][0]["status"]
            holder["runtime"] = {"pid": 100}
            if downs is not None:
                holder["servers"][0]["counters"] = {"chkdown": downs}
            with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
                written = db.record_node_events(connection, cluster=cluster, result=result)
                connection.commit()
            return written.events

        self.assertEqual([record(downs) for downs in (1, 3, 3, None, 9)], [0, 1, 0, 0, 0])
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            (dipped,) = db.node_event_page(connection, cluster=cluster)
        self.assertEqual(
            (dipped.event, dipped.subject, dipped.detail),
            ("server_dipped", "shop/s1", {"times": "2", "now": "up"}),
        )

    def test_a_node_taken_out_is_forgotten_and_joins_again_without_an_event(self) -> None:
        """Review 2026-10-30, E7."""

        cluster = "rebuilt"

        def record(result: dict[str, Any]) -> Any:
            with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
                written = db.record_node_events(connection, cluster=cluster, result=result)
                connection.commit()
            return written

        answering = self.reading("node-a", "UP")
        record(answering)
        record({"nodes": answering["nodes"][:1]})
        silent = self.reading("node-a", "UP", other_ok=False)
        written = record(silent)
        self.assertEqual(written.events, 0)
        self.assertEqual(written.joining, frozenset({"node-b"}))

    def test_a_node_joining_for_longer_than_the_limit_is_silent(self) -> None:
        """D11-01: `since` is kept with the state, and the limit is read from it."""

        cluster = "never-answered"

        def record(limit: float | None) -> Any:
            with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
                written = db.record_node_events(
                    connection,
                    cluster=cluster,
                    result=self.reading("node-a", "UP", other_ok=False),
                    joining_seconds=limit,
                )
                connection.commit()
            return written

        self.assertEqual(record(900).joining, frozenset({"node-b"}))
        self.assertEqual(record(900).joining, frozenset({"node-b"}))
        with (
            self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection,
            connection.cursor() as cursor,
        ):
            cursor.execute(
                "update node_event_state set since = since - interval '1 hour'  where cluster = %s",
                (cluster,),
            )
            connection.commit()
        self.assertEqual(record(900).joining, frozenset())
        # Silent now, not joining again, and no event was written for it.
        self.assertEqual(record(900).joining, frozenset())
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            self.assertEqual(db.node_event_count(connection, cluster=cluster), 0)

    def test_the_web_cannot_write_and_the_poller_cannot_read_the_events(self) -> None:
        for role, statement in (
            (
                "HAPRION_UI_TEST_WEB_ROLE",
                "insert into node_event (cluster, node, event, subject) values ('x', 'n', 'node_back', 'n')",
            ),
            ("HAPRION_UI_TEST_WEB_ROLE", "select value from node_event_state"),
            ("HAPRION_UI_TEST_POLLER_ROLE", "select id from node_event"),
            ("HAPRION_UI_TEST_POLLER_ROLE", "delete from node_event"),
        ):
            with (
                self.subTest(role=role, statement=statement),
                self.connect(role) as connection,
                self.assertRaises(psycopg.errors.InsufficientPrivilege),
            ):
                connection.execute(statement)


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class WhatEachNodeLastSaid(unittest.TestCase):
    """0148: what a silent node ran, and the proxies as that version has them (pass 53)."""

    ONE, TWO, THREE = "1" * 40, "2" * 40, "3" * 40
    BASIS, UPGRADED = "a" * 64, "b" * 64

    def setUp(self) -> None:
        self.cluster = f"said-{uuid4().hex[:8]}"

    def connect(self, role_variable: str) -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[role_variable]}")

    @staticmethod
    def node(name: str, version: int | None, *, owner: bool | None) -> dict[str, Any]:
        return {
            "name": name,
            "status_ok": True,
            "status": {
                "vip": {"owner": owner},
                "release": None
                if version is None
                else {"version": version, "hash": str(version) * 40},
            },
        }

    @staticmethod
    def silent(name: str) -> dict[str, Any]:
        return {"name": name, "status_ok": False, "status": None}

    def status(self, *nodes: dict[str, Any], outcome: str = "done") -> None:
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            db.record_cluster_status(
                connection, cluster=self.cluster, outcome=outcome, result={"nodes": list(nodes)}
            )
            connection.commit()

    def said(self) -> dict[str, db.NodeLastStatus]:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            return {
                one.node: one for one in db.node_last_statuses(connection, cluster=self.cluster)
            }

    def owner(self) -> str | None:
        held = [(one.held_vip_at, one.node) for one in self.said().values() if one.held_vip_at]
        return max(held)[1] if held else None

    def test_a_silent_node_keeps_what_it_said_and_when(self) -> None:
        self.status(self.node("node-a", 1, owner=True), self.node("node-b", 1, owner=False))
        before = self.said()
        self.status(self.silent("node-a"), self.node("node-b", 2, owner=False), outcome="partial")
        after = self.said()
        self.assertEqual(after["node-a"], before["node-a"])
        self.assertEqual((after["node-a"].version, after["node-a"].commit), (1, self.ONE))
        self.assertIs(after["node-a"].holds_vip, True)
        self.assertEqual(after["node-b"].version, 2)
        self.assertGreater(after["node-b"].answered_at, before["node-b"].answered_at)
        self.assertEqual(self.owner(), "node-a")

    def test_a_reading_that_failed_changes_nothing(self) -> None:
        self.status(self.node("node-a", 1, owner=True))
        before = self.said()
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            db.record_cluster_status(
                connection,
                cluster=self.cluster,
                outcome="unavailable",
                result={},
                poll_error="no answer",
            )
            connection.commit()
        self.assertEqual(self.said(), before)

    def test_a_node_that_cannot_say_is_not_a_node_that_is_silent(self) -> None:
        """INCOMPLETE and UNKNOWN: the one answered, and what it runs is news."""

        self.status(self.node("node-a", 1, owner=True), self.node("node-b", 1, owner=False))
        held = self.said()["node-a"].held_vip_at or self.fail("no node held it")
        self.status(self.node("node-a", 2, owner=None), self.node("node-b", 2, owner=False))
        said = self.said()["node-a"]
        self.assertEqual((said.version, said.holds_vip, said.held_vip_at), (2, None, held))
        self.assertGreater(said.answered_at, held)
        self.assertEqual(self.owner(), "node-a")

    def test_the_last_owner_follows_the_vip_and_two_at_once_confirm_neither(self) -> None:
        self.status(self.node("node-a", 1, owner=True), self.node("node-b", 1, owner=False))
        self.status(self.node("node-a", 1, owner=False), self.node("node-b", 1, owner=True))
        self.assertEqual(self.owner(), "node-b")
        before = {name: one.held_vip_at for name, one in self.said().items()}
        self.status(self.node("node-a", 1, owner=True), self.node("node-b", 1, owner=True))
        self.assertEqual({name: one.held_vip_at for name, one in self.said().items()}, before)
        self.status(self.node("node-a", 1, owner=False), self.node("node-b", 1, owner=False))
        self.assertEqual(self.owner(), "node-b")

    def test_the_version_that_was_served_is_the_one_from_when_the_vip_was_held(self) -> None:
        self.newest(1)
        self.status(self.node("node-a", 1, owner=True), self.node("node-b", 1, owner=False))
        self.keep()
        self.newest(2)
        self.status(self.node("node-a", 2, owner=False), self.node("node-b", 2, owner=False))
        said = self.said()["node-a"]
        self.assertEqual((said.version, said.held_version, said.held_commit), (2, 1, self.ONE))
        # No node runs it any more, and it is still what visitors were served last.
        self.keep()
        self.assertEqual(self.kept(self.ONE), ("shop-1", None))
        self.status(self.node("node-a", 2, owner=True), self.node("node-b", 2, owner=False))
        self.keep()
        self.assertEqual(self.said()["node-a"].held_version, 2)
        self.assertIsNone(self.kept(self.ONE))

    def test_the_version_served_last_is_asked_for_when_it_is_not_kept(self) -> None:
        self.newest(3)
        self.status(self.node("node-a", 1, owner=True))
        self.status(self.node("node-a", 2, owner=False))
        self.assertEqual(set(self.keep()), {self.ONE, self.TWO})

    def test_a_version_number_no_history_reaches_costs_no_reading(self) -> None:
        self.status(self.node("node-a", 1, owner=True))
        strange = self.node("node-a", 1, owner=True)
        strange["status"]["release"]["version"] = 2**31
        self.status(strange, self.node("node-b", 1, owner=False))
        self.assertEqual((self.said()["node-a"].version, self.said()["node-b"].version), (None, 1))

    def test_a_node_removed_goes_and_one_without_a_release_says_so(self) -> None:
        self.status(self.node("node-a", 1, owner=True), self.node("node-b", None, owner=False))
        self.assertEqual(
            (self.said()["node-b"].version, self.said()["node-b"].commit), (None, None)
        )
        self.status(self.node("node-b", None, owner=False))
        self.assertEqual(list(self.said()), ["node-b"])

    def newest(
        self, version: int, *, basis: str = BASIS, warnings: Sequence[Any] = (), name: str = ""
    ) -> None:
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            db.record_cluster_objects(
                connection,
                cluster=self.cluster,
                outcome="done",
                result=self.listing(version, basis=basis, name=name),
                warnings=warnings,
            )
            connection.commit()

    @staticmethod
    def listing(version: int, *, basis: str = BASIS, name: str = "") -> dict[str, Any]:
        return {
            "commit": str(version) * 40,
            "basis": basis,
            "objects": [{"name": name or f"shop-{version}"}],
        }

    def keep(self) -> tuple[str, ...]:
        """What the poller does once the readings are written, and what is left to ask for."""

        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            db.keep_newest_for_nodes(connection, cluster=self.cluster)
            wanted = db.versions_to_read(connection, cluster=self.cluster, limit=2)
            connection.commit()
        return wanted

    def store(self, commit: str, result: Any, error: str | None = None) -> None:
        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            db.record_version_objects(
                connection, cluster=self.cluster, commit=commit, result=result, error=error
            )
            connection.commit()

    def kept(self, commit: str) -> tuple[str | None, str | None] | None:
        """The one proxy's name and the error, as the web reads them."""

        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            found = db.read_version_objects(connection, cluster=self.cluster, commit=commit)
        if found is None:
            return None
        name = found.result["objects"][0]["name"] if found.result is not None else None
        return name, found.error

    def later(self) -> None:
        with psycopg.connect(DSN) as connection:
            connection.execute(
                "update version_objects set read_at = read_at - interval '1 hour' "
                " where cluster = %s",
                (self.cluster,),
            )
            connection.commit()

    def test_a_version_deployed_outlives_the_publish_after_it(self) -> None:
        self.newest(1)
        self.status(self.node("node-a", 1, owner=True))
        self.assertEqual(self.keep(), ())
        self.newest(2)
        self.assertEqual(self.keep(), ())
        self.assertEqual(self.kept(self.ONE), ("shop-1", None))
        self.assertIsNone(self.kept(self.TWO))
        # Deployed: the new one is kept, and the old one goes with the last node that ran it.
        self.status(self.node("node-a", 2, owner=True))
        self.assertEqual(self.keep(), ())
        self.assertEqual(self.kept(self.TWO), ("shop-2", None))
        self.assertIsNone(self.kept(self.ONE))

    def history(self, *versions: int) -> None:
        """The history as it was last read, newest first; none of them: it could not be read."""

        with self.connect("HAPRION_UI_TEST_POLLER_ROLE") as connection:
            db.record_cluster_history(
                connection,
                cluster=self.cluster,
                outcome="done" if versions else "unavailable",
                result={"versions": [{"version": one, "hash": str(one) * 40} for one in versions]}
                if versions
                else {},
                poll_error=None if versions else "no answer",
            )
            connection.commit()

    def test_the_three_before_what_runs_are_read_after_it_and_go_with_it(self) -> None:
        """B643: what the panel steps back to."""

        self.newest(6)
        self.history(6, 5, 4, 3, 2, 1)
        self.status(self.node("node-a", 5, owner=True), self.node("node-b", 5, owner=False))
        self.assertEqual(self.keep()[0], "5" * 40)
        for number in (5, 4, 3, 2):
            self.store(str(number) * 40, self.listing(number))
        self.assertEqual(self.keep(), ())
        #
        # Deployed: the one farthest back is beyond the steps, and the newest is already here.
        #
        self.status(self.node("node-a", 6, owner=True), self.node("node-b", 6, owner=False))
        self.assertEqual(self.keep(), ())
        self.assertIsNone(self.kept(self.TWO))
        self.assertEqual(self.kept(self.THREE), ("shop-3", None))
        self.assertEqual(self.kept("6" * 40), ("shop-6", None))

    def test_a_history_that_cannot_be_read_drops_nothing(self) -> None:
        self.newest(3)
        self.history(3, 2, 1)
        self.status(self.node("node-a", 3, owner=True))
        self.assertEqual(set(self.keep()), {self.ONE, self.TWO})
        for number in (1, 2):
            self.store(str(number) * 40, self.listing(number))
        self.history()
        self.assertEqual(self.keep(), ())
        self.assertEqual(self.kept(self.ONE), ("shop-1", None))
        self.history(3, 2, 1)
        self.assertEqual(self.keep(), ())
        self.assertEqual(self.kept(self.TWO), ("shop-2", None))

    def test_a_silent_node_s_version_is_kept(self) -> None:
        self.newest(1)
        self.status(self.node("node-a", 1, owner=True), self.node("node-b", 1, owner=False))
        self.keep()
        self.newest(2)
        self.status(self.silent("node-a"), self.node("node-b", 2, owner=True), outcome="partial")
        self.keep()
        self.assertEqual(self.kept(self.ONE), ("shop-1", None))
        self.assertEqual(self.kept(self.TWO), ("shop-2", None))

    def test_a_version_missed_is_asked_for_the_vip_holder_s_first(self) -> None:
        self.newest(3)
        self.status(self.node("node-a", 1, owner=False), self.node("node-b", 2, owner=True))
        self.assertEqual(self.keep(), (self.TWO, self.ONE))
        self.store(self.TWO, self.listing(2))
        self.assertEqual(self.keep(), (self.ONE,))

    def test_one_that_cannot_be_read_says_why_and_is_asked_for_again_later(self) -> None:
        self.newest(3)
        self.status(self.node("node-a", 1, owner=True))
        self.store(self.ONE, None, "not one of the cluster's versions")
        self.assertEqual(self.keep(), ())
        self.assertEqual(self.kept(self.ONE), (None, "not one of the cluster's versions"))
        self.later()
        self.assertEqual(self.keep(), (self.ONE,))

    def test_an_engine_that_reads_them_otherwise_reads_them_again(self) -> None:
        self.newest(1)
        self.status(self.node("node-a", 1, owner=True))
        self.keep()
        self.newest(2, basis=self.UPGRADED)
        self.later()
        self.assertEqual(self.keep(), (self.ONE,))
        # Failing that, what was read stands: the version is what it was.
        self.store(self.ONE, None, "git failed")
        self.assertEqual(self.kept(self.ONE), ("shop-1", "git failed"))
        self.later()
        self.store(self.ONE, self.listing(1, basis=self.UPGRADED, name="shop-again"))
        self.assertEqual(self.kept(self.ONE), ("shop-again", None))
        self.later()
        self.assertEqual(self.keep(), ())
        # The newest one is copied again without being asked for.
        self.status(self.node("node-a", 2, owner=True))
        self.keep()
        self.newest(2, basis=self.BASIS, name="shop-new")
        self.assertEqual(self.keep(), ())
        self.assertEqual(self.kept(self.TWO), ("shop-new", None))

    def test_a_listing_with_a_warning_is_not_copied(self) -> None:
        self.newest(1, warnings=[{"code": "network_unreadable", "message": "no"}])
        self.status(self.node("node-a", 1, owner=True))
        self.assertEqual(self.keep(), (self.ONE,))

    def test_a_listing_that_does_not_say_what_it_rests_on_is_not_copied(self) -> None:
        """Its network was the working copy's, which is no version's; nothing is held against it."""

        self.newest(1)
        self.status(self.node("node-a", 1, owner=True), self.node("node-b", 2, owner=False))
        self.keep()
        self.store(self.TWO, self.listing(2))
        self.newest(1, basis="", name="shop-edited")
        self.later()
        self.assertEqual(self.keep(), ())
        self.assertEqual(self.kept(self.ONE), ("shop-1", None))

    def test_missing_addresses_are_retried_without_a_newest_basis(self) -> None:
        self.newest(3, basis="")
        self.status(self.node("node-a", 1, owner=True))
        self.store(self.ONE, self.listing(1), "its network could not be read")
        self.assertEqual(self.keep(), ())
        self.later()
        self.assertEqual(self.keep(), (self.ONE,))

    def test_a_reading_without_its_addresses_takes_no_better_one_s_place(self) -> None:
        self.newest(3)
        self.status(self.node("node-a", 1, owner=True))
        self.store(self.ONE, self.listing(1, name="bare"), "its network could not be read")
        self.assertEqual(self.kept(self.ONE), ("bare", "its network could not be read"))
        self.assertEqual(self.keep(), ())
        self.later()
        self.assertEqual(self.keep(), (self.ONE,))
        self.store(self.ONE, self.listing(1))
        self.store(self.ONE, self.listing(1, name="bare"), "its network could not be read")
        self.assertEqual(self.kept(self.ONE), ("shop-1", "its network could not be read"))

    def test_the_web_only_reads(self) -> None:
        for table in ("node_last_status", "version_objects"):
            for statement in (f"delete from {table}", f"update {table} set cluster = 'x'"):  # noqa: S608
                with (
                    self.subTest(statement=statement),
                    self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection,
                    self.assertRaises(psycopg.errors.InsufficientPrivilege),
                ):
                    connection.execute(statement)


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class TheAccountsFromAFile(AccountToolHarness):
    """`haprion-user apply`, `role` and `--password-stdin` (Fas 23, B293), on the real schema."""

    def write(self, text: str, mode: int = 0o600) -> str:
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory)
        path = Path(directory) / "accounts.yaml"
        path.write_text(text)
        path.chmod(mode)
        return str(path)

    FILE = """accounts:
  - username: admin
    role: admin
    break_glass: true
    password: first password
  - username: viewer
    role: reader
    password: viewer password
"""

    def test_a_file_creates_and_the_same_file_again_changes_nothing(self) -> None:
        path = self.write(self.FILE)

        first = self.run_tool("apply", path, "--json")
        second = self.run_tool("apply", path, "--json")

        self.assertEqual((first[0], second[0]), (0, 0))
        one, two = json.loads(first[1]), json.loads(second[1])
        self.assertEqual(one["result"]["created"], ["admin", "viewer"])
        self.assertEqual(
            (two["result"]["changed"], two["result"]["unchanged"]), (False, ["admin", "viewer"])
        )
        role, _source, break_glass, password_hash = self.account("admin") or ()
        self.assertEqual((role, break_glass), ("admin", True))
        self.assertTrue(auth.verify_password(password_hash, "first password"))
        with self.connect() as connection:
            actions = [
                row[0]
                for row in connection.execute(
                    "select action from audit_event where detail->>'via' = 'cli' order by id"
                ).fetchall()
            ]
        self.assertEqual(actions, ["account_created", "account_created"])

    def test_only_what_differs_is_written(self) -> None:
        self.run_tool("apply", self.write(self.FILE))
        changed = self.FILE.replace("role: reader", "role: admin").replace(
            "first password", "second password"
        )

        code, output = self.run_tool("apply", self.write(changed), "--json")

        self.assertEqual(code, 0)
        self.assertEqual(
            json.loads(output)["result"]["updated"],
            [
                {"username": "admin", "fields": ["password"]},
                {"username": "viewer", "fields": ["role"]},
            ],
        )
        self.assertTrue(auth.verify_password((self.account("admin") or ())[3], "second password"))

    def test_check_writes_nothing(self) -> None:
        code, output = self.run_tool("apply", self.write(self.FILE), "--check")

        self.assertEqual(code, 0)
        self.assertIn("would create admin", output)
        self.assertIsNone(self.account("admin"))

    def test_a_file_others_may_read_is_refused_when_it_carries_passwords(self) -> None:
        code, output = self.run_tool("apply", self.write(self.FILE, mode=0o644))

        self.assertNotEqual(code, 0)
        self.assertIn("0600", output)
        self.assertIsNone(self.account("admin"))

    def test_check_runs_the_last_admin_guard_and_changes_nothing(self) -> None:
        """Review 26-10-30, E9: a check that is green where the real run is refused."""

        self.add("operator", role="admin")
        demoting = self.write(
            "accounts:\n  - username: operator\n    role: reader\n    password: another pw\n"
        )

        code, output = self.run_tool("apply", demoting, "--check", "--json")

        self.assertEqual(code, 65, output)
        self.assertIn("last active admin", json.loads(output)["error"]["message"])
        self.assertEqual((self.account("operator") or ())[0], "admin")

        harmless = self.write(
            "accounts:\n  - username: operator\n    role: admin\n    break_glass: true\n"
            "  - username: viewer\n    role: reader\n    password: viewer password\n"
        )
        code, output = self.run_tool("apply", harmless, "--check", "--json")
        self.assertEqual(code, 0, output)
        self.assertTrue(json.loads(output)["result"]["changed"])
        self.assertIsNone(self.account("viewer"))

    def test_prune_removes_local_accounts_and_never_the_last_admin(self) -> None:
        self.add("operator", role="admin")
        self.add("sso-person", role="reader", source="oidc", password_hash=None)
        path = self.write(self.FILE)

        code, output = self.run_tool("apply", path, "--prune", "--json")

        self.assertEqual(code, 0, output)
        self.assertEqual(json.loads(output)["result"]["deleted"], ["operator"])
        self.assertIsNotNone(self.account("sso-person"))
        only_reader = self.write(
            "accounts:\n  - username: viewer\n    role: reader\n    password: viewer password\n"
        )
        code, output = self.run_tool("apply", only_reader, "--prune", "--json")
        self.assertEqual(code, 65)
        self.assertIn("last active admin", json.loads(output)["error"]["message"])
        self.assertIsNotNone(self.account("admin"))

    def provider_on(self) -> None:
        """The provider on at a verified revision, with break-glass accounts only."""

        with self.connect() as connection:
            connection.execute(
                "update oidc_provider set issuer = 'https://id.example.com/', client_id = 'c', "
                "client_secret_sealed = %s, key_id = 'k1', admin_group = 'g', "
                "local_login = 'break_glass_only'",
                (b"sealed",),
            )
            connection.execute("update oidc_provider set verified_revision = revision")
            connection.execute("update oidc_provider set enabled = true")
            connection.commit()
        self.addCleanup(self.provider_off)

    def provider_off(self) -> None:
        with self.connect() as connection:
            connection.execute("update oidc_provider set enabled = false")
            connection.execute(
                "update oidc_provider set issuer = null, client_id = null, "
                "client_secret_sealed = null, key_id = null, admin_group = null, "
                "verified_revision = null"
            )
            connection.commit()

    def live_sessions_of(self, name: str) -> int:
        with self.connect() as connection:
            row = connection.execute(
                "select count(*) from app_session s join app_user u on u.id = s.user_id "
                " where u.username = %s and s.revoked_at is null",
                (name,),
            ).fetchone()
        return int(row[0]) if row else -1

    def give_session(self, name: str, token: str) -> None:
        with self.connect() as connection:
            connection.execute(
                "insert into app_session (token_hash, user_id, expires_at) "
                "select %s, id, now() + interval '1 hour' from app_user where username = %s",
                (auth.token_hash(token), name),
            )
            connection.commit()

    def test_taking_break_glass_away_ends_the_sessions_whichever_tool_does_it(self) -> None:
        """Review 26-10-30, E2 (B402): `break-glass --off` and `apply` as the web does."""

        with self.connect() as connection:
            first_audit = connection.execute(
                "select coalesce(max(id), 0) from audit_event"
            ).fetchone()
        self.add("admin", role="admin", break_glass=True)
        self.add("operator", role="admin", break_glass=True)
        self.add("viewer", role="reader", break_glass=True)
        for name in ("operator", "viewer"):
            self.give_session(name, "t-" + name)
        self.provider_on()

        code, output = self.run_tool("break-glass", "operator", "--off")

        self.assertEqual(code, 0, output)
        self.assertIn("1 session revoked", output)
        self.assertEqual(self.live_sessions_of("operator"), 0)
        self.assertEqual(self.live_sessions_of("viewer"), 1)
        changed = (
            "accounts:\n  - username: admin\n    role: admin\n    break_glass: true\n"
            "  - username: viewer\n    role: reader\n    break_glass: false\n"
        )
        code, output = self.run_tool("apply", self.write(changed), "--json")
        self.assertEqual(code, 0, output)
        self.assertEqual(self.live_sessions_of("viewer"), 0)
        with self.connect() as connection:
            details = [
                row[0]
                for row in connection.execute(
                    "select detail->>'sessions_revoked' from audit_event "
                    " where action = 'break_glass_changed' and id > %s order by id",
                    (first_audit[0] if first_audit else 0,),
                ).fetchall()
            ]
        self.assertEqual(details, ["1", "1"])

    def test_role_and_a_piped_password(self) -> None:
        self.add("admin", role="admin")
        self.add("operator", role="admin")

        code, _ = self.run_tool("role", "operator", "reader")
        with mock.patch("sys.stdin", io.StringIO("piped password\n")):
            reset, _ = self.run_tool("reset", "operator", "--password-stdin")

        self.assertEqual((code, reset), (0, 0))
        role, _source, _glass, password_hash = self.account("operator") or ()
        self.assertEqual(role, "reader")
        self.assertTrue(auth.verify_password(password_hash, "piped password"))
        code, output = self.run_tool("role", "admin", "reader")
        self.assertNotEqual(code, 0)
        self.assertIn("last active admin", output)


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class TheSettingsFromAFile(unittest.TestCase):
    """`haprion-settings apply` (Fas 23, B293): External monitoring, switches, OIDC, for real."""

    PROVIDER = """oidc:
  issuer: https://auth.example/application/o/app/
  client_id: client
  client_secret: the client secret
  auth_method: client_secret_basic
  scopes: openid profile
  username_claim: preferred_username
  groups_claim: groups
  admin_group: haproxy-admins
  reader_group: null
  button_text: Sign in with SSO
  prompt_login: false
  logout_mode: app
  local_login: break_glass_only
  enabled: true
  interface_url: https://mgr.example.com
"""

    def connect(self) -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ['HAPRION_UI_TEST_MIGRATION_ROLE']}")

    def setUp(self) -> None:
        from dataclasses import replace

        from haprion.dns_profile_keys import write_key_pair

        from haprion_ui import admin, settings_apply, settings_tool
        from haprion_ui import config as ui_config
        from tests.test_login import configuration

        self.tool = settings_tool
        keys = Path(tempfile.mkdtemp(prefix="settings-keys-"))
        self.addCleanup(shutil.rmtree, keys, True)
        write_key_pair(keys / "k.key", keys / "k.pub")
        self.verified: list[str] = []

        def verify(provider: db.OidcProvider, redirect: str) -> tuple[bool, list[Any], str]:
            self.verified.append(redirect)
            return self.verify_answer, [], ""

        self.verify_answer = True
        self.reset()
        with self.connect() as connection:
            connection.execute(
                "insert into app_user (username, password_hash, role, break_glass) "
                "values ('admin', %s, 'admin', true)",
                (OidcAccounts.HASH,),
            )
            connection.commit()
        for patch in (
            mock.patch("os.geteuid", return_value=0),
            mock.patch.object(
                settings_tool,
                "load_environment",
                return_value=admin.Environment(database="test", role="test"),
            ),
            mock.patch.object(settings_tool, "connect", side_effect=lambda _e: self.connect()),
            mock.patch.object(
                ui_config,
                "load",
                return_value=replace(
                    configuration(), clusters=("alpha", "beta"), oidc_public_key=keys / "k.pub"
                ),
            ),
            mock.patch.object(settings_apply, "verify_with_helper", side_effect=verify),
            mock.patch.object(db, "cluster_list", return_value=None),
            mock.patch.dict(os.environ, {"SUDO_USER": "operator"}),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def tearDown(self) -> None:
        self.reset()

    def reset(self) -> None:
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute("update oidc_provider set enabled = false")
            cursor.execute(
                "update oidc_provider set issuer = null, client_id = null, "
                "client_secret_sealed = null, key_id = null, admin_group = null, "
                "reader_group = null, verified_revision = null"
            )
            cursor.execute("update feature_switch set enabled = true, remembered = '{}'")
            cursor.execute("truncate status_access, app_user cascade")
            cursor.execute("delete from audit_event where detail->>'via' = 'cli'")
            connection.commit()

    def write(self, text: str, mode: int = 0o600) -> str:
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory)
        path = Path(directory) / "settings.yaml"
        path.write_text(text)
        path.chmod(mode)
        return str(path)

    def run_tool(self, *argv: str) -> tuple[int, dict[str, Any]]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = self.tool.main(list(argv))
        return code, json.loads(out.getvalue())

    def provider(self) -> db.OidcProvider:
        with self.connect() as connection:
            row = db.oidc_provider(connection)
        if row is None:
            raise AssertionError("no provider row")
        return row

    def cli_audit(self) -> list[str]:
        with self.connect() as connection:
            return [
                row[0]
                for row in connection.execute(
                    "select action from audit_event where detail->>'via' = 'cli' order by id"
                ).fetchall()
            ]

    def test_addresses_and_switches_once_and_the_same_file_again_changes_nothing(self) -> None:
        path = self.write(
            "status_access: [192.0.2.10, 198.51.100.0/24]\nfeatures:\n  advanced_config: false\n"
        )

        first = self.run_tool("apply", path, "--json")
        second = self.run_tool("apply", path, "--json")

        self.assertEqual((first[0], second[0]), (0, 0))
        self.assertEqual(
            first[1]["result"]["status_access"]["added"], ["192.0.2.10/32", "198.51.100.0/24"]
        )
        self.assertEqual(first[1]["result"]["features"], {"advanced_config": False})
        self.assertFalse(second[1]["result"]["changed"])
        with self.connect() as connection:
            self.assertEqual(
                connection.execute(
                    "select enabled, updated_by from feature_switch where name = 'advanced_config'"
                ).fetchone(),
                (False, "operator"),
            )
        self.assertEqual(self.cli_audit(), ["status_access_changed", "feature_switched"])

    def test_turning_the_provider_on_ends_the_local_sessions_it_turns_away(self) -> None:
        """Review 26-10-30, E2 (B402): as the page's On does."""

        with self.connect() as connection:
            for name in ("bob", "carol"):
                connection.execute(
                    "insert into app_user (username, password_hash, role, break_glass) "
                    "values (%s, %s, 'reader', %s)",
                    (name, OidcAccounts.HASH, name == "carol"),
                )
                connection.execute(
                    "insert into app_session (token_hash, user_id, expires_at) "
                    "select %s, id, now() + interval '1 hour' from app_user where username = %s",
                    (auth.token_hash("t-" + name), name),
                )
            connection.commit()

        code, answer = self.run_tool("apply", self.write(self.PROVIDER), "--json")

        self.assertEqual(code, 0, answer)
        with self.connect() as connection:
            live = connection.execute(
                "select u.username from app_session s join app_user u on u.id = s.user_id "
                " where s.revoked_at is null"
            ).fetchall()
            detail = connection.execute(
                "select detail->>'sessions_ended' from audit_event "
                " where action = 'oidc_enabled' and detail->>'via' = 'cli'"
            ).fetchone()
        self.assertEqual(live, [("carol",)])
        self.assertEqual(detail, ("1",))

    def test_check_runs_the_refusals_and_keeps_nothing(self) -> None:
        path = self.write("status_access: [192.0.2.10]\nfeatures:\n  advanced_config: false\n")

        code, answer = self.run_tool("apply", path, "--check", "--json")

        self.assertEqual(code, 0)
        self.assertTrue(answer["result"]["changed"])
        with self.connect() as connection:
            self.assertEqual(
                connection.execute("select count(*) from status_access").fetchone(), (0,)
            )
            self.assertEqual(
                connection.execute(
                    "select enabled from feature_switch where name = 'advanced_config'"
                ).fetchone(),
                (True,),
            )
        self.assertEqual(self.cli_audit(), [])

    def test_a_switch_is_refused_as_the_page_refuses_it(self) -> None:
        path = self.write("status_access: [192.0.2.10]\nfeatures:\n  node_backups: false\n")

        with mock.patch.object(feature_switch, "restore_waiting", return_value=True):
            code, answer = self.run_tool("apply", path, "--json")

        self.assertEqual(code, 65)
        self.assertIn("A node restore is running or waiting", answer["error"]["message"])
        with self.connect() as connection:
            self.assertEqual(
                connection.execute("select count(*) from status_access").fetchone(), (0,)
            )

    def test_sign_in_through_a_provider_is_set_verified_and_turned_on_once(self) -> None:
        path = self.write(self.PROVIDER)

        first = self.run_tool("apply", path, "--json")
        second = self.run_tool("apply", path, "--json")

        self.assertEqual((first[0], second[0]), (0, 0), (first, second))
        self.assertEqual(first[1]["result"]["oidc"]["enabled"], True)
        self.assertEqual(first[1]["result"]["oidc"]["sealing"], "replaced")
        self.assertEqual(
            second[1]["result"]["oidc"],
            {"fields": [], "enabled": None, "sealing": "kept", "sessions_ended": 0},
        )
        self.assertFalse(second[1]["result"]["changed"])
        self.assertEqual(self.verified, ["https://mgr.example.com/login/oidc/callback"])
        provider = self.provider()
        self.assertTrue(provider.enabled and provider.verified)
        self.assertEqual(self.cli_audit(), ["oidc_configured", "oidc_verified", "oidc_enabled"])

    def test_a_secret_is_replaced_only_when_asked_and_verified_first_while_on(self) -> None:
        path = self.write(self.PROVIDER)
        self.run_tool("apply", path, "--json")
        before = self.provider()

        code, answer = self.run_tool("apply", path, "--json", "--replace-oidc-secret")

        self.assertEqual(code, 0)
        self.assertEqual(answer["result"]["oidc"]["fields"], ["client_secret"])
        after = self.provider()
        self.assertNotEqual(before.client_secret_sealed, after.client_secret_sealed)
        self.assertTrue(after.enabled and after.verified)
        self.assertEqual(len(self.verified), 2)

    def test_a_provider_that_fails_verify_stays_off_with_its_settings_saved(self) -> None:
        self.verify_answer = False

        code, answer = self.run_tool("apply", self.write(self.PROVIDER), "--json")

        self.assertEqual((code, answer["outcome"]), (69, "partial"))
        self.assertIn("stays off", answer["warnings"][0]["message"])
        self.assertEqual(answer["result"]["oidc"]["fields"][:1], ["issuer"])
        provider = self.provider()
        self.assertEqual((provider.enabled, provider.client_id), (False, "client"))

    def test_a_secret_others_may_read_is_refused(self) -> None:
        code, answer = self.run_tool("apply", self.write(self.PROVIDER, mode=0o644), "--json")

        self.assertEqual(code, 65)
        self.assertIn("0600", answer["error"]["message"])
        self.assertIsNone(self.provider().issuer)

    def test_node_backups_on_waits_for_the_schedules_it_starts_again(self) -> None:
        schedule: dict[str, Any] = {
            "time": "03:30",
            "frequency": "daily",
            "weekdays": [],
            "day_of_month": None,
            "retention": 14,
        }
        with self.connect() as connection:
            connection.execute(
                "update feature_switch set enabled = false, remembered = %s "
                " where name = 'node_backups'",
                (Jsonb({"schedules": {"alpha": schedule}}),),
            )
            connection.commit()
        waited: list[str] = []

        def worker(_seconds: float) -> None:
            with self.connect() as connection:
                waited.extend(
                    row[0]
                    for row in connection.execute(
                        "update job set state = 'done', outcome = 'done', exit_code = 0, "
                        "       finished_at = now() "
                        " where state = 'pending' and operation = 'backup_schedule' "
                        "returning cluster"
                    ).fetchall()
                )
                connection.commit()

        args = self.tool.build_parser().parse_args(
            ["apply", self.write("features:\n  node_backups: true\n"), "--json"]
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = self.tool.command_apply(args, sleep=worker)

        self.assertEqual(code, 0, out.getvalue())
        self.assertEqual(waited, ["alpha"])

    def test_settings_saved_whose_schedule_job_failed_are_partial(self) -> None:
        """1B-3: written, then a refusal "before anything was changed"."""

        schedule: dict[str, Any] = {
            "time": "03:30",
            "frequency": "daily",
            "weekdays": [],
            "day_of_month": None,
            "retention": 14,
        }
        with self.connect() as connection:
            connection.execute(
                "update feature_switch set enabled = false, remembered = %s "
                " where name = 'node_backups'",
                (Jsonb({"schedules": {"alpha": schedule}}),),
            )
            connection.commit()

        def worker(_seconds: float) -> None:
            with self.connect() as connection:
                connection.execute(
                    "update job set state = 'failed', outcome = 'failed', exit_code = 1, "
                    "       finished_at = now(), stderr_excerpt = 'the timer would not start' "
                    " where state = 'pending' and operation = 'backup_schedule'"
                )
                connection.commit()

        args = self.tool.build_parser().parse_args(
            ["apply", self.write("features:\n  node_backups: true\n"), "--json"]
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = self.tool.command_apply(args, sleep=worker)
        answer = json.loads(out.getvalue())

        self.assertEqual((code, answer["outcome"]), (exit_codes.PARTIAL, "partial"))
        self.assertEqual(answer["result"]["features"], {"node_backups": True})
        self.assertEqual(answer["warnings"][0]["code"], "job_not_done")
        with self.connect() as connection:
            self.assertEqual(
                connection.execute(
                    "select enabled from feature_switch where name = 'node_backups'"
                ).fetchone(),
                (True,),
            )
            connection.execute("delete from job where operation = 'backup_schedule'")
            connection.commit()
        with self.connect() as connection:
            self.assertEqual(
                connection.execute(
                    "select count(*) from job where operation = 'backup_schedule' "
                    "   and state = 'pending'"
                ).fetchone(),
                (0,),
            )
            connection.execute("delete from job where operation = 'backup_schedule'")
            connection.commit()


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class ApiTokenRulesInTheDatabase(unittest.TestCase):
    """`api_token_apply` (B416): what the page and `haprion-api-token` write, for real."""

    def connect(self, role_variable: str = "HAPRION_UI_TEST_WEB_ROLE") -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[role_variable]}")

    def setUp(self) -> None:
        with self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection:
            connection.execute("truncate api_token")
            connection.execute("delete from audit_event where action like 'api_token_%'")
            connection.commit()

    tearDown = setUp

    def new(self, name: str = "monitoring", **changes: Any) -> api_token_apply.NewToken:
        values: dict[str, Any] = {
            "name": name,
            "level": "block",
            "clusters": ("alpha",),
            "objects": ("shop",),
            "sources": ("192.0.2.0/24", "198.51.100.7"),
            "days": 90,
        }
        values.update(changes)
        return api_token_apply.NewToken(**values)

    def audited(self) -> list[tuple[str, str, dict[str, Any]]]:
        with self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection:
            rows = connection.execute(
                "select action, actor, detail from audit_event where action like 'api_token_%' order by id"
            ).fetchall()
        return [(action, actor, detail) for action, actor, detail in rows]

    def test_a_token_lives_its_life_through_the_web_role_with_an_event_for_each_step(self) -> None:
        with self.connect() as connection:
            made, secret = api_token_apply.issue(connection, self.new(), actor="admin", via="web")
            connection.commit()
        self.assertEqual(made.sources, ["192.0.2.0/24", "198.51.100.7/32"])
        self.assertEqual(made.prefix, secret[:12])
        with self.connect() as connection:
            self.assertEqual(db.api_token_by_hash(connection, api_tokens.secret_hash(secret)), made)
            self.assertEqual(api_token_apply.state(made, datetime.now(UTC)), "active")
            with self.assertRaises(api_token_apply.Refused) as taken:
                api_token_apply.issue(connection, self.new(), actor="admin", via="web")
            self.assertEqual(taken.exception.code, "already_exists")
            connection.rollback()
            with self.assertRaises(api_token_apply.Refused) as live:
                api_token_apply.remove(connection, "monitoring", actor="admin", via="web")
            self.assertIn("still in use", str(live.exception))
            connection.rollback()
            api_token_apply.revoke(connection, "monitoring", actor="admin", via="web")
            connection.commit()
            with self.assertRaises(api_token_apply.Refused):
                api_token_apply.revoke(connection, "monitoring", actor="admin", via="web")
            connection.rollback()
        with self.connect() as connection:
            self.assertEqual(db.api_tokens(connection)[0].revoked_by, "admin")
            api_token_apply.remove(connection, "monitoring", actor="admin", via="web")
            connection.commit()
            with self.assertRaises(api_token_apply.Refused) as gone:
                api_token_apply.remove(connection, "monitoring", actor="admin", via="web")
            self.assertEqual(gone.exception.code, "not_found")
            connection.rollback()
        events = self.audited()
        self.assertEqual(
            [action for action, _, _ in events],
            ["api_token_created", "api_token_revoked", "api_token_removed"],
        )
        self.assertEqual({actor for _, actor, _ in events}, {"admin"})
        # Name, level and reach in every event; the hash and the secret in none.
        self.assertEqual(events[0][2]["objects"], ["shop"])
        self.assertNotIn(secret, repr(events))
        self.assertNotIn("hash", repr(events))

    def test_the_command_writes_as_the_migration_role_with_the_sudo_user_as_actor(self) -> None:
        with (
            mock.patch("os.geteuid", return_value=0),
            mock.patch.dict(os.environ, {"SUDO_USER": "ops"}),
            mock.patch.object(api_token_tool, "load_environment", return_value=mock.Mock()),
            mock.patch.object(
                api_token_tool,
                "connect",
                side_effect=lambda _environment: self.connect("HAPRION_UI_TEST_MIGRATION_ROLE"),
            ),
            mock.patch("haprion_ui.config.load") as loaded,
        ):
            loaded.return_value.clusters = ("alpha",)
            codes, answers = [], []
            for argv in (
                ["add", "monitoring", "--level", "read", "--source", "192.0.2.0/24", "--json"],
                ["list", "--json"],
                ["revoke", "monitoring", "--json"],
                ["remove", "monitoring", "--json"],
            ):
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                    codes.append(api_token_tool.main(argv))
                answers.append(json.loads(out.getvalue()))
        self.assertEqual(codes, [0, 0, 0, 0])
        self.assertEqual(answers[1]["result"]["tokens"][0]["created_by"], "ops")
        self.assertEqual({actor for _, actor, _ in self.audited()}, {"ops"})


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class TheProfilesFromAFile(unittest.TestCase):
    """`haprion-profiles` (Fas 23, B293): rows and jobs as the web writes them, for real.

    The worker is played by the wait: each time the command waits for a job,
    the pending one is finished as the worker would leave it - `done`, and for
    a removal the row gone.
    """

    FILE = """dns_profiles:
  - id: cf-main
    provider: cloudflare
    fields: {api_token: the token}
ndes_profiles:
  - id: corp-ca
    endpoint: https://ndes.example.com/certsrv/mscep/mscep.dll
    challenge: the challenge
"""

    def connect(self) -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ['HAPRION_UI_TEST_MIGRATION_ROLE']}")

    def setUp(self) -> None:
        from dataclasses import replace

        from haprion.dns_profile_keys import write_key_pair

        from haprion_ui import admin, profile_apply
        from haprion_ui import config as ui_config
        from tests.test_login import configuration

        self.tool = profile_apply
        keys = Path(tempfile.mkdtemp(prefix="profile-keys-"))
        self.addCleanup(shutil.rmtree, keys, True)
        write_key_pair(keys / "k.key", keys / "k.pub")
        self.worker_result = "done"
        self.reset()
        for patch in (
            mock.patch("os.geteuid", return_value=0),
            mock.patch.object(
                profile_apply,
                "load_environment",
                return_value=admin.Environment(database="test", role="test"),
            ),
            mock.patch.object(profile_apply, "connect", side_effect=lambda _e: self.connect()),
            mock.patch.object(
                profile_apply,
                "confirmed_servers",
                return_value=[
                    "https://ndes.example.com/certsrv/mscep/mscep.dll",
                    "https://ca.example.com/certsrv/mscep/mscep.dll",
                ],
            ),
            mock.patch.object(
                ui_config,
                "load",
                return_value=replace(configuration(), dns_profiles_public_key=keys / "k.pub"),
            ),
            mock.patch.dict(os.environ, {"SUDO_USER": "operator"}),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def tearDown(self) -> None:
        self.reset()

    def reset(self) -> None:
        with self.connect() as connection:
            connection.execute("delete from job where operation like '%%_profile_apply'")
            connection.execute("truncate dns_provider_profile, ndes_provider_profile")
            connection.execute("select setval('definition_revision', 1, false)")
            connection.execute("delete from audit_event where detail->>'via' = 'cli'")
            connection.commit()

    def work(self, _seconds: float) -> None:
        with self.connect() as connection:
            for operation, payload in connection.execute(
                "select operation, payload from job where state = 'pending'"
            ).fetchall():
                if payload.get("remove") and self.worker_result == "done":
                    table = operation.removesuffix("_apply").replace(
                        "_profile", "_provider_profile"
                    )
                    connection.execute(
                        f"delete from {table} where id = %s",  # noqa: S608 - our own names
                        (payload["profile"],),
                    )
            connection.execute(
                "update job set state = %s, outcome = %s, exit_code = 0, "
                "       finished_at = now(), stderr_excerpt = 'the helper refused' "
                " where state = 'pending'",
                (self.worker_result, self.worker_result),
            )
            connection.commit()

    def write(self, text: str, mode: int = 0o600) -> str:
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory)
        path = Path(directory) / "profiles.yaml"
        path.write_text(text)
        path.chmod(mode)
        return str(path)

    def apply(self, path: str, *extra: str) -> tuple[int, dict[str, Any]]:
        args = self.tool.build_parser().parse_args(["apply", path, "--json", *extra])
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = self.tool.command_apply(args, sleep=self.work)
        return code, json.loads(out.getvalue())

    def stored(self) -> list[tuple[str, str, int]]:
        with self.connect() as connection:
            return [
                (row[0], row[1], row[2])
                for row in connection.execute(
                    "select 'dns', id, revision from dns_provider_profile "
                    "union all select 'ndes', id, revision from ndes_provider_profile order by 1, 2"
                ).fetchall()
            ]

    def test_a_file_creates_and_the_same_file_again_changes_nothing(self) -> None:
        path = self.write(self.FILE)

        first = self.apply(path)
        second = self.apply(path)

        self.assertEqual((first[0], second[0]), (0, 0), (first, second))
        self.assertEqual(
            [(job["kind"], job["state"]) for job in first[1]["result"]["jobs"]],
            [("dns", "done"), ("ndes", "done")],
        )
        self.assertFalse(second[1]["result"]["changed"])
        self.assertEqual(second[1]["result"]["unchanged"], ["dns/cf-main", "ndes/corp-ca"])
        self.assertEqual(self.stored(), [("dns", "cf-main", 1), ("ndes", "corp-ca", 2)])

    def test_replace_and_a_moved_endpoint_store_a_new_revision(self) -> None:
        path = self.write(self.FILE)
        self.apply(path)
        moved = self.write(self.FILE.replace("ndes.example.com", "ca.example.com"))

        code, answer = self.apply(moved, "--replace", "cf-main")

        self.assertEqual(code, 0)
        self.assertEqual(
            [(c["profile"], c["action"]) for c in answer["result"]["changes"]],
            [("cf-main", "replace"), ("corp-ca", "replace")],
        )
        self.assertEqual(self.stored(), [("dns", "cf-main", 3), ("ndes", "corp-ca", 4)])

    def test_prune_and_remove_take_profiles_away_through_the_job(self) -> None:
        self.apply(self.write(self.FILE))

        code, answer = self.apply(self.write("ndes_profiles: []\n"), "--prune")
        args = self.tool.build_parser().parse_args(["remove", "dns", "cf-main", "--json"])
        first, second = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(first):
            removed = self.tool.command_remove(args, sleep=self.work)
        with contextlib.redirect_stdout(second):
            again = self.tool.command_remove(args, sleep=self.work)

        self.assertEqual((code, removed, again), (0, 0, 0))
        self.assertTrue(json.loads(first.getvalue())["result"]["changed"])
        self.assertFalse(json.loads(second.getvalue())["result"]["changed"])
        self.assertEqual(answer["result"]["changes"][0]["action"], "remove")
        self.assertEqual(self.stored(), [])

    def test_a_job_that_does_not_apply_stops_the_run_and_says_why(self) -> None:
        self.worker_result = "failed"

        code, answer = self.apply(self.write(self.FILE))

        #
        # The job ran and failed: not "refused before anything was changed"
        # (review 2026-10-22, 1B-3), and the job it ran is in the answer.
        #
        self.assertEqual((code, answer["outcome"]), (exit_codes.FAILED, "failed"))
        self.assertEqual(answer["error"]["code"], "job_not_done")
        self.assertIn("the helper refused", answer["error"]["message"])
        self.assertEqual([job["state"] for job in answer["result"]["jobs"]], ["failed"])
        with self.connect() as connection:
            self.assertEqual(
                connection.execute(
                    "select count(*) from job where operation like '%%_profile_apply'"
                ).fetchone(),
                (1,),
            )

    def test_a_profile_whose_apply_failed_is_applied_again_by_the_same_file(self) -> None:
        """K02: the page says *Apply failed*; the file's second run must not say nothing to change."""

        file = self.write(self.FILE)
        self.worker_result = "failed"
        self.apply(file)
        self.worker_result = "done"

        code, again = self.apply(file)
        _, third = self.apply(file)

        self.assertEqual(code, 0, again)
        self.assertEqual(
            [(c["profile"], c["action"]) for c in again["result"]["changes"]],
            [("cf-main", "apply"), ("corp-ca", "create")],
        )
        #
        # The run that stopped had drawn the CA's number and wrote no row with
        # it: a number is used once, so the row gets the next one.
        #
        self.assertEqual(self.stored(), [("dns", "cf-main", 1), ("ndes", "corp-ca", 3)])
        self.assertFalse(third["result"]["changed"])

    def test_a_run_that_stops_after_a_profile_applied_is_partial(self) -> None:
        """1B-3: the first profile was applied, and the answer was a refusal with no result."""

        ended = iter(["done", "failed"])
        played = self.work

        def work(seconds: float) -> None:
            self.worker_result = next(ended)
            played(seconds)

        self.work = work  # type: ignore[method-assign, assignment]

        code, answer = self.apply(self.write(self.FILE))

        self.assertEqual((code, answer["outcome"]), (exit_codes.PARTIAL, "partial"))
        self.assertEqual(
            [(job["kind"], job["state"]) for job in answer["result"]["jobs"]],
            [("dns", "done"), ("ndes", "failed")],
        )
        self.assertEqual(answer["warnings"][0]["code"], "job_not_done")

    def test_another_provider_and_credentials_others_may_read_are_refused(self) -> None:
        self.apply(self.write(self.FILE))

        moved = self.apply(
            self.write(self.FILE.replace("provider: cloudflare", "provider: route53"))
        )
        loose = self.apply(self.write(self.FILE, mode=0o644))

        self.assertIn("keeps its provider", moved[1]["error"]["message"])
        self.assertIn("0600", loose[1]["error"]["message"])
        self.assertEqual(self.stored(), [("dns", "cf-main", 1), ("ndes", "corp-ca", 2)])


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class TheExportAppliesUnchanged(unittest.TestCase):
    """`haprion-export` (Fas 23, B293): its files, applied where they came from, change nothing.

    The interface's three files against the real schema, through each apply
    command's `main`; the clusters' files are held against their readers in
    `test_export_tool`.
    """

    def connect(self) -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ['HAPRION_UI_TEST_MIGRATION_ROLE']}")

    def setUp(self) -> None:
        from dataclasses import replace

        from haprion.dns_profile_keys import write_key_pair

        from haprion_ui import (
            admin,
            export_tool,
            profile_apply,
            settings_apply,
            settings_tool,
        )
        from haprion_ui import config as ui_config
        from tests.test_login import configuration

        self.admin, self.export_tool = admin, export_tool
        self.settings_tool, self.profile_apply = settings_tool, profile_apply
        self.directory = Path(tempfile.mkdtemp(prefix="export-"))
        self.addCleanup(shutil.rmtree, self.directory, True)
        keys = self.directory / "keys"
        keys.mkdir()
        write_key_pair(keys / "k.key", keys / "k.pub")
        self.reset()
        environment = admin.Environment(database="test", role="test")
        patches: list[Any] = [
            mock.patch.object(module, name, **how)
            for module in (admin, settings_tool, profile_apply, export_tool)
            for name, how in (
                ("load_environment", {"return_value": environment}),
                ("connect", {"side_effect": lambda _e: self.connect()}),
            )
        ]
        patches += [
            mock.patch("os.geteuid", return_value=0),
            mock.patch.object(
                ui_config,
                "load",
                return_value=replace(
                    configuration(),
                    clusters=("alpha",),
                    oidc_public_key=keys / "k.pub",
                    dns_profiles_public_key=keys / "k.pub",
                ),
            ),
            mock.patch.object(settings_apply, "verify_with_helper", return_value=(True, [], "")),
            mock.patch.object(db, "cluster_list", return_value=None),
            mock.patch.object(
                profile_apply,
                "confirmed_servers",
                return_value=["https://ndes.example.com/certsrv/mscep/mscep.dll"],
            ),
            mock.patch.dict(os.environ, {"SUDO_USER": "operator"}),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def tearDown(self) -> None:
        self.reset()

    def reset(self) -> None:
        with self.connect() as connection, connection.cursor() as cursor:
            cursor.execute("update oidc_provider set enabled = false")
            cursor.execute(
                "update oidc_provider set issuer = null, client_id = null, "
                "client_secret_sealed = null, key_id = null, admin_group = null, "
                "reader_group = null, verified_revision = null"
            )
            cursor.execute("update feature_switch set enabled = true, remembered = '{}'")
            cursor.execute("truncate status_access, app_user cascade")
            cursor.execute("delete from job where operation like '%%_profile_apply'")
            cursor.execute("truncate dns_provider_profile, ndes_provider_profile")
            cursor.execute("delete from audit_event where detail->>'via' = 'cli'")
            connection.commit()

    def write(self, name: str, text: str) -> str:
        path = self.directory / name
        path.write_text(text)
        path.chmod(0o600)
        return str(path)

    def run_main(self, module: Any, *argv: str) -> dict[str, Any]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = module.main(list(argv))
        answer: dict[str, Any] = json.loads(out.getvalue())
        self.assertEqual(code, 0, answer)
        return answer

    def apply_profiles(self, path: str) -> dict[str, Any]:
        args = self.profile_apply.build_parser().parse_args(["apply", path, "--json"])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = self.profile_apply.command_apply(args, sleep=self.work)
        answer: dict[str, Any] = json.loads(out.getvalue())
        self.assertEqual(code, 0, answer)
        return answer

    def work(self, _seconds: float) -> None:
        """The worker, as `TheProfilesFromAFile` plays it: every pending job done."""

        with self.connect() as connection:
            connection.execute(
                "update job set state = 'done', outcome = 'done', exit_code = 0, "
                "       finished_at = now() where state = 'pending'"
            )
            connection.commit()

    @staticmethod
    def read_engine(argv: Any) -> dict[str, Any]:
        readings: dict[str, dict[str, Any]] = {
            "haprion-objects": {"objects": []},
            "haprion-network": {"origin": "cluster_file", "document": None},
            "haprion-cluster-settings": {
                "log_targets": [],
                "not_logged_from": [],
                "metrics": None,
                "peers": None,
            },
            "haprion-list-backups": {"schedule": None},
        }
        return readings[argv[0]]

    def test_accounts_settings_and_profiles_come_back_as_they_were_set(self) -> None:
        self.run_main(
            self.admin,
            "apply",
            self.write(
                "accounts-in.yaml",
                "accounts:\n"
                "  - {username: admin, role: admin, break_glass: true, password: admin password}\n"
                "  - {username: viewer, role: reader, disabled: true, password: viewer password}\n",
            ),
            "--json",
        )
        with self.connect() as connection:
            connection.execute(
                "insert into app_user (username, role, source) values ('sso-person', 'reader', 'oidc')"
            )
            connection.commit()
        self.run_main(
            self.settings_tool,
            "apply",
            self.write(
                "settings-in.yaml",
                TheSettingsFromAFile.PROVIDER
                + "status_access: [192.0.2.10, 198.51.100.0/24]\n"
                + "features:\n  advanced_config: false\n",
            ),
            "--json",
        )
        self.apply_profiles(self.write("profiles-in.yaml", TheProfilesFromAFile.FILE))
        with self.connect() as connection:
            sealed = connection.execute("select client_secret_sealed from oidc_provider").fetchone()

        target = self.directory / "export"
        args = self.export_tool.build_parser().parse_args([str(target), "--json"])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = self.export_tool.command_export(args, read=self.read_engine)
        self.assertEqual(code, 0, out.getvalue())

        accounts = self.run_main(
            self.admin, "apply", str(target / "accounts.yaml"), "--prune", "--json"
        )
        settings = self.run_main(
            self.settings_tool, "apply", str(target / "settings.yaml"), "--json"
        )
        profiles = self.apply_profiles(str(target / "profiles.yaml"))

        self.assertFalse(accounts["result"]["changed"], accounts)
        self.assertFalse(settings["result"]["changed"], settings)
        self.assertFalse(profiles["result"]["changed"], profiles)
        with self.connect() as connection:
            self.assertEqual(
                connection.execute("select client_secret_sealed from oidc_provider").fetchone(),
                sealed,
            )
        written = (target / "settings.yaml").read_text() + (target / "profiles.yaml").read_text()
        for secret in ("the client secret", "the token", "the challenge"):
            self.assertNotIn(secret, written)
        exported = (target / "accounts.yaml").read_text()
        self.assertNotIn("password", exported)
        self.assertNotIn("sso-person", exported)
        self.assertIn("viewer", exported)


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class AcknowledgedAttention(unittest.TestCase):
    """0073 (B299): the web acknowledges a row once, reads it back and forgets it."""

    def connect(self, role: str = "HAPRION_UI_TEST_WEB_ROLE") -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[role]}")

    def tearDown(self) -> None:
        with self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection:
            connection.execute("truncate attention_ack")
            connection.commit()

    def test_once_read_back_and_forgotten(self) -> None:
        job = ("job", "alpha", "job 7", "critical", "")
        node = ("node", "", "node-b", "critical", "Unreachable")
        with self.connect() as connection:
            self.assertTrue(db.acknowledge_attention(connection, job, actor="operator"))
            self.assertFalse(db.acknowledge_attention(connection, job, actor="other"))
            self.assertTrue(db.acknowledge_attention(connection, node, actor="operator"))
            self.assertEqual(db.attention_acks(connection), {job, node})
            db.forget_attention_acks(connection, {node})
            self.assertEqual(db.attention_acks(connection), {job})
            connection.commit()
            by = connection.execute("select acknowledged_by from attention_ack").fetchone()
        self.assertEqual(by, ("operator",))

    def test_a_warning_acknowledged_does_not_hide_the_critical_row_or_another_receiver(
        self,
    ) -> None:
        """B406, over the real columns: what an acknowledgement holds is its severity and variant."""

        def item(severity: Any, subject: str = "shop.example", variant: str = "") -> Any:
            return attention.Item(
                "certificate", severity, "alpha", subject, "x", None, "/", variant=variant
            )

        warning, critical = item("warning"), item("critical")
        siem = attention.Item("forwarding", "warning", "alpha", "n1 → siem", "x", None, "/")
        loki = attention.Item("forwarding", "warning", "alpha", "n1 → loki", "x", None, "/")
        with self.connect() as connection:
            self.assertTrue(db.acknowledge_attention(connection, warning.key, actor="operator"))
            self.assertTrue(db.acknowledge_attention(connection, siem.key, actor="operator"))
            connection.commit()
            acknowledged = db.attention_acks(connection)
            shown, gone = attention.unacknowledged([critical, warning, siem, loki], acknowledged)
            self.assertEqual(shown, [critical, loki])
            self.assertEqual(gone, set())
            self.assertTrue(db.acknowledge_attention(connection, critical.key, actor="operator"))
            db.forget_attention_acks(connection, {warning.key})
            self.assertEqual(db.attention_acks(connection), {critical.key, siem.key})

    def test_the_web_cannot_rewrite_who_acknowledged(self) -> None:
        with self.connect() as connection:
            db.acknowledge_attention(
                connection, ("job", "alpha", "job 7", "critical", ""), actor="operator"
            )
            connection.commit()
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                connection.execute("update attention_ack set acknowledged_by = 'x'")


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class GettingStartedHidden(unittest.TestCase):
    """0075 (B316): the web hides the list once; 0076 lets it show it again."""

    def connect(self, role: str = "HAPRION_UI_TEST_WEB_ROLE") -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[role]}")

    def tearDown(self) -> None:
        with self.connect("HAPRION_UI_TEST_MIGRATION_ROLE") as connection:
            connection.execute("truncate getting_started")
            connection.commit()

    def test_hidden_once_and_for_good(self) -> None:
        with self.connect() as connection:
            self.assertIsNone(db.getting_started_hidden_at(connection))
            self.assertTrue(db.hide_getting_started(connection, actor="operator"))
            self.assertFalse(db.hide_getting_started(connection, actor="other"))
            self.assertIsNotNone(db.getting_started_hidden_at(connection))
            connection.commit()
            by = connection.execute("select hidden_by from getting_started").fetchall()
        self.assertEqual(by, [("operator",)])
        with self.connect() as connection, self.assertRaises(psycopg.errors.InsufficientPrivilege):
            connection.execute("update getting_started set hidden_at = now()")

    def test_shown_again_and_hidden_anew(self) -> None:
        with self.connect() as connection:
            self.assertFalse(db.show_getting_started(connection))
            db.hide_getting_started(connection, actor="operator")
            self.assertTrue(db.show_getting_started(connection))
            self.assertIsNone(db.getting_started_hidden_at(connection))
            self.assertTrue(db.hide_getting_started(connection, actor="other"))
            connection.commit()
            by = connection.execute("select hidden_by from getting_started").fetchall()
        self.assertEqual(by, [("other",)])


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class TheTrafficLogPageReadsWhatPostgresqlMatches(unittest.TestCase):
    """The traffic log's filters, held to the server that evaluates them (review 2026-10-22, 1B-8).

    They were proven against a file reader that matched in Python, across eleven
    fields, while the page asks PostgreSQL and its index three. Each case here
    is a row set of its own cluster in the shared database, asked as the web
    role asks it.
    """

    def setUp(self) -> None:
        self.cluster = f"search-{uuid4().hex[:8]}"
        # Noon of today: a minute either side is still today's partition.
        self.now = datetime.now(UTC).replace(hour=12, minute=0, second=0, microsecond=0)
        self.directory = Path(tempfile.mkdtemp(prefix="traffic-"))
        self.addCleanup(shutil.rmtree, self.directory, True)
        with psycopg.connect(f"{DSN} user={os.environ['HAPRION_UI_TEST_MIGRATION_ROLE']}") as c:
            c.execute("select traffic_log_partition(%s::date)", (self.now.date(),))
        self.request = 0

    def store(self, **fields: Any) -> None:
        self.request += 1
        row = {
            "occurred_at": self.now,
            "request_number": self.request,
            "client": "192.0.2.10",
            "method": "GET",
            "host": "app.example.com",
            "path": "/index.html",
            "frontend": "fe-https",
            "backend": "be-app",
            "server": "srv1",
            "status": 200,
            "rule": "",
            "request_id": "",
            "tls": "",
            "http": "",
        } | fields
        with psycopg.connect(f"{DSN} user={os.environ['HAPRION_UI_TEST_COLLECTOR_ROLE']}") as c:
            c.execute(
                "insert into traffic_log (event_id, cluster, node, occurred_at, request_number,"
                " client, method, host, path, frontend, backend, server, status, request_time,"
                " queue_time, connect_time, response_time, total_time, bytes, rule,"
                " request_id, tls, http)"
                " values (%s, %s, 'node-a', %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,"
                " 0, 0, 0, 0, 0, 0, %s, %s, %s, %s)",
                (
                    uuid4().bytes * 2,
                    self.cluster,
                    row["occurred_at"],
                    row["request_number"],
                    row["client"],
                    row["method"],
                    row["host"],
                    row["path"],
                    row["frontend"],
                    row["backend"],
                    row["server"],
                    row["status"],
                    row["rule"],
                    row["request_id"],
                    row["tls"],
                    row["http"],
                ),
            )

    def read(self, **filters: Any) -> traffic_logs.Reading:
        with psycopg.connect(f"{DSN} user={os.environ['HAPRION_UI_TEST_WEB_ROLE']}") as c:
            return traffic_logs.read_database(c, self.directory, (self.cluster,), **filters)

    def paths(self, **filters: Any) -> list[str]:
        return [entry.path for entry in self.read(**filters).entries]

    def test_newest_first_and_a_busy_second_by_the_request_counter(self) -> None:
        self.store(path="/old", occurred_at=self.now - timedelta(seconds=5))
        self.store(path="/seventh", request_number=7)
        self.store(path="/ninth", request_number=9)
        self.store(path="/eighth", request_number=8)

        self.assertEqual(self.paths(), ["/ninth", "/eighth", "/seventh", "/old"])

    def test_a_page_that_follows_another_repeats_nothing_and_drops_nothing(self) -> None:
        # Review 26-11-01, c-P3-8: three requests in one second, two to a page.
        for path in ("/a", "/b", "/c"):
            self.store(path=path)
        first = self.read(limit=2)
        self.assertEqual([entry.path for entry in first.entries], ["/c", "/b"])
        last = first.entries[-1]
        second = self.read(limit=2, before=(last.at, last.request, last.node, last.event))
        self.assertEqual([entry.path for entry in second.entries], ["/a"])

    def test_rows_that_share_time_number_and_node_are_each_on_one_page(self) -> None:
        # Review 26-11-01, P3-3: two HAProxy processes both count a request 7 in one second.
        for path in ("/a", "/b", "/c"):
            self.store(path=path, request_number=7)
        seen: list[str] = []
        before = None
        for _ in range(3):
            page = self.read(limit=1, before=before)
            self.assertEqual(len(page.entries), 1)
            last = page.entries[0]
            seen.append(last.path)
            before = (last.at, last.request, last.node, last.event)
        self.assertEqual(sorted(seen), ["/a", "/b", "/c"])
        self.assertEqual(self.read(limit=1, before=before).entries, ())

    def test_status_narrows_by_code_or_class_and_nothing_else_is_a_status(self) -> None:
        self.store(path="/ok")
        self.store(path="/down", status=503)

        self.assertEqual(self.paths(status="5xx"), ["/down"])
        self.assertEqual(self.paths(status="503"), ["/down"])
        self.assertEqual(self.paths(status="99"), [])

    def test_search_is_the_host_the_path_and_the_backend_whatever_their_case(self) -> None:
        self.store(path="/ok", host="Shop.Example.com", backend="be-other")
        self.store(path="/elsewhere")

        self.assertEqual(self.paths(substring="be-other"), ["/ok"])
        self.assertEqual(self.paths(substring="/OK"), ["/ok"])
        self.assertEqual(self.paths(substring="shop.example"), ["/ok"])
        # Not a method or a status. A client is found by its address, below.
        self.assertEqual(self.paths(substring="GET"), [])
        self.assertEqual(self.paths(substring="200"), [])

    def test_a_client_is_found_by_address_by_network_and_with_not(self) -> None:
        self.store(path="/one", client="192.0.2.10")
        self.store(path="/two", client="192.0.2.77")
        self.store(path="/mapped", client="::ffff:192.0.2.10")
        self.store(path="/far", client="198.51.100.4")
        self.store(path="/six", client="2001:db8::1")
        # A node writes what it likes; a network must not stop on it.
        self.store(path="/junk", client="not an address")
        self.store(path="/host", host="192.0.2.10", client="203.0.113.9")
        # A mask a node should never write is dropped: the client is the address (omvända P3-2).
        self.store(path="/masked", client="198.51.100.9/24")

        self.assertEqual(self.paths(substring="198.51.100.9"), ["/masked"])
        self.assertEqual(sorted(self.paths(substring="198.51.100.0/24")), ["/far", "/masked"])
        self.assertEqual(sorted(self.paths(substring="192.0.2.10")), ["/host", "/mapped", "/one"])
        # Mapped, the term is the IPv4 client; the text is searched as typed.
        self.assertEqual(sorted(self.paths(substring="::ffff:192.0.2.10")), ["/mapped", "/one"])
        self.assertEqual(self.paths(substring="198.51.100.4"), ["/far"])
        # A network finds the mapped client as an address does, and a mapped network the IPv4 ones.
        self.assertEqual(sorted(self.paths(substring="192.0.2.0/24")), ["/mapped", "/one", "/two"])
        self.assertEqual(
            sorted(self.paths(substring="::ffff:192.0.2.0/120")), ["/mapped", "/one", "/two"]
        )
        self.assertEqual(self.paths(substring="2001:db8::/32"), ["/six"])
        # A zone is no client's: refused before the database is asked (review P3-1).
        self.assertEqual(self.read(substring="fe80::%eth0/64").entries, ())
        self.assertIsNotNone(self.read(substring="fe80::%eth0/64").filter_error)
        self.assertEqual(self.paths(substring="fe80::1%eth0"), [])
        self.assertEqual(self.paths(substring="2001:DB8::1"), ["/six"])
        self.assertEqual(sorted(self.paths(substring="192.0.2.0/24 and not 192.0.2.10")), ["/two"])
        self.assertEqual(
            sorted(self.paths(substring="198.51.100.4 or 2001:db8::/32 or /junk")),
            ["/far", "/junk", "/six"],
        )
        self.assertEqual(self.paths(substring="203.0.113.0/24"), ["/host"])

    def test_an_or_search_stays_within_the_cluster_and_the_other_filters(self) -> None:
        """`a or b` is one condition among the filters, not a way out of them."""

        self.store(path="/mine", client="192.0.2.10")
        self.store(path="/failed", client="192.0.2.11", status=503)
        with psycopg.connect(f"{DSN} user={os.environ['HAPRION_UI_TEST_COLLECTOR_ROLE']}") as c:
            c.execute(
                "insert into traffic_log (event_id, cluster, node, occurred_at, request_number,"
                " client, method, host, path, frontend, backend, server, status, request_time,"
                " queue_time, connect_time, response_time, total_time, bytes)"
                " values (%s, 'other-cluster', 'node-a', %s, 1, '192.0.2.10', 'GET', 'h', '/theirs',"
                " 'f', 'b', 's', 200, 0, 0, 0, 0, 0, 0)",
                (uuid4().bytes * 2, self.now),
            )
            self.addCleanup(self.forget_other_cluster)

        both = "192.0.2.10 or 192.0.2.11 or /theirs"
        self.assertEqual(sorted(self.paths(substring=both)), ["/failed", "/mine"])
        self.assertEqual(self.paths(substring=both, status="5xx"), ["/failed"])
        self.assertEqual(self.paths(substring=both, from_at=self.now + timedelta(hours=1)), [])

    def forget_other_cluster(self) -> None:
        with psycopg.connect(f"{DSN} user={os.environ['HAPRION_UI_TEST_MIGRATION_ROLE']}") as c:
            c.execute("delete from traffic_log where cluster = 'other-cluster'")

    def test_a_destination_is_found_by_host_and_port_only_where_destinations_are_given(
        self,
    ) -> None:
        addresses = {
            (self.cluster, "be-app", "s1"): "198.51.100.7:8080",
            (self.cluster, "be-app", "s2"): "Backend.Internal:9090",
        }
        self.store(path="/first", server="s1")
        self.store(path="/second", server="s2")
        self.store(path="/other", server="s3", backend="be-else")

        def found(term: str, given: Any = addresses) -> list[str]:
            return sorted(self.paths(substring=term, server_addresses=given))

        self.assertEqual(found("198.51.100.7:8080"), ["/first"])
        self.assertEqual(found("198.51.100.7"), ["/first"])
        self.assertEqual(found("backend.internal"), ["/second"])
        self.assertEqual(found("9090"), ["/second"])
        self.assertEqual(found("not 198.51.100.7"), ["/other", "/second"])
        self.assertEqual(found("198.51.100.7", {}), [])
        self.assertEqual(found("198.51.100.7", None), [])
        self.assertEqual(self.paths(substring="198.51.100.7"), [])

    def test_an_address_is_the_destinations_host_and_not_its_start(self) -> None:
        """Review 26-11-01, P2-2: `192.0.2.1` is the client and not the server on `192.0.2.10`."""

        addresses = {
            (self.cluster, "be-app", "s1"): "192.0.2.10:8080",
            (self.cluster, "be-app", "s2"): "[2001:db8::10]:443",
        }
        self.store(path="/client", client="192.0.2.1", server="s9")
        self.store(path="/to-ten", client="203.0.113.9", server="s1")
        self.store(path="/to-six", client="203.0.113.9", server="s2")

        def found(term: str) -> list[str]:
            return sorted(self.paths(substring=term, server_addresses=addresses))

        self.assertEqual(found("192.0.2.1"), ["/client"])
        self.assertEqual(found("192.0.2.10"), ["/to-ten"])
        self.assertEqual(found("192.0.2.10:8080"), ["/to-ten"])
        self.assertEqual(found("192.0.2.10:80"), [])
        self.assertEqual(found("192.0.2.0/24"), ["/client", "/to-ten"])
        self.assertEqual(found("[2001:db8::10]:443"), ["/to-six"])
        self.assertEqual(found("2001:db8::10"), ["/to-six"])
        self.assertEqual(found("8080"), ["/to-ten"])

    def search_plan(
        self,
        term: str,
        addresses: Any = None,
        owners: traffic_logs.Owners | None = None,
        owned: Any = None,
    ) -> str:
        """The plan of the statement `read_database` runs for this term, as the web role."""

        plans: list[str] = []

        class Cursor:
            def __init__(self, real: Any) -> None:
                self.real = real

            def __enter__(self) -> Cursor:
                return self

            def __exit__(self, *_exc: object) -> None:
                return None

            def execute(self, statement: Any, parameters: Any) -> None:
                rows = self.real.execute(
                    "explain " + statement.as_string(self.real.connection), parameters
                ).fetchall()
                plans.append("\n".join(row[0] for row in rows))

            def fetchall(self) -> list[Any]:
                return []

        class Connection:
            def __init__(self, real: Any) -> None:
                self.real = real

            def cursor(self, **_options: Any) -> Cursor:
                return Cursor(self.real.cursor())

        with psycopg.connect(f"{DSN} user={os.environ['HAPRION_UI_TEST_WEB_ROLE']}") as c:
            traffic_logs.read_database(
                Connection(c),  # type: ignore[arg-type]
                self.directory,
                (self.cluster,),
                substring=term,
                server_addresses=addresses,
                owners=owners,
                owned=owned,
            )
        return plans[0]

    def forget_filled_days(self, days: list[Any]) -> None:
        """The days' rows gone: a later plan test is not led by what these were."""

        with psycopg.connect(
            f"{DSN} user={os.environ['HAPRION_UI_TEST_MIGRATION_ROLE']}", autocommit=True
        ) as c:
            for day in days:
                c.execute(
                    f"delete from traffic_log_{day:%Y%m%d} where cluster = %s",  # noqa: S608 - the test's own literal
                    (self.cluster,),
                )

    def fill_days(self, count: int, clients: str) -> list[Any]:
        days = [self.now.date() - timedelta(days=offset) for offset in range(count)]
        self.addCleanup(self.forget_filled_days, days)
        with psycopg.connect(f"{DSN} user={os.environ['HAPRION_UI_TEST_MIGRATION_ROLE']}") as c:
            for day in days:
                c.execute("select traffic_log_partition(%s::date)", (day,))
                c.execute(
                    "insert into traffic_log (event_id, cluster, node, occurred_at,"  # noqa: S608 - the test's own literal
                    " request_number, client, method, host, path, frontend, backend, server,"
                    " status, request_time, queue_time, connect_time, response_time,"
                    " total_time, bytes)"
                    " select sha256((%s || i)::bytea), %s, 'node-a', %s::date + interval '12 hours',"
                    " i, " + clients + ", 'GET', 'app.example.com',"
                    " '/p' || i %% 50, 'f', 'be-app', 's1', 200, 0, 0, 0, 0, 0, 0"
                    " from generate_series(1, 20000) as i",
                    (f"{self.cluster}{day}", self.cluster, day),
                )
        #
        # Analyzed once the rows are committed, or the planner knows nothing of
        # the cluster and picks the cluster's own index to avoid a sort.
        #
        with psycopg.connect(
            f"{DSN} user={os.environ['HAPRION_UI_TEST_MIGRATION_ROLE']}", autocommit=True
        ) as c:
            for day in days:
                c.execute(f"analyze traffic_log_{day:%Y%m%d}")
        return days

    def fill_search_days(self, count: int) -> list[Any]:
        """Days of varied backends, hosts and rules, as a search over objects reads them (R04).

        Of every 2500 rows one is `be-app`'s; of every 4997 one is a request
        refused in a generated frontend, which names the frontend as its
        backend and carries a hostname; every other row of the rest has a rule.
        So few match that a day is rightly read through an index, and not row by row.
        """

        days = [self.now.date() - timedelta(days=offset) for offset in range(count)]
        self.addCleanup(self.forget_filled_days, days)
        with psycopg.connect(f"{DSN} user={os.environ['HAPRION_UI_TEST_MIGRATION_ROLE']}") as c:
            for day in days:
                c.execute("select traffic_log_partition(%s::date)", (day,))
                #
                # Every row another test left on the day, of this class or not: rows
                # naming `app` would make the statistics say the names asked for here
                # are common, and the planner would read the page's order and not an
                # index. Before noon UTC the server's day is the day before UTC's, so a
                # row another test stamped "now" lands on the second of these days.
                #
                c.execute(f"delete from traffic_log_{day:%Y%m%d}")  # noqa: S608 - the test's own literal
                #
                # Without the duplicate check, which a day not yet analyzed plans as
                # a scan of the rows so far, for each row: minutes for 150000 of them.
                #
                c.execute(
                    f"alter table traffic_log_{day:%Y%m%d} disable trigger traffic_log_duplicate"
                )
                c.execute(
                    "insert into traffic_log (event_id, cluster, node, occurred_at,"
                    " request_number, client, method, host, path, frontend, backend, server,"
                    " status, request_time, queue_time, connect_time, response_time,"
                    " total_time, bytes, rule)"
                    " select sha256((%s || i)::bytea), %s, 'node-a', %s::date + interval '12 hours',"
                    " i, '192.0.2.' || i %% 250, 'GET',"
                    " case when i %% 2500 = 0 then 'app.example.com'"
                    "      when i %% 4997 = 0 then 'wiki.apps.example.com:443'"
                    "      else 'h' || i %% 300 || '.Example.com' end,"
                    " '/p' || i %% 50,"
                    " case when i %% 4997 = 0 then 'mgd-v1-https' else 'fe' end,"
                    " case when i %% 2500 = 0 then 'be-app'"
                    "      when i %% 4997 = 0 then 'mgd-v1-https'"
                    "      else 'be-' || i %% 40 end,"
                    " 's1', 200, 0, 0, 0, 0, 0, 0,"
                    " case when i %% 2500 = 0 then ''"
                    "      when i %% 4997 = 0 then 'deny-from:deny'"
                    "      when i %% 2 = 0 then 'office-only:log' else '' end"
                    " from generate_series(1, 150000) as i",
                    (f"{self.cluster}{day}", self.cluster, day),
                )
                c.execute(
                    f"alter table traffic_log_{day:%Y%m%d} enable trigger traffic_log_duplicate"
                )
        with psycopg.connect(
            f"{DSN} user={os.environ['HAPRION_UI_TEST_MIGRATION_ROLE']}", autocommit=True
        ) as c:
            for day in days:
                c.execute(f"analyze traffic_log_{day:%Y%m%d}")
        return days

    def search_owners(self) -> traffic_logs.Owners:
        """`app` owns `be-app` and `app.example.com`; `apps` the wildcard `*.apps.example.com`."""

        backends: dict[tuple[str, str], str] = {}
        hostnames: dict[tuple[str, str, str], str] = {}
        traffic_logs.claim(backends, (self.cluster, "be-app"), "app")
        traffic_logs.claim(hostnames, (self.cluster, "mgd-v1-https", "app.example.com"), "app")
        traffic_logs.claim(hostnames, (self.cluster, "mgd-v1-https", "*.apps.example.com"), "apps")
        return traffic_logs.Owners(backends, hostnames)

    SEARCH_INDEXES = ("search", "request_id", "rule_name", "backend", "host", "host_trgm")

    def assert_each_day_is_read_by_a_search_index(self, plan: str, days: list[Any]) -> None:
        for day in days:
            name = f"traffic_log_{day:%Y%m%d}"
            with self.subTest(day=day):
                self.assertNotIn(f"Seq Scan on {name}", plan)
                self.assertTrue(
                    any(f"{name}_{index}" in plan for index in self.SEARCH_INDEXES),
                    f"{name} is read without a search index:\n{plan}",
                )

    def test_a_search_reads_each_day_through_an_index_for_a_name_a_rule_and_an_object(self) -> None:
        """R04: the term is asked of the text, the rule, the backend and the hostnames (0128).

        A name that is part of an object's, a rule's name, `Proxy` and the name
        of an object and of one with a wildcard, and the object filter: each
        reads every day through an index of its own and not row by row, nor
        through the order of the page alone (`_pkey`, `_cluster`).
        """

        days = self.fill_search_days(2)
        owners = self.search_owners()
        for term in ("app", "deny-from", "Proxy app", "Proxy apps"):
            with self.subTest(term=term):
                self.assert_each_day_is_read_by_a_search_index(
                    self.search_plan(term, owners=owners), days
                )
        for name in ("app", "apps"):
            with self.subTest(object=name):
                owned = owners.claims(partial(str.__eq__, name))
                self.assert_each_day_is_read_by_a_search_index(
                    self.search_plan("", owned=owned), days
                )

    def test_a_network_search_over_many_days_uses_the_clients_index(self) -> None:
        """The statement the page runs reads each day through its client index, not row by row (0111)."""

        days = self.fill_days(3, "'2001:db8::' || to_hex(i)")
        plan = self.search_plan("2001:db8::/120")
        for day in days:
            self.assertIn(f"traffic_log_{day:%Y%m%d}_client", plan)

    def test_a_request_id_finds_its_request_and_the_row_carries_the_protocol(self) -> None:
        """0123, B523: the ID exactly, not a part of it; the versions as the row shows them."""

        self.store(
            path="/one",
            request_id="01a1f943-7a70-7013-b09e-89c4f2706ed9",
            tls="TLSv1.3",
            http="2.0",
        )
        self.store(
            path="/two",
            request_id="01a1f943-7a80-7e03-b4f8-d60b0817b577",
            tls="TLSv1.2",
            http="1.1",
        )
        self.store(path="/plain", http="1.1")

        self.assertEqual(self.paths(substring="01a1f943-7a70-7013-b09e-89c4f2706ed9"), ["/one"])
        self.assertEqual(self.paths(substring="01a1f943-7a70"), [])
        one = self.read(substring="01a1f943-7a70-7013-b09e-89c4f2706ed9").entries[0]
        self.assertEqual(
            (one.request_id, one.tls, one.http),
            ("01a1f943-7a70-7013-b09e-89c4f2706ed9", "TLSv1.3", "2.0"),
        )
        self.assertEqual(one.protocol, "HTTP/2 · TLS 1.3")

    def test_a_protocol_is_searched_by_the_name_a_reader_gives_it(self) -> None:
        self.store(path="/old", tls="TLSv1.2", http="1.1")
        self.store(path="/new", tls="TLSv1.3", http="2.0")
        self.store(path="/quic", tls="TLSv1.3", http="3.0")
        self.store(path="/plain", http="1.1")

        for term, paths in (
            ("TLS1.2", ["/old"]),
            ('"TLS 1.2"', ["/old"]),
            ("tlsv1.3", ["/quic", "/new"]),
            ("HTTP/2", ["/new"]),
            ("http/3.0", ["/quic"]),
            ("HTTP/1.1 not TLS1.2", ["/plain"]),
        ):
            with self.subTest(term=term):
                self.assertEqual(self.paths(substring=term), paths)

    def test_a_request_id_or_a_protocol_over_many_days_uses_their_indexes(self) -> None:
        """0123: each day is read through the column's index, not row by row."""

        days = self.fill_days(3, "'192.0.2.' || i %% 250")
        for term, index in (
            ("01a1f943-7a70-7013-b09e-89c4f2706ed9", "request_id"),
            ("TLS1.2", "tls"),
            ("HTTP/2", "http"),
        ):
            plan = self.search_plan(term)
            for day in days:
                with self.subTest(term=term, day=day):
                    self.assertIn(f"traffic_log_{day:%Y%m%d}_{index}", plan)

    def test_a_destination_that_starts_like_an_address_does_not_scan_the_log(self) -> None:
        """`192.0.2.1` with a server on `192.0.2.10`: the client's index, as without the server."""

        days = self.fill_days(3, "'2001:db8::' || to_hex(i)")
        plan = self.search_plan("192.0.2.1", {(self.cluster, "be-app", "s1"): "192.0.2.10:8080"})
        for day in days:
            self.assertIn(f"traffic_log_{day:%Y%m%d}_client", plan)

    def test_the_web_pool_does_not_compile_queries(self) -> None:
        """A search of many terms is compiled by LLVM for minutes, and that is not cancelled (P2-1)."""

        pool = db.pool(
            mock.Mock(connection_string=f"{DSN} user={os.environ['HAPRION_UI_TEST_WEB_ROLE']}")
        )
        pool.open(wait=True)
        self.addCleanup(pool.close)
        with pool.connection() as connection:
            self.assertEqual(connection.execute("show jit").fetchone(), ("off",))

    def test_forty_terms_over_many_destinations_answer_within_the_web_limit(self) -> None:
        """Review 26-11-01, P2-1: 40 terms, each in a destination, were cancelled after minutes."""

        addresses = {
            (self.cluster, f"be-{backend}", f"s{server}"): f"198.51.100.{server}:8080"
            for backend in range(5)
            for server in range(1, 11)
        }
        self.fill_days(2, "'192.0.2.' || (i %% 250)")
        pool = db.pool(
            mock.Mock(connection_string=f"{DSN} user={os.environ['HAPRION_UI_TEST_WEB_ROLE']}")
        )
        pool.open(wait=True)
        self.addCleanup(pool.close)
        started = time.monotonic()
        with pool.connection() as connection:
            traffic_logs.read_database(
                connection,
                self.directory,
                (self.cluster,),
                substring=" ".join(["8080"] * 40),
                server_addresses=addresses,
            )
        self.assertLess(time.monotonic() - started, 4)

    def test_a_client_search_over_many_days_uses_the_clients_index(self) -> None:
        """The statement the page runs names the per-day client index on every day it reads (0111)."""

        days = self.fill_days(3, "'2001:db8::' || to_hex(i)")
        plan = self.search_plan("2001:db8::1f4")
        for day in days:
            self.assertIn(f"traffic_log_{day:%Y%m%d}_client", plan)

    def test_terms_combine_with_case_insensitive_boolean_operators(self) -> None:
        self.store(path="/api/orders", backend="be-orders")
        self.store(path="/api/health", backend="be-orders")
        self.store(path="/login", backend="be-login")

        self.assertEqual(
            self.paths(substring="be-orders aNd (/orders OR /missing) AND not /health"),
            ["/api/orders"],
        )

    def test_adjacent_terms_are_an_implicit_and_and_quotes_keep_a_phrase(self) -> None:
        self.store(host="first.example.com", path="/rock and roll")
        self.store(host="second.example.com", path="/rock")

        self.assertEqual(self.paths(substring="first rock"), ["/rock and roll"])
        self.assertEqual(self.paths(substring='"rock and roll"'), ["/rock and roll"])

    def test_time_bounds_are_inclusive(self) -> None:
        self.store(path="/before", occurred_at=self.now - timedelta(seconds=60))
        self.store(path="/inside")
        self.store(path="/after", occurred_at=self.now + timedelta(seconds=60))

        self.assertEqual(self.paths(from_at=self.now, to_at=self.now), ["/inside"])

    def test_the_limit_keeps_the_newest(self) -> None:
        for number in range(12):
            self.store(path=f"/{number}", request_number=number)

        self.assertEqual(self.paths(limit=5), ["/11", "/10", "/9", "/8", "/7"])

    def test_a_cluster_not_among_those_listed_reads_nothing(self) -> None:
        self.store()
        with psycopg.connect(f"{DSN} user={os.environ['HAPRION_UI_TEST_WEB_ROLE']}") as c:
            elsewhere = traffic_logs.read_database(
                c, self.directory, ("alpha",), cluster=self.cluster
            )
            unlisted = traffic_logs.read_database(c, self.directory, ("alpha",))
        self.assertEqual(elsewhere.entries, ())
        self.assertNotIn(self.cluster, {entry.cluster for entry in unlisted.entries})

    def test_a_subdomain_is_one_label_under_it_less_the_names_it_yields(self) -> None:
        for host in (
            "Shop.Apps.Example.com:80",
            "grafana.apps.example.com",
            "a.b.apps.example.com",
            "apps.example.com",
        ):
            self.store(
                host=host, frontend="mgd-main-https", backend="mgd-main-https", path="/" + host
            )

        owned = [
            traffic_logs.Claim(
                self.cluster,
                (),
                (),
                (("mgd-main-https", ("*.apps.example.com", "!grafana.apps.example.com")),),
            )
        ]
        self.assertEqual(self.paths(owned=owned), ["/Shop.Apps.Example.com:80"])

    def test_a_name_is_an_objects_only_in_a_frontend_it_is_written_into(self) -> None:
        """B550, B553: as the row's *Proxy* link reads it; any other frontend routes by its own rules."""

        self.store(
            host="shop.example.com",
            frontend="mgd-main-https",
            backend="mgd-main-https",
            path="/ours",
        )
        self.store(host="shop.example.com", frontend="fe-https", backend="fe-https", path="/theirs")
        self.store(host="other.example.com", backend="shop-web", path="/pool")

        owned = [
            traffic_logs.Claim(
                self.cluster,
                ("shop-web",),
                ("shop-web",),
                (("mgd-main-https", ("shop.example.com",)),),
            )
        ]
        self.assertEqual(sorted(self.paths(owned=owned)), ["/ours", "/pool"])

    def test_a_rule_and_a_proxy_are_found_as_the_row_names_them(self) -> None:
        """B550: `admin-only`, `public-web` and `Proxy public-web`, what the row shows."""

        refused = {"frontend": "mgd-main-https", "backend": "mgd-main-https", "server": "<NOSRV>"}
        self.store(host="app.example.com", path="/admin", rule="admin-only:deny", **refused)
        self.store(host="app.example.com", path="/served", backend="web")
        self.store(host="wiki.apps.example.com", path="/wiki", **refused)
        self.store(host="grafana.apps.example.com", path="/grafana", **refused)
        self.store(host="api.example.com", path="/api", backend="service")
        backends: dict[tuple[str, str], str] = {}
        hostnames: dict[tuple[str, str, str], str] = {}
        for owner, pools, names in (
            ("public-web", ("web",), ("app.example.com",)),
            ("apps", (), ("*.apps.example.com",)),
            ("grafana", (), ("grafana.apps.example.com",)),
            ("api", ("service",), ("api.example.com",)),
        ):
            for pool in pools:
                traffic_logs.claim(backends, (self.cluster, pool), owner)
            for name in names:
                traffic_logs.claim(hostnames, (self.cluster, "mgd-main-https", name), owner)
        owners = traffic_logs.Owners(backends, hostnames)

        def found(query: str) -> list[str]:
            return sorted(self.paths(substring=query, owners=owners))

        self.assertEqual(found("admin-only"), ["/admin"])
        self.assertEqual(found("deny"), ["/admin"])
        self.assertEqual(found("Proxy public-web"), ["/admin", "/served"])
        self.assertEqual(found("public-web"), ["/admin", "/served"])
        self.assertEqual(found("Proxy apps"), ["/wiki"])
        self.assertEqual(found("Proxy grafana"), ["/grafana"])
        # Text holds a name too: `apps` is in two hosts, but the proxy is one.
        self.assertEqual(found("apps"), ["/grafana", "/wiki"])
        self.assertEqual(found("Proxy nothing"), [])
        self.assertEqual(found("NOT Proxy public-web"), ["/api", "/grafana", "/wiki"])

    def test_a_rows_object_is_the_search_and_the_filter_for_that_object(self) -> None:
        """B553: `Owners.of`, `Proxy <name>` and the object filter are one table's three readings.

        Two virtual addresses, a wildcard and an exact name on different
        frontends, one frontend that holds both, a redirect, a record routed to
        one object's pool that carries another's name, and an object the engine
        gave no frontends. For every object and every stored row, the row
        names the object exactly when each of the two queries finds it.
        """

        v1, v2, v1_http = "mgd-v1-https", "mgd-v2-https", "mgd-v1-http"
        v3, tcp = "mgd-v3-https", "mgd-v1-tcp-5432"
        objects: dict[str, tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...] | None]] = {
            "w": (("w-pool",), ("*.example.com",), (v1,)),
            "x": (("x-pool",), ("a.example.com",), (v2,)),
            "y": (("y-pool",), ("b.example.com", "*.apps.example.com"), (v1, v1_http)),
            "g": (("g-pool",), ("grafana.apps.example.com",), (v1,)),
            "z": (("z-pool",), ("kube.example.com",), (v2,)),
            "v": (("v-pool",), ("a.example.com",), None),
            # Two objects on one pool: nobody's backend, so its records name no one.
            "p": (("shared-pool",), ("p.example.com",), (v3,)),
            "q": (("shared-pool",), ("q.example.com",), (v3,)),
            # A tcp object: a frontend of its own and no hostname.
            "t": (("t-pool",), (), (tcp,)),
        }
        backends: dict[tuple[str, str], str] = {}
        hostnames: dict[tuple[str, str, str], str] = {}
        for name, (pools, hosts, frontends) in objects.items():
            for pool in pools:
                traffic_logs.claim(backends, (self.cluster, pool), name)
            for frontend in frontends or ():
                for host in hosts:
                    traffic_logs.claim(hostnames, (self.cluster, frontend, host), name)
        owners = traffic_logs.Owners(backends, hostnames)
        rows = (
            (v1, v1, "a.example.com", "office-only:deny"),
            (v2, v2, "a.example.com", "office-only:deny"),
            (v1, "w-pool", "a.example.com", ""),
            (v2, "w-pool", "a.example.com", ""),
            (v1, "x-pool", "wiki.example.com", ""),
            (v1, v1, "a.example.com:443", "office-only:deny"),
            (v1, v1, "A.Example.COM", "office-only:deny"),
            (v1_http, v1_http, "b.example.com", ""),
            (v1_http, "mgd-v1-http-unknown", "a.example.com", ""),
            (v1, v1, "wiki.apps.example.com", "deny-from:deny"),
            (v1, v1, "grafana.apps.example.com", "deny-from:deny"),
            (v2, v2, "grafana.apps.example.com", "deny-from:deny"),
            (v2, v2, "KUBE.Example.com:8443", "deny-from:deny"),
            (v1, v1, "a.b.example.com", "deny-from:deny"),
            (v1, v1, "", "deny-from:deny"),
            ("fe-https", "fe-https", "a.example.com", "deny-from:deny"),
            (v2, "v-pool", "a.example.com", ""),
            # The Kelvin sign: a K to Python's `lower`, not to HAProxy's.
            (v2, v2, "\u212aube.example.com", "deny-from:deny"),
            # Refused in the frontend of a pool two objects share, for a name one owns.
            (v3, v3, "p.example.com", "deny-from:deny"),
            # Routed to that shared pool: a backend the cluster knows, so no one's.
            (v3, "shared-pool", "p.example.com", ""),
            (tcp, "t-pool", "", ""),
            (tcp, tcp, "", "deny-from:deny"),
        )
        for number, (frontend, backend, host, rule) in enumerate(rows):
            self.store(path=f"/{number}", frontend=frontend, backend=backend, host=host, rule=rule)
        every = self.read().entries
        self.assertEqual(len(every), len(rows))

        def named(wanted: str) -> Callable[[str], bool]:
            return lambda other: other == wanted

        for name in objects:
            by_row = {entry.path for entry in every if owners.of(entry) == name}
            searched = {
                entry.path for entry in self.read(substring=f"Proxy {name}", owners=owners).entries
            }
            claims = owners.claims(named(name))
            filtered = {
                entry.path
                for entry in self.read(
                    owned=[claim for claim in claims if claim.cluster == self.cluster]
                ).entries
            }
            with self.subTest(name=name):
                self.assertEqual(searched, by_row, f"Proxy {name}")
                self.assertEqual(filtered, by_row, f"filter {name}")
        owned_by = {
            name: {entry.path for entry in every if owners.of(entry) == name} for name in objects
        }
        # A record routed to W's pool is W's, whatever name it carries.
        self.assertIn("/3", owned_by["w"])
        self.assertNotIn("/3", owned_by["x"])
        self.assertEqual(owned_by["x"] & {"/0", "/2", "/3"}, set())
        self.assertIn("/0", owned_by["w"])
        self.assertIn("/1", owned_by["x"])
        self.assertIn("/7", owned_by["y"])
        self.assertNotIn("/8", set().union(*owned_by.values()))
        self.assertIn("/10", owned_by["g"])
        self.assertIn("/12", owned_by["z"])
        self.assertNotIn("/17", set().union(*owned_by.values()))
        self.assertIn("/18", owned_by["p"])
        self.assertNotIn("/19", set().union(*owned_by.values()))
        self.assertIn("/20", owned_by["t"])
        self.assertNotIn("/21", set().union(*owned_by.values()))


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class TheAddressIndexBuildCanBeRunAgain(unittest.TestCase):
    """0135 builds the index on each day that exists, and a stop anywhere in it is run again.

    The block commits what ran before it and the stamp is written after, so a
    revision that did more than build the indexes could not be run again
    (review 26-12-13, GB-01). The day's index is 0133's, made for a day the
    function makes; here the days are made at 0134 and their index is taken
    away, as it is for a day from before.
    """

    NAME = "haprion_index_build_gb01"
    REPOSITORY = Path(__file__).resolve().parents[2]
    VALID_ON_EVERY_DAY = (
        "select p.relname, coalesce(bool_or(x.indisvalid) filter (where c.relname like"
        " '%\\_server\\_address'), false)"
        "  from pg_inherits i join pg_class p on p.oid = i.inhrelid"
        "  left join pg_index x on x.indrelid = p.oid"
        "  left join pg_class c on c.oid = x.indexrelid"
        " where i.inhparent = 'traffic_log'::regclass group by p.relname order by p.relname"
    )

    def setUp(self) -> None:
        self.socket = os.environ["HAPRION_UI_TEST_DATABASE_SOCKET"]
        self.role = os.environ["HAPRION_UI_TEST_MIGRATION_ROLE"]
        self.superuser(f'drop database if exists "{self.NAME}"', maintenance=True)
        self.superuser(f'create database "{self.NAME}" owner "{self.role}"', maintenance=True)
        self.addCleanup(
            self.superuser, f'drop database if exists "{self.NAME}" with (force)', maintenance=True
        )
        self.superuser("create extension pg_trgm")
        self.environment = {
            **os.environ,
            "HAPRION_UI_DATABASE_URL": (
                f"postgresql+psycopg://{self.role}@/{self.NAME}?host={self.socket}"
            ),
        }

    def superuser(self, statement: str, *, maintenance: bool = False) -> None:
        dsn = DSN if maintenance else psycopg.conninfo.make_conninfo(DSN, dbname=self.NAME)
        with psycopg.connect(dsn, autocommit=True) as c:
            c.execute(statement)

    def alembic(self, *arguments: str, check: bool = True) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(  # noqa: S603 - this environment's alembic, fixed arguments
            [sys.executable, "-m", "alembic", *arguments],
            cwd=self.REPOSITORY / "ui",
            env=self.environment,
            check=check,
            capture_output=True,
        )

    def scratch(self) -> psycopg.Connection:
        return psycopg.connect(f"dbname={self.NAME} host={self.socket} user={self.role}")

    def days_without_their_index(self, ahead: tuple[int, ...]) -> list[str]:
        """Days at 0134 as a day from before 0133 is: there, with no address index."""

        self.alembic("upgrade", "0134")
        with self.scratch() as connection:
            made = []
            for day in ahead:
                row = connection.execute(
                    "select traffic_log_partition(current_date + %s)", (day,)
                ).fetchone()
                made.append(row[0] if row else "")
            for name in made:
                connection.execute(f'drop index "{name}_server_address"')
            connection.commit()
        return made

    def valid_on_every_day(self) -> dict[str, bool]:
        with self.scratch() as connection:
            return dict(connection.execute(self.VALID_ON_EVERY_DAY).fetchall())

    def not_valid_on(self) -> list[str]:
        return sorted(day for day, valid in self.valid_on_every_day().items() if not valid)

    def test_the_days_that_exist_get_the_index_after_0133_has_run(self) -> None:
        made = self.days_without_their_index((20, 21, 22))
        before = self.valid_on_every_day()
        self.assertEqual([name for name in made if before[name]], [], before)
        self.assertEqual(set(made) - set(self.not_valid_on()), set())

        self.alembic("upgrade", "head")

        self.assertEqual(set(made) - set(self.valid_on_every_day()), set())
        self.assertEqual(self.not_valid_on(), [])

    def test_an_index_a_stopped_build_left_invalid_is_dropped_and_made_again(self) -> None:
        made = self.days_without_their_index((20, 21, 22))
        with self.scratch() as connection:
            connection.execute(
                f'create index "{made[1]}_server_address" on "{made[1]}"'
                " using gin (server_address gin_trgm_ops) where server_address is not null"
            )
            connection.commit()
        self.superuser(
            "update pg_index set indisvalid = false"  # noqa: S608 - fixed names
            f" where indexrelid = '\"{made[1]}_server_address\"'::regclass"
        )
        self.assertFalse(self.valid_on_every_day()[made[1]])

        self.alembic("upgrade", "head")

        self.assertEqual(set(made) - set(self.valid_on_every_day()), set())
        self.assertEqual(self.not_valid_on(), [])

    def test_a_day_dropped_in_the_middle_of_the_build_is_passed_over(self) -> None:
        made = self.days_without_their_index((20, 21, 22))
        gone = made[1]
        holder = psycopg.connect(DSN, dbname=self.NAME)
        self.addCleanup(holder.close)
        holder.execute(f'lock table "{gone}" in access exclusive mode')
        waiting = "wait_event_type = 'Lock' and query like 'create index concurrently%'"
        migration = subprocess.Popen(
            [sys.executable, "-m", "alembic", "upgrade", "head"],
            cwd=self.REPOSITORY / "ui",
            env=self.environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.addCleanup(migration.kill)
        with psycopg.connect(DSN, dbname=self.NAME, autocommit=True) as watcher:
            deadline = time.monotonic() + 20
            while not watcher.execute(
                f"select 1 from pg_stat_activity where {waiting}"  # noqa: S608 - fixed text
            ).fetchone():
                if time.monotonic() > deadline or migration.poll() is not None:
                    self.fail("the build did not wait on the day that was held")
                time.sleep(0.1)
        holder.execute(f'drop table "{gone}"')
        holder.commit()
        out, error = migration.communicate(timeout=60)

        self.assertEqual(migration.returncode, 0, (out + error).decode())
        days = self.valid_on_every_day()
        self.assertNotIn(gone, days)
        self.assertEqual({made[0], made[2]} - set(days), set())
        self.assertEqual(self.not_valid_on(), [], "the other days were built")


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class TheWafMatchesStoredBeforeTheMaskingAreMasked(unittest.TestCase):
    """0136 masks what the collector stored before it masked, by the collector's own rule (GC-02).

    Rows in every collection, in every form, on two days; the rows the rule does
    not change are left as they were, and so is every other column.
    """

    NAME = "haprion_waf_mask_gc02"
    REPOSITORY = Path(__file__).resolve().parents[2]
    MARKER = "SYNTHETIC-VALUE-26-12-13"
    NAMES = ("password", "pwd", "pass", "access_token", "pass%77ord", "passage")
    FORMS = (
        "{name}={marker}",
        "q=%3Cscript%3E&{name}={marker}&r=2",
        "x?a=1;{name}%3D{marker}",
        "next=/a?{name}={marker}&x=1",
        '{{"{name}": "{marker}"}}',
    )
    FIELDS = (
        "REQUEST_HEADERS:Authorization",
        "REQUEST_HEADERS:Proxy-Authorization",
        "REQUEST_HEADERS:Cookie",
        "REQUEST_COOKIES:session",
        "REQUEST_COOKIES_NAMES:session",
        "REQUEST_HEADERS:X-Api-Key",
        "ARGS:password",
        "ARGS_POST:pwd",
        "ARGS:q",
        "ARGS_NAMES:password",
        "",
    )

    def setUp(self) -> None:
        self.socket = os.environ["HAPRION_UI_TEST_DATABASE_SOCKET"]
        self.role = os.environ["HAPRION_UI_TEST_MIGRATION_ROLE"]
        self.superuser(f'drop database if exists "{self.NAME}"', maintenance=True)
        self.superuser(f'create database "{self.NAME}" owner "{self.role}"', maintenance=True)
        self.addCleanup(
            self.superuser, f'drop database if exists "{self.NAME}" with (force)', maintenance=True
        )
        self.superuser("create extension pg_trgm")
        self.environment = {
            **os.environ,
            "HAPRION_UI_DATABASE_URL": (
                f"postgresql+psycopg://{self.role}@/{self.NAME}?host={self.socket}"
            ),
        }

    def superuser(self, statement: str, *, maintenance: bool = False) -> None:
        dsn = DSN if maintenance else psycopg.conninfo.make_conninfo(DSN, dbname=self.NAME)
        with psycopg.connect(dsn, autocommit=True) as c:
            c.execute(statement)

    def alembic(self, *arguments: str) -> None:
        done = subprocess.run(  # noqa: S603 - this environment's alembic, fixed arguments
            [sys.executable, "-m", "alembic", *arguments],
            cwd=self.REPOSITORY / "ui",
            env=self.environment,
            check=False,
            capture_output=True,
        )
        self.assertEqual(done.returncode, 0, (done.stdout + done.stderr).decode())

    def scratch(self) -> psycopg.Connection:
        return psycopg.connect(f"dbname={self.NAME} host={self.socket} user={self.role}")

    def stored(self) -> list[tuple[str, str, str]]:
        """What the collector's rule makes of each text stored before it: (field, path, expected)."""

        rows = []
        for field in (*self.FIELDS, *WAF_RAW_FIELDS):
            for name in self.NAMES:
                for form in self.FORMS:
                    text = form.format(name=name, marker=self.MARKER)
                    data = f"Matched Data: x found within {field}: {text}" if field else text
                    rows.append((field, text, _waf_data(data)[1]))
        # Only what the rule leaves alone, with a name that merely looks like one.
        rows += [("ARGS:q", "plain text", "plain text"), ("QUERY_STRING", "a=1&b=2", "a=1&b=2")]
        return rows

    def insert(self, rows: list[tuple[str, str, str]]) -> None:
        with self.scratch() as connection:
            for day in (0, 1):
                connection.execute("select waf_match_partition(current_date - %s)", (day,))
            for number, (field, text, _) in enumerate(rows):
                connection.execute(
                    "insert into waf_match (event_id, cluster, node, occurred_at, request_id,"
                    " object, rule_id, field, matched, path, client)"
                    " values (%s, 'alpha', 'node-a', now() - make_interval(days => %s),"
                    " %s, 'web', 942100, %s, %s, %s, '192.0.2.7')",
                    (
                        number.to_bytes(32, "big"),
                        number % 2,
                        f"web.p1.{number}",
                        field,
                        text,
                        f"/p{number}",
                    ),
                )
            connection.commit()

    def read(self) -> tuple[list[tuple[Any, ...]], list[tuple[Any, ...]]]:
        with self.scratch() as connection:
            matches = connection.execute(
                "select path, matched, event_id, cluster, node, occurred_at, request_id, object,"
                " rule_id, field, client, observed from waf_match order by path"
            ).fetchall()
            paths = connection.execute(
                "select path, matched, cluster, object, rule_id, field, hour, requests, last_seen"
                " from waf_finding_path order by path"
            ).fetchall()
        return matches, paths

    def test_every_form_in_every_collection_is_masked_and_nothing_else_is_touched(self) -> None:
        rows = self.stored()
        self.alembic("upgrade", "0135")
        self.insert(rows)
        before = self.read()
        self.assertEqual(len(before[0]), len(rows))
        self.assertTrue(any(self.MARKER in row[1] for row in before[1]))

        self.alembic("upgrade", "head")

        matches, paths = self.read()
        wanted = {f"/p{number}": expected for number, (_, _, expected) in enumerate(rows)}
        self.assertEqual({row[0]: row[1] for row in matches}, wanted)
        self.assertEqual({row[0]: row[1] for row in paths}, wanted)
        for table in (matches, paths):
            left = [row[1] for row in table if self.MARKER in row[1] and "passage" not in row[1]]
            self.assertEqual(left, [])
        changed = sum(1 for number, (_, text, expected) in enumerate(rows) if text != expected)
        self.assertGreater(changed, 100)
        # The rows the rule leaves alone, and every column of every row but the value.
        self.assertEqual(wanted[f"/p{len(rows) - 2}"], "plain text")
        self.assertEqual(
            [row[:1] + row[2:] for row in matches], [row[:1] + row[2:] for row in before[0]]
        )
        self.assertEqual(
            [row[:1] + row[2:] for row in paths], [row[:1] + row[2:] for row in before[1]]
        )

    def test_a_run_again_finds_nothing_more_to_mask(self) -> None:
        rows = self.stored()
        self.alembic("upgrade", "0135")
        self.insert(rows)
        self.alembic("upgrade", "0136")
        first = self.read()

        self.alembic("stamp", "0135")
        self.alembic("upgrade", "0136")

        self.assertEqual(self.read(), first)

    def test_a_secret_in_a_row_that_a_stopped_run_left_is_masked_by_the_next(self) -> None:
        rows = self.stored()
        self.alembic("upgrade", "0135")
        self.insert(rows)
        self.alembic("upgrade", "0136")
        with self.scratch() as connection:
            row = connection.execute(
                "update waf_match set matched = %s where path = (select path from waf_match"
                " where field = 'QUERY_STRING' limit 1) returning path",
                (f"token={self.MARKER}",),
            ).fetchone()
            connection.commit()
        path = row[0] if row else ""

        self.alembic("stamp", "0135")
        self.alembic("upgrade", "0136")

        matches, _ = self.read()
        self.assertEqual({row[0]: row[1] for row in matches}[path], "token" + "=(masked)")


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class TheRestoreCheckComparesEveryTable(unittest.TestCase):
    """Review 26-12-23, R2: the weekly check compared six named tables, and the
    drafts, the saved changes and most of what the database holds were not
    among them. `do_verify_restore` itself, against a dump of a real schema."""

    NAME = "haprion_restore_check_r2"
    REPOSITORY = Path(__file__).resolve().parents[2]

    def setUp(self) -> None:
        self.bindir = os.environ["HAPRION_UI_TEST_PG_BINDIR"]
        self.socket = os.environ["HAPRION_UI_TEST_DATABASE_SOCKET"]
        self.role = os.environ["HAPRION_UI_TEST_MIGRATION_ROLE"]
        self.directory = Path(tempfile.mkdtemp(prefix="restore-check-"))
        self.addCleanup(shutil.rmtree, self.directory)
        for name in (self.NAME, f"{self.NAME}_restorecheck"):
            self.superuser(f'drop database if exists "{name}"')
            self.addCleanup(self.superuser, f'drop database if exists "{name}" with (force)')
        self.superuser(f'create database "{self.NAME}" owner "{self.role}"')
        with psycopg.connect(f"dbname={self.NAME} host={self.socket}", autocommit=True) as c:
            c.execute("create extension pg_trgm")
        subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", "head"],
            cwd=self.REPOSITORY / "ui",
            env={
                **os.environ,
                "HAPRION_UI_DATABASE_URL": (
                    f"postgresql+psycopg://{self.role}@/{self.NAME}?host={self.socket}"
                ),
            },
            check=True,
            capture_output=True,
        )
        with self.connection() as connection:
            connection.execute(
                "insert into app_user (username, password_hash, role, break_glass)"
                " values ('admin', %s, 'admin', true)",
                (TheBackupsHashCheck.HASH,),
            )
            shop = {
                "cluster": "alpha",
                "object_id": "shop",
                "base_version": 7,
                "base_hash": "a" * 40,
                "updated_by": "admin",
                "base_document": "name: shop\n",
            }
            db.save_change(
                connection,
                **shop,  # type: ignore[arg-type]
                yaml="name: shop\ndescription: saved\n",
                saved_revision=None,
                draft_revision=None,
            )
            db.save_draft(
                connection,
                **shop,  # type: ignore[arg-type]
                yaml="name: shop\ndescription: draft\n",
                expected_revision=None,
            )
            db.save_cluster_change(
                connection,
                cluster="alpha",
                kind="network",
                document="sources: []\n",
                base_hash="b" * 40,
                updated_by="admin",
                expected_revision=None,
            )
        self.dump = self.directory / "haprion-20261223.dump"
        subprocess.run(  # noqa: S603 - the server's own pg_dump, fixed arguments
            [f"{self.bindir}/pg_dump", "-h", self.socket, "-U", self.role, "-d", self.NAME]
            + ["--format=custom", f"--file={self.dump}"],
            check=True,
            capture_output=True,
        )

    def superuser(self, statement: str) -> None:
        with psycopg.connect(DSN, autocommit=True) as connection:
            connection.execute(statement)

    def connection(self) -> psycopg.Connection:
        return psycopg.connect(f"dbname={self.NAME} host={self.socket} user={self.role}")

    def work(self, database: str) -> tuple[Any, ...]:
        """Everything the database holds of work nobody has published."""

        with psycopg.connect(f"dbname={database} host={self.socket} user={self.role}") as c:
            return (
                c.execute("select * from proxy_draft order by object_id, stage").fetchall(),
                c.execute("select * from cluster_change order by cluster, kind").fetchall(),
            )

    def verify(self, meddle: str = "") -> subprocess.CompletedProcess[str]:
        """The check; `meddle` is run in the scratch database once it is restored."""

        source = (self.REPOSITORY / "install/platform/bin/haprion-backup").read_text()

        def function(name: str) -> str:
            found = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", source, re.M | re.S)
            if found is None:
                self.fail(f"haprion-backup has no {name}")
            return found.group(0)

        program = (
            "set -Eeuo pipefail\n"
            'log() { echo "$*"; }; warn() { echo "WARNING: $*" >&2; }; step_log() { :; }\n'
            'die() { echo "ERROR: $*" >&2; exit 1; }\n'
            f"DB_NAME={self.NAME}\nDB_ROLE={self.role}\nDUMP_DIR={self.directory}\n"
            f"daily_dumps() {{ echo {self.dump.name}; }}\n"
            # What a restore of this schema does is ADumpFromBeforeTheHead's.
            "restore_takes() { :; }\n"
            # Nothing runs as postgres: this account is the server's superuser.
            'sudo() { shift 2; "$@" || return; [[ "$1" != pg_restore || -z "$MEDDLE" ]]'
            f' || psql -qtAX -v ON_ERROR_STOP=1 -d {self.NAME}_restorecheck -c "$MEDDLE"; }}\n'
            + "".join(
                re.search(rf"^{name}\(\) .*\n", source, re.M).group(0)  # type: ignore[union-attr]
                for name in ("counted", "psql_as", "psql_scratch")
            )
            + "".join(
                function(name)
                for name in (
                    "restored_counts",
                    "archive_counts",
                    "same_counts",
                    "restore_brought_back",
                    "archive_local_hash",
                    "restored_hash_intact",
                    "do_verify_restore",
                )
            )
            + "do_verify_restore\n"
        )
        return subprocess.run(  # noqa: S603 - fixed program
            ["/bin/bash", "-c", program],
            capture_output=True,
            text=True,
            check=False,
            env={
                **os.environ,
                "PATH": f"{self.bindir}:{os.environ['PATH']}",
                "PGHOST": self.socket,
                "PGDATABASE": "postgres",
                "PGOPTIONS": "-c client_min_messages=warning",
                "MEDDLE": meddle,
            },
        )

    def test_a_sound_dump_passes_with_every_table_counted(self) -> None:
        with self.connection() as connection:
            tables = _first(
                connection.execute(
                    "select count(*) from pg_class c join pg_namespace n on n.oid = c.relnamespace"
                    " where c.relkind = 'r' and n.nspname = 'public'"
                )
            )

        done = self.verify()

        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertGreater(tables, 50)
        self.assertIn(f"ok       {tables} tables, ", done.stdout)
        self.assertEqual(done.stderr, "")

    def test_work_nobody_has_published_missing_from_the_restore_fails_it(self) -> None:
        for table, meddle, said in (
            (
                "proxy_draft",
                "delete from proxy_draft where stage = 'draft'",
                "archive 2, restored 1",
            ),
            ("cluster_change", "delete from cluster_change", "archive 1, restored 0"),
            ("path_list", "drop table path_list cascade", "archive 0, restored none"),
        ):
            with self.subTest(table=table):
                done = self.verify(meddle)

                self.assertEqual(done.returncode, 1)
                self.assertEqual(
                    done.stderr.splitlines(),
                    [
                        f"WARNING:   DIFFERS  public.{table}: {said}",
                        "ERROR: the restore does not match the archive",
                    ],
                )

    def test_unpublished_work_comes_back_as_it_was(self) -> None:
        """Text, step, ID, revision and what it was based on, in both tables."""

        scratch = f"{self.NAME}_restorecheck"
        self.superuser(f'create database "{scratch}" owner "{self.role}"')
        subprocess.run(  # noqa: S603 - the server's own pg_restore, fixed arguments
            [f"{self.bindir}/pg_restore", "-h", self.socket, "-d", scratch, "--exit-on-error"]
            + [str(self.dump)],
            check=True,
            capture_output=True,
        )

        before = self.work(self.NAME)

        self.assertEqual([len(rows) for rows in before], [2, 1])
        self.assertEqual(self.work(scratch), before)


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class ADumpFromBeforeTheHead(unittest.TestCase):
    """Review 26-10-29, A1/B1: a dump from before 0102 stopped `restore` on 03-verify.

    `haprion-backup restore` itself, stubbed only where it reaches the machine:
    the units, sudo, the release on disk, and `migrate` and `03-verify`, which
    run alembic and 03-verify's own grant list against a database of their own.
    """

    NAME = "haprion_restore_check_a1"
    REPOSITORY = Path(__file__).resolve().parents[2]
    GRANTS = (
        "select grantee, table_name, privilege_type,"
        "       string_agg(column_name, ', ' order by column_name)"
        "  from information_schema.column_privileges"
        " where table_schema = 'public' and grantee like 'app\\_%'"
        " group by grantee, table_name, privilege_type"
        " order by grantee, table_name, privilege_type"
    )

    def setUp(self) -> None:
        self.bindir = os.environ["HAPRION_UI_TEST_PG_BINDIR"]
        self.socket = os.environ["HAPRION_UI_TEST_DATABASE_SOCKET"]
        self.role = os.environ["HAPRION_UI_TEST_MIGRATION_ROLE"]
        self.directory = Path(tempfile.mkdtemp(prefix="restore-"))
        self.addCleanup(shutil.rmtree, self.directory)
        self.superuser(f'drop database if exists "{self.NAME}"')
        self.superuser(f'create database "{self.NAME}" owner "{self.role}"')
        self.addCleanup(self.superuser, f'drop database if exists "{self.NAME}" with (force)')
        with psycopg.connect(f"dbname={self.NAME} host={self.socket}", autocommit=True) as c:
            c.execute("create extension pg_trgm")
        verify = (self.REPOSITORY / "install/platform/03-verify").read_text()
        listed = re.search(r"^expected_grants=\$\(cat <<'EOF'\n(.*?)^EOF$", verify, re.M | re.S)
        if listed is None:
            self.fail("03-verify no longer lists its grants in the shape this reads")
        self.expected = listed.group(1).strip()

    def superuser(self, statement: str) -> None:
        with psycopg.connect(DSN, autocommit=True) as connection:
            connection.execute(statement)

    def alembic(self, *arguments: str) -> None:
        subprocess.run(  # noqa: S603 - this environment's alembic, fixed arguments
            [sys.executable, "-m", "alembic", *arguments],
            cwd=self.REPOSITORY / "ui",
            env={
                **os.environ,
                "HAPRION_UI_DATABASE_URL": (
                    f"postgresql+psycopg://{self.role}@/{self.NAME}?host={self.socket}"
                ),
            },
            check=True,
            capture_output=True,
        )

    def scratch(self) -> psycopg.Connection:
        return psycopg.connect(f"dbname={self.NAME} host={self.socket} user={self.role}")

    def granted(self) -> str:
        with self.scratch() as connection, connection.cursor() as cursor:
            cursor.execute(self.GRANTS)
            return "\n".join("\t".join(row) for row in cursor.fetchall())

    def step(self, name: str, body: str) -> None:
        path = self.directory / "steps" / name
        path.parent.mkdir(exist_ok=True)
        path.write_text(f"#!/bin/bash\nset -e\n{body}")
        path.chmod(0o755)

    def restore(
        self, dump: Path, *, proved: bool = True, pg_restore_fails: bool = False
    ) -> subprocess.CompletedProcess[str]:
        """A restore; `proved` False makes its privilege proof fail, as a run that is run again.

        `pg_restore_fails` makes the command report failure after it has restored,
        as a run that stops late. The paths the script names under /run and
        /var/lib are this test's own: `reboot` empties the first.
        """

        source = (self.REPOSITORY / "install/platform/bin/haprion-backup").read_text()

        def function(name: str) -> str:
            found = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", source, re.M | re.S)
            if found is None:
                self.fail(f"haprion-backup has no {name}")
            return found.group(0)

        def variable(name: str) -> str:
            found = re.search(rf"^{name}=(?:\"[^\"\n]*\"\n|\".*?^SQL\n\)\"\n)", source, re.M | re.S)
            if found is None:
                self.fail(f"haprion-backup has no {name}")
            return found.group(0)

        units = re.search(r"^RESTORE_UNITS=\(\n.*?^\)\n", source, re.M | re.S)
        if units is None:
            self.fail("haprion-backup has no RESTORE_UNITS")
        root = self.directory / "platform"
        site = root / "releases/new/venv/lib/python3/site-packages"
        (site / "haprion_ui").mkdir(parents=True, exist_ok=True)
        shutil.copy(self.REPOSITORY / "ui/src/haprion_ui/compatibility.json", site / "haprion_ui")
        (site / "haprion_ui-0.1.0.dist-info").mkdir(exist_ok=True)
        (site / "haprion_ui-0.1.0.dist-info/entry_points.txt").write_text(
            "[console_scripts]\nhaprion-worker = haprion_ui.worker:_entry\n"
        )
        if not (root / "current").exists():
            (root / "current").symlink_to(root / "releases/new")
        expected = self.directory / "expected-grants"
        expected.write_text(self.expected)
        self.step(
            "migrate",
            f'echo "migrate $*"\ncd {self.REPOSITORY / "ui"}\nexport HAPRION_UI_DATABASE_URL='
            f"postgresql+psycopg://{self.role}@/{self.NAME}?host={self.socket}\n"
            f"exec {sys.executable} -m alembic upgrade head\n",
        )
        self.step(
            "03-verify",
            f'actual="$(psql -U {self.role} -d {self.NAME} -qtAX -F "$(printf "\\t")" '
            f'-c "{self.GRANTS}")"\n'
            f'[[ "$actual" == "$(cat {expected})" ]] || {{ echo "grants differ" >&2; exit 1; }}\n'
            + ("" if proved else "exit 1\n"),
        )
        program = (
            "set -Eeuo pipefail\n"
            'log() { echo "$*"; }; warn() { echo "WARNING: $*" >&2; }; step_log() { :; }\n'
            'die() { echo "ERROR: $*" >&2; exit 1; }\n'
            # Nothing runs, and the dump is opened by this account, not by postgres.
            'systemctl() { [[ "$1" != is-active ]] || return 1; }\n'
            'sudo() { shift 2; local c="$1"; "$@" || return; [[ "$c" != pg_restore ||'
            ' -z "${PG_RESTORE_FAILS:-}" ]]; }\n'
            # The dump before the restore (B399) is written as this account.
            "chown() { :; }\n"
            'install() { local -a made=(); while [[ $# -gt 0 ]]; do case "$1" in'
            ' -o|-g|-m) shift 2 ;; -d) shift ;; *) made+=("$1"); shift ;; esac; done;'
            ' mkdir -p "${made[@]}"; }\n'
            f"DUMP_DIR={self.directory / 'dumps'}\nDISK_WARN_PERCENT=101\n"
            "BEFORE_RESTORE_KEPT=3\n"
            f"schema_plan() {{ {sys.executable} -m haprion_ui.restore_schema --platform-root {root}"
            ' --packaged new --revision "$1"; }\n'
            f"DB_NAME={self.NAME}\nDB_ROLE={self.role}\n"
            + "".join(
                re.search(rf"^{name}\(\) .*\n", source, re.M).group(0)  # type: ignore[union-attr]
                for name in ("counted", "psql_as", "psql_scratch")
            )
            + units.group(0)
            + variable("TOKEN_IS_LIVE")
            + variable("REVOKE_REVIVED_TOKENS")
            + "".join(
                line.replace("/run/haprion", str(self.directory / "run")).replace(
                    "/var/lib/haprion", str(self.directory / "lib")
                )
                for line in re.findall(
                    r"^RESTORE_(?:STOPPED|STATE|TOKENS_FRESH_SECONDS|TOKENS|MARKER|REPLACED)=.*\n",
                    source,
                    re.M,
                )
            )
            + "CLOSING_SECONDS=5\n"
            + "DRAIN_COMMAND=/bin/true\nDRAIN_SECONDS=900\nWORKER_UNIT=haprion-worker.service\n"
            f"PLATFORM_STEPS={self.directory / 'steps'}\n"
            f"COLLECTOR_CONFIG={self.directory / 'none'}\nCOLLECTOR_COMMAND=/bin/false\n"
            f"RETENTION_COMMAND=/bin/false\nRETENTION_TIMER={self.directory / 'none'}\n"
            + "".join(
                function(name)
                for name in (
                    "write_dump",
                    "keep_newest",
                    "dump_before_restore",
                    "record_replaced",
                    "dump_revision",
                    "do_after_restore",
                    "active_token_hashes",
                    "revoke_revived_tokens",
                    "hold_api_tokens",
                    "stopped_before",
                    "remember_stopped",
                    "save_restore_tokens",
                    "forget_restore_tokens",
                    "restore_set_is_kept",
                    "mark_restoring",
                    "restore_stopped",
                    "resume_claims",
                    "do_restore",
                    "start_units",
                )
            )
            + 'do_restore "$@"\n'
        )
        return subprocess.run(  # noqa: S603 - fixed program
            ["/bin/bash", "-c", program, "bash", str(dump)],
            capture_output=True,
            text=True,
            check=False,
            env={
                **os.environ,
                "PATH": f"{self.bindir}:{os.environ['PATH']}",
                "PGHOST": self.socket,
                **({"PG_RESTORE_FAILS": "1"} if pg_restore_fails else {}),
            },
        )

    def reboot(self) -> None:
        """What a boot does to the machine's state: /run is empty, /var/lib is as it was."""

        shutil.rmtree(self.directory / "run", ignore_errors=True)

    def restored_from(self, revision: str, *, grants_differ: str | None) -> None:
        """`grants_differ` says why the revision's grants are not the head's; None for a
        head that grants nothing new, whose test then proves what it does change."""

        self.alembic("upgrade", revision)
        with self.scratch() as connection:
            connection.execute(
                "insert into job (operation, cluster, payload, idempotency_key)"
                " values ('deploy', 'alpha', '{}', %s)",
                (uuid4(),),
            )
            connection.execute(
                "insert into attention_ack (kind, cluster, subject, acknowledged_by)"
                " values ('job', 'alpha', 'job 7', 'operator')"
            )
            connection.commit()
        if grants_differ is not None:
            self.assertNotEqual(self.granted(), self.expected, grants_differ)
        dump = self.directory / "before-the-head.dump"
        subprocess.run(  # noqa: S603 - this cluster's pg_dump, fixed arguments
            [f"{self.bindir}/pg_dump", "-h", self.socket, "-U", self.role, "-d", self.NAME,
             "--format=custom", f"--file={dump}"],
            check=True,
        )  # fmt: skip
        self.alembic("upgrade", "head")
        self.assertEqual(self.granted(), self.expected)

        done = self.restore(dump)

        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        head = json.loads((self.REPOSITORY / "ui/src/haprion_ui/compatibility.json").read_text())
        head = head["requires"]["database_head"]
        self.assertIn(f"the dump is at {revision}; migrated to {head}", done.stdout)
        kept = list((self.directory / "dumps/before-restore").glob(f"{self.NAME}-*.dump"))
        self.assertEqual(len(kept), 1, "the database replaced was not dumped first")
        self.assertEqual(self.granted(), self.expected)
        with self.scratch() as connection, connection.cursor() as cursor:
            cursor.execute("select version_num from alembic_version")
            self.assertEqual(_first(cursor), head)
            cursor.execute("select count(*) from job where held_since is null")
            self.assertEqual(_first(cursor), 0)
            cursor.execute("select count(*) from audit_event where action = 'jobs_held'")
            self.assertEqual(_first(cursor), 1)
            cursor.execute("select severity, variant from attention_ack")
            self.assertEqual(cursor.fetchall(), [("", "")])

    def test_a_token_revoked_after_the_dump_is_revoked_again_by_the_restore(self) -> None:
        """Review 26-10-31, P2-1: the trigger guards an update, not a row written back."""

        self.alembic("upgrade", "head")
        insert = (
            "insert into api_token (name, level, token_hash, prefix, created_by, expires_at) "
            "values (%s, 'read', %s, 'hap_abcdefgh', 'admin', now() + interval '30 days')"
        )
        with self.scratch() as connection:
            connection.execute(insert, ("kept", b"k" * 32))
            connection.execute(insert, ("leaked", b"l" * 32))
            connection.commit()
        dump = self.directory / "at-the-head.dump"
        subprocess.run(  # noqa: S603 - this cluster's pg_dump, fixed arguments
            [f"{self.bindir}/pg_dump", "-h", self.socket, "-U", self.role, "-d", self.NAME,
             "--format=custom", f"--file={dump}"],
            check=True,
        )  # fmt: skip
        with self.scratch() as connection:
            connection.execute(
                "update api_token set revoked_at = now(), revoked_by = 'admin' "
                "where name = 'leaked'"
            )
            connection.execute(insert, ("later", b"n" * 32))
            connection.commit()

        done = self.restore(dump)

        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        with self.scratch() as connection:
            rows = connection.execute(
                "select name, revoked_by from api_token order by name"
            ).fetchall()
            logged = connection.execute(
                "select detail from audit_event where action = 'api_tokens_revoked'"
            ).fetchall()
        self.assertEqual(rows, [("kept", None), ("leaked", "restore")])
        self.assertEqual([detail["tokens"] for (detail,) in logged], [["leaked"]])
        self.assertIn(
            "API tokens revoked again, active now but not before the restore: leaked", done.stdout
        )

    INSERT_TOKEN = (
        "insert into api_token (name, level, token_hash, prefix, created_by, expires_at) "
        "values (%s, 'read', %s, 'hap_abcdefgh', 'admin', now() + interval '30 days')"
    )

    def dump_with_a_token_revoked_after(self) -> Path:
        """A dump holding `kept` and `leaked`, both active; `leaked` is revoked after it."""

        self.alembic("upgrade", "head")
        with self.scratch() as connection:
            connection.execute(self.INSERT_TOKEN, ("kept", b"k" * 32))
            connection.execute(self.INSERT_TOKEN, ("leaked", b"l" * 32))
            connection.commit()
        dump = self.directory / "at-the-head.dump"
        subprocess.run(  # noqa: S603 - this cluster's pg_dump, fixed arguments
            [f"{self.bindir}/pg_dump", "-h", self.socket, "-U", self.role, "-d", self.NAME,
             "--format=custom", f"--file={dump}"],
            check=True,
        )  # fmt: skip
        with self.scratch() as connection:
            connection.execute(
                "update api_token set revoked_at = now(), revoked_by = 'admin' "
                "where name = 'leaked'"
            )
            connection.commit()
        return dump

    def tokens(self) -> list[tuple[str, str | None]]:
        with self.scratch() as connection:
            return connection.execute(
                "select name, revoked_by from api_token order by name"
            ).fetchall()

    def test_a_restore_that_fails_after_pg_restore_and_a_reboot_still_revokes_the_token(
        self,
    ) -> None:
        """Review 26-10-31, P2-1: /run was emptied, and the run again read the dump's tokens."""

        dump = self.dump_with_a_token_revoked_after()

        failed = self.restore(dump, pg_restore_fails=True)

        self.assertEqual(failed.returncode, 1, failed.stdout + failed.stderr)
        self.assertIn("the restore stopped", failed.stderr)
        # The dump's tokens, `leaked` live in them, as the web would find them after a boot.
        self.assertEqual(self.tokens(), [("kept", None), ("leaked", None)])
        self.reboot()
        done = self.restore(dump)

        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn(
            "using the API tokens recorded by the restore that did not finish", done.stdout
        )
        self.assertEqual(self.tokens(), [("kept", None), ("leaked", "restore")])
        self.assertEqual(list((self.directory / "lib/database-restore").iterdir()), [])

    def test_a_connection_that_closes_in_a_moment_is_waited_for(self) -> None:
        """26-12-22: a service has stopped a moment before PostgreSQL has ended its connection."""

        dump = self.dump_with_a_token_revoked_after()
        closing = self.scratch()
        timer = threading.Timer(2, closing.close)
        timer.start()
        self.addCleanup(timer.join)

        done = self.restore(dump)

        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(self.tokens(), [("kept", None), ("leaked", "restore")])

    def test_a_connection_that_stays_is_refused_and_nothing_is_restored(self) -> None:
        dump = self.dump_with_a_token_revoked_after()
        with self.scratch() as staying:
            staying.execute("select 1")
            failed = self.restore(dump)

        self.assertEqual(failed.returncode, 1, failed.stdout + failed.stderr)
        self.assertIn("1 connection to haprion_restore_check_a1 still open", failed.stderr)
        self.assertEqual(self.tokens(), [("kept", None), ("leaked", "admin")])

    def test_postgresql_s_own_vacuum_does_not_stop_a_restore(self) -> None:
        """26-12-22: the gate fell on it. `drop database` ends an autovacuum worker by itself."""

        dump = self.dump_with_a_token_revoked_after()
        self.addCleanup(self.superuser, "select pg_reload_conf()")
        self.addCleanup(self.superuser, "alter system reset autovacuum_naptime")
        with self.scratch() as connection:
            # A vacuum that takes minutes: a page at a time, a tenth of a second between them.
            connection.execute(
                "create table slow (id int, filler text) with (autovacuum_vacuum_threshold = 0,"
                " autovacuum_vacuum_scale_factor = 0, autovacuum_vacuum_cost_delay = 100,"
                " autovacuum_vacuum_cost_limit = 1)"
            )
            connection.execute(
                "insert into slow select n, repeat('x', 900) from generate_series(1, 9000) n"
            )
            connection.commit()
            connection.execute("delete from slow where id % 2 = 0")
            connection.commit()
        self.superuser("alter system set autovacuum_naptime = '1s'")
        self.superuser("select pg_reload_conf()")
        asked = (
            "select count(*) from pg_stat_activity"
            " where datname = %s and backend_type = 'autovacuum worker'"
        )
        with psycopg.connect(DSN, autocommit=True) as watching:
            for _ in range(200):
                if watching.execute(asked, (self.NAME,)).fetchone() != (0,):
                    break
                time.sleep(0.1)
            else:
                self.fail("no autovacuum worker came")

        done = self.restore(dump)

        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(self.tokens(), [("kept", None), ("leaked", "restore")])

    def test_the_token_is_revoked_as_soon_as_pg_restore_is_done_not_at_the_end(self) -> None:
        """Review 26-10-31, P2-1: a failure on 03-verify and a reboot left it live."""

        dump = self.dump_with_a_token_revoked_after()

        failed = self.restore(dump, proved=False)

        self.assertEqual(failed.returncode, 1, failed.stdout + failed.stderr)
        self.assertEqual(
            self.tokens(),
            [("kept", None), ("leaked", "restore")],
            failed.stdout + failed.stderr,
        )

    def test_a_set_left_by_a_run_that_never_reached_pg_restore_is_read_again(self) -> None:
        """Review 26-10-31, P3-1: the database it described has changed since."""

        dump = self.dump_with_a_token_revoked_after()
        stale = self.directory / "lib/database-restore"
        stale.mkdir(parents=True)
        # Both hashes: as if `leaked` were still active when that run wrote it.
        (stale / "tokens").write_text(f"{(b'k' * 32).hex()},{(b'l' * 32).hex()}\n")

        done = self.restore(dump)

        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertNotIn("using the API tokens recorded", done.stdout)
        self.assertEqual(self.tokens(), [("kept", None), ("leaked", "restore")])
        self.assertEqual(list(stale.iterdir()), [])

    def test_a_restore_run_again_after_a_failed_one_still_revokes_the_token_revoked_after_the_dump(
        self,
    ) -> None:
        """Review 26-10-31, P2-1: the run again read the dump's tokens as the ones from before."""

        self.alembic("upgrade", "head")
        insert = (
            "insert into api_token (name, level, token_hash, prefix, created_by, expires_at) "
            "values (%s, 'read', %s, 'hap_abcdefgh', 'admin', now() + interval '30 days')"
        )
        with self.scratch() as connection:
            connection.execute(insert, ("kept", b"k" * 32))
            connection.execute(insert, ("leaked", b"l" * 32))
            connection.commit()
        dump = self.directory / "at-the-head.dump"
        subprocess.run(  # noqa: S603 - this cluster's pg_dump, fixed arguments
            [f"{self.bindir}/pg_dump", "-h", self.socket, "-U", self.role, "-d", self.NAME,
             "--format=custom", f"--file={dump}"],
            check=True,
        )  # fmt: skip
        with self.scratch() as connection:
            connection.execute(
                "update api_token set revoked_at = now(), revoked_by = 'admin' "
                "where name = 'leaked'"
            )
            connection.commit()

        failed = self.restore(dump, proved=False)

        self.assertEqual(failed.returncode, 1, failed.stdout + failed.stderr)
        self.assertIn("restored", failed.stdout)
        done = self.restore(dump)

        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        with self.scratch() as connection:
            rows = connection.execute(
                "select name, revoked_by from api_token order by name"
            ).fetchall()
        self.assertEqual(rows, [("kept", None), ("leaked", "restore")])
        self.assertEqual(list((self.directory / "lib/database-restore").iterdir()), [])

    def test_a_dump_at_0115_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        self.restored_from("0115", grants_differ="0115 still grants the worker UPDATE (held_since)")

    def test_a_dump_at_0116_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        self.restored_from("0116", grants_differ="0116 still grants the web SELECT on the rollup")

    def test_a_dump_at_0117_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        self.restored_from("0117", grants_differ="0117 has no receiver_fetch to grant on")

    def test_a_dump_at_0118_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        self.restored_from("0118", grants_differ="0118 has no blocklist to grant on")

    def test_a_dump_at_0119_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        self.restored_from(
            "0119", grants_differ="0119 has no secret_revision on blocklist to grant on"
        )

    def test_a_dump_at_0120_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        self.restored_from("0120", grants_differ="0120 has no receiver_witness to grant on")

    def test_a_dump_at_0121_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        self.restored_from("0121", grants_differ="0121 has no protection review tables to grant on")

    def test_a_dump_at_0122_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        self.restored_from("0122", grants_differ="0122 has no request_id, tls or http to grant on")

    def test_a_dump_at_0123_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        self.restored_from("0123", grants_differ="0123 has no cluster_handwritten to grant on")

    def test_a_dump_at_0124_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        self.restored_from("0124", grants_differ="0124 has no path_list to grant on")

    def test_a_dump_at_0125_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        # 0126 grants nothing: it lets the queue take `bmc_install`, with no cluster.
        self.restored_from("0125", grants_differ=None)
        with self.scratch() as connection:
            connection.execute(
                "insert into job (operation, cluster, payload, idempotency_key)"
                " values ('bmc_install', null, '{}', %s)",
                (uuid4(),),
            )
            connection.rollback()

    def test_a_dump_at_0126_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        # 0127 grants nothing: it names three more operations' subjects in
        # `job_attention_evidence`, whose grants `create or replace` keeps.
        self.restored_from("0126", grants_differ=None)
        with self.scratch() as connection:
            row = connection.execute(
                "select pg_get_functiondef('public.job_attention_evidence()'::regprocedure)"
            ).fetchone()
            definition = row[0] if row else ""
        for operation in ("blocklist_apply", "bmc_install", "path_list_apply"):
            self.assertIn(f"when '{operation}' then payload->", definition)

    SEARCH_INDEXES = ("rule_name", "backend", "host", "host_trgm")

    def test_a_dump_at_0127_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        # 0128 grants nothing: it makes four more indexes per day and has the
        # partition function make them for the days made after.
        self.restored_from("0127", grants_differ=None)
        with self.scratch() as connection:
            row = connection.execute(
                "select pg_get_functiondef('public.traffic_log_partition(date)'::regprocedure)"
            ).fetchone()
            definition = row[0] if row else ""
        for suffix in self.SEARCH_INDEXES:
            self.assertIn(f"'_{suffix}'", definition)

    def test_a_dump_at_0128_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        # 0129 grants the collector `observed` on `waf_match` and the web the
        # same column on the two counts (B557), and the counts' trigger keys on it -
        # and since 0139 on the patch beside it (B628).
        self.restored_from("0128", grants_differ="0128 does not grant `observed` (0129)")
        with self.scratch() as connection:
            row = connection.execute(
                "select pg_get_functiondef('public.waf_finding_add()'::regprocedure)"
            ).fetchone()
            definition = row[0] if row else ""
        self.assertIn("rule_id, field, hour, path, observed, patch) do update", definition)

    def test_a_dump_at_0129_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        # 0130 adds the connection errors, their count a minute and the web's view of
        # them (B570), and lets the termination code start with a lower-case letter.
        self.restored_from("0129", grants_differ="0129 has no connection errors (0130)")
        with self.scratch() as connection:
            row = connection.execute(
                "select pg_get_constraintdef(oid) from pg_constraint"
                " where conname = 'traffic_log_termination_shape'"
            ).fetchone()
            termination = row[0] if row else ""
            partition = connection.execute(
                "select to_regclass('public.connection_error_' || to_char(current_date, 'YYYYMMDD'))"
            ).fetchone()
        self.assertIn("[A-Za-z-]", termination)
        self.assertIsNotNone(partition and partition[0], "today's partition was not made")

    def test_a_dump_at_0130_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        # 0131 validates the termination check 0130 adds `not valid`, after the
        # migration's transaction has committed (review 26-12-12, D2); it grants nothing.
        self.restored_from("0130", grants_differ=None)
        with self.scratch() as connection:
            rows = connection.execute(
                "select conrelid::regclass::text, convalidated from pg_constraint"
                " where conname = 'traffic_log_termination_shape'"
            ).fetchall()
        self.assertTrue(rows)
        self.assertTrue(all(valid for _, valid in rows), rows)

    def test_a_dump_at_0136_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        self.restored_from("0136", grants_differ="0136 has no match columns")

    def test_a_dump_at_0137_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        # 0138 changes how often a blocklist may be fetched (B619); it grants nothing.
        self.restored_from("0137", grants_differ=None)
        with self.scratch() as connection:
            row = connection.execute(
                "select pg_get_constraintdef(oid) from pg_constraint"
                " where conname = 'blocklist_every_hours_check'"
            ).fetchone()
        hours = [int(number) for number in re.findall(r"\d+", row[0] if row else "")]
        # And what the form before it writes after a rollback.
        self.assertEqual(set(hours), {*blocklists.FETCH_HOURS, *blocklist_store.EARLIER_HOURS})

    def test_0138_fetches_a_list_of_every_six_hours_every_four(self) -> None:
        self.alembic("upgrade", "0137")
        with self.scratch() as connection:
            for name, hours in (("six", 6), ("twelve", 12)):
                connection.execute(
                    "insert into blocklist (name, description, url, auth, username, every_hours,"
                    " excepts, revision, secret_revision, updated_by)"
                    " values (%s, '', 'https://example.com/l', 'none', '', %s, '{}', 1, 1, 'admin')",
                    (name, hours),
                )
            connection.commit()
        self.alembic("upgrade", "head")
        with self.scratch() as connection:
            rows = connection.execute(
                "select name, every_hours, revision from blocklist order by name"
            ).fetchall()
        self.assertEqual(rows, [("six", 4, 1), ("twelve", 12, 1)])

    def test_a_dump_at_0138_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        # 0139: virtual patching's switch, its two tables and `patch` on the matches (B628).
        self.restored_from("0138", grants_differ="0138 has no virtual patching (0139)")
        with self.scratch() as connection:
            switch = connection.execute(
                "select enabled, remembered from feature_switch where name = 'virtual_patching'"
            ).fetchone()
            connection.execute(
                "insert into job (operation, cluster, payload, idempotency_key)"
                " values ('vpatch_apply', null, '{}', %s)",
                (uuid4(),),
            )
            connection.rollback()
        self.assertEqual(switch, (False, {"every_hours": 4}))

    def test_a_dump_at_0142_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        # 0143: when each pool was last asked, read by the web (proposal 43).
        self.restored_from("0142", grants_differ="0142 keeps no pool's last request (0143)")

    def test_a_dump_at_0143_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        # 0144 empties a copy of the clusters' repositories; it grants nothing.
        self.restored_from("0143", grants_differ=None)

    def test_a_dump_at_0144_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        # 0145 writes a trigger's function again; it grants nothing.
        self.restored_from("0144", grants_differ=None)

    def test_a_dump_at_0145_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        # 0146 lets two checks take one more value each; it grants nothing.
        self.restored_from("0145", grants_differ=None)

    def test_a_dump_at_0146_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        # 0147: what each WAF exception let through, written by the poller and read by the web.
        self.restored_from("0146", grants_differ="0146 keeps no exception's counts (0147)")

    def test_a_dump_at_0147_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        # 0148: what each node last said, and the proxies of the versions they run (pass 53).
        self.restored_from("0147", grants_differ="0147 keeps no node's last answer (0148)")

    def test_0144_has_every_version_s_diff_fetched_again(self) -> None:
        """Those kept before it hold no documents, and a kept diff is never replaced."""

        self.alembic("upgrade", "0143")
        with self.scratch() as connection:
            connection.execute(
                "insert into version_diff (cluster, commit, diff) values ('alpha', %s, '{}')",
                ("a" * 40,),
            )
            connection.execute(
                "insert into cluster_history (cluster, outcome, result) values ('alpha', 'done', %s)",
                (Jsonb({"versions": [{"hash": "a" * 40}]}),),
            )
        self.alembic("upgrade", "0144")
        with self.scratch() as connection:
            self.assertEqual(
                db.versions_without_diff(connection, cluster="alpha", limit=10), ("a" * 40,)
            )

    def test_0143_starts_from_the_hours_and_the_log_there_already_are(self) -> None:
        self.alembic("upgrade", "0142")
        with self.scratch() as connection:
            connection.execute(
                "select metric_partition('metric_backend_member', day::date),"
                " traffic_log_partition(day::date)"
                " from generate_series(current_date - 6, current_date, interval '1 day') as day"
            )
            for backend, days, total in (
                ("web", 5, 1), ("web", 4, 2), ("web", 3, 2),
                ("idle", 5, 7), ("idle", 3, 7),
                ("new", 2, 0), ("new", 1, 0),
            ):  # fmt: skip
                connection.execute(
                    "insert into metric_backend_member (cluster, node, backend, member,"
                    " observed_at, uptime_sec, req_tot)"
                    " values ('alpha', 'node-a', %s, 's1', current_date - %s + time '12:00', 1, %s)",
                    (backend, days, total),
                )
            connection.execute(
                "insert into metric_backend_alias (cluster, old_name, new_name, reused_at)"
                " values ('alpha', 'web', 'new', current_date - 3)"
            )
            for backend, days, client, server, termination in (
                ("web", 4, "192.0.2.4", "s1", "--"),
                ("web", 2, "192.0.2.2", "s1", "--"),
                ("web", 1, "192.0.2.1", "<NOSRV>", "PR"),
            ):
                connection.execute(
                    "insert into traffic_log (event_id, cluster, node, occurred_at,"
                    " request_number, client, method, host, path, frontend, backend, server,"
                    " status, request_time, queue_time, connect_time, response_time, total_time,"
                    " bytes, termination) values (%s, 'alpha', 'node-a',"
                    " current_date - %s + time '12:00', 1, %s, 'GET', '', '/', 'mgd-main-http',"
                    " %s, %s, 200, 0, 0, 0, 0, 0, 0, %s)",
                    (os.urandom(32), days, client, backend, server, termination),
                )
        self.alembic("upgrade", "0143")
        with self.scratch() as connection:
            rows = connection.execute(
                "select backend, source, current_date - counted_from::date,"
                " current_date - last_at::date, client from pool_last_request order by 1, 2"
            ).fetchall()

        self.assertEqual(
            rows,
            [
                ("idle", "counter", 5, None, None),
                # `web` until it was given out again three days ago was this pool.
                ("new", "counter", 5, 4, None),
                ("new", "log", 4, 4, "192.0.2.4"),
                ("web", "counter", 4, None, None),
                ("web", "log", 2, 2, "192.0.2.2"),
            ],
        )

    def test_a_dump_at_0141_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        # 0142 grants no column: two sequences and a function of the web's (pass 34).
        self.restored_from("0141", grants_differ=None)
        with self.scratch() as connection, connection.cursor() as cursor:
            cursor.execute(
                "select has_sequence_privilege('app_web', 'public.draft_revision', 'usage'),"
                " has_sequence_privilege('app_web', 'public.definition_revision', 'usage, update'),"
                " has_function_privilege('app_web',"
                "   'public.next_definition_revision(integer)', 'execute'),"
                " has_function_privilege('app_worker',"
                "   'public.next_definition_revision(integer)', 'execute')"
            )
            self.assertEqual(cursor.fetchall(), [(True, True, True, False)])

    def test_0142_numbers_on_from_every_number_a_row_or_a_job_has(self) -> None:
        self.alembic("upgrade", "0141")
        with self.scratch() as connection:
            connection.execute(
                "insert into path_list (name, paths, revision, updated_by)"
                " values ('scanners', '{/.env}', 12, 'admin'),"
                "        ('typed', '{/.git}', 1000000, 'admin')"
            )
            connection.execute(
                "insert into job (operation, cluster, payload, idempotency_key, state,"
                " started_at, finished_at) values ('dns_profile_apply', null,"
                " %s, %s, 'done', now(), now())",
                (json.dumps({"profile": "gone", "revision": 31}), uuid4()),
            )
            connection.execute(
                "insert into proxy_draft (cluster, object_id, yaml, base_hash, updated_by)"
                " values ('alpha', 'shop', 'name: shop', %s, 'admin')",
                ("a" * 40,),
            )
            connection.commit()
        self.alembic("upgrade", "head")
        with self.scratch() as connection:
            self.assertEqual(db.next_definition_revision(connection), 32)
            # A row the release before numbered by itself: above it all the same.
            self.assertEqual(db.next_definition_revision(connection, after=40), 41)
            self.assertEqual(db.next_definition_revision(connection), 42)
            # One near the end is its own row's end, and nobody else's.
            self.assertEqual(db.next_definition_revision(connection, after=999_998), 999_999)
            self.assertEqual(db.next_definition_revision(connection, after=899_999), 900_000)
            # Nor is one just below it (review 26-12-23, R09).
            self.assertEqual(db.next_definition_revision(connection, after=899_997), 899_998)
            self.assertEqual(db.next_definition_revision(connection), 43)
            kept = db.read_draft(connection, "alpha", "shop")
            self.assertEqual(kept.revision if kept else None, 1)
            connection.execute("update proxy_draft set yaml = 'name: shop # again'")
            moved = db.read_draft(connection, "alpha", "shop")
            self.assertGreater(moved.revision if moved else 0, 1000)

    def test_a_dump_at_0140_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        # 0141: a table for the sources of the virtual patches (B633).
        self.restored_from("0140", grants_differ="0140 has one source of virtual patches (0141)")

    def test_0141_gives_the_one_source_there_was_its_own_row(self) -> None:
        self.alembic("upgrade", "0140")
        at = datetime(2026, 12, 22, 6, 0, 2, tzinfo=UTC)
        with self.scratch() as connection:
            connection.execute(
                "insert into vpatch_state (enabled, every_hours, attempted_at, fetched_at,"
                " failed_at, failure, error, version, taken_at, patches, rules, held_at,"
                " held_version, held_patches, seen_at) values (true, 8, %(at)s, %(at)s, %(at)s,"
                " 'source', 'no answer', '17.8', %(at)s, 224, 228, %(at)s, '18.0', 40, %(at)s)",
                {"at": at},
            )
            connection.commit()
        self.alembic("upgrade", "head")
        with self.scratch() as connection:
            state = db.vpatch_state(connection)
        self.assertEqual(
            state,
            db.VpatchState(
                enabled=True,
                failed_at=None,
                error="",
                version="17.8",
                taken_at=at,
                patches=224,
                rules=228,
                seen_at=at,
                sources=(
                    db.VpatchSource(
                        source="cves",
                        url=vpatch_store.CROWDSEC,
                        every_hours=8,
                        attempted_at=at,
                        fetched_at=at,
                        failed_at=at,
                        failure="source",
                        error="no answer",
                        version="17.8",
                        taken_at=at,
                        patches=224,
                        alone=224,
                        held_at=at,
                        held_version="18.0",
                        held_patches=40,
                    ),
                ),
            ),
        )

    def test_a_dump_at_0139_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        # 0140 validates the check 0139 adds `not valid`; it grants nothing.
        self.restored_from("0139", grants_differ="0139 has one source of virtual patches (0141)")
        with self.scratch() as connection:
            rows = connection.execute(
                "select conrelid::regclass::text, convalidated from pg_constraint"
                " where conname = 'waf_match_rule_id_range'"
            ).fetchall()
        self.assertTrue(rows)
        self.assertTrue(all(valid for _, valid in rows), rows)

    def test_a_dump_at_0135_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        # 0136 masks stored WAF matches and grants nothing (GC-02).
        self.restored_from("0135", grants_differ=None)

    def test_a_dump_at_0134_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        # 0135 builds the address index on the days that exist and grants nothing (GB-01).
        self.restored_from("0134", grants_differ=None)

    def test_a_dump_at_0133_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        # 0134 adds a blocklist version held for growing too far, and its grants (A3).
        self.restored_from("0133", grants_differ="0133 has no held_at on blocklist_state (0134)")

    def test_a_dump_at_0132_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        # 0133 adds where a request went, its grant, its view column and its index per day (A1).
        self.restored_from("0132", grants_differ="0132 has no server_address (0133)")
        self.every_day_has_its_address_index()

    def every_day_has_its_address_index(self) -> None:
        with self.scratch() as connection:
            row = connection.execute(
                "select count(*) filter (where c.relname like '%_server_address'), count(*)"
                "  from pg_inherits i join pg_class p on p.oid = i.inhrelid"
                "  left join pg_index x on x.indrelid = p.oid"
                "  left join pg_class c on c.oid = x.indexrelid"
                " where i.inhparent = 'traffic_log'::regclass and x.indisvalid"
            ).fetchone()
            days = connection.execute(
                "select count(*) from pg_inherits where inhparent = 'traffic_log'::regclass"
            ).fetchone()
        self.assertEqual(row and row[0], days and days[0])

    def test_a_dump_at_0131_restored_under_the_head_is_migrated_proved_and_held(self) -> None:
        # 0132 lets the collector read the key of `connection_error` (review 26-12-12, D1).
        self.restored_from(
            "0131", grants_differ="0131 does not let the collector read connection_error (0132)"
        )
        with self.scratch() as connection:
            row = connection.execute(
                "select has_column_privilege('app_collector', 'connection_error', 'event_id',"
                " 'select'), has_column_privilege('app_collector', 'connection_error', 'client',"
                " 'select')"
            ).fetchone()
        self.assertEqual(row, (True, False))

    def test_0130_adds_the_termination_check_without_reading_the_log(self) -> None:
        """D2: `not valid` at 0130, so no row is read under its lock; valid at the head."""

        self.alembic("upgrade", "0130")
        with self.scratch() as connection:
            row = connection.execute(
                "select bool_or(convalidated) from pg_constraint"
                " where conname = 'traffic_log_termination_shape'"
            ).fetchone()
        self.assertFalse(row and row[0])

    def test_0128_gives_the_days_that_exist_the_search_indexes_and_keeps_the_others(self) -> None:
        """A partition made at 0127 has the four by the head; the ones it had stay (R04)."""

        self.alembic("upgrade", "0127")
        with self.scratch() as connection:
            row = connection.execute("select traffic_log_partition(current_date)").fetchone()
            made = row[0] if row else ""
            #
            # Made newest first, the order a loop that takes them as they
            # come would build in. The migration builds oldest first, so the
            # days a collector writes to are built late.
            #
            for ahead in (30, 29, 28):
                connection.execute("select traffic_log_partition(current_date + %s)", (ahead,))
            before = {
                name
                for (name,) in connection.execute(
                    "select indexname from pg_indexes where tablename = %s", (made,)
                )
            }
            connection.commit()
        for suffix in self.SEARCH_INDEXES:
            self.assertNotIn(f"{made}_{suffix}", before)
        self.alembic("upgrade", "head")
        with self.scratch() as connection:
            after: dict[str, str] = dict(
                connection.execute(
                    "select indexname, indexdef from pg_indexes where tablename = %s", (made,)
                ).fetchall()
            )
            for suffix in self.SEARCH_INDEXES:
                self.assertIn(f"{made}_{suffix}", after)
            self.assertLessEqual(before, set(after))
            self.assertIn("USING gin (rule gin_trgm_ops) WHERE", after[f"{made}_rule_name"])
            self.assertIn("(rule <> ''::text)", after[f"{made}_rule_name"])
            self.assertIn("USING btree (backend)", after[f"{made}_backend"])
            self.assertIn("gin_trgm_ops", after[f"{made}_host_trgm"])
            for name in (f"{made}_host", f"{made}_host_trgm"):
                self.assertIn("split_part(host, ':'::text, 1)", after[name])
            # A day made from now on gets the same four from the function.
            row = connection.execute("select traffic_log_partition(current_date + 3)").fetchone()
            later = row[0] if row else ""
            names = {
                name
                for (name,) in connection.execute(
                    "select indexname from pg_indexes where tablename = %s", (later,)
                )
            }
            for suffix in self.SEARCH_INDEXES:
                self.assertIn(f"{later}_{suffix}", names)
            connection.rollback()
            #
            # Oldest day first (the empty days ahead come after today's and
            # take no time): an index's number follows the order the builds ran in.
            #
            built = [
                name
                for (name,) in connection.execute(
                    "select relname from pg_class where relkind = 'i' and relname in ("
                    "select 'traffic_log_' || to_char(current_date + ahead, 'YYYYMMDD') || '_backend' "
                    "from generate_series(28, 30) ahead) order by oid"
                )
            ]
            self.assertEqual(len(built), 3)
            self.assertEqual(built, sorted(built))


class EveryRevisionADumpCanBeAtIsRestored(unittest.TestCase):
    """A restore migrates a dump from any revision from the baseline to the head (B436).

    A dump at any revision from 0115 restored under the head must be migrated, proved and held, and
    this fails until `ADumpFromBeforeTheHead` says so with `restored_from` for
    every revision between the baseline and the head.
    """

    def test_each_revision_below_the_head_has_its_restore_test(self) -> None:
        manifest = Path(__file__).resolve().parents[1] / "src/haprion_ui/compatibility.json"
        required = json.loads(manifest.read_text())["requires"]
        baseline, head = int(required["database_baseline"]), int(required["database_head"])
        for revision in (f"{number:04d}" for number in range(baseline, head)):
            with self.subTest(revision=revision):
                method = getattr(
                    ADumpFromBeforeTheHead,
                    f"test_a_dump_at_{revision}_restored_under_the_head_is_migrated_proved_and_held",
                    None,
                )
                self.assertIsNotNone(method, f"no restore test from a dump at {revision}")


@unittest.skipUnless(DSN, "run through ui/tools/test-database")
class ApiTokensInTheDatabase(unittest.TestCase):
    """0107, 0108 (B416): a token's life is at most two years from when it was made or extended."""

    def connect(self, role_variable: str = "HAPRION_UI_TEST_MIGRATION_ROLE") -> psycopg.Connection:
        return psycopg.connect(f"{DSN} user={os.environ[role_variable]}")

    def setUp(self) -> None:
        # Not `delete`: a token in use is not deleted, and truncate is the
        # owner's reset, which fires no row trigger.
        with self.connect() as connection:
            connection.execute("truncate api_token")
            connection.commit()

    tearDown = setUp

    def make(self, name: str = "monitoring", **changes: Any) -> db.ApiToken:
        values: dict[str, Any] = {
            "name": name,
            "level": "read",
            "clusters": [],
            "objects": [],
            "sources": [],
            "token_hash": os.urandom(32),
            "prefix": "hap_abcdefgh",
            "created_by": "admin",
            "days": 365,
        }
        values.update(changes)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            token = db.create_api_token(connection, **values)
            connection.commit()
        self.token_id = token.id
        return token

    def web(self, statement: str, parameters: tuple[Any, ...] = ()) -> None:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            connection.execute(statement, parameters)
            connection.commit()

    def lived(self, began: str, ends: str, name: str | None = None) -> None:
        """Set a token's life as the owner does; the extension trigger is for the web's updates."""

        with self.connect() as connection:
            connection.execute("alter table api_token disable trigger api_token_extension")
            connection.execute(
                "update api_token set created_at = now() - %(began)s::interval, "
                "valid_from = now() - %(began)s::interval, "
                "expires_at = now() + %(ends)s::interval "
                "where %(name)s::text is null or name = %(name)s",
                {"began": began, "ends": ends, "name": name},
            )
            connection.execute("alter table api_token enable trigger api_token_extension")
            connection.commit()

    def test_the_web_makes_a_token_and_finds_it_by_its_hash(self) -> None:
        digest = os.urandom(32)
        made = self.make(
            level="block",
            clusters=["alpha"],
            objects=["shop"],
            sources=["192.0.2.0/24", "2001:db8::1"],
            token_hash=digest,
        )
        self.assertEqual(made.expires_at - made.created_at, timedelta(days=365))
        self.assertEqual(made.sources, ["192.0.2.0/24", "2001:db8::1/128"])
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            self.assertEqual(db.api_token_by_hash(connection, digest), made)
            self.assertIsNone(db.api_token_by_hash(connection, os.urandom(32)))
            self.assertEqual([token.name for token in db.api_tokens(connection)], ["monitoring"])

    def test_a_token_name_of_sixty_four_characters_saves_changes_as_the_api_stores_them(
        self,
    ) -> None:
        """Review 26-11-01, P2-1: `token:` and the name are over the saved change's sixty-four."""

        token = self.make(name="a" * 64, level="write")
        caller = Caller(issued=token, source="192.0.2.1")
        self.assertGreater(len(caller.actor), 64)
        self.assertEqual(len(caller.stored_actor), 64)
        common: dict[str, Any] = {
            "cluster": "alpha",
            "base_version": None,
            "base_hash": "a" * 40,
            "base_document": "",
            "draft_revision": None,
        }
        try:
            with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
                with self.assertRaises(psycopg.errors.CheckViolation):
                    db.save_change(
                        connection,
                        object_id="shop",
                        yaml="name: shop\n",
                        updated_by=caller.actor,
                        saved_revision=None,
                        **common,
                    )
                connection.rollback()
                created = db.save_change(
                    connection,
                    object_id="shop",
                    yaml="name: shop\n",
                    updated_by=caller.stored_actor,
                    saved_revision=None,
                    **common,
                )
                replaced = db.save_change(
                    connection,
                    object_id="shop",
                    yaml="name: shop2\n",
                    updated_by=caller.stored_actor,
                    saved_revision=created.revision,
                    **common,
                )
                removed = db.save_change(
                    connection,
                    object_id="shop",
                    yaml="name: shop2\n",
                    updated_by=caller.stored_actor,
                    deleted=True,
                    saved_revision=replaced.revision,
                    **common,
                )
                connection.commit()
            # What the removal compares with is what the row holds.
            self.assertEqual(removed.updated_by, caller.stored_actor)
        finally:
            with self.connect() as connection:
                connection.execute("delete from proxy_draft where cluster = 'alpha'")
                connection.commit()

    def test_a_token_read_for_share_cannot_be_revoked_until_the_reader_is_done(self) -> None:
        """Review 26-11-01, a-P3-4: the write that judges the token holds its row."""

        digest = os.urandom(32)
        self.make(token_hash=digest)
        with (
            self.connect("HAPRION_UI_TEST_WEB_ROLE") as reader,
            self.connect("HAPRION_UI_TEST_WEB_ROLE") as revoker,
        ):
            self.assertIsNotNone(db.api_token_by_hash(reader, digest, lock=True))
            revoker.execute("set lock_timeout = '300ms'")
            with self.assertRaises(psycopg.errors.LockNotAvailable):
                revoker.execute(
                    "update api_token set revoked_at = now(), revoked_by = 'admin' "
                    "where token_hash = %s",
                    (digest,),
                )
            revoker.rollback()
            reader.rollback()
            revoker.execute(
                "update api_token set revoked_at = now(), revoked_by = 'admin' "
                "where token_hash = %s",
                (digest,),
            )
            revoker.commit()

    def test_a_name_is_one_token(self) -> None:
        self.make()
        with self.assertRaises(db.TokenNameTaken):
            self.make()

    def test_the_table_refuses_what_the_rules_refuse(self) -> None:
        for changes in (
            {"name": "Not-A-Name"},
            {"level": "admin"},
            {"level": "read", "objects": ["shop"]},
            {"level": "block", "objects": []},
            {"days": 731 + 366},
            {"days": 0},
            {"prefix": "abc"},
            {"token_hash": b"short"},
        ):
            with self.subTest(changes=changes), self.assertRaises(psycopg.errors.CheckViolation):
                values: dict[str, Any] = {"name": "probe", **changes}
                self.make(**values)

    def test_the_longest_life_is_two_years(self) -> None:
        self.assertEqual(self.make(days=730).name, "monitoring")

    def test_the_web_cannot_backdate_start_or_rekey_a_token(self) -> None:
        self.make()
        for statement in (
            "insert into api_token (name, level, token_hash, prefix, created_by, expires_at, "
            "created_at) values ('probe', 'read', repeat('x', 32)::bytea, 'hap_aaaaaaaa', "
            "'admin', now(), now() - interval '1 year')",
            "insert into api_token (name, level, token_hash, prefix, created_by, expires_at, "
            "valid_from) values ('probe', 'read', repeat('x', 32)::bytea, 'hap_aaaaaaaa', "
            "'admin', now() + interval '10 years', now() + interval '9 years')",
            "update api_token set valid_from = now() + interval '1 year'",
            "update api_token set created_at = now()",
            "update api_token set token_hash = token_hash",
            "update api_token set level = 'write'",
            "update api_token set clusters = '{}'",
        ):
            with (
                self.subTest(statement=statement),
                self.assertRaises(psycopg.errors.InsufficientPrivilege),
            ):
                self.web(statement)

    def test_a_token_made_has_its_life_begin_when_it_was_made(self) -> None:
        made = self.make()
        self.assertEqual(made.valid_from, made.created_at)

    def test_extending_keeps_the_key_and_the_life_begins_again(self) -> None:
        digest = os.urandom(32)
        self.make(token_hash=digest, days=30)
        self.lived("20 days", "10 days")
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            before = db.api_token_by_hash(connection, digest)
            extended = db.extend_api_token(connection, self.token_id, days=730)
            connection.commit()
            after = db.api_token_by_hash(connection, digest)
        self.assertIsNotNone(before)
        self.assertIsNotNone(extended)
        assert before is not None and extended is not None  # noqa: S101 - narrows for mypy
        self.assertEqual(after, extended)
        self.assertGreater(extended.valid_from, before.valid_from)
        self.assertEqual(extended.created_at, before.created_at)
        self.assertEqual(extended.expires_at - extended.valid_from, timedelta(days=730))
        self.assertEqual(
            (extended.id, extended.prefix, extended.level), (before.id, before.prefix, before.level)
        )

    def test_a_token_that_has_ended_is_extended(self) -> None:
        digest = os.urandom(32)
        self.make(token_hash=digest, days=30)
        self.lived("40 days", "-10 days")
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            extended = db.extend_api_token(connection, self.token_id, days=365)
            connection.commit()
        self.assertIsNotNone(extended)
        assert extended is not None  # noqa: S101 - narrows for mypy
        self.assertGreater(extended.expires_at, datetime.now(UTC))

    def test_no_such_token_is_none(self) -> None:
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            self.assertIsNone(db.extend_api_token(connection, 0, days=30))

    def test_a_token_in_use_is_never_extended_to_an_earlier_end(self) -> None:
        """Review 26-10-31, P2-1: 30 days on a token with a year left ended it sooner."""

        self.make(days=365)
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            with self.assertRaises(db.TokenRunsLonger):
                db.extend_api_token(connection, self.token_id, days=30)
            connection.rollback()
        for statement in (
            "update api_token set expires_at = expires_at - interval '1 day'",
            "update api_token set expires_at = expires_at",
        ):
            with (
                self.subTest(statement=statement),
                self.assertRaises(psycopg.errors.CheckViolation),
            ):
                self.web(statement)
        self.web("update api_token set expires_at = expires_at + interval '1 day'")

    def test_a_revoked_token_is_not_extended(self) -> None:
        self.make()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            db.revoke_api_token(connection, self.token_id, by="admin")
            connection.commit()
            before = db.api_tokens(connection)[0]
            with self.assertRaises(db.TokenRevoked):
                db.extend_api_token(connection, self.token_id, days=30)
            connection.rollback()
            self.assertEqual(db.api_tokens(connection)[0], before)
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.web("update api_token set expires_at = now() + interval '30 days'")

    def test_an_extension_reaches_at_most_two_years_from_now(self) -> None:
        self.make()
        self.lived("300 days", "65 days")
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            with self.assertRaises(psycopg.errors.CheckViolation):
                db.extend_api_token(connection, self.token_id, days=731 + 366)
            connection.rollback()
        # Two years from the original start would have been too soon; from now it is not.
        self.web("update api_token set expires_at = statement_timestamp() + interval '2 years'")
        for statement in (
            "update api_token set expires_at = now() + interval '2 years 1 day'",
            "update api_token set expires_at = now() - interval '1 day'",
            "update api_token set expires_at = now()",
        ):
            with (
                self.subTest(statement=statement),
                self.assertRaises(psycopg.errors.CheckViolation),
            ):
                self.web(statement)

    def test_a_revocation_is_final(self) -> None:
        self.make()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            self.assertTrue(db.revoke_api_token(connection, self.token_id, by="admin"))
            self.assertFalse(db.revoke_api_token(connection, self.token_id, by="admin"))
            self.assertFalse(db.revoke_api_token(connection, 0, by="admin"))
            connection.commit()
        for statement in (
            "update api_token set revoked_at = null, revoked_by = null",
            "update api_token set revoked_at = now() + interval '1 year'",
            "update api_token set revoked_by = 'someone-else'",
        ):
            with (
                self.subTest(statement=statement),
                self.assertRaises(psycopg.errors.CheckViolation),
            ):
                self.web(statement)

    def test_a_token_in_use_is_revoked_before_it_is_removed(self) -> None:
        self.make()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            with self.assertRaises(db.TokenInUse):
                db.delete_api_token(connection, self.token_id)
            connection.rollback()
            db.revoke_api_token(connection, self.token_id, by="admin")
            self.assertTrue(db.delete_api_token(connection, self.token_id))
            self.assertFalse(db.delete_api_token(connection, self.token_id))
            connection.commit()

    def test_an_expired_token_may_be_removed(self) -> None:
        self.make()
        self.lived("2 days", "-1 day")
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            self.assertTrue(db.delete_api_token(connection, self.token_id))
            connection.commit()

    def test_a_use_is_written_at_most_once_a_minute(self) -> None:
        made = self.make()
        with self.connect("HAPRION_UI_TEST_WEB_ROLE") as connection:
            db.touch_api_token(connection, made.id, "192.0.2.7")
            connection.commit()
            db.touch_api_token(connection, made.id, "198.51.100.9")
            connection.commit()
            token = db.api_tokens(connection)[0]
        self.assertEqual(token.last_used_from, "192.0.2.7")
        self.assertIsNotNone(token.last_used_at)

    def test_a_restore_revokes_the_active_tokens_the_replaced_database_did_not_have(self) -> None:
        """Review 26-10-31, P2-1: the statement `haprion-backup restore` runs after a restore."""

        from tests.test_platform_backup import SCRIPT, revoke_statement

        statement = revoke_statement(SCRIPT.read_text()).replace(":'kept'", "%(kept)s")
        self.make("stays", token_hash=b"s" * 32)
        self.make("revived", token_hash=b"r" * 32)
        self.make("late", token_hash=b"l" * 32)
        self.make("old", token_hash=b"o" * 32)
        self.lived("2 days", "-1 day", "late")
        with self.connect() as connection:
            connection.execute(
                "update api_token set revoked_at = now(), revoked_by = 'admin' where name = 'old'"
            )
            connection.commit()

        kept = f"{(b's' * 32).hex()},00"
        with self.connect() as connection:
            revoked = [row[0] for row in connection.execute(statement, {"kept": kept})]
            connection.commit()
            again = list(connection.execute(statement, {"kept": kept}))
            connection.commit()
            rows = {
                row[0]: (row[1], row[2])
                for row in connection.execute(
                    "select name, revoked_at is not null, revoked_by from api_token"
                )
            }
            audited = connection.execute(
                "select actor, detail from audit_event where action = 'api_tokens_revoked'"
            ).fetchall()
        self.assertEqual(revoked, ["revived"])
        self.assertEqual(again, [], "a second run revokes nothing and writes nothing")
        self.assertEqual(rows["stays"], (False, None))
        self.assertEqual(rows["revived"], (True, "restore"))
        self.assertEqual(rows["old"], (True, "admin"), "an earlier revocation is left alone")
        self.assertEqual(rows["late"], (False, None), "an expired token is not revoked")
        ((actor, detail),) = audited
        self.assertEqual(actor, "haprion-backup")
        self.assertEqual(detail["tokens"], ["revived"])

    def test_with_nothing_active_before_every_active_restored_token_is_revoked(self) -> None:
        from tests.test_platform_backup import SCRIPT, revoke_statement

        statement = revoke_statement(SCRIPT.read_text()).replace(":'kept'", "%(kept)s")
        self.make("one", token_hash=b"1" * 32)
        self.make("two", token_hash=b"2" * 32)
        with self.connect() as connection:
            revoked = [row[0] for row in connection.execute(statement, {"kept": ""})]
            connection.commit()
        self.assertEqual(revoked, ["one", "two"])

    def test_the_worker_and_the_poller_cannot_read_a_token(self) -> None:
        for role in ("HAPRION_UI_TEST_WORKER_ROLE", "HAPRION_UI_TEST_POLLER_ROLE"):
            with (
                self.subTest(role=role),
                self.connect(role) as connection,
                self.assertRaises(psycopg.errors.InsufficientPrivilege),
            ):
                connection.execute("select name from api_token")
