from __future__ import annotations

import hashlib
import io
import json
import shutil
import socket
import struct
import tempfile
import threading
import time
import unittest
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock
from uuid import uuid4

from haprion import (
    exit_codes,
    keyring_package,
    node_package,
    node_restore,
    restore_fetch,
    vpatch_engine_package,
)
from haprion.cli import node_restore_ask, node_restore_helper
from haprion.cli.node_restore_helper import (
    DISCARD,
    PREPARE,
    PREVIEW,
    RUN,
    STATUS,
    ParameterProblem,
)
from haprion.node_restore import Clock
from tests.contract_schema import assert_contract
from tests.restore_fixture import build
from tests.test_node_restore import (
    CLUSTER,
    FINGERPRINT,
    INSPECTED,
    PUBLISH_ROOT,
    TARGET_KEY,
    VERSION,
    FakeSession,
)

RUN_ID = "r260101-0000abcd"
TEST = {"hostname": "node-test", "address": "192.0.2.29/24", "vip": "198.51.100.254/32"}
COMMANDS = {
    PREPARE: "haprion-node-restore-prepare",
    PREVIEW: "haprion-node-restore-preview",
    RUN: "haprion-node-restore",
    DISCARD: "haprion-node-restore-discard",
    STATUS: "haprion-node-restore-status",
}


class HelperTest(unittest.TestCase):
    def setUp(self) -> None:
        work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, work)
        self.backups = work / "backups"
        (self.backups / "node-a").mkdir(parents=True)
        shutil.move(build(work), self.backups / "node-a" / f"{VERSION}.tar.gz")
        self.root = work / "runs"
        self.certificates = work / "certificates"
        self.lock_root = work / "locks"
        FakeSession.calls = []
        FakeSession.answers = {"inspect": dict(INSPECTED)}
        self.silent = {"192.0.2.29", "192.0.2.21"}
        self.access = node_restore.FetchAccess(lambda *_: None, lambda *_: None)
        carried = work / "haprion-node.deb"
        carried.write_bytes(b"the release's node package")
        self.package = node_package.ReleasePackage(
            path=carried,
            version="0.1.0+git20261009120000.0123456789ab",
            commit="0123456789ab" + "0" * 28,
            sha256=hashlib.sha256(carried.read_bytes()).hexdigest(),
        )
        # The node package depends on it; a release carries it (B339).
        key = work / "haprion-archive-keyring.deb"
        key.write_bytes(b"the release's repository key package")
        keyring = keyring_package.ReleasePackage(
            path=key, version="2026.10.17", sha256=hashlib.sha256(key.read_bytes()).hexdigest()
        )
        patch = mock.patch.object(keyring_package, "release_package", return_value=keyring)
        patch.start()
        self.addCleanup(patch.stop)
        # And on virtual patching's engine (B628).
        second = work / "haprion-vpatch-spoa.deb"
        second.write_bytes(b"the release's virtual patching engine package")
        patching = vpatch_engine_package.ReleasePackage(
            path=second, version="0.9.1-1", sha256=hashlib.sha256(second.read_bytes()).hexdigest()
        )
        patch = mock.patch.object(vpatch_engine_package, "release_package", return_value=patching)
        patch.start()
        self.addCleanup(patch.stop)

    def answering(self, address: str) -> bool:
        if address in self.silent and any(c[1]["op"] == "network" for c in FakeSession.calls):
            return True
        return address not in self.silent

    def engine(self) -> SimpleNamespace:
        """The real engine, with SSH, the host key scan and the clock replaced."""

        ticks = iter(range(10_000))
        return SimpleNamespace(
            node_of=node_restore.node_of,
            archive_path=node_restore.archive_path,
            read_json=node_restore.read_json,
            run_directory=node_restore.run_directory,
            discard=node_restore.discard,
            sent_files=node_restore.sent_files,
            fetch_access_for=lambda _policy: self.access,
            lazy_fetch_access=lambda _load: self.access,
            status=node_restore.status,
            sweep=node_restore.sweep,
            prepare=partial(node_restore.prepare, source_of=lambda _: "192.0.2.7"),
            preview=partial(
                node_restore.preview,
                scan=lambda _: TARGET_KEY,
                fingerprint_of=lambda key: FINGERPRINT if key == TARGET_KEY else "SHA256:x",
                answering=self.answering,
                session_for=FakeSession,  # type: ignore[arg-type]
                package_of=lambda: self.package,
            ),
            run=partial(
                node_restore.run,
                answering=self.answering,
                clock=Clock(now=lambda: float(next(ticks)), sleep=lambda _: None),
                session_for=FakeSession,  # type: ignore[arg-type]
                package_of=lambda: self.package,
                lock_root=self.lock_root,
            ),
        )

    def ask(
        self,
        operation: str,
        parameters: dict[str, Any],
        *,
        cluster: str = "alpha",
        now: float | None = None,
        checked: bool = True,
    ) -> tuple[dict[str, Any], int]:
        request = (
            node_restore_helper.build_request(operation, cluster, str(uuid4()), parameters)
            if checked
            else json.dumps(
                {
                    "schema_version": 1,
                    "operation": operation,
                    "cluster": cluster,
                    "request_id": str(uuid4()),
                    "parameters": parameters,
                }
            )
        )
        policy = SimpleNamespace(
            backup_root=self.backups,
            publish_root=PUBLISH_ROOT,
            certificate_directory=lambda _cluster: self.certificates,
        )
        runtime = SimpleNamespace(cluster=lambda _cluster: CLUSTER)
        output = io.StringIO()
        with (
            mock.patch.object(node_restore_helper, "load_policy", return_value=policy),
            mock.patch.object(node_restore_helper, "load_runtime_config", return_value=runtime),
        ):
            code = node_restore_helper.main(
                [],
                run_root=self.root,
                input_stream=io.BytesIO(request.encode()),
                output_stream=output,
                error_stream=io.StringIO(),
                require_root=False,
                engine=self.engine(),
                now=time.time if now is None else (lambda: now),
            )
        return assert_contract(COMMANDS[operation], output.getvalue()), code

    def prepared(self, test: dict[str, str] | None = TEST) -> None:
        document, code = self.ask(
            PREPARE,
            {
                "run": RUN_ID,
                "node": "node-a",
                "archive": VERSION,
                "target": "192.0.2.120",
                "test": test,
            },
        )
        self.assertEqual((document["outcome"], code), ("done", 0), document)


class ThreeJobs(HelperTest):
    def test_prepare_answers_with_the_paste_line(self) -> None:
        document, code = self.ask(
            PREPARE,
            {
                "run": RUN_ID,
                "node": "node-a",
                "archive": VERSION,
                "target": "192.0.2.120",
                "test": TEST,
            },
        )
        self.assertEqual(code, 0)
        self.assertIn(f"haprion-restore-{RUN_ID}", document["result"]["paste"])
        self.assertEqual(document["result"]["mode"], "test")
        self.assertTrue((self.root / RUN_ID / "key").is_file())

    def test_a_run_that_exists_is_not_prepared_twice(self) -> None:
        self.prepared()
        document, code = self.ask(
            PREPARE,
            {
                "run": RUN_ID,
                "node": "node-a",
                "archive": VERSION,
                "target": "192.0.2.120",
                "test": TEST,
            },
        )
        self.assertEqual((document["outcome"], code), ("blocked", 75))
        self.assertIn("already exists", document["error"]["message"])

    def test_preview_done_and_blocked_are_both_in_contract(self) -> None:
        self.prepared()
        document, code = self.ask(PREVIEW, {"run": RUN_ID, "fingerprint": FINGERPRINT})
        self.assertEqual((document["outcome"], code), ("done", 0))
        self.assertEqual(document["result"]["plan"]["hostname"], "node-test")
        self.silent.discard("192.0.2.29")
        document, code = self.ask(PREVIEW, {"run": RUN_ID, "fingerprint": FINGERPRINT})
        self.assertEqual((document["outcome"], code), ("blocked", 75))
        self.assertTrue(document["result"]["problems"])

    def test_a_wrong_fingerprint_is_blocked_without_a_plan(self) -> None:
        self.prepared()
        document, code = self.ask(PREVIEW, {"run": RUN_ID, "fingerprint": "SHA256:" + "B" * 43})
        self.assertEqual((document["outcome"], code), ("blocked", 75))
        self.assertIsNone(document["result"])
        self.assertEqual(FakeSession.calls, [])

    def test_the_run_is_in_contract_and_carries_no_hashes(self) -> None:
        self.prepared()
        self.ask(PREVIEW, {"run": RUN_ID, "fingerprint": FINGERPRINT})
        FakeSession.answers["network"] = {
            "ok": True,
            "rollback_unit": "u",
            "steps": [],
            "warnings": [],
        }
        document, code = self.ask(RUN, {"run": RUN_ID, "confirm": "node-test"})
        self.assertEqual((document["outcome"], code), ("done", 0), document)
        self.assertEqual(document["result"]["address"], "192.0.2.29")
        self.assertNotIn("$y$", json.dumps(document))

    def test_the_node_is_told_of_the_cluster_s_lists_and_patches(self) -> None:
        """26-12-22: the interface's restore left the blocklists out, and the node refused
        the configuration that loads them."""

        for name, content in (
            ("blocklists/crowdsec.lst", b"192.0.2.0/24\n"),
            ("vpatch/rules.conf", b"SecRule A\n"),
        ):
            (self.certificates / name).parent.mkdir(parents=True)
            (self.certificates / name).write_bytes(content)
        self.prepared()
        self.ask(PREVIEW, {"run": RUN_ID, "fingerprint": FINGERPRINT})
        FakeSession.answers["network"] = {"ok": True, "rollback_unit": "u"}
        document, code = self.ask(RUN, {"run": RUN_ID, "confirm": "node-test"})
        self.assertEqual((document["outcome"], code), ("done", 0), document)
        finish = next(call[1] for call in FakeSession.calls if call[1]["op"] == "finish")
        self.assertEqual((finish["blocklists"], finish["vpatch"]), (["crowdsec"], True))

    def test_keys_that_would_not_come_out_are_said_in_a_document_that_keeps_its_contract(
        self,
    ) -> None:
        def refuse(*_: object) -> None:
            raise restore_fetch.FetchAccessError("the lock is busy")

        self.access = node_restore.FetchAccess(lambda *_: None, refuse)
        self.prepared()
        self.ask(PREVIEW, {"run": RUN_ID, "fingerprint": FINGERPRINT})
        FakeSession.answers["network"] = {"ok": True, "rollback_unit": "u"}
        document, code = self.ask(RUN, {"run": RUN_ID, "confirm": "node-test"})
        self.assertEqual((document["outcome"], code), ("done", 0), document)
        said = document["result"]["sessions"]["finish"]["warnings"]
        self.assertIn("still out", said[-1])
        status, _code = self.ask(STATUS, {"run": RUN_ID})
        self.assertIn("still out", status["result"]["result"]["sessions"]["finish"]["warnings"][-1])

    def test_a_rolled_back_run_is_failed_with_the_field(self) -> None:
        self.prepared()
        self.ask(PREVIEW, {"run": RUN_ID, "fingerprint": FINGERPRINT})
        FakeSession.answers["network"] = {"ok": True, "rollback_unit": "u"}
        self.answering = lambda address: address == "192.0.2.120"  # type: ignore[method-assign]
        document, code = self.ask(RUN, {"run": RUN_ID, "confirm": "node-test"})
        self.assertEqual((document["outcome"], code), ("failed", 1))
        self.assertTrue(document["result"]["rolled_back"])
        self.assertEqual(document["error"]["code"], "restore_failed")

    def test_the_overwrite_ticks_reach_the_engine_through_the_helper(self) -> None:
        """What the web sends passes the protocol layer too, not only `validate` (job 1092)."""

        self.prepared()
        self.ask(PREVIEW, {"run": RUN_ID, "fingerprint": FINGERPRINT})
        FakeSession.answers["network"] = {"ok": True, "rollback_unit": "u"}
        document, code = self.ask(
            RUN,
            {
                "run": RUN_ID,
                "confirm": "node-test",
                "backup_failed_ok": True,
                "break_traffic": False,
            },
        )
        self.assertEqual((document["outcome"], code), ("done", 0), document)

    def test_a_run_of_another_cluster_is_refused(self) -> None:
        self.prepared()
        request = node_restore_helper.build_request(
            PREVIEW, "beta", str(uuid4()), {"run": RUN_ID, "fingerprint": FINGERPRINT}
        )
        output = io.StringIO()
        with (
            mock.patch.object(
                node_restore_helper,
                "load_policy",
                return_value=SimpleNamespace(backup_root=self.backups, publish_root=PUBLISH_ROOT),
            ),
            mock.patch.object(
                node_restore_helper,
                "load_runtime_config",
                return_value=SimpleNamespace(cluster=lambda _c: CLUSTER),
            ),
        ):
            code = node_restore_helper.main(
                [],
                run_root=self.root,
                input_stream=io.BytesIO(request.encode()),
                output_stream=output,
                error_stream=io.StringIO(),
                require_root=False,
                engine=self.engine(),
            )
        self.assertEqual(code, 75)
        self.assertIn("belongs to cluster alpha", output.getvalue())


class Discard(HelperTest):
    def test_discard_removes_the_run_and_says_so(self) -> None:
        self.prepared()
        document, code = self.ask(DISCARD, {"run": RUN_ID})
        self.assertEqual((document["outcome"], code), ("done", 0))
        self.assertEqual(document["result"], {"run": RUN_ID, "removed": True})
        self.assertFalse((self.root / RUN_ID).exists())
        # Already gone - swept, or discarded twice: nothing to remove, still done.
        document, code = self.ask(DISCARD, {"run": RUN_ID})
        self.assertEqual(document["result"]["removed"], False)

    def test_a_run_of_another_cluster_is_not_discarded(self) -> None:
        self.prepared()
        document, code = self.ask(DISCARD, {"run": RUN_ID}, cluster="beta")
        self.assertEqual((document["outcome"], code), ("blocked", 75))
        self.assertTrue((self.root / RUN_ID).is_dir())

    def test_a_step_past_the_hour_is_refused_in_words_then_swept(self) -> None:
        self.prepared()
        after = time.time() + node_restore.START_WINDOW + 60
        document, code = self.ask(PREVIEW, {"run": RUN_ID, "fingerprint": FINGERPRINT}, now=after)
        self.assertEqual((document["outcome"], code), ("blocked", 75))
        self.assertIn("has expired", document["error"]["message"])
        self.assertFalse((self.root / RUN_ID).exists())

    def test_every_call_sweeps_the_runs_past_their_hour(self) -> None:
        self.prepared()
        other = "r260101-0000beef"
        document, _code = self.ask(
            PREPARE,
            {
                "run": other,
                "node": "node-a",
                "archive": VERSION,
                "target": "192.0.2.120",
                "test": TEST,
            },
            now=time.time() + node_restore.START_WINDOW + 60,
        )
        self.assertEqual(document["outcome"], "done")
        # The first run's hour is past by the second call's clock; the second is new.
        self.assertFalse((self.root / RUN_ID).exists())
        self.assertTrue((self.root / other).is_dir())

    def test_a_run_id_the_helper_refuses_is_answered_with_a_document(self) -> None:
        # Review 26-10-24, 06-10: the request is read, so the refusal is bound to it.
        document, code = self.ask(DISCARD, {"run": "../runs"}, checked=False)
        self.assertEqual((document["outcome"], code), ("failed", exit_codes.USAGE))
        self.assertEqual(document["error"]["code"], "bad_input")
        self.assertIn("run ID", document["error"]["message"])


class Status(HelperTest):
    def test_each_standing_is_in_contract(self) -> None:
        document, code = self.ask(STATUS, {"run": RUN_ID})
        self.assertEqual((document["outcome"], code), ("blocked", 75))
        self.assertIn("no restore run", document["error"]["message"])
        self.prepared()
        document, _code = self.ask(STATUS, {"run": RUN_ID})
        self.assertEqual(document["result"], {"run": RUN_ID, "state": "not_started"})
        self.ask(PREVIEW, {"run": RUN_ID, "fingerprint": FINGERPRINT})
        FakeSession.answers["network"] = {"ok": True, "rollback_unit": "u"}
        carried, _code = self.ask(RUN, {"run": RUN_ID, "confirm": "node-test"})
        document, code = self.ask(STATUS, {"run": RUN_ID})
        self.assertEqual((document["outcome"], code), ("done", 0))
        self.assertEqual(document["result"]["state"], "finished")
        self.assertEqual(document["result"]["result"], carried["result"])

    def test_a_run_of_another_cluster_is_not_read(self) -> None:
        self.prepared()
        document, code = self.ask(STATUS, {"run": RUN_ID}, cluster="beta")
        self.assertEqual((document["outcome"], code), ("blocked", 75))
        self.assertIn("belongs to cluster alpha", document["error"]["message"])


class Parameters(unittest.TestCase):
    def test_each_operation_takes_exactly_its_keys(self) -> None:
        with self.assertRaises(ParameterProblem):
            node_restore_helper.validate(PREVIEW, {"run": RUN_ID})
        with self.assertRaises(ParameterProblem):
            node_restore_helper.validate(RUN, {"run": RUN_ID, "confirm": "x", "force": True})

    def test_values_are_held_to_their_patterns(self) -> None:
        good = {
            "run": RUN_ID,
            "node": "node-a",
            "archive": VERSION,
            "target": "192.0.2.1",
            "test": None,
        }
        node_restore_helper.validate(PREPARE, good)
        for key, value in (
            ("run", "../x"),
            ("archive", "../node-b/x"),
            ("target", "node-a.example.com"),
            ("test", {"hostname": "x", "address": "192.0.2.29", "vip": "198.51.100.1/32"}),
            (
                "test",
                {"hostname": "Bad_Name", "address": "192.0.2.29/24", "vip": "198.51.100.1/32"},
            ),
        ):
            with self.assertRaises(ParameterProblem, msg=f"{key}={value!r}"):
                node_restore_helper.validate(PREPARE, {**good, key: value})
        with self.assertRaises(ParameterProblem):
            node_restore_helper.validate(PREVIEW, {"run": RUN_ID, "fingerprint": "SHA256:short"})

    def test_the_fingerprint_is_read_out_of_the_line_the_console_printed(self) -> None:
        bare = "SHA256:" + "Ab+/" * 10 + "Ab+"
        line = f"256 {bare} root@node-test (ED25519)"
        self.assertEqual(node_restore_helper.fingerprint_in(line), bare)
        self.assertEqual(node_restore_helper.fingerprint_in(f"  {bare}\n"), bare)
        # Nothing that looks like one: given back as typed, for validate to refuse.
        self.assertEqual(node_restore_helper.fingerprint_in(" SHA256:short "), "SHA256:short")
        # One character too many is not a fingerprint with a tail.
        self.assertEqual(node_restore_helper.fingerprint_in(bare + "A"), bare + "A")

    def test_the_overwrite_ticks_are_optional_booleans(self) -> None:
        """B183: a request from before Overwrite node is exactly what it was."""

        prepare = {
            "run": RUN_ID,
            "node": "node-a",
            "archive": "2026-01-01_04-00-00",
            "target": "192.0.2.21",
            "test": None,
        }
        node_restore_helper.validate(PREPARE, prepare)
        self.assertEqual(node_restore_helper.mode_of(prepare), "new_vm")
        self.assertEqual(node_restore_helper.mode_of({**prepare, "test": TEST}), "test")
        # B184: as the node is one request; the preview says which case it is.
        with self.assertRaises(ParameterProblem):
            node_restore_helper.validate(PREPARE, {**prepare, "overwrite": True})
        run = {"run": RUN_ID, "confirm": "node-a"}
        node_restore_helper.validate(RUN, run)
        node_restore_helper.validate(RUN, {**run, "backup_failed_ok": True, "break_traffic": False})
        with self.assertRaises(ParameterProblem):
            node_restore_helper.validate(RUN, {**run, "break_traffic": 1})
        with self.assertRaises(ParameterProblem):
            node_restore_helper.validate(
                PREVIEW, {"run": RUN_ID, "fingerprint": "x", "overwrite": True}
            )

    def test_an_empty_fingerprint_is_the_node_itself(self) -> None:
        node_restore_helper.validate(PREVIEW, {"run": RUN_ID, "fingerprint": ""})
        with self.assertRaises(ParameterProblem):
            node_restore_helper.validate(PREVIEW, {"run": RUN_ID, "fingerprint": "SHA256:short"})

    def test_the_helper_takes_no_arguments_and_runs_as_root(self) -> None:
        self.assertEqual(node_restore_helper.main(["x"], error_stream=io.StringIO()), 64)


class Ask(unittest.TestCase):
    def test_an_absent_socket_is_a_dependency_failure_in_contract(self) -> None:
        request = node_restore_helper.build_request(
            PREVIEW, "alpha", str(uuid4()), {"run": RUN_ID, "fingerprint": FINGERPRINT}
        )
        output = io.StringIO()
        code = node_restore_ask.main(
            [],
            input_stream=io.BytesIO(request.encode()),
            output_stream=output,
            error_stream=io.StringIO(),
            socket_path="/nonexistent/node-restore.sock",
        )
        self.assertEqual(code, exit_codes.UNAVAILABLE)
        document = assert_contract("haprion-node-restore-preview", output.getvalue())
        self.assertEqual(document["error"]["code"], "dependency_unavailable")

    def busy(self, operation: str, parameters: dict[str, Any]) -> tuple[int, str]:
        """Ask a socket that resets the connection at once, as systemd does past MaxConnections."""

        work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, work)
        path = str(work / "busy.sock")
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(server.close)
        server.bind(path)
        server.listen(1)

        def drop() -> None:
            connection, _ = server.accept()
            connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            connection.close()

        dropper = threading.Thread(target=drop)
        dropper.start()
        request = node_restore_helper.build_request(operation, "alpha", str(uuid4()), parameters)
        output = io.StringIO()
        code = node_restore_ask.main(
            [],
            input_stream=io.BytesIO(request.encode()),
            output_stream=output,
            error_stream=io.StringIO(),
            socket_path=path,
            timeout=5,
        )
        dropper.join()
        return code, output.getvalue()

    def test_a_busy_socket_is_asked_again_later_for_status(self) -> None:
        code, output = self.busy(STATUS, {"run": RUN_ID})
        self.assertEqual(code, 75)
        document = assert_contract("haprion-node-restore-status", output)
        self.assertEqual(document["error"]["code"], "restore_busy")

    def test_a_busy_socket_is_blocked_for_a_step_that_acts(self) -> None:
        # Past the limit and dead look alike from here, so no document says
        # `restore_busy`: the exit is `blocked` and the worker, which knows the
        # request's receipt, decides.
        code, output = self.busy(DISCARD, {"run": RUN_ID})
        self.assertEqual((code, output), (75, ""))

    def test_a_step_is_bounded_by_its_session_not_by_systemd(self) -> None:
        # With Type=exec, TimeoutStartSec ends at the start; systemd does not
        # stop a running step, and is not asked to: a root step stopped midway
        # would skip its own roll-back (review 2026-09-28). The bound is the SSH
        # session's, and the client outlasts one session before it says so.
        unit = (
            Path(__file__).resolve().parents[1]
            / "install/platform/examples/haprion-node-restore-helper@.service.example"
        ).read_text()
        self.assertIn("Type=exec", unit)
        self.assertNotIn("\nRuntimeMaxSec=", unit)
        self.assertLess(node_restore.SESSION_TIMEOUT, node_restore_ask.TIMEOUT_SECONDS)
        # And the worker's 900 s job timeout is longer still (ui/.../operations.py).
        self.assertLess(node_restore_ask.TIMEOUT_SECONDS, 900)


if __name__ == "__main__":
    unittest.main()
