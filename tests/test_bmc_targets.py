"""The BMC targets as root keeps them: the account, the install and the sweep (B526, B536).

Real parts throughout: a registry and an exportable certificate made the way
the export tests make them, an installation key pair, and the fake BMC of
`test_bmc_redfish` over real TLS, which serves its own certificate until the
exportable one is installed on it.
"""

from __future__ import annotations

import contextlib
import fcntl
import functools
import json
import os
import stat
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest import mock

from haprion import bmc_redfish, bmc_targets, cert_registry, exit_codes
from haprion.bmc_targets import Root, TargetError
from haprion.config import BmcTarget, ConfigError, load_registry
from haprion.dns_profile_keys import generate, seal
from tests.test_bmc_redfish import PASSWORD, USER, FakeBmc, make_pair
from tests.test_cert_export import DEVICE, ExportableFixture

LOCAL = "127.0.0.1"


class TargetCase(ExportableFixture):
    def setUp(self) -> None:
        super().setUp()
        self.make_exportable()
        self.private, self.public = generate()
        old_cert, old_key = make_pair(self.root, "bmc-old")
        self.bmc = FakeBmc(self.root, old_cert, old_key)
        self.addCleanup(self.bmc.stop)
        self.old = bmc_redfish.pem_fingerprint(old_cert)
        self.current = bmc_redfish.pem_fingerprint(self.device.leaf.read_text())
        self.moment = datetime(2026, 11, 26, 3, 0, tzinfo=UTC)
        self.set_target(self.old)
        bmc_targets.write_account(
            LOCAL,
            self.public.key_id,
            self.sealed(),
            directory=self.root / "accounts",
        )

    def sealed(self, **overrides: str) -> bytes:
        fields = {
            "receiver_id": LOCAL,
            "username": USER,
            "password": PASSWORD,
            **overrides,
        }
        return bmc_targets.seal_account(self.public, **fields)

    def set_target(self, pinned: str) -> None:
        _policy, runtime = self.runtime()
        cert_registry.set_bmc_receiver(
            self.root / "certificates.yaml",
            receiver_id=LOCAL,
            target=BmcTarget(
                address=LOCAL, port=self.bmc.port, fingerprint_sha256=pinned, username="admin"
            ),
            certificate_id=DEVICE,
            runtime=runtime,
            require_secure=False,
            lock_path=self.lock,
        )

    def root_side(self) -> Root:
        _policy, runtime = self.runtime()
        return Root(
            runtime=runtime,
            registry_path=self.root / "certificates.yaml",
            private_keys=[self.private],
            accounts=self.root / "accounts",
            state=self.root / "state",
            live=self.live,
            store=self.store,
            require_secure=False,
            lock_path=self.lock,
        )

    def now(self) -> datetime:
        self.moment += timedelta(minutes=15)
        return self.moment

    def sweep(self, **installer: Any) -> dict[str, str]:
        return bmc_targets.sweep(
            self.root_side(),
            now=self.now,
            installer=functools.partial(bmc_redfish.install, wait=0.0, interval=0.0, **installer),
        )

    def pinned(self) -> str:
        registry = load_registry(self.root / "certificates.yaml", require_secure=False)
        return registry.bmcs[LOCAL].fingerprint_sha256

    def state(self) -> bmc_targets.TargetState:
        return bmc_targets.read_state(self.root / "state")[LOCAL]

    def uploads(self) -> int:
        return sum(1 for method, path, *_ in self.bmc.requests if path == bmc_redfish.UPLOAD)


class TheSweep(TargetCase):
    def test_a_bmc_serving_the_confirmed_certificate_gets_the_current_one_and_the_pin_moves(
        self,
    ) -> None:
        self.assertEqual(self.sweep(), {LOCAL: "installed"})

        self.assertEqual(bmc_redfish.served(LOCAL, self.bmc.port).fingerprint_sha256, self.current)
        self.assertEqual(self.pinned(), self.current)
        state = self.state()
        self.assertEqual(state.served_sha256, self.current)
        self.assertIsNotNone(state.answered_at)
        assert state.attempt is not None
        self.assertEqual(
            (state.attempt.by, state.attempt.outcome, state.attempt.fingerprint_sha256),
            ("timer", "done", self.current),
        )
        self.assertEqual(state.attempt.firmware, "X13SCL-IF 01.09.06")

    def test_install_now_on_a_bmc_that_serves_the_certificate_sends_nothing(self) -> None:
        """26-11-29: it uploaded the same certificate again, and answered before the restart."""

        self.sweep()
        uploads, last = self.uploads(), self.state().attempt

        attempt = bmc_targets.install(
            self.root_side(),
            LOCAL,
            by="install_now",
            now=self.now,
            installer=functools.partial(bmc_redfish.install, wait=0.0, interval=0.0),
        )

        self.assertEqual((attempt.outcome, attempt.seconds), ("done", 0.0))
        self.assertIn("already serves this certificate; nothing was sent", attempt.message or "")
        self.assertEqual(self.uploads(), uploads)
        self.assertEqual(self.state().attempt, last)
        self.assertIsNone(self.state().installing)

    def test_a_bmc_that_serves_the_current_certificate_is_left_alone(self) -> None:
        self.sweep()
        uploads = self.uploads()

        self.assertEqual(self.sweep(), {LOCAL: "installed"})
        self.assertEqual(self.uploads(), uploads)

    def test_a_bmc_that_does_not_answer_is_no_fault_however_long(self) -> None:
        self.sweep()
        answered = self.state().answered_at
        self.bmc.stop()
        for _ in range(3):
            self.assertEqual(self.sweep(), {LOCAL: "installed"})
        state = self.state()
        self.assertEqual(state.answered_at, answered)
        self.assertNotEqual(state.checked_at, answered)

    def test_a_bmc_off_before_its_first_install_is_waiting(self) -> None:
        self.bmc.stop()
        self.assertEqual(self.sweep(), {LOCAL: "waiting"})
        self.assertIsNone(self.state().attempt)

    def test_an_install_that_ended_while_the_sweep_waited_is_not_done_again(self) -> None:
        """Review 26-11-29, Å04: the sweep decided outside the lock and uploaded a second time.

        A job's install (after an issue, Install now) holds the lock when the
        sweep has decided to install; it ends, failed here, before the sweep
        gets the lock.
        """

        self.bmc.upload_answer = (
            400,
            {
                "error": {
                    "@Message.ExtendedInfo": [{"Message": "SSL certificate validation failed."}]
                }
            },
        )
        real_lock = bmc_targets.install_lock
        held_by_a_job: list[bool] = []

        @contextlib.contextmanager
        def a_job_finishes_first(directory: Path, *, wait: bool = True) -> Iterator[None]:
            if wait and not held_by_a_job:
                held_by_a_job.append(True)
                bmc_targets.install(
                    self.root_side(),
                    LOCAL,
                    by="install_now",
                    now=self.now,
                    installer=functools.partial(bmc_redfish.install, wait=0.0, interval=0.0),
                )
            with real_lock(directory, wait=wait):
                yield

        with mock.patch.object(bmc_targets, "install_lock", a_job_finishes_first):
            said = self.sweep()

        self.assertEqual(held_by_a_job, [True])
        self.assertEqual(said, {LOCAL: "failed"})
        self.assertEqual(self.uploads(), 1)
        state = self.state()
        assert state.attempt is not None
        self.assertEqual(state.attempt.by, "install_now")

    def test_a_state_file_moved_aside_is_read_as_none_and_written_again_by_the_sweep(self) -> None:
        """The manual's advice for a state file the next release refuses: nothing but the record is lost."""

        self.bmc.upload_answer = (
            400,
            {
                "error": {
                    "@Message.ExtendedInfo": [{"Message": "SSL certificate validation failed."}]
                }
            },
        )
        self.assertEqual(self.sweep(), {LOCAL: "failed"})
        state_file = self.root / "state" / bmc_targets.STATE_FILE
        state_file.rename(state_file.with_name(state_file.name + ".old"))

        self.assertEqual(bmc_targets.read_state(self.root / "state"), {})
        self.assertEqual(bmc_targets.status(None, current=self.current, pinned=self.old), "unknown")
        self.assertFalse(state_file.exists())
        # The sweep asks the BMC again, records it, and tries the install it no longer remembers failing.
        self.assertEqual(self.sweep(), {LOCAL: "failed"})
        self.assertTrue(state_file.is_file())
        self.assertEqual(self.uploads(), 2)
        self.assertIsNotNone(self.state().checked_at)

    def test_a_failed_install_is_said_and_not_tried_again_until_asked(self) -> None:
        self.bmc.upload_answer = (
            400,
            {
                "error": {
                    "@Message.ExtendedInfo": [{"Message": "SSL certificate validation failed."}]
                }
            },
        )
        self.assertEqual(self.sweep(), {LOCAL: "failed"})
        state = self.state()
        assert state.attempt is not None
        self.assertEqual((state.attempt.outcome, state.attempt.code), ("failed", "refused"))
        self.assertIn("SSL certificate validation failed.", state.attempt.message or "")
        self.assertEqual(self.pinned(), self.old)

        self.assertEqual(self.sweep(), {LOCAL: "failed"})
        self.assertEqual(self.uploads(), 1)

        self.bmc.upload_answer = (200, {})
        attempt = bmc_targets.install(
            self.root_side(),
            LOCAL,
            by="install_now",
            now=self.now,
            installer=functools.partial(bmc_redfish.install, wait=0.0, interval=0.0),
        )
        self.assertEqual(attempt.outcome, "done")
        self.assertEqual(self.sweep(), {LOCAL: "installed"})

    def test_a_bmc_serving_a_certificate_nobody_confirmed_is_sent_nothing(self) -> None:
        self.set_target("0" * 64)

        self.assertEqual(self.sweep(), {LOCAL: "untrusted"})
        self.assertEqual(self.bmc.requests, [])

    def test_a_job_does_not_wait_behind_another_install(self) -> None:
        """A job behind the timer's install of minutes would outlast its unit and say nothing."""

        with (
            bmc_targets.install_lock(self.root / "state"),
            self.assertRaises(TargetError) as refused,
        ):
            bmc_targets.install(
                self.root_side(),
                LOCAL,
                by="install_now",
                now=self.now,
                installer=functools.partial(bmc_redfish.install, wait=0.0, interval=0.0),
            )
        self.assertEqual(
            (refused.exception.code, refused.exception.exit_code),
            ("bmc_busy", exit_codes.BLOCKED),
        )
        self.assertEqual(self.bmc.requests, [])
        self.assertEqual(bmc_targets.read_state(self.root / "state"), {})

    def test_an_account_that_cannot_be_opened_fails_that_bmc_and_no_other(self) -> None:
        """A key replaced without the account entered again: said on the row, the sweep goes on."""

        bmc_targets.write_account(LOCAL, "0" * 16, self.sealed(), directory=self.root / "accounts")

        self.assertEqual(self.sweep(), {LOCAL: "failed"})

        attempt = self.state().attempt
        assert attempt is not None
        self.assertEqual((attempt.outcome, attempt.code), ("failed", "account_unreadable"))
        self.assertEqual(self.uploads(), 0)

    def test_a_bmc_that_answers_and_cannot_be_read_fails_that_bmc_and_no_other(self) -> None:
        """Review 26-11-27, BX02: a reading fault other than silence stopped the whole sweep."""

        def no_tls(address: str, port: int) -> bmc_redfish.Served:
            raise bmc_redfish.BmcError("tls_failed", f"{address}:{port} answered, but TLS failed")

        said = bmc_targets.sweep(self.root_side(), now=self.now, reader=no_tls)

        self.assertEqual(said, {LOCAL: "failed"})
        attempt = self.state().attempt
        assert attempt is not None
        self.assertEqual((attempt.outcome, attempt.code), ("failed", "reading_tls_failed"))
        self.assertEqual(self.uploads(), 0)
        #
        # Read again: the fault is over, and the install it held back is made.
        #
        self.assertEqual(self.sweep(), {LOCAL: "installed"})
        self.assertEqual(self.uploads(), 1)

    def test_an_upload_cut_off_is_a_failed_install_that_waits_for_install_now(self) -> None:
        """Review 26-11-27, BX01: it read as a BMC that was off, and was tried again for ever."""

        self.bmc.drop_upload = True
        self.assertEqual(self.sweep(), {LOCAL: "failed"})
        attempt = self.state().attempt
        assert attempt is not None
        self.assertEqual(attempt.code, "interrupted")
        self.bmc.drop_upload = False
        self.assertEqual(self.sweep(), {LOCAL: "failed"})
        self.assertEqual(self.uploads(), 1)

    def test_a_bmc_seen_serving_the_current_certificate_is_trusted_with_it(self) -> None:
        """Review 26-11-27, BX04: an install whose wait ran out kept the old pin, and the
        next renewal read as an untrusted BMC."""

        self.bmc.context = self.bmc._context(
            self.device.leaf.read_text(), self.device.leaf_key.read_text()
        )
        self.assertEqual(self.pinned(), self.old)

        self.assertEqual(self.sweep(), {LOCAL: "installed"})

        self.assertEqual(self.pinned(), self.current)
        self.assertEqual(self.uploads(), 0)

    def test_a_target_removed_during_the_sweep_is_passed_over(self) -> None:
        def removed_while_asked(address: str, port: int) -> bmc_redfish.Served:
            served = bmc_redfish.served(address, port)
            _policy, runtime = self.runtime()
            cert_registry.set_bmc_receiver(
                self.root / "certificates.yaml",
                receiver_id=LOCAL,
                target=None,
                runtime=runtime,
                require_secure=False,
                lock_path=self.lock,
            )
            return served

        said = bmc_targets.sweep(self.root_side(), now=self.now, reader=removed_while_asked)

        self.assertNotIn(LOCAL, said)
        self.assertEqual(self.uploads(), 0)

    def settling(self, *, writes: int) -> int:
        """Passes over a settled BMC whose registry is written on the first `writes` readings."""

        self.sweep()
        readings: list[str] = []

        def asked(address: str, port: int) -> bmc_redfish.Served:
            readings.append(address)
            if len(readings) <= writes:
                self.set_target(self.current)
            return bmc_redfish.served(address, port)

        said = bmc_targets.sweep_until_settled(self.root_side(), now=self.now, reader=asked)
        self.assertEqual(said, {LOCAL: "installed"})
        return len(readings)

    def test_a_registry_unchanged_by_the_pass_is_swept_once(self) -> None:
        self.assertEqual(self.settling(writes=0), 1)

    def test_a_registry_written_during_the_pass_is_swept_again(self) -> None:
        """Review 26-11-29, om-vända ÅR01: systemd drops a change while the pass runs."""

        self.assertEqual(self.settling(writes=1), 2)

    def test_a_registry_that_keeps_changing_is_swept_at_most_three_times(self) -> None:
        self.assertEqual(self.settling(writes=10), bmc_targets.PASSES)

    def test_the_pin_an_install_moves_gives_one_more_pass_that_sends_nothing(self) -> None:
        readings: list[str] = []

        def asked(address: str, port: int) -> bmc_redfish.Served:
            readings.append(address)
            return bmc_redfish.served(address, port)

        said = bmc_targets.sweep_until_settled(
            self.root_side(),
            now=self.now,
            reader=asked,
            installer=functools.partial(bmc_redfish.install, wait=0.0, interval=0.0),
        )
        self.assertEqual(said, {LOCAL: "installed"})
        self.assertEqual(len(readings), 2)
        self.assertEqual(self.uploads(), 1)
        self.assertEqual(self.pinned(), self.current)

    def test_the_state_file_is_read_and_written_one_writer_at_a_time(self) -> None:
        """The timer's reading outside the install lock and a job's attempt inside it."""

        self.sweep()
        state = self.root / "state"
        descriptor = os.open(state / bmc_targets.STATE_LOCK_FILE, os.O_RDWR)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            writer = threading.Thread(
                target=bmc_targets.forget, args=(LOCAL,), kwargs={"directory": state}
            )
            writer.start()
            writer.join(0.5)
            self.assertTrue(writer.is_alive())
            self.assertIn(LOCAL, bmc_targets.read_state(state))
        finally:
            os.close(descriptor)
        writer.join(5)
        self.assertFalse(writer.is_alive())
        self.assertNotIn(LOCAL, bmc_targets.read_state(state))

    def test_a_bmc_that_keeps_the_old_certificate_failed(self) -> None:
        self.bmc.keep_old_after_reset = True

        self.assertEqual(self.sweep(), {LOCAL: "failed"})
        assert self.state().attempt is not None
        self.assertEqual(self.state().attempt.code, "not_served")  # type: ignore[union-attr]


class TheAccount(TargetCase):
    def test_the_file_is_roots_alone_and_holds_no_password(self) -> None:
        path = self.root / "accounts" / f"{LOCAL}.json"
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertNotIn(PASSWORD, path.read_text())

    def test_a_box_opens_only_for_its_bmc(self) -> None:
        box = self.sealed()
        self.assertEqual(
            bmc_targets.open_account([self.private], self.public.key_id, box, receiver_id=LOCAL),
            (USER, PASSWORD),
        )
        other_private, _ = generate()
        for keys, key_id, receiver_id in (
            ([self.private], self.public.key_id, "192.0.2.9"),
            ([other_private], other_private.key_id, LOCAL),
            ([self.private], "f" * 16, LOCAL),
        ):
            with (
                self.subTest(receiver_id=receiver_id, key_id=key_id),
                self.assertRaises(TargetError) as refused,
            ):
                bmc_targets.open_account(keys, key_id, box, receiver_id=receiver_id)
            self.assertEqual(refused.exception.code, "account_unreadable")

    def test_a_box_sealed_before_b538_opens_for_the_bmc_at_its_address(self) -> None:
        old = seal(
            self.public,
            json.dumps(
                {
                    "schema_version": 1,
                    "certificate_id": DEVICE,
                    "address": LOCAL,
                    "key_id": self.public.key_id,
                    "username": USER,
                    "password": PASSWORD,
                }
            ).encode(),
        )
        self.assertEqual(
            bmc_targets.open_account([self.private], self.public.key_id, old, receiver_id=LOCAL),
            (USER, PASSWORD),
        )
        with self.assertRaises(TargetError):
            bmc_targets.open_account(
                [self.private], self.public.key_id, old, receiver_id="192.0.2.9"
            )

    def test_an_account_is_held_to_its_shape_before_it_is_sealed(self) -> None:
        for username, password in (
            ("", PASSWORD),
            (" admin", PASSWORD),
            (USER, ""),
            (USER, "a\nb"),
        ):
            with self.subTest(username=username), self.assertRaises(TargetError):
                bmc_targets.seal_account(
                    self.public, receiver_id=LOCAL, username=username, password=password
                )

    def test_a_target_without_an_account_is_said_as_such(self) -> None:
        bmc_targets.remove_account(LOCAL, directory=self.root / "accounts")
        with self.assertRaises(TargetError) as refused:
            bmc_targets.install(self.root_side(), LOCAL, by="install_now")
        self.assertEqual(refused.exception.code, "account_missing")


class TheListing(TargetCase):
    def listed(self, states: Any) -> dict[str, Any]:
        from haprion.cert_inventory import registry_result

        result = registry_result(
            load_registry(self.root / "certificates.yaml", require_secure=False),
            certificate_root=self.dist,
            renewed=frozenset(),
            now=datetime.now(UTC),
            live=self.live,
            store=self.store,
            bmc_state=bmc_targets.row_state(states),
        )
        bmc: dict[str, Any] = next(row for row in result["certificates"] if row["id"] == DEVICE)[
            "bmc"
        ]
        return bmc

    def test_the_row_carries_the_timers_reading_held_against_the_certificate(self) -> None:
        self.assertEqual(self.listed({})["status"], "unknown")
        self.sweep()
        row = self.listed(bmc_targets.read_state(self.root / "state"))
        self.assertEqual((row["status"], row["served_sha256"]), ("installed", self.current))
        self.assertEqual(row["attempt"]["outcome"], "done")
        self.assertEqual(row["fingerprint_sha256"], self.current)

    def test_a_state_file_that_cannot_be_read_leaves_every_bmc_unknown(self) -> None:
        self.assertEqual(self.listed(None)["status"], "unknown")


class TheInstallUnderWay(TargetCase):
    """Review 26-11-29, om-vända ÅR02: the row says *Installing* while the sweep installs."""

    def listed_while_installing(self, by_install_now: bool = False) -> list[str]:
        seen: list[str] = []

        def looked_at_meanwhile(*args: Any, **options: Any) -> bmc_redfish.Installed:
            state = self.state()
            assert state.installing is not None
            moment = datetime.fromisoformat(state.installing.since) + timedelta(minutes=1)
            seen.append(
                str(
                    bmc_targets.row_state({LOCAL: state}, now=moment)(
                        LOCAL, self.current, self.old
                    )["status"]
                )
            )
            seen.append(state.installing.by)
            return bmc_redfish.install(*args, wait=0.0, interval=0.0, **options)

        if by_install_now:
            bmc_targets.install(
                self.root_side(),
                LOCAL,
                by="install_now",
                now=self.now,
                installer=looked_at_meanwhile,
            )
        else:
            bmc_targets.sweep(self.root_side(), now=self.now, installer=looked_at_meanwhile)
        return seen

    def test_the_sweeps_install_is_said_while_it_runs_and_cleared_after(self) -> None:
        self.assertEqual(self.listed_while_installing(), ["installing", "timer"])
        self.assertIsNone(self.state().installing)
        written = json.loads((self.root / "state" / bmc_targets.STATE_FILE).read_text())
        self.assertNotIn("installing", written["targets"][LOCAL])

    def test_install_now_is_said_the_same_way(self) -> None:
        self.assertEqual(
            self.listed_while_installing(by_install_now=True), ["installing", "install_now"]
        )
        self.assertIsNone(self.state().installing)

    def test_a_failed_install_clears_the_mark(self) -> None:
        self.bmc.upload_answer = (
            400,
            {
                "error": {
                    "@Message.ExtendedInfo": [{"Message": "SSL certificate validation failed."}]
                }
            },
        )
        self.assertEqual(self.sweep(), {LOCAL: "failed"})
        self.assertIsNone(self.state().installing)

    def test_an_install_that_raises_clears_the_mark(self) -> None:
        def broken(*_args: Any, **_options: Any) -> bmc_redfish.Installed:
            raise RuntimeError("cut off")

        with self.assertRaises(RuntimeError):
            bmc_targets.install(
                self.root_side(), LOCAL, by="install_now", now=self.now, installer=broken
            )
        self.assertIsNone(self.state().installing)

    def test_a_mark_left_by_a_stopped_install_is_not_said_after_its_lifetime(self) -> None:
        since = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
        state = bmc_targets.TargetState(
            LOCAL,
            self.bmc.port,
            checked_at="2026-11-29T11:59:00Z",
            served_sha256=self.old,
            installing=bmc_targets.Installing(
                self.current, since="2026-11-29T12:00:00Z", by="timer"
            ),
        )
        said = functools.partial(bmc_targets.status, state, current=self.current, pinned=self.old)

        self.assertEqual(said(now=since + timedelta(minutes=14)), "installing")
        self.assertEqual(said(now=since + bmc_targets.INSTALLING_LIFETIME), "waiting")
        self.assertEqual(said(), "waiting")
        self.assertEqual(
            bmc_targets.status(state, current="0" * 64, pinned=self.old, now=since), "waiting"
        )

    def test_a_mark_an_install_left_is_cleared_once_the_bmc_serves_the_certificate(self) -> None:
        """Review 26-11-29, om-vända ÅS01: the install stopped after the BMC took it."""

        self.sweep()
        mark = bmc_targets.Installing(self.current, since="2026-11-29T12:00:00Z", by="install_now")
        bmc_targets._mark_installing(self.root_side(), LOCAL, mark)

        self.assertEqual(self.sweep(), {LOCAL: "installed"})
        self.assertIsNone(self.state().installing)

    def test_a_reading_beside_a_running_install_keeps_its_mark(self) -> None:
        mark = bmc_targets.Installing(self.current, since="2026-11-29T12:00:00Z", by="install_now")
        bmc_targets._mark_installing(self.root_side(), LOCAL, mark)
        target = load_registry(self.root / "certificates.yaml", require_secure=False).bmcs[LOCAL]

        bmc_targets._record(self.root_side(), LOCAL, target, None, self.old, self.now())

        self.assertEqual(self.state().installing, mark)


class TheFormBeforeB538(TargetCase):
    """B538 moved a certificate's BMC into the receivers; pass Å took the reader of the old form away."""

    def as_before_b538(self) -> None:
        """The registry, the account file and the state as 1.3.2 left them, keyed by DEVICE."""

        path = self.root / "certificates.yaml"
        document = cert_registry.read_document(path)
        receivers = dict(document["receivers"])
        fields = receivers.pop(LOCAL)
        entry = dict(document["certificates"][DEVICE])
        entry.pop("receivers")
        entry["bmc"] = {
            "address": LOCAL,
            "port": fields["port"],
            "fingerprint_sha256": fields["fingerprint_sha256"],
            "username": fields["username"],
        }
        document = {**document, "receivers": receivers}
        document["certificates"] = {**document["certificates"], DEVICE: entry}
        import yaml

        path.write_text(yaml.safe_dump(document, sort_keys=False))
        accounts = self.root / "accounts"
        (accounts / f"{LOCAL}.json").unlink()
        box = seal(
            self.public,
            json.dumps(
                {
                    "schema_version": 1,
                    "certificate_id": DEVICE,
                    "address": LOCAL,
                    "key_id": self.public.key_id,
                    "username": USER,
                    "password": PASSWORD,
                }
            ).encode(),
        )
        (accounts / f"{DEVICE}.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "certificate_id": DEVICE,
                    "key_id": self.public.key_id,
                    "ciphertext": __import__("base64").b64encode(box).decode(),
                }
            )
        )
        os.chmod(accounts / f"{DEVICE}.json", 0o600)
        bmc_targets.write_state(
            {
                DEVICE: bmc_targets.TargetState(
                    LOCAL, self.bmc.port, checked_at="2026-11-28T10:00:00Z"
                )
            },
            self.root / "state",
        )

    def test_the_form_before_b538_is_refused_and_names_the_way_up(self) -> None:
        """Pass Å (26-11-29): 1.3.3 and 1.3.4 moved it; their reader of it is gone."""

        self.as_before_b538()

        with self.assertRaises(ConfigError) as refused:
            load_registry(self.root / "certificates.yaml", require_secure=False)
        self.assertIn(
            f"certificates.{DEVICE}.bmc is the BMC in the form before", str(refused.exception)
        )
        self.assertIn("Upgrade to 1.3.4 first", str(refused.exception))
        with self.assertRaises(ConfigError):
            self.sweep()

    def test_a_bmc_that_carries_no_certificate_is_passed_over(self) -> None:
        _policy, runtime = self.runtime()
        cert_registry.set_bmc_receiver(
            self.root / "certificates.yaml",
            receiver_id=LOCAL,
            target=load_registry(self.root / "certificates.yaml", require_secure=False).bmcs[LOCAL],
            certificate_id=None,
            runtime=runtime,
            require_secure=False,
            lock_path=self.lock,
        )
        self.assertEqual(self.sweep(), {})
        self.assertEqual(self.bmc.requests, [])
        with self.assertRaises(TargetError) as refused:
            bmc_targets.install(self.root_side(), LOCAL, by="install_now")
        self.assertEqual(refused.exception.code, "no_certificate")
