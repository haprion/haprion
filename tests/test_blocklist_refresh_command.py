"""haprion-blocklist-refresh: one pass of the timer, against a manager in a scratch directory (B500)."""

from __future__ import annotations

import datetime as dt
import io
import json
from pathlib import Path
from typing import Any
from unittest import mock

from haprion import blocklist_refresh as refresh_pass
from haprion import blocklist_store, blocklists, cert_publish, exit_codes
from haprion.blocklist_store import Stored
from haprion.cli import blocklist_refresh as command
from tests.test_cert_publish import Fixture

NOW = dt.datetime(2026, 11, 10, 6, 0, tzinfo=dt.UTC)


class RefreshFixture(Fixture):
    def setUp(self) -> None:
        super().setUp()
        self.policy = self.write_config(self.keeper())
        self.definitions = self.root / "definitions"
        self.definitions.mkdir(mode=0o700)
        self.state = self.root / "state"
        self.body = b"192.0.2.0/24\n"
        self.failure: Exception | None = None
        self.deployed: list[str] = []
        self.answer = 0
        self.dies = False

    def define(self, name: str = "crowdsec", revision: int = 1, **fields: object) -> None:
        item = blocklists.definition(
            name=name,
            url="https://example.com/list.txt",
            every_hours=24,
            **fields,  # type: ignore[arg-type]
        )
        blocklist_store.write(
            Stored(definition=item, secret="", revision=revision),
            directory=self.definitions,
            require_secure=False,
        )

    def fetch(self, item: blocklists.Definition, secret: str) -> bytes:
        if self.failure is not None:
            raise self.failure
        return self.body

    def deployer(self, cluster: str) -> int:
        if self.dies:
            raise RuntimeError("the pass was stopped")
        self.deployed.append(cluster)
        return self.answer

    def refresh(self, *argv: str, now: dt.datetime = NOW) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        code = command.main(
            list(argv),
            policy_path=self.policy,
            output_stream=out,
            error_stream=err,
            require_secure=False,
            require_root=False,
            definitions=self.definitions,
            state=self.state,
            lock_path=self.root / "refresh.lock",
            deployer=self.deployer,
            fetch=self.fetch,
            now=now,
        )
        return code, out.getvalue(), err.getvalue()


class TheCommand(RefreshFixture):
    def test_a_new_list_is_written_for_the_cluster_and_deployed(self) -> None:
        self.define()

        code, out, err = self.refresh()

        self.assertEqual(code, exit_codes.OK, err)
        self.assertEqual((self.alpha / "blocklists" / "crowdsec.lst").read_bytes(), self.body)
        self.assertEqual(self.deployed, ["alpha"])
        self.assertIn("crowdsec: 1 entries", out)
        self.assertIn("deploy alpha: ok", out)

    def test_nothing_due_and_nothing_changed_deploys_nothing(self) -> None:
        self.define()
        self.refresh()

        code, out, _ = self.refresh(now=NOW + dt.timedelta(hours=1))

        self.assertEqual(code, exit_codes.OK)
        self.assertEqual(self.deployed, ["alpha"])

    def test_a_deploy_that_did_not_finish_is_tried_by_the_next_pass(self) -> None:
        self.define()
        self.answer = exit_codes.BLOCKED
        code, out, _ = self.refresh()
        self.assertEqual(code, exit_codes.FAILED)
        self.assertIn("deploy alpha: exit 75", out)

        self.answer = 0
        code, _, _ = self.refresh(now=NOW + dt.timedelta(minutes=10))

        self.assertEqual(code, exit_codes.OK)
        self.assertEqual(self.deployed, ["alpha", "alpha"])
        pending = json.loads((self.state / command.PENDING).read_text())
        self.assertEqual(pending, {"clusters": []})

    def test_a_pass_that_dies_after_a_file_was_written_leaves_the_cluster_pending(self) -> None:
        self.define()

        self.dies = True
        with self.assertRaises(RuntimeError):
            self.refresh()
        pending = json.loads((self.state / command.PENDING).read_text())
        self.assertEqual(pending, {"clusters": ["alpha"]})

        self.dies = False
        code, out, _ = self.refresh(now=NOW + dt.timedelta(minutes=10))

        self.assertEqual(code, exit_codes.OK)
        self.assertEqual(self.deployed, ["alpha"])
        self.assertIn("deploy alpha: ok", out)

    def test_a_cluster_with_a_broken_network_file_does_not_stop_the_others(self) -> None:
        self.policy = self.write_config(
            {"keeper.example": {"source": {"kind": "acme"}, "clusters": ["alpha", "beta"]}}
        )
        broken = self.root / "config" / "beta" / "managed" / "network.yaml"
        broken.parent.mkdir(parents=True)
        broken.write_text("networks: [this is not a network description\n", encoding="utf-8")
        self.define()

        code, out, _ = self.refresh()

        self.assertEqual(code, exit_codes.PARTIAL)
        self.assertEqual((self.alpha / "blocklists" / "crowdsec.lst").read_bytes(), self.body)
        self.assertFalse((self.beta / "blocklists").exists())
        self.assertEqual(self.deployed, ["alpha"])
        self.assertIn("beta: skipped, its network description could not be read", out)

    def test_a_cluster_whose_directory_cannot_be_prepared_does_not_stop_the_others(self) -> None:
        self.policy = self.write_config(
            {"keeper.example": {"source": {"kind": "acme"}, "clusters": ["alpha", "beta"]}}
        )
        self.define()
        original = cert_publish.cluster_target

        def target(root: Path, cluster_id: str) -> cert_publish.Target:
            if cluster_id == "beta":
                raise cert_publish.PublishError("target_missing", "the directory is not there")
            return original(root, cluster_id)

        with mock.patch.object(cert_publish, "cluster_target", target):
            code, out, _ = self.refresh()

        self.assertEqual(code, exit_codes.PARTIAL)
        self.assertEqual((self.alpha / "blocklists" / "crowdsec.lst").read_bytes(), self.body)
        self.assertEqual(self.deployed, ["alpha"])
        self.assertIn("beta: skipped, its certificate directory could not be prepared", out)

    def test_a_cluster_whose_file_cannot_be_written_does_not_stop_the_others(self) -> None:
        """Review 2026-12-22, V02: `alpha` comes first, and `beta` got nothing."""

        self.policy = self.write_config(
            {"keeper.example": {"source": {"kind": "acme"}, "clusters": ["alpha", "beta"]}}
        )
        self.define()
        self.alpha.mkdir(parents=True, mode=0o750)
        blocking = self.alpha / "blocklists"
        blocking.write_text("a file where the directory belongs\n")

        code, out, _ = self.refresh()

        self.assertEqual(code, exit_codes.PARTIAL)
        self.assertIn("alpha: skipped, its files could not be written", out)
        self.assertEqual((self.beta / "blocklists" / "crowdsec.lst").read_bytes(), self.body)
        self.assertEqual(self.deployed, ["beta"])

        blocking.unlink()
        code, _, _ = self.refresh(now=NOW + dt.timedelta(minutes=10))

        self.assertEqual((code, self.deployed), (exit_codes.OK, ["beta", "alpha"]))

    def test_an_unreadable_pending_file_deploys_every_cluster(self) -> None:
        self.state.mkdir()
        (self.state / command.PENDING).write_text("not json")

        answers = command.deploy((), ["alpha"], directory=self.state, deployer=self.deployer)

        self.assertEqual(answers, {"alpha": 0})

    def test_a_failed_fetch_keeps_the_last_list_and_says_so(self) -> None:
        self.define()
        self.refresh()
        self.failure = blocklists.BlocklistError("refused", "example.com answered 503")

        code, out, _ = self.refresh("--force", now=NOW + dt.timedelta(hours=1))

        self.assertEqual(code, exit_codes.PARTIAL)
        self.assertIn("crowdsec: failed: example.com answered 503; kept the list of", out)
        self.assertEqual((self.alpha / "blocklists" / "crowdsec.lst").read_bytes(), self.body)

    def test_an_exception_naming_a_group_the_cluster_lacks_is_said(self) -> None:
        self.define(excepts=["partner-sites"])

        _, out, _ = self.refresh()

        self.assertIn("the exception names partner-sites, which the cluster does not define", out)

    def test_list_fetches_that_list_now(self) -> None:
        self.define()
        self.refresh()
        self.body = b"192.0.2.0/24\n198.51.100.0/24\n"

        code, _, err = self.refresh("--list", "crowdsec", now=NOW + dt.timedelta(minutes=1))

        self.assertEqual(code, exit_codes.OK, err)
        self.assertIn(b"198.51.100.0/24", (self.alpha / "blocklists" / "crowdsec.lst").read_bytes())

    def test_accept_sends_the_version_a_pass_held(self) -> None:
        """Review 26-12-12, A3: held for growing too far, sent when someone accepts it."""

        self.define()
        self.refresh()
        self.body = b"192.0.2.0/24\n198.51.100.0/24\n203.0.113.0/24\n"
        with mock.patch.object(blocklists, "REACH_FLOOR", 100):
            code, out, err = self.refresh(now=NOW + dt.timedelta(days=1))
            self.assertEqual(code, exit_codes.OK, err)
            self.assertIn("crowdsec: held the version of", out)
            self.assertIn("IPv4 addresses grew from 256 to 768; the last one is kept", out)
            listed = self.alpha / "blocklists" / "crowdsec.lst"
            self.assertEqual(listed.read_bytes(), b"192.0.2.0/24\n")

            code, out, err = self.refresh("--accept", "crowdsec", now=NOW + dt.timedelta(days=1))

        self.assertEqual(code, exit_codes.OK, err)
        self.assertIn(b"203.0.113.0/24", listed.read_bytes())
        self.assertNotIn("held the version", out)
        # Nothing held: nothing to accept, and a name it does not know.
        code, _, err = self.refresh("--accept", "crowdsec")
        self.assertEqual(code, exit_codes.BLOCKED)
        self.assertEqual(err, f"ERROR: {blocklists.nothing_held_to_accept('crowdsec')}\n")
        code, _, err = self.refresh("--accept", "other")
        self.assertEqual(code, exit_codes.USAGE)
        self.assertEqual(err, f"ERROR: {blocklists.no_such_blocklist(['other'])}\n")
        # `haprion-blocklists accept` gives the same answers (`ui/tests/test_cli_parity.py`).
        self.assertEqual(blocklists.nothing_held_to_accept("x"), "x has no version held to accept")
        self.assertEqual(blocklists.no_such_blocklist(["x"]), "no blocklist is called x")

    def test_an_unknown_list_or_argument_is_refused(self) -> None:
        self.define()
        self.assertEqual(self.refresh("--list", "other")[0], exit_codes.USAGE)
        self.assertEqual(self.refresh("--list", "Bad")[0], exit_codes.USAGE)
        self.assertEqual(self.refresh("--everything")[0], exit_codes.USAGE)

    def test_no_definitions_is_a_quiet_pass(self) -> None:
        code, out, _ = self.refresh()

        self.assertEqual((code, out), (exit_codes.OK, ""))
        self.assertFalse((self.alpha / "blocklists").exists())

    def test_it_must_run_as_root(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        code = command.main(
            [], policy_path=Path("/nonexistent"), output_stream=out, error_stream=err
        )
        if code != exit_codes.NOT_ROOT:
            self.skipTest("the tests run as root")
        self.assertIn("must run as root", err.getvalue())


class ASaveDuringAPassIsInTheSamePass(RefreshFixture):
    """Review 26-12-01, A1: an exception saved while a pass ran waited a whole
    timer turn, since systemd drops a start for a service that is running and
    the pass had read the definitions before it began."""

    ADDRESS = "192.0.2.10"

    def setUp(self) -> None:
        super().setUp()
        self.body = f"{self.ADDRESS}\n198.51.100.0/24\n".encode()
        self.fetched = 0

    def fetch(self, item: blocklists.Definition, secret: str) -> bytes:
        self.fetched += 1
        return super().fetch(item, secret)

    def listed(self) -> str:
        return (self.alpha / "blocklists" / "crowdsec.lst").read_text()

    def test_an_exception_saved_during_the_fetch_is_in_the_cluster_file_at_the_end(self) -> None:
        self.define()
        real = self.fetch

        def fetch_and_save(item: blocklists.Definition, secret: str) -> bytes:
            body = real(item, secret)
            self.define(revision=2, excepts=[self.ADDRESS])
            return body

        with mock.patch.object(self, "fetch", fetch_and_save):
            code, _, err = self.refresh()

        self.assertEqual(code, exit_codes.OK, err)
        self.assertNotIn(self.ADDRESS, self.listed())
        self.assertEqual(self.fetched, 1)  # the second pass fetches nothing that is not due

    def test_an_exception_saved_during_the_deploy_gets_its_own_pass(self) -> None:
        self.define()
        real = self.deployer

        def deploy_and_save(cluster: str) -> int:
            if not self.deployed:
                self.define(revision=2, excepts=[self.ADDRESS])
            return real(cluster)

        with mock.patch.object(self, "deployer", deploy_and_save):
            code, _, err = self.refresh()

        self.assertEqual(code, exit_codes.OK, err)
        self.assertNotIn(self.ADDRESS, self.listed())
        self.assertEqual(self.deployed, ["alpha", "alpha"])

    def test_nothing_saved_is_one_pass(self) -> None:
        self.define()
        with mock.patch.object(refresh_pass, "run", wraps=refresh_pass.run) as run:
            self.refresh()
        self.assertEqual(run.call_count, 1)

    def test_a_save_in_every_pass_stops_at_three(self) -> None:
        self.define()
        real = refresh_pass.run
        revisions = iter(range(2, 10))

        def run_and_save(*args: Any, **kwargs: Any) -> Any:
            self.define(revision=next(revisions))
            return real(*args, **kwargs)

        with mock.patch.object(refresh_pass, "run", side_effect=run_and_save) as run:
            code, _, err = self.refresh()
        self.assertEqual(code, exit_codes.OK, err)
        self.assertEqual(run.call_count, 3)
