"""The virtual patches from their source to the clusters' files, and the command that runs a pass (B628)."""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from haprion import exit_codes, generate, http_answer, vpatch_rules, vpatch_store
from haprion.cli import vpatch_refresh as command
from haprion.vpatch_store import Settings
from tests.test_cert_publish import Fixture

NOW = dt.datetime(2026, 12, 22, 6, 0, tzinfo=dt.UTC)
HOUR = dt.timedelta(hours=1)


class Hub:
    """The source: an index and its files, as CrowdSec serves them."""

    def __init__(self) -> None:
        self.patches: dict[str, str] = {}
        self.version = "17.8"
        self.asked: list[str] = []
        self.failure: Exception | None = None
        self.lies: set[str] = set()

    def fill(self, count: int) -> None:
        self.patches = {f"vpatch-{number:03}": f"rule {number}\n" for number in range(1, count + 1)}

    def index(self) -> bytes:
        def entry(path: str, content: str) -> dict[str, Any]:
            digest = hashlib.sha256(content.encode()).hexdigest()
            return {"path": path, "version": "0.2", "versions": {"0.2": {"digest": digest}}}

        names = [f"crowdsecurity/{name}" for name in self.patches]
        collection = entry("collections/crowdsecurity/appsec-virtual-patching.yaml", self.listed())
        collection["version"] = self.version
        collection["versions"] = {self.version: collection["versions"]["0.2"]}
        collection["appsec-rules"] = ["crowdsecurity/base-config", *names]
        return json.dumps(
            {
                "collections": {vpatch_rules.COLLECTION: collection},
                "appsec-rules": {
                    f"crowdsecurity/{name}": entry(f"appsec-rules/crowdsecurity/{name}.yaml", text)
                    for name, text in self.patches.items()
                },
            }
        ).encode()

    def listed(self) -> str:
        return f"version {self.version}: {' '.join(self.patches)}\n"

    def fetch(self, path: str, limit: int, etag: str = "") -> http_answer.Answer:
        self.asked.append(path)
        if self.failure is not None:
            raise self.failure
        if path == vpatch_rules.INDEX:
            body = self.index()
            name = hashlib.sha256(body).hexdigest()
            if etag == name:
                return http_answer.Answer(b"", etag=name, unchanged=True)
            return http_answer.Answer(body, etag=name)
        if path.startswith("collections/"):
            return http_answer.Answer(self.listed().encode())
        name = Path(path).stem
        return http_answer.Answer(
            b"something else" if name in self.lies else self.patches[name].encode()
        )


class Converter:
    """What the converter answers, without a sandbox: a rule for each patch it was given."""

    def __init__(self) -> None:
        self.runs = 0
        self.refusal = ""
        self.stopped: list[dict[str, Any]] = []
        self.silent: list[str] = []
        self.base = ""

    def __call__(self, directory: Path) -> bytes:
        self.runs += 1
        if self.refusal:
            raise vpatch_rules.RulesError("rules", self.refusal)
        self.base = (directory / "base.conf").read_text()
        json.loads((directory / "probes.json").read_text())
        rules = [
            {
                "name": path.stem,
                "description": path.read_text().strip(),
                "label": "Alpha",
                "cves": ["CVE-2026-0001"],
                "ids": [4_000_000_000 + number],
            }
            for number, path in enumerate(
                sorted((directory / "appsec-rules" / "crowdsecurity").iterdir())
            )
        ]
        return json.dumps(
            {
                "conf": "".join(f"# {rule['name']} {rule['description']}\n" for rule in rules),
                "index": {"rules": rules},
                "stopped": self.stopped,
                "silent": self.silent,
            }
        ).encode()


class Pass(Fixture):
    def setUp(self) -> None:
        super().setUp()
        self.policy = self.write_config(self.keeper())
        self.state = self.root / "state"
        self.settings = self.root / "settings.json"
        vpatch_store.write_settings(Settings(enabled=True, every_hours=4), self.settings)
        self.hub = Hub()
        self.hub.fill(10)
        self.converter = Converter()
        self.converter_version = "one"
        self.deployed: list[str] = []
        self.answer = 0

    def deployer(self, cluster: str) -> int:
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
            settings_path=self.settings,
            state=self.state,
            lock_path=self.root / "vpatch.lock",
            deployer=self.deployer,
            fetch=self.hub.fetch,
            convert=self.converter,
            prepared_by=lambda: self.converter_version,
            now=now,
        )
        return code, out.getvalue(), err.getvalue()

    def sent(self) -> str:
        return (self.alpha / "vpatch" / "rules.conf").read_text()

    def seen(self) -> vpatch_store.State:
        return vpatch_store.read_state(self.state)


class ANewVersion(Pass):
    def test_it_is_in_force_and_on_its_way_at_once(self) -> None:
        code, out, err = self.refresh()

        self.assertEqual(code, exit_codes.OK, err)
        self.assertEqual(self.sent().count("\n"), 10)
        self.assertEqual(self.deployed, ["alpha"])
        self.assertIn("10 patches, version 17.8", out)
        state = self.seen()
        self.assertEqual((state.patches, state.rules, state.failed_at), (10, 10, None))
        self.assertEqual(state.fetched_at, NOW.isoformat())
        kept = vpatch_store.kept(self.state)
        assert kept is not None
        self.assertEqual(kept.patches[0].cves, ("CVE-2026-0001",))

    def test_the_engine_reads_the_directives_the_generator_writes(self) -> None:
        self.refresh()

        self.assertEqual(
            self.converter.base.splitlines(), [*generate.WAF_BASE, *generate.WAF_PARSE]
        )

    def test_one_that_did_not_change_moves_nothing(self) -> None:
        self.refresh()
        self.hub.asked.clear()

        self.refresh(now=NOW + 4 * HOUR)

        self.assertEqual(self.hub.asked, [vpatch_rules.INDEX])
        self.assertEqual((self.converter.runs, self.deployed), (1, ["alpha"]))
        self.assertEqual(self.seen().fetched_at, (NOW + 4 * HOUR).isoformat())
        self.assertEqual(self.seen().taken_at, NOW.isoformat())

    def test_a_patch_says_when_it_came_or_changed_and_not_when_it_was_there_from_the_start(
        self,
    ) -> None:
        def changed() -> dict[str, str]:
            kept = vpatch_store.kept(self.state)
            assert kept is not None
            return {patch.name: patch.changed_at for patch in kept.patches if patch.changed_at}

        self.refresh()
        self.assertEqual(changed(), {})

        first, second = NOW + 4 * HOUR, NOW + 8 * HOUR
        self.hub.patches["vpatch-001"] = "rule 1, better\n"
        self.hub.patches["vpatch-new"] = "rule new\n"
        self.refresh(now=first)
        self.hub.patches["vpatch-002"] = "rule 2, better\n"
        self.refresh(now=second)

        self.assertEqual(
            changed(),
            {
                "vpatch-001": first.isoformat(),
                "vpatch-new": first.isoformat(),
                "vpatch-002": second.isoformat(),
            },
        )

    def test_a_field_of_a_later_release_does_not_stop_a_pass_after_a_rollback(self) -> None:
        self.refresh()
        path = self.state / vpatch_store.STATE_FILE
        document = json.loads(path.read_text())
        document["state"]["from_a_later_release"] = "x"
        path.write_text(json.dumps(document))
        self.assertEqual(self.seen().patches, 10)
        self.assertEqual(self.refresh()[0], exit_codes.OK)

    def test_only_what_changed_is_fetched(self) -> None:
        self.refresh()
        self.hub.asked.clear()
        self.hub.patches["vpatch-003"] = "a better rule\n"

        self.refresh(now=NOW + 4 * HOUR)

        self.assertEqual(
            self.hub.asked,
            [vpatch_rules.INDEX, "appsec-rules/crowdsecurity/vpatch-003.yaml"],
        )
        self.assertIn("a better rule", self.sent())
        self.assertEqual(self.deployed, ["alpha", "alpha"])
        self.assertEqual(len(list((self.state / vpatch_rules.CACHE).iterdir())), 11)

    def test_a_new_converter_works_through_the_same_source_again(self) -> None:
        self.refresh()
        self.converter_version = "two"

        self.refresh(now=NOW + 4 * HOUR)

        self.assertEqual(self.converter.runs, 2)
        self.assertEqual(self.deployed, ["alpha"])

    def test_nothing_is_asked_before_its_time(self) -> None:
        self.refresh()
        self.hub.asked.clear()

        self.refresh(now=NOW + 3 * HOUR)
        self.assertEqual(self.hub.asked, [])

        self.refresh("--force", now=NOW + 3 * HOUR)
        self.assertEqual(self.hub.asked, [vpatch_rules.INDEX])


class TurnedOff(Pass):
    def test_nothing_is_fetched(self) -> None:
        for turned_off in (True, False):
            with self.subTest(written=turned_off):
                if turned_off:
                    vpatch_store.write_settings(Settings(enabled=False), self.settings)
                else:
                    self.settings.unlink()

                code, out, err = self.refresh()

                self.assertEqual((code, self.hub.asked), (exit_codes.OK, []), err)
                self.assertFalse((self.alpha / "vpatch").exists())
                self.assertIn("no virtual patches have been fetched", out)

    def test_the_rules_in_force_still_reach_a_cluster_without_them(self) -> None:
        self.refresh()
        vpatch_store.write_settings(Settings(enabled=False), self.settings)
        (self.alpha / "vpatch" / "rules.conf").unlink()

        self.refresh(now=NOW + 24 * HOUR)

        self.assertEqual(self.sent().count("\n"), 10)
        self.assertEqual(self.deployed, ["alpha", "alpha"])

    def test_an_interval_that_is_none_of_the_choices_is_refused(self) -> None:
        self.settings.write_text('{"schema_version":1,"enabled":true,"every_hours":3}')

        code, _, err = self.refresh()

        self.assertEqual(code, exit_codes.FAILED)
        self.assertIn("Fetch every is", err)


class WhatIsNotTaken(Pass):
    """Whatever goes wrong with a new version, the one in force stays (list 2)."""

    def setUp(self) -> None:
        super().setUp()
        self.refresh()
        self.before = self.sent()
        self.hub.patches["vpatch-011"] = "new\n"

    def stays(self, failure: str, words: str, now: dt.datetime = NOW + 4 * HOUR) -> None:
        code, out, _ = self.refresh(now=now)

        self.assertEqual(code, exit_codes.PARTIAL)
        self.assertEqual(self.seen().failure, failure)
        self.assertIn(words, self.seen().error)
        self.assertIn("kept the 10 patches", out)
        self.assertEqual(self.sent(), self.before)
        self.assertEqual(self.deployed, ["alpha"])
        self.assertIsNone(self.seen().held_at)

    def test_the_source_does_not_answer(self) -> None:
        self.hub.failure = http_answer.NotAnsweredError("unreachable", "the host took too long")
        self.stays("source", "the host took too long")

        self.hub.failure = None
        self.refresh(now=NOW + 4 * HOUR + HOUR / 2)
        self.assertEqual(self.sent(), self.before)
        self.refresh(now=NOW + 5 * HOUR)
        self.assertEqual((self.seen().patches, self.seen().error), (11, ""))

    def test_a_file_is_not_the_one_the_index_names(self) -> None:
        self.hub.lies.add("vpatch-011")
        self.stays("source", "vpatch-011.yaml is not the file")

    def test_the_index_is_something_else(self) -> None:
        listed = json.loads(self.hub.index())
        listed["collections"][vpatch_rules.COLLECTION]["version"] = ["17.8"]
        nested = b"[" * 200_000 + b"]" * 200_000
        bodies = (b"<html>", b"[]", b"{}", json.dumps(listed).encode(), nested)
        for hour, body in enumerate(bodies, start=4):
            with (
                self.subTest(body=body[:80]),
                mock.patch.object(self.hub, "index", return_value=body),
            ):
                now = NOW + hour * HOUR
                self.stays("source", "index", now)
                self.assertEqual(self.seen().attempted_at, now.isoformat())

    def test_a_path_that_leaves_its_directory_is_refused(self) -> None:
        document = json.loads(self.hub.index())
        document["appsec-rules"]["crowdsecurity/vpatch-011"]["path"] = (
            "appsec-rules/crowdsecurity/../../secret.yaml"
        )
        with mock.patch.object(self.hub, "index", return_value=json.dumps(document).encode()):
            self.stays("source", "does not describe crowdsecurity/vpatch-011")

    def test_the_converter_refuses_one_of_them(self) -> None:
        self.converter.refusal = "the new rules were refused: vpatch-011: unknown field"
        self.stays("rules", "vpatch-011: unknown field")

        #
        # Refused is not worked through: the same version is tried again, and
        # taken once the converter can read it.
        #
        self.converter.refusal = ""
        self.refresh(now=NOW + 5 * HOUR)
        self.assertEqual(self.seen().patches, 11)

    def test_an_ordinary_request_is_stopped(self) -> None:
        self.converter.stopped = [{"probe": "sign-in", "rule": 7, "patch": "vpatch-011"}]
        self.stays("rules", "vpatch-011 stopped the sign-in")

    def test_an_attack_is_let_through(self) -> None:
        self.converter.silent = ["vpatch-env-access"]
        self.stays("rules", "vpatch-env-access")

    def test_there_is_no_converter(self) -> None:
        with mock.patch.object(self, "converter_version", new=None):
            code = command.main(
                [],
                policy_path=self.policy,
                output_stream=io.StringIO(),
                error_stream=io.StringIO(),
                require_secure=False,
                require_root=False,
                settings_path=self.settings,
                state=self.state,
                lock_path=self.root / "vpatch.lock",
                deployer=self.deployer,
                fetch=self.hub.fetch,
                convert=self.converter,
                prepared_by=lambda: vpatch_rules.prepared_by(self.root / "missing"),
                now=NOW + 4 * HOUR,
            )
        self.assertEqual(code, exit_codes.PARTIAL)
        self.assertIn("haprion-vpatch-spoa package", self.seen().error)
        self.assertEqual(self.sent(), self.before)

    def test_a_pass_that_died_between_the_files_is_done_again(self) -> None:
        self.refresh(now=NOW + 4 * HOUR)
        (self.state / vpatch_store.RULES_FILE).write_text("half a version\n")

        self.refresh(now=NOW + 8 * HOUR)

        self.assertEqual(self.sent().count("\n"), 11)
        self.assertEqual(self.converter.runs, 3)

    def test_a_pass_that_died_before_its_state_is_described_by_the_next(self) -> None:
        """Review 2026-12-22, V04: the rules in force, and the state of the version before."""

        self.hub.version = "17.9"
        before = vpatch_store.read_state(self.state)
        self.refresh(now=NOW + 4 * HOUR)
        self.assertEqual(self.seen().version, "17.9")
        vpatch_store.write_state(before, self.state)

        self.refresh(now=NOW + 8 * HOUR)

        seen = self.seen()
        self.assertEqual((seen.version, seen.patches, seen.rules), ("17.9", 11, 11))
        self.assertEqual(seen.taken_at, (NOW + 8 * HOUR).isoformat())

    def test_and_after_a_source_that_did_not_answer_in_between(self) -> None:
        """The name of the index before goes with its rules, or its return is "unchanged"."""

        before = vpatch_store.read_state(self.state)
        self.refresh(now=NOW + 4 * HOUR)
        vpatch_store.write_state(before, self.state)
        del self.hub.patches["vpatch-011"]
        self.hub.failure = http_answer.NotAnsweredError("unreachable", "the host took too long")
        self.refresh(now=NOW + 8 * HOUR)
        self.hub.failure = None

        self.refresh(now=NOW + 9 * HOUR)

        self.assertEqual((self.sent(), self.seen().patches), (self.before, 10))

    def test_so_is_a_version_with_the_same_rules_under_another_number(self) -> None:
        del self.hub.patches["vpatch-011"]
        self.hub.version = "17.9"
        before = vpatch_store.read_state(self.state)
        self.refresh(now=NOW + 4 * HOUR)
        vpatch_store.write_state(before, self.state)

        self.refresh(now=NOW + 8 * HOUR)

        self.assertEqual((self.seen().version, self.sent()), ("17.9", self.before))

    def test_the_source_back_at_the_version_before_is_taken_after_such_a_pass(self) -> None:
        before = vpatch_store.read_state(self.state)
        self.refresh(now=NOW + 4 * HOUR)
        vpatch_store.write_state(before, self.state)
        del self.hub.patches["vpatch-011"]

        self.refresh(now=NOW + 8 * HOUR)

        self.assertEqual(self.sent(), self.before)
        self.assertEqual(self.seen().patches, 10)


class AMuchSmallerVersion(Pass):
    def setUp(self) -> None:
        super().setUp()
        self.refresh()
        self.hub.fill(4)
        self.hub.version = "18.0"

    def test_it_waits_to_be_accepted(self) -> None:
        code, out, _ = self.refresh(now=NOW + 4 * HOUR)

        self.assertEqual(code, exit_codes.OK)
        self.assertIn("held version 18.0", out)
        self.assertEqual((self.seen().patches, self.seen().held_patches), (10, 4))
        self.assertEqual(self.sent().count("\n"), 10)

        self.refresh(now=NOW + 8 * HOUR)
        self.assertEqual(self.seen().held_at, (NOW + 4 * HOUR).isoformat())
        self.assertEqual(self.converter.runs, 2)

        code, out, err = self.refresh("--accept", now=NOW + 9 * HOUR)

        self.assertEqual(code, exit_codes.OK, err)
        self.assertEqual(self.sent().count("\n"), 4)
        self.assertEqual(self.deployed, ["alpha", "alpha"])
        state = self.seen()
        self.assertEqual((state.version, state.patches, state.held_at), ("18.0", 4, None))
        self.assertEqual(list(self.state.glob("*.held")), [])

    def test_accepting_names_the_version_that_was_shown(self) -> None:
        self.refresh(now=NOW + 4 * HOUR)
        vpatch_store.request_accept(NOW.isoformat(), self.state)

        self.refresh(now=NOW + 5 * HOUR)

        self.assertEqual(self.seen().patches, 10)
        self.assertFalse((self.state / vpatch_store.ACCEPT_FILE).exists())

    def test_a_version_nobody_was_shown_is_not_accepted_for_the_one_held(self) -> None:
        """Review 2026-12-22, V03: a pass that died between the held files and its state."""

        self.refresh(now=NOW + 4 * HOUR)
        shown = self.seen()
        self.hub.fill(3)
        self.hub.version = "18.1"
        self.refresh(now=NOW + 8 * HOUR)
        self.assertEqual(self.seen().held_patches, 3)
        vpatch_store.write_state(shown, self.state)

        self.refresh("--accept", now=NOW + 8 * HOUR + HOUR / 4)

        self.assertEqual(self.sent().count("\n"), 10)
        self.refresh(now=NOW + 12 * HOUR)
        self.assertEqual((self.seen().held_version, self.seen().held_patches), ("18.1", 3))

        self.refresh("--accept", now=NOW + 13 * HOUR)

        self.assertEqual(self.sent().count("\n"), 3)

    def test_one_held_after_a_pass_that_died_waits_as_any_other(self) -> None:
        """The state of the rules in force is put right first, so nothing is worked through again."""

        first = self.seen()
        self.hub.fill(11)
        self.refresh(now=NOW + 4 * HOUR)
        vpatch_store.write_state(first, self.state)
        self.hub.fill(4)
        self.refresh(now=NOW + 8 * HOUR)
        self.assertEqual((self.seen().patches, self.seen().held_patches), (11, 4))
        runs = self.converter.runs

        self.refresh(now=NOW + 12 * HOUR)

        self.assertEqual(self.seen().held_at, (NOW + 8 * HOUR).isoformat())
        self.assertEqual(self.converter.runs, runs)

    def test_the_patches_coming_back_end_the_wait(self) -> None:
        self.refresh(now=NOW + 4 * HOUR)
        self.hub.fill(10)
        self.hub.version = "18.1"

        self.refresh(now=NOW + 8 * HOUR)

        self.assertEqual((self.seen().version, self.seen().held_at), ("18.1", None))
        self.assertEqual(list(self.state.glob("*.held")), [])

    def test_half_is_not_much_smaller(self) -> None:
        self.hub.fill(5)

        self.refresh(now=NOW + 4 * HOUR)

        self.assertEqual((self.seen().patches, self.seen().held_at), (5, None))

    def test_there_is_nothing_to_accept_when_none_is_held(self) -> None:
        code, _, err = self.refresh("--accept")

        self.assertEqual(code, exit_codes.BLOCKED)
        self.assertIn(command.NOTHING_HELD, err)


class TheNodes(Pass):
    def test_a_deploy_that_did_not_finish_is_tried_by_the_next_pass(self) -> None:
        self.answer = exit_codes.BLOCKED
        code, out, _ = self.refresh()
        self.assertEqual(code, exit_codes.FAILED)
        self.assertIn("deploy alpha: exit 75", out)

        self.answer = 0
        code, _, _ = self.refresh(now=NOW + HOUR / 4)

        self.assertEqual((code, self.deployed), (exit_codes.OK, ["alpha", "alpha"]))
        self.refresh(now=NOW + HOUR / 2)
        self.assertEqual(self.deployed, ["alpha", "alpha"])

    def test_a_cluster_whose_file_cannot_be_written_does_not_stop_the_others(self) -> None:
        """Review 2026-12-22, V02: `alpha` comes first, and `beta` got nothing."""

        self.policy = self.write_config(
            {"keeper.example": {"source": {"kind": "acme"}, "clusters": ["alpha", "beta"]}}
        )
        self.alpha.mkdir(parents=True, mode=0o750)
        blocking = self.alpha / "vpatch"
        blocking.write_text("a file where the directory belongs\n")

        code, out, _ = self.refresh()

        self.assertEqual(code, exit_codes.PARTIAL)
        self.assertIn("alpha: skipped, its files could not be written", out)
        self.assertEqual((self.beta / "vpatch" / "rules.conf").read_text().count("\n"), 10)
        self.assertEqual(self.deployed, ["beta"])

        blocking.unlink()
        code, _, _ = self.refresh(now=NOW + HOUR / 4)

        self.assertEqual((code, self.deployed), (exit_codes.OK, ["beta", "alpha"]))

    def test_an_unknown_word_is_a_usage_error(self) -> None:
        for argv in (["--list"], ["--force", "--force"], ["all"]):
            with self.subTest(argv=argv):
                code, _, err = self.refresh(*argv)
                self.assertEqual(code, exit_codes.USAGE)
                self.assertIn("haprion-vpatch-refresh [--force] [--accept]", err)


class TheSandbox(unittest.TestCase):
    """The converter reads somebody else's text: no network, no root, nothing to write."""

    def test_it_can_reach_nothing(self) -> None:
        asked = vpatch_rules.command(Path("/var/lib/x/.source-1"), "unit-1")

        self.assertEqual(asked[-3:], [str(vpatch_rules.CONVERTER), "prepare", "/source"])
        for value in (
            "DynamicUser=yes",
            "PrivateNetwork=yes",
            "TemporaryFileSystem=/:ro",
            "BindReadOnlyPaths=/var/lib/x/.source-1:/source",
            "CapabilityBoundingSet=",
            "MemorySwapMax=0",
        ):
            self.assertIn(value, asked)
        self.assertFalse([value for value in asked if value.startswith(("BindPaths", "ReadWrite"))])


if __name__ == "__main__":
    unittest.main()
