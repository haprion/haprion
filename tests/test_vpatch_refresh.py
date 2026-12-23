"""The virtual patches from their source to the clusters' files, and the command that runs a pass (B628)."""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import shutil
import tempfile
import unittest
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any
from unittest import mock

from haprion import exit_codes, generate, http_answer, vpatch_rules, vpatch_store
from haprion.cli import vpatch_refresh as command
from haprion.vpatch_store import MAIN, Settings, Source
from tests.test_cert_publish import Fixture

NOW = dt.datetime(2026, 12, 22, 6, 0, tzinfo=dt.UTC)
HOUR = dt.timedelta(hours=1)
URL = vpatch_store.CROWDSEC
MIRROR = "https://hub.example.com/files/"
WORDPRESS = "wordpress"


def wants(*sources: str, enabled: bool = True, hours: int = 4, url: str = URL) -> Settings:
    return Settings(enabled, tuple(Source(source, url, hours) for source in sources))


class Hub:
    """The source: an index and its files, as CrowdSec serves them.

    `patches` is the first collection, `plugins` the WordPress one.
    """

    def __init__(self) -> None:
        self.patches: dict[str, str] = {}
        self.plugins: dict[str, str] = {}
        self.version = "17.8"
        self.urls: list[str] = []
        self.asked: list[str] = []
        self.failure: Exception | None = None
        self.lies: set[str] = set()

    def fill(self, count: int) -> None:
        self.patches = {f"vpatch-{number:03}": f"rule {number}\n" for number in range(1, count + 1)}

    def index(self) -> bytes:
        def entry(path: str, content: str) -> dict[str, Any]:
            digest = hashlib.sha256(content.encode()).hexdigest()
            return {"path": path, "version": "0.2", "versions": {"0.2": {"digest": digest}}}

        collections = {}
        for kind, version, patches in (
            (vpatch_store.KINDS[0], self.version, self.patches),
            (vpatch_store.KINDS[1], "1.1", self.plugins),
        ):
            name = kind.collection.rpartition("/")[2]
            found = entry(f"collections/crowdsecurity/{name}.yaml", self.listed(name))
            found["version"] = version
            found["versions"] = {version: found["versions"]["0.2"]}
            found["appsec-rules"] = [
                "crowdsecurity/base-config",
                *(f"crowdsecurity/{patch}" for patch in patches),
            ]
            collections[kind.collection] = found
        return json.dumps(
            {
                "collections": collections,
                "appsec-rules": {
                    f"crowdsecurity/{name}": entry(f"appsec-rules/crowdsecurity/{name}.yaml", text)
                    for name, text in {**self.plugins, **self.patches}.items()
                },
            }
        ).encode()

    def listed(self, name: str = "appsec-virtual-patching") -> str:
        patches = self.plugins if name == "appsec-wordpress" else self.patches
        return f"{name} {self.version}: {' '.join(patches)}\n"

    def fetch(self, url: str, limit: int, etag: str = "") -> http_answer.Answer:
        base = next(base for base in (URL, MIRROR) if url.startswith(base))
        path = url.removeprefix(base)
        self.asked.append(path)
        self.urls.append(url)
        if self.failure is not None:
            raise self.failure
        if path == vpatch_rules.INDEX:
            body = self.index()
            name = hashlib.sha256(body).hexdigest()
            if etag == name:
                return http_answer.Answer(b"", etag=name, unchanged=True)
            return http_answer.Answer(body, etag=name)
        if path.startswith("collections/"):
            return http_answer.Answer(self.listed(Path(path).stem).encode())
        name = Path(path).stem
        text = {**self.plugins, **self.patches}[name]
        return http_answer.Answer(b"something else" if name in self.lies else text.encode())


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
        vpatch_store.write_settings(wants(MAIN), self.settings)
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

    @property
    def own(self) -> Path:
        """Where the first source's files are."""

        return vpatch_store.home(MAIN, self.state)

    def seen(self, source: str = MAIN) -> vpatch_store.State:
        return vpatch_store.read_state(vpatch_store.home(source, self.state))

    def in_force(self) -> vpatch_store.State:
        return vpatch_store.read_state(self.state)


class ANewVersion(Pass):
    def test_it_is_in_force_and_on_its_way_at_once(self) -> None:
        code, out, err = self.refresh()

        self.assertEqual(code, exit_codes.OK, err)
        self.assertEqual(self.sent().count("\n"), 10)
        self.assertEqual(self.deployed, ["alpha"])
        self.assertIn("CrowdSec CVEs: 10 patches, version 17.8", out)
        self.assertIn("in force: 10 patches", out)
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
        path = self.own / vpatch_store.STATE_FILE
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
        #
        # The file it replaced stays until the version after: had this one been
        # held, it would still be in force.
        #
        for later in (8, 12):
            self.assertEqual(len(list((self.own / vpatch_store.CACHE).iterdir())), 12)
            self.hub.patches["vpatch-003"] = f"better still {later}\n"
            self.refresh(now=NOW + later * HOUR)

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
                self.assertIn("CrowdSec CVEs: nothing has been fetched", out)
                self.assertIn("in force: none", out)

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
        listed["collections"][vpatch_store.KINDS[0].collection]["version"] = ["17.8"]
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
        (self.own / vpatch_store.RULES_FILE).write_text("half a version\n")

        self.refresh(now=NOW + 8 * HOUR)

        self.assertEqual(self.sent().count("\n"), 11)
        self.assertEqual(self.converter.runs, 3)

    def test_a_pass_that_died_before_its_state_is_described_by_the_next(self) -> None:
        """Review 2026-12-22, V04: the rules in force, and the state of the version before."""

        self.hub.version = "17.9"
        before = self.seen()
        self.refresh(now=NOW + 4 * HOUR)
        self.assertEqual(self.seen().version, "17.9")
        vpatch_store.write_state(before, self.own)

        self.refresh(now=NOW + 8 * HOUR)

        seen = self.seen()
        self.assertEqual((seen.version, seen.patches, seen.rules), ("17.9", 11, 11))
        self.assertEqual(seen.taken_at, (NOW + 8 * HOUR).isoformat())

    def test_and_after_a_source_that_did_not_answer_in_between(self) -> None:
        """The name of the index before goes with its rules, or its return is "unchanged"."""

        before = self.seen()
        self.refresh(now=NOW + 4 * HOUR)
        vpatch_store.write_state(before, self.own)
        del self.hub.patches["vpatch-011"]
        self.hub.failure = http_answer.NotAnsweredError("unreachable", "the host took too long")
        self.refresh(now=NOW + 8 * HOUR)
        self.hub.failure = None

        self.refresh(now=NOW + 9 * HOUR)

        self.assertEqual((self.sent(), self.seen().patches), (self.before, 10))

    def test_so_is_a_version_with_the_same_rules_under_another_number(self) -> None:
        del self.hub.patches["vpatch-011"]
        self.hub.version = "17.9"
        before = self.seen()
        self.refresh(now=NOW + 4 * HOUR)
        vpatch_store.write_state(before, self.own)

        self.refresh(now=NOW + 8 * HOUR)

        self.assertEqual((self.seen().version, self.sent()), ("17.9", self.before))

    def test_the_source_back_at_the_version_before_is_taken_after_such_a_pass(self) -> None:
        before = self.seen()
        self.refresh(now=NOW + 4 * HOUR)
        vpatch_store.write_state(before, self.own)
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
        self.assertEqual(list(self.state.rglob("*.held")), [])

    def test_accepting_names_the_version_that_was_shown(self) -> None:
        self.refresh(now=NOW + 4 * HOUR)
        vpatch_store.request_accept(NOW.isoformat(), self.own)

        self.refresh(now=NOW + 5 * HOUR)

        self.assertEqual(self.seen().patches, 10)
        self.assertFalse((self.own / vpatch_store.ACCEPT_FILE).exists())

    def test_a_version_nobody_was_shown_is_not_accepted_for_the_one_held(self) -> None:
        """Review 2026-12-22, V03: a pass that died between the held files and its state."""

        self.refresh(now=NOW + 4 * HOUR)
        shown = self.seen()
        self.hub.fill(3)
        self.hub.version = "18.1"
        self.refresh(now=NOW + 8 * HOUR)
        self.assertEqual(self.seen().held_patches, 3)
        vpatch_store.write_state(shown, self.own)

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
        vpatch_store.write_state(first, self.own)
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
        self.assertEqual(list(self.state.rglob("*.held")), [])

    def test_a_lost_file_does_not_let_it_through(self) -> None:
        """Review 26-12-23, R06: without the files there was nothing to compare with."""

        for path in self.own.iterdir():
            if path.is_file() and path.name != vpatch_store.STATE_FILE:
                path.unlink()

        self.refresh(now=NOW + HOUR)

        self.assertEqual((self.seen().patches, self.seen().held_patches), (10, 4))
        self.assertEqual(self.sent().count("\n"), 10)
        asked = self.converter.runs
        self.refresh(now=NOW + HOUR * 5 / 4)
        self.assertEqual(self.converter.runs, asked)

        self.refresh("--accept", now=NOW + 2 * HOUR)

        self.assertEqual((self.seen().patches, self.seen().held_at), (4, None))
        self.assertEqual(self.sent().count("\n"), 4)

    def test_half_is_not_much_smaller(self) -> None:
        self.hub.fill(5)

        self.refresh(now=NOW + 4 * HOUR)

        self.assertEqual((self.seen().patches, self.seen().held_at), (5, None))

    def test_there_is_nothing_to_accept_when_none_is_held(self) -> None:
        code, _, err = self.refresh("--accept")

        self.assertEqual(code, exit_codes.BLOCKED)
        self.assertIn(command.NOTHING_HELD, err)


class MoreThanOneSource(Pass):
    """Each source on its own, and one file to the nodes (B633)."""

    def setUp(self) -> None:
        super().setUp()
        self.hub.plugins = {"vpatch-010": "rule 10\n", "vpatch-plugin": "a plugin's rule\n"}
        self.refresh()
        self.want(MAIN, WORDPRESS)

    def want(self, *sources: str, **given: Any) -> None:
        vpatch_store.write_settings(wants(*sources, **given), self.settings)

    def test_a_source_that_is_added_is_asked_at_once_and_a_patch_in_both_is_sent_once(self) -> None:
        self.hub.asked.clear()

        code, out, err = self.refresh(now=NOW + HOUR / 4)

        self.assertEqual(code, exit_codes.OK, err)
        self.assertEqual(self.hub.asked.count(vpatch_rules.INDEX), 1, "the first is not due")
        self.assertEqual(self.sent().count("vpatch-010"), 1)
        self.assertEqual(self.sent().count("\n"), 11)
        self.assertEqual(self.deployed, ["alpha", "alpha"])
        self.assertIn("CrowdSec WordPress CVEs: 2 patches, version 1.1", out)
        self.assertIn("in force: 11 patches", out)
        self.assertEqual((self.seen().alone, self.seen(WORDPRESS).alone), (9, 1))
        state = self.in_force()
        self.assertEqual((state.sources, state.version), ("cves wordpress", "17.8+1.1"))

    def test_the_new_ones_say_when_they_came_and_the_others_do_not(self) -> None:
        self.refresh(now=NOW + HOUR)

        kept = vpatch_store.kept(self.state)
        assert kept is not None
        self.assertEqual(
            {patch.name: patch.changed_at for patch in kept.patches if patch.changed_at},
            {"vpatch-plugin": (NOW + HOUR).isoformat()},
        )

    def test_a_pass_with_nothing_new_converts_nothing(self) -> None:
        self.refresh(now=NOW + HOUR / 4)
        runs = self.converter.runs
        for hour in (1, 5, 9):
            self.refresh(now=NOW + hour * HOUR)
        self.assertEqual((self.converter.runs, len(self.deployed)), (runs, 2))

    def test_what_goes_to_the_nodes_was_tried_as_a_whole(self) -> None:
        self.refresh(now=NOW + HOUR / 4)
        self.assertEqual(self.converter.runs, 3, "each source, and the two together")

    def test_the_first_source_wins_a_patch_the_two_have_differently(self) -> None:
        self.refresh(now=NOW + HOUR / 4)
        index = json.loads(self.hub.index())
        other = hashlib.sha256(b"another rule 10\n").hexdigest()

        def fetch(url: str, limit: int, etag: str = "") -> http_answer.Answer:
            if url == f"{MIRROR}{vpatch_rules.INDEX}":
                entry = index["appsec-rules"]["crowdsecurity/vpatch-010"]
                entry["versions"]["0.2"]["digest"] = other
                return http_answer.Answer(json.dumps(index).encode())
            if url == f"{MIRROR}appsec-rules/crowdsecurity/vpatch-010.yaml":
                return http_answer.Answer(b"another rule 10\n")
            return Hub.fetch(self.hub, url, limit, etag)

        vpatch_store.write_settings(
            Settings(True, (Source(MAIN, URL), Source(WORDPRESS, MIRROR))), self.settings
        )
        with mock.patch.object(self.hub, "fetch", fetch):
            self.refresh(now=NOW + HOUR / 2)

        kept = vpatch_store.kept(vpatch_store.home(WORDPRESS, self.state))
        assert kept is not None
        self.assertIn("another rule 10", kept.conf)
        self.assertIn("vpatch-010 rule 10\n", self.sent())
        self.assertNotIn("another", self.sent())

    def test_one_that_fails_does_not_keep_the_other_from_the_nodes(self) -> None:
        self.refresh(now=NOW + HOUR / 4)
        self.want(MAIN, WORDPRESS, url=URL)
        self.hub.patches["vpatch-011"] = "new\n"
        real = self.hub.fetch

        def fetch(url: str, limit: int, etag: str = "") -> http_answer.Answer:
            if url.startswith(MIRROR):
                raise http_answer.NotAnsweredError("unreachable", "the mirror took too long")
            return real(url, limit, etag)

        vpatch_store.write_settings(
            Settings(True, (Source(MAIN, URL), Source(WORDPRESS, MIRROR))), self.settings
        )
        with mock.patch.object(self.hub, "fetch", fetch):
            code, out, _ = self.refresh(now=NOW + 5 * HOUR)

        self.assertEqual(code, exit_codes.PARTIAL)
        self.assertIn("CrowdSec WordPress CVEs: failed: the mirror took too long; kept the 2", out)
        self.assertEqual(self.seen().error, "")
        self.assertIn("vpatch-011", self.sent())
        self.assertIn("vpatch-plugin", self.sent())

    def test_one_that_was_never_fetched_does_not_either(self) -> None:
        self.hub.plugins = {}
        code, _, _ = self.refresh(now=NOW + HOUR / 4)

        self.assertEqual((code, self.seen(WORDPRESS).failure), (exit_codes.PARTIAL, "rules"))
        self.assertEqual((self.sent().count("\n"), self.deployed), (10, ["alpha"]))

    def test_each_holds_and_is_accepted_for_itself(self) -> None:
        self.hub.plugins = {f"vpatch-p{number}": f"p {number}\n" for number in range(8)}
        self.refresh(now=NOW + HOUR / 4)
        self.hub.plugins = {"vpatch-p1": "p 1\n"}
        self.hub.patches["vpatch-011"] = "new\n"

        _, out, _ = self.refresh(now=NOW + 5 * HOUR)

        self.assertIn("CrowdSec WordPress CVEs: held version 1.1", out)
        self.assertEqual((self.seen().held_at, self.in_force().patches), (None, 19))

        self.assertEqual(self.refresh("--accept=cves", now=NOW + 5 * HOUR)[0], exit_codes.BLOCKED)
        code, _, err = self.refresh("--accept", now=NOW + 5 * HOUR + HOUR / 4)
        self.assertEqual(code, exit_codes.OK, err)
        self.assertEqual((self.seen(WORDPRESS).patches, self.in_force().patches), (1, 12))

    def test_with_two_held_the_one_to_accept_is_named(self) -> None:
        self.hub.plugins = {f"vpatch-p{number}": f"p {number}\n" for number in range(8)}
        self.refresh(now=NOW + HOUR / 4)
        self.hub.fill(4)
        self.hub.plugins = {"vpatch-p1": "p 1\n"}
        self.refresh(now=NOW + 5 * HOUR)

        code, _, err = self.refresh("--accept", now=NOW + 5 * HOUR)
        self.assertEqual(code, exit_codes.BLOCKED)
        self.assertIn("cves and wordpress each have a version held", err)

        self.assertEqual(self.refresh("--accept=cves", now=NOW + 5 * HOUR)[0], exit_codes.OK)
        self.assertEqual((self.seen().patches, self.seen(WORDPRESS).patches), (4, 8))

    def test_while_one_is_held_the_files_of_what_is_in_force_are_kept(self) -> None:
        """The other source's next version is put together with them."""

        self.hub.plugins = {f"vpatch-p{number}": f"p {number}\n" for number in range(8)}
        self.refresh(now=NOW + HOUR / 4)
        self.hub.plugins = {"vpatch-p1": "p 1\n"}
        self.refresh(now=NOW + 5 * HOUR)
        self.hub.patches["vpatch-011"] = "new\n"

        code, _, _ = self.refresh(now=NOW + 9 * HOUR)

        self.assertEqual((code, self.in_force().error), (exit_codes.OK, ""))
        self.assertEqual(self.sent().count("vpatch-p"), 8)
        self.assertIn("vpatch-011", self.sent())

    def test_sources_that_cannot_be_put_together_leave_the_rules_in_force(self) -> None:
        real = self.converter.__call__

        def convert(directory: Path) -> bytes:
            if len(list((directory / "appsec-rules" / "crowdsecurity").iterdir())) == 11:
                raise vpatch_rules.RulesError("rules", "duplicated rule id 7")
            return real(directory)

        with mock.patch.object(self, "converter", convert):
            code, out, _ = self.refresh(now=NOW + HOUR / 4)
            self.refresh(now=NOW + HOUR / 2)

        self.assertEqual(code, exit_codes.PARTIAL)
        self.assertIn("not put together: duplicated rule id 7", out)
        self.assertEqual((self.sent().count("\n"), self.deployed), (10, ["alpha"]))
        self.assertEqual(self.in_force().failed_at, (NOW + HOUR / 4).isoformat(), "since when")

        self.assertEqual(self.refresh(now=NOW + HOUR)[0], exit_codes.OK)
        self.assertEqual((self.in_force().patches, self.in_force().failed_at), (11, None))

    def test_until_they_are_what_removing_one_takes_is_counted_from_the_rules_in_force(
        self,
    ) -> None:
        real = self.converter.__call__

        def convert(directory: Path) -> bytes:
            if (directory / "collection.yaml").read_text().startswith("appsec-rules:"):
                raise vpatch_rules.RulesError("rules", "duplicated rule id 7")
            return real(directory)

        with mock.patch.object(self, "converter", convert):
            self.refresh(now=NOW + HOUR / 4)
        self.assertEqual((self.seen().alone, self.seen(WORDPRESS).alone), (9, 0))

        self.refresh(now=NOW + HOUR / 2)
        self.assertEqual((self.seen().alone, self.seen(WORDPRESS).alone), (9, 1))
        del self.hub.patches["vpatch-001"]
        with mock.patch.object(self, "converter", convert):
            self.refresh(now=NOW + 5 * HOUR)
        self.assertEqual((self.seen().alone, self.seen(WORDPRESS).alone), (9, 2))

    def test_a_source_that_lost_everything_keeps_its_patches_on_the_nodes(self) -> None:
        self.refresh(now=NOW + HOUR / 4)
        before = self.sent()
        shutil.rmtree(self.own)
        self.hub.failure = http_answer.NotAnsweredError("unreachable", "no answer")

        self.refresh(now=NOW + HOUR / 2)
        self.assertEqual(self.sent(), before)

        self.hub.failure = None
        self.refresh(now=NOW + 2 * HOUR)
        self.assertEqual((self.sent(), self.seen().patches), (before, 10))

    def test_a_file_changed_on_the_disk_is_never_sent(self) -> None:
        self.refresh(now=NOW + HOUR / 4)
        before = self.sent()
        name = hashlib.sha256(b"rule 1\n").hexdigest()
        (self.own / vpatch_store.CACHE / name).write_text("not rule 1\n")
        self.hub.plugins["vpatch-other"] = "other\n"
        real = self.hub.fetch

        def fetch(url: str, limit: int, etag: str = "") -> http_answer.Answer:
            if url.endswith("vpatch-001.yaml"):
                raise http_answer.NotAnsweredError("unreachable", "no answer")
            return real(url, limit, etag)

        with mock.patch.object(self.hub, "fetch", fetch):
            _, out, _ = self.refresh("--force", now=NOW + HOUR / 2)
        self.assertEqual(self.seen(WORDPRESS).patches, 3)
        self.assertIn("not put together: a source's files are not the ones", out)
        self.assertEqual(self.sent(), before)

        self.refresh(now=NOW + 2 * HOUR)
        self.assertIn("vpatch-other", self.sent())
        self.assertNotIn("not rule 1", self.sent())

    def test_a_source_whose_files_are_half_written_is_fetched_before_anything_is_sent(self) -> None:
        self.refresh(now=NOW + HOUR / 4)
        before = self.sent()
        (self.own / vpatch_store.RULES_FILE).write_text("half a version\n")
        self.hub.failure = http_answer.NotAnsweredError("unreachable", "no answer")

        self.refresh(now=NOW + HOUR / 2)
        self.assertEqual(self.sent(), before)

        self.hub.failure = None
        self.refresh(now=NOW + 2 * HOUR)
        self.assertEqual((self.sent(), self.seen().error), (before, ""))

    def test_a_file_that_is_gone_is_fetched_again_at_once(self) -> None:
        self.refresh(now=NOW + HOUR / 4)
        for path in (self.own / vpatch_store.CACHE).iterdir():
            path.unlink()
        self.hub.plugins["vpatch-other"] = "other\n"

        code, _, _ = self.refresh("--force", now=NOW + HOUR / 2)

        self.assertEqual((code, self.in_force().patches), (exit_codes.OK, 12))

    def test_one_that_is_removed_takes_only_what_no_other_has(self) -> None:
        self.refresh(now=NOW + HOUR / 4)
        self.want(MAIN)

        self.refresh(now=NOW + HOUR / 2)

        self.assertEqual((self.sent().count("\n"), self.in_force().sources), (10, MAIN))
        self.assertIn("vpatch-010", self.sent())
        self.assertFalse(vpatch_store.home(WORDPRESS, self.state).exists())

    def test_the_first_can_be_removed_too_and_what_is_in_force_waits_for_the_other(self) -> None:
        self.want(WORDPRESS)
        self.hub.failure = http_answer.NotAnsweredError("unreachable", "no answer")
        self.refresh(now=NOW + HOUR / 4)
        self.assertEqual(self.sent().count("\n"), 10, "never a file without rules")

        self.hub.failure = None
        self.refresh(now=NOW + 2 * HOUR)
        self.assertEqual((self.sent().count("\n"), self.in_force().sources), (2, WORDPRESS))

    def test_one_removed_while_the_feature_is_off_goes(self) -> None:
        self.refresh(now=NOW + HOUR / 4)
        self.want(MAIN, enabled=False)
        self.hub.asked.clear()

        self.refresh(now=NOW + HOUR / 2)

        self.assertEqual((self.sent().count("\n"), self.hub.asked), (10, []))


class AnotherAddress(Pass):
    def setUp(self) -> None:
        super().setUp()
        self.refresh()
        self.hub.urls.clear()
        vpatch_store.write_settings(wants(MAIN, url=MIRROR), self.settings)

    def test_it_is_asked_at_once_for_the_whole_index(self) -> None:
        code, _, _ = self.refresh(now=NOW + HOUR / 4)

        self.assertEqual((code, self.hub.urls), (exit_codes.OK, [f"{MIRROR}.index.json"]))
        self.assertEqual((self.seen().url, self.converter.runs), (MIRROR, 2))
        self.assertEqual(self.deployed, ["alpha"], "the same rules")
        self.refresh(now=NOW + HOUR / 2)
        self.assertEqual(len(self.hub.urls), 1)

    def test_one_that_does_not_answer_leaves_the_rules_and_waits_its_hour(self) -> None:
        self.hub.failure = http_answer.NotAnsweredError("unreachable", "no answer")
        self.refresh(now=NOW + HOUR / 4)
        self.assertEqual((self.seen().error, self.seen().patches), ("no answer", 10))
        self.assertEqual(self.sent().count("\n"), 10)
        self.refresh(now=NOW + HOUR / 2)
        self.assertEqual(len(self.hub.urls), 1)

        #
        # The name the first address gave its index is nothing to the second.
        #
        self.hub.failure = None
        self.hub.patches["vpatch-011"] = "new\n"
        self.refresh(now=NOW + 2 * HOUR)
        self.assertEqual(self.seen().patches, 11)

    def test_what_the_first_one_s_held_is_nobody_s_to_accept(self) -> None:
        vpatch_store.write_settings(wants(MAIN), self.settings)
        self.hub.fill(3)
        self.refresh(now=NOW + 4 * HOUR)
        held_at = self.seen().held_at
        assert held_at is not None
        vpatch_store.request_accept(held_at, self.own)
        vpatch_store.write_settings(wants(MAIN, url=MIRROR), self.settings)
        self.hub.failure = http_answer.NotAnsweredError("unreachable", "no answer")

        self.refresh(now=NOW + 5 * HOUR)

        self.assertEqual((self.seen().held_at, self.seen().patches), (None, 10))
        self.assertEqual(self.sent().count("\n"), 10)
        self.assertEqual(list(self.own.glob("*.held")), [])
        self.assertEqual(self.refresh("--accept", now=NOW + 5 * HOUR)[0], exit_codes.BLOCKED)

    def test_and_it_is_held_again_when_the_address_is_put_back(self) -> None:
        vpatch_store.write_settings(wants(MAIN), self.settings)
        self.hub.fill(3)
        self.refresh(now=NOW + 4 * HOUR)
        vpatch_store.write_settings(wants(MAIN, url=MIRROR, enabled=False), self.settings)
        self.refresh(now=NOW + 5 * HOUR)
        vpatch_store.write_settings(wants(MAIN), self.settings)

        self.refresh(now=NOW + 9 * HOUR)

        self.assertEqual((self.seen().held_patches, self.seen().patches), (3, 10))


class FromOneFourOne(Pass):
    """1.4.1's one source had its files where the rules in force are."""

    def before(self, **state: Any) -> None:
        """The files as 1.4.1 leaves them."""

        self.refresh()
        own = vpatch_store.read_state(self.own)
        for path in self.own.iterdir():
            if path.name != vpatch_store.STATE_FILE:
                target = self.state / path.name
                if target.exists():
                    target.unlink()
                path.rename(target)
        shutil.rmtree(self.state / vpatch_store.SOURCES_DIRECTORY)
        document = {**asdict(replace(own, **state))}
        for later in ("url", "alone", "sources"):
            del document[later]
        (self.state / vpatch_store.STATE_FILE).write_text(
            json.dumps({"schema_version": 1, "state": document})
        )
        self.settings.write_text('{"schema_version":1,"enabled":true,"every_hours":4}')
        self.hub.asked.clear()

    def test_it_is_the_first_source_s_and_nothing_is_fetched_or_sent(self) -> None:
        self.before()
        self.assertEqual(self.own, self.state)

        code, out, err = self.refresh(now=NOW + HOUR)

        self.assertEqual(code, exit_codes.OK, err)
        self.assertEqual((self.hub.asked, self.converter.runs), ([], 1))
        self.assertEqual(self.deployed, ["alpha"])
        self.assertIn("CrowdSec CVEs: 10 patches", out)
        self.assertEqual(self.own, self.state / "sources" / MAIN)
        self.assertEqual(self.in_force().sources, MAIN)
        self.assertEqual(len(list((self.own / vpatch_store.CACHE).iterdir())), 11)
        self.assertFalse((self.state / vpatch_store.CACHE).exists())

    def test_a_version_it_held_is_still_held_and_can_be_accepted(self) -> None:
        self.before()
        own = vpatch_store.read_state(self.state)
        kept = vpatch_store.kept(self.state)
        assert kept is not None
        smaller = replace(kept, version="18.0", conf="x\n", patches=kept.patches[:1])
        held = vpatch_store.hold(smaller, own, NOW.isoformat(), self.state)
        vpatch_store.write_state(replace(held, url="", alone=0), self.state)
        vpatch_store.request_accept(NOW.isoformat(), self.own)

        self.refresh(now=NOW + HOUR)

        self.assertEqual((self.seen().version, self.sent()), ("18.0", "x\n"))

    def test_moving_in_again_after_a_pass_that_died_does_the_rest(self) -> None:
        self.before()
        with (
            mock.patch.object(vpatch_store, "write_state", side_effect=OSError("disk full")),
            self.assertRaises(OSError),
        ):
            vpatch_store.move_in(self.state)
        self.assertEqual(self.own, self.state)

        self.assertEqual(self.refresh(now=NOW + HOUR)[0], exit_codes.OK)
        self.assertEqual((self.seen().patches, self.hub.asked), (10, []))

    def test_after_a_rollback_and_back_what_it_left_is_the_first_source_s_again(self) -> None:
        self.before()
        self.refresh(now=NOW + HOUR)
        old = vpatch_store.kept(self.state)
        assert old is not None
        newer = replace(old, version="17.9", conf=old.conf + "more\n")
        state = vpatch_store.keep(newer, vpatch_store.State(attempted_at=NOW.isoformat()),
                                  NOW.isoformat(), self.state)  # fmt: skip
        vpatch_store.write_state(state, self.state)

        self.refresh(now=NOW + HOUR)

        self.assertEqual(self.seen().version, "17.9")
        self.assertTrue(self.sent().endswith("more\n"))

    def test_what_is_in_force_has_asked_nobody_so_1_4_1_asks_for_everything(self) -> None:
        self.refresh()
        state = self.in_force()
        self.assertEqual((state.attempted_at, state.etag, state.held_at), (None, "", None))


class TheSettings(unittest.TestCase):
    def test_an_address_is_an_https_directory(self) -> None:
        kind = vpatch_store.KIND[MAIN]
        longest = "https://hub.example.com/".ljust(2047, "a") + "/"
        for given, wanted in (
            (None, URL),
            ("", URL),
            ("https://hub.example.com", "https://hub.example.com/"),
            ("https://hub.example.com:8443/a/", "https://hub.example.com:8443/a/"),
            ("HTTPS://hub.example.com/A/", "https://hub.example.com/A/"),
            (longest[:-1], longest),
        ):
            with self.subTest(given=given):
                self.assertEqual(vpatch_store.checked_url(given, kind), wanted)
                self.assertEqual(vpatch_store.checked_url(wanted, kind), wanted, "kept as it is")
        for wrong in (
            7,
            "http://hub.example.com/",
            "https://",
            "hub.example.com",
            "https://anna:pw@hub.example.com/",
            "https://hub.example.com/?a=1",
            "https://hub.example.com/#a",
            "https://hub.example.com/a b",
            "https://hub.example.com/\n",
            "https://hüb.example.com/",
            "https://hub.example.com:port/",
            "https://[::1/",
            f"{longest[:-1]}a",
        ):
            with self.subTest(wrong=wrong), self.assertRaises(vpatch_store.StoreError):
                vpatch_store.checked_url(wrong, kind)

    def test_the_sources_are_one_or_more_each_once_in_the_order_they_win_in(self) -> None:
        def entry(source: str) -> dict[str, object]:
            return {"source": source, "url": URL, "every_hours": 4}

        found = vpatch_store.checked_settings(True, None, [entry(WORDPRESS), entry(MAIN)])
        self.assertEqual([source.source for source in found.sources], [MAIN, WORDPRESS])
        for wrong in ([], [entry(MAIN)] * 2, [entry("joomla")], [{"source": MAIN}], "cves"):
            with self.subTest(wrong=wrong), self.assertRaises(vpatch_store.StoreError):
                vpatch_store.checked_settings(True, 4, wrong)

    def test_a_later_release_s_source_is_passed_over_when_the_file_is_read(self) -> None:
        path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "settings.json"
        vpatch_store.write_settings(wants(MAIN, WORDPRESS, hours=8), path)
        document = json.loads(path.read_text())
        self.assertEqual(document["every_hours"], 8, "what 1.4.1 reads")
        document["sources"].append({"source": "joomla", "url": URL, "every_hours": 4})
        path.write_text(json.dumps(document))

        self.assertEqual(vpatch_store.read_settings(path), wants(MAIN, WORDPRESS, hours=8))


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
        for argv in (
            ["--list"],
            ["--force", "--force"],
            ["all"],
            ["--accept=joomla"],
            ["--accept="],
            ["--accept", "--accept=cves"],
        ):
            with self.subTest(argv=argv):
                code, _, err = self.refresh(*argv)
                self.assertEqual(code, exit_codes.USAGE)
                self.assertIn("haprion-vpatch-refresh [--force] [--accept[=<source>]]", err)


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
