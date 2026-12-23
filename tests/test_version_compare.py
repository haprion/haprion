"""What publishing an earlier version again changes (B635), read from real repositories.

`WHAT_A_REVERT_TAKES` is the list the tests walk: every part of a version a
revert takes, with a file of it. One that is left out here, or in the module,
is a change somebody going back is not told about.
"""

from __future__ import annotations

import io
import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from haprion import exit_codes, managed_publish, version_compare, version_compare_socket
from haprion.cli import list as list_command
from haprion.cli import version_compare_helper
from tests.contract_schema import assert_contract
from tests.test_list_helper import REQUEST_ID, git

PROXY = "managed/proxies/{}.yaml"
RULES = "managed/waf/crs/VERSION"
#
# (kind, name, path) of everything a revert takes from the version itself.
#
WHAT_A_REVERT_TAKES = (
    ("proxy", "shop", "managed/proxies/shop.yaml"),
    ("network", "", "managed/network.yaml"),
    ("settings", "", "managed/cluster.yaml"),
    ("path_lists", "", "managed/path-lists.yaml"),
    ("countries", "", "managed/maps/geo-se.lst"),
    ("handwritten", "core/haproxy.cfg", "core/haproxy.cfg"),
    ("handwritten", "manual/conf.d/a.cfg", "manual/conf.d/a.cfg"),
)
#
# What it makes again for the nodes the cluster has now (B360).
#
MADE_AGAIN = (
    "managed/manifest.json",
    f"{managed_publish.GENERATED_PREFIX}shop.cfg",
    f"{managed_publish.KEEPALIVED_PREFIX}keepalived.conf",
    f"{managed_publish.CRT_LIST_PREFIX}main.txt",
    f"{managed_publish.TLS_PREFIX}dh.pem",
    f"{managed_publish.MAPS_PREFIX}shop.map",
    f"{managed_publish.WAF_PREFIX}coraza.yaml",
    f"{managed_publish.DNS_PREFIX}dnsdist.yml",
    f"{managed_publish.RSYSLOG_PREFIX}forward.conf",
)


class Repository(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.repo = self.root / "alpha"
        self.repo.mkdir()
        git(self.repo, "init", "--quiet", "--initial-branch=main")

    def version(self, files: dict[str, str | None], comment: str = "change") -> str:
        for name, content in files.items():
            path = self.repo / name
            if content is None:
                path.unlink()
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        git(self.repo, "add", "--all")
        git(self.repo, "commit", "--quiet", "--allow-empty", "-m", comment)
        return git(self.repo, "rev-parse", "HEAD")

    def said(self, base: str, commit: str) -> list[tuple[str, str, str, int]]:
        found = version_compare.compare(self.repo, base, commit)
        return [(item.kind, item.name, item.change, item.version) for item in found.changes]


class GoingBack(Repository):
    def test_what_goes_away_changes_and_comes_back_is_said_in_that_order(self) -> None:
        first = self.version(
            {PROXY.format("old-wiki"): "name: old-wiki\n", PROXY.format("shop"): "port: 80\n"}
        )
        self.version({PROXY.format("old-wiki"): None, PROXY.format("portal"): "name: portal\n"})
        third = self.version({PROXY.format("shop"): "port: 8080\n"})

        self.assertEqual(
            self.said(third, first),
            [
                ("proxy", "portal", "removed", 2),
                ("proxy", "shop", "changed", 3),
                ("proxy", "old-wiki", "added", 2),
            ],
        )
        found = version_compare.compare(self.repo, third, first)
        self.assertEqual((found.from_version, found.to_version), (3, 1))
        by_path = {change.path: change for change in found.files}
        self.assertEqual(by_path[PROXY.format("portal")].status, "deleted")
        self.assertIn("+port: 80", by_path[PROXY.format("shop")].lines, "the direction it goes")

    def test_a_change_taken_back_since_is_no_part_of_it(self) -> None:
        first = self.version({PROXY.format("shop"): "port: 80\n"})
        self.version({PROXY.format("shop"): "port: 81\n", PROXY.format("portal"): "a: 1\n"})
        third = self.version({PROXY.format("shop"): "port: 80\n"})

        self.assertEqual(self.said(third, first), [("proxy", "portal", "removed", 2)])

    def test_the_newest_version_that_touched_it_is_named(self) -> None:
        first = self.version({PROXY.format("shop"): "port: 80\n"})
        for port in (81, 82):
            self.version({PROXY.format("shop"): f"port: {port}\n"})
        last = self.version({PROXY.format("portal"): "a: 1\n"})

        self.assertEqual(
            self.said(last, first),
            [("proxy", "portal", "removed", 4), ("proxy", "shop", "changed", 3)],
        )

    def test_a_newer_version_is_compared_the_other_way(self) -> None:
        """The published version may be older than the one chosen, when a release was not installed."""

        first = self.version({PROXY.format("shop"): "port: 80\n"})
        second = self.version({PROXY.format("portal"): "a: 1\n"})

        self.assertEqual(self.said(first, second), [("proxy", "portal", "added", 2)])
        self.assertIn(
            "Added       portal",
            version_compare.render(version_compare.compare(self.repo, first, second)),
        )

    def test_a_proxy_that_took_another_s_file_is_both_and_not_a_rename(self) -> None:
        first = self.version({PROXY.format("old"): "name: x\nport: 80\n"})
        second = self.version(
            {PROXY.format("old"): None, PROXY.format("new"): "name: x\nport: 80\n"}
        )

        self.assertEqual(
            self.said(second, first),
            [("proxy", "new", "removed", 2), ("proxy", "old", "added", 2)],
        )
        found = version_compare.compare(self.repo, second, first)
        self.assertEqual({change.status for change in found.files}, {"added", "deleted"})

    def test_a_name_git_would_quote_is_read_as_it_is(self) -> None:
        name = 'manual/conf.d/a "b" å.cfg'
        first = self.version({name: "1\n"})
        second = self.version({name: "2\n"})

        self.assertEqual(self.said(second, first), [("handwritten", name, "changed", 2)])


class WhatARevertTakes(Repository):
    def test_every_part_it_takes_is_said(self) -> None:
        for kind, name, path in WHAT_A_REVERT_TAKES:
            with self.subTest(path=path):
                before = self.version({path: "a\n"})
                after = self.version({path: "b\n"})
                self.assertEqual(
                    [entry[:3] for entry in self.said(after, before)], [(kind, name, "changed")]
                )

    def test_every_kind_is_in_the_list(self) -> None:
        listed = {kind for kind, _name, _path in WHAT_A_REVERT_TAKES} | {"rule_set"}
        self.assertEqual(listed, set(version_compare.KINDS))

    def test_a_part_an_older_version_did_not_have_is_changed_and_not_removed(self) -> None:
        before = self.version({PROXY.format("shop"): "a: 1\n"})
        after = self.version({path: "x\n" for _kind, path in version_compare.PARTS})

        self.assertEqual({entry[2] for entry in self.said(after, before)}, {"changed"})

    def test_what_is_made_again_for_today_s_nodes_is_left_out(self) -> None:
        before = self.version({path: "a\n" for path in MADE_AGAIN})
        after = self.version({path: "b\n" for path in MADE_AGAIN})

        found = version_compare.compare(self.repo, after, before)
        self.assertEqual((found.changes, found.files), ((), ()))
        self.assertEqual(version_compare.render(found), "The same configuration as v2.\n")

    def test_every_generated_layer_is_one_this_knows(self) -> None:
        """A layer `managed_publish` learns is a decision here: taken from the version, or made again."""

        layers = {
            value
            for name, value in vars(managed_publish).items()
            if name.endswith("_PREFIX") and name not in ("MANAGED_PREFIX", "PROXY_PREFIX")
        }
        self.assertEqual(layers, {f"{path.rsplit('/', 1)[0]}/" for path in MADE_AGAIN[1:]})

    def test_the_rule_set_is_named_by_its_versions(self) -> None:
        before = self.version({RULES: "4.25.1\n", "managed/waf/crs/rules/a.conf": "1\n"})
        after = self.version({RULES: "4.25.2\n", "managed/waf/crs/rules/a.conf": "2\n"})

        [change] = version_compare.compare(self.repo, after, before).changes
        self.assertEqual((change.kind, change.detail), ("rule_set", "4.25.2 → 4.25.1"))
        self.assertEqual(
            version_compare.named(change.kind, change.name, change.detail),
            "WAF rule set 4.25.2 → 4.25.1",
        )

    def test_a_version_without_a_rule_set_says_nothing_of_it(self) -> None:
        before = self.version({PROXY.format("shop"): "a: 1\n"})
        after = self.version({RULES: "4.25.2\n"})

        self.assertEqual(self.said(after, before), [])


class TwoVersionsOfTheCluster(Repository):
    def test_only_versions_of_it_are_compared(self) -> None:
        first = self.version({"core/a.cfg": "1\n"})
        git(self.repo, "checkout", "--quiet", "-b", "aside")
        aside = self.version({"core/a.cfg": "2\n"})
        git(self.repo, "checkout", "--quiet", "main")

        for base, commit in ((first, aside), (aside, first), (first, "0" * 40)):
            with self.subTest(base=base), self.assertRaises(version_compare.NotAVersion):
                version_compare.compare(self.repo, base, commit)
        for name in ("HEAD", "main", "--output=/tmp/x"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                version_compare.compare(self.repo, first, name)


class TheHelper(Repository):
    def setUp(self) -> None:
        super().setUp()
        self.first = self.version({PROXY.format("shop"): "port: 80\n"})
        self.second = self.version({PROXY.format("portal"): "a: 1\n"})

    def ask(self, repo: Path | None = None, **overrides: Any) -> tuple[int, dict[str, Any], str]:
        request = {
            "schema_version": 1,
            "operation": "version_compare",
            "cluster": "alpha",
            "request_id": REQUEST_ID,
            "parameters": {"from": self.second, "to": self.first},
            **overrides,
        }
        out, errors = io.StringIO(), io.StringIO()
        cluster = mock.Mock(config_path=repo or self.repo)
        with (
            mock.patch.object(version_compare_helper, "load_policy"),
            mock.patch.object(
                version_compare_helper,
                "load_runtime_config",
                return_value=mock.Mock(cluster=mock.Mock(return_value=cluster)),
            ),
        ):
            code = version_compare_helper.main(
                [],
                input_stream=io.BytesIO(json.dumps(request).encode()),
                output_stream=out,
                error_stream=errors,
                require_root=False,
            )
        document = (
            assert_contract("haprion-version-compare", out.getvalue()) if out.getvalue() else {}
        )
        return code, document, errors.getvalue()

    def test_the_answer_is_the_comparison(self) -> None:
        code, document, _ = self.ask()

        self.assertEqual((code, document["outcome"]), (0, "done"))
        self.assertEqual(
            document["result"],
            version_compare.compare(self.repo, self.second, self.first).as_dict(),
        )

    def test_what_is_not_two_commits_is_refused(self) -> None:
        for parameters in (
            {},
            {"from": self.first},
            {"from": self.first, "to": "HEAD"},
            {"from": 1, "to": self.first},
        ):
            with self.subTest(parameters=parameters):
                _, document, _ = self.ask(parameters=parameters)
                self.assertEqual(document["error"]["code"], "bad_input")

    def test_a_commit_that_is_no_version_and_a_missing_repository_say_which(self) -> None:
        code, document, _ = self.ask(parameters={"from": self.first, "to": "0" * 40})
        self.assertEqual((code, document["error"]["code"]), (exit_codes.REFUSED, "no_such_version"))
        _, document, _ = self.ask(repo=self.root / "gone")
        self.assertEqual(document["error"]["code"], "history_unavailable")

    def test_only_root_and_only_a_request_on_stdin(self) -> None:
        errors = io.StringIO()
        self.assertEqual(
            version_compare_helper.main(["alpha"], error_stream=errors, require_root=False),
            exit_codes.USAGE,
        )
        with mock.patch("os.geteuid", return_value=1000):
            self.assertEqual(
                version_compare_helper.main([], error_stream=errors), exit_codes.NOT_ROOT
            )


class TheSocket(unittest.TestCase):
    def answered(self, answer: Any) -> dict[str, Any]:
        """What `ask` makes of a service that answers `answer(request)`."""

        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = str(Path(directory.name) / "s")
        server = socket.socket(socket.AF_UNIX)
        self.addCleanup(server.close)
        server.bind(path)
        server.listen(1)

        def serve() -> None:
            connection, _ = server.accept()
            with connection:
                request = json.loads(connection.makefile("rb").read())
                connection.sendall(answer(request))

        thread = threading.Thread(target=serve)
        thread.start()
        self.addCleanup(thread.join)
        return version_compare_socket.ask("alpha", "a" * 40, "b" * 40, path=path)

    def test_the_result_is_the_one_asked_for(self) -> None:
        result: dict[str, Any] = {"changes": [], "files": []}

        def answer(request: dict[str, Any]) -> bytes:
            self.assertEqual(request["parameters"], {"from": "a" * 40, "to": "b" * 40})
            return json.dumps(
                {"request_id": request["request_id"], "outcome": "done", "result": result}
            ).encode()

        self.assertEqual(self.answered(answer), result)

    def test_every_other_answer_is_an_error_with_a_sentence(self) -> None:
        def said(**fields: Any) -> Any:
            return lambda request: json.dumps(
                {"request_id": request["request_id"], **fields}
            ).encode()

        for name, answer, sentence in (
            ("not JSON", lambda _request: b"no", "not JSON"),
            ("nothing", lambda _request: b"", "ended without answering"),
            ("another's", lambda _request: b'{"outcome": "done"}', "another question"),
            ("a list", lambda _request: b"[]", "another question"),
            ("a refusal", said(outcome="failed", error={"message": "gone"}), "gone"),
            ("no reason", said(outcome="failed"), "did not say why"),
            ("no result", said(outcome="done", result=None), "incomplete"),
            ("half a result", said(outcome="done", result={"changes": []}), "incomplete"),
        ):
            with (
                self.subTest(name),
                self.assertRaisesRegex(version_compare_socket.CompareError, sentence),
            ):
                self.answered(answer)

    def test_a_service_that_is_not_there_is_said(self) -> None:
        with self.assertRaisesRegex(version_compare_socket.CompareError, "not installed here"):
            version_compare_socket.ask("alpha", "a" * 40, "b" * 40, path="/nonexistent/s")


class AtTheTerminal(Repository):
    def run_list(self, *argv: str, published: str | None = None) -> tuple[int, str]:
        release = self.root / "published" / "current" / "internal"
        release.mkdir(parents=True, exist_ok=True)
        stamp = release / "RELEASE"
        stamp.unlink(missing_ok=True)
        if published:
            stamp.write_text(f"schema=1\ncluster=alpha\nversion=2\nhash={published}\n")
        fields = {"publish_path": str(self.root / "published"), "node_path": "internal"}
        out = io.StringIO()
        code = list_command.main(
            ["-c", "alpha", *argv],
            stream_out=out,
            config_path=lambda _cluster: self.repo,
            field=lambda _cluster, name: fields[name],
        )
        return code, out.getvalue()

    def test_a_version_is_compared_with_the_published_one(self) -> None:
        self.version({PROXY.format("shop"): "port: 80\n"})
        second = self.version({PROXY.format("portal"): "a: 1\n"})
        self.version({PROXY.format("later"): "a: 1\n"})

        code, said = self.run_list("--compare", "1", published=second)
        self.assertEqual(code, 0)
        self.assertIn("alpha v2 → v1\n", said)
        self.assertIn("Removed     portal  last changed in v2\n", said)
        self.assertIn("=== managed/proxies/portal.yaml (deleted, +0 -1)", said)
        self.assertNotIn("later", said)

        code, said = self.run_list("--compare", "1")
        self.assertIn("alpha v3 → v1\n", said, "the newest where none is published")

    def test_what_cannot_be_compared_says_so(self) -> None:
        self.version({PROXY.format("shop"): "port: 80\n"})
        code, said = self.run_list("--compare", "9")
        self.assertEqual((code, "has no version 9" in said), (exit_codes.REFUSED, True))
        for published in ("0" * 40, "abc1234"):
            with self.subTest(published=published):
                code, said = self.run_list("--compare", "1", published=published)
                self.assertEqual(code, exit_codes.REFUSED)
                self.assertIn("published version cannot be compared with", said)


class TheUnit(unittest.TestCase):
    def test_git_sees_root_s_trust_and_nothing_can_be_written(self) -> None:
        """Without /root/.gitconfig git refuses a repository another account owns."""

        examples = Path(__file__).resolve().parents[1] / "install" / "platform" / "examples"
        unit = (examples / "haprion-version-compare-helper@.service.example").read_text()
        for line in (
            "ProtectHome=read-only",
            "Environment=HOME=/root",
            "ProtectSystem=strict",
            "CapabilityBoundingSet=CAP_DAC_READ_SEARCH",
            "IPAddressDeny=any",
        ):
            self.assertIn(f"\n{line}\n", unit)
        self.assertNotIn("ReadWritePaths", unit)


if __name__ == "__main__":
    unittest.main()
