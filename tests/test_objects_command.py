"""`haprion-objects`, both halves.

The helper reads a committed tree inside the privilege boundary; the command
renders what came back and never decides anything itself.
"""

from __future__ import annotations

import io
import json
import subprocess
import tempfile
import unittest
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any
from unittest import mock

import yaml

from haprion import exit_codes
from haprion.cli import objects, objects_helper
from haprion.git_command import GitError
from tests.contract_schema import assert_contract

BASE = Path(__file__).resolve().parents[1]
REQUEST_ID = "55555555-5555-4555-8555-555555555555"
HEAD = "d" * 40

SHOP = b"""
schema: 1
name: shop
hostnames: [shop.example.com]
listen:
  protocol: http
routes:
  - path: /
    backend: web
backends:
  web:
    balance: roundrobin
    health:
      type: disabled
    servers:
      - host: 192.0.2.10
        port: 8080
"""


def request(**overrides: object) -> bytes:
    document: dict[str, object] = {
        "schema_version": 1,
        "operation": "objects",
        "cluster": "alpha",
        "request_id": REQUEST_ID,
        "parameters": {},
    }
    document.update(overrides)
    return json.dumps(document).encode()


class ObjectsHelperTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def runtime(self) -> Path:
        config_root = self.root / "config"
        publish_root = self.root / "published"
        cert_root = self.root / "certs"
        for directory in (config_root, publish_root, cert_root):
            directory.mkdir(parents=True, exist_ok=True)
        (cert_root / "validation.pem").write_text("dummy PEM\n", encoding="utf-8")
        (config_root / "alpha").mkdir(exist_ok=True)
        clusters = yaml.safe_load((BASE / "examples/clusters.yaml").read_text())
        entry = clusters["clusters"]["alpha"]
        entry["config_path"] = str(config_root / "alpha")
        entry["publish_path"] = str(publish_root / "alpha")
        entry["validation_certs"] = str(cert_root)
        (self.root / "clusters.yaml").write_text(yaml.safe_dump(clusters), encoding="utf-8")
        policy = {
            "schema_version": 1,
            "cluster_file": str(self.root / "clusters.yaml"),
            "config_root": str(config_root),
            "publish_root": str(publish_root),
            "validation_certs_root": str(cert_root),
        }
        policy_path = self.root / "runtime-policy.yaml"
        policy_path.write_text(yaml.safe_dump(policy), encoding="utf-8")
        return policy_path

    def run_helper(
        self,
        *,
        tree_reader: Callable[[Path, str], Mapping[str, bytes]] | None = None,
        head_resolver: Callable[[Path], tuple[str, str]] | None = None,
        parent_resolver: Callable[[Path, str], str | None] | None = None,
        cluster: str = "alpha",
        parameters: dict[str, object] | None = None,
        waf: dict[str, str] | None = None,
    ) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        read = tree_reader or (lambda _repo, _commit: {"managed/proxies/shop.yaml": SHOP})
        resolve = head_resolver or (lambda _repo: ("refs/heads/main", HEAD))
        code = objects_helper.main(
            [],
            policy_path=self.runtime(),
            input_stream=io.BytesIO(request(cluster=cluster, parameters=parameters or {})),
            output_stream=out,
            error_stream=err,
            require_secure=False,
            require_root=False,
            tree_reader=read,
            head_resolver=resolve,
            parent_resolver=parent_resolver or (lambda _repo, _commit: None),
            waf_versions=lambda: waf or {"engine": "0.9.0-2", "crs": "4.25.1"},
        )
        return code, out.getvalue(), err.getvalue()

    def test_the_listing_says_what_the_manager_can_publish_a_waf_with(self) -> None:
        """B231: the engine and the rule set on the manager, beside the objects.
        A package installed or upgraded is a new listing, not an unchanged one."""

        _, first, _ = self.run_helper()
        result = assert_contract("haprion-objects", first)["result"]
        self.assertEqual(result["waf"], {"engine": "0.9.0-2", "crs": "4.25.1"})
        _, again, _ = self.run_helper(
            parameters={"unchanged_since": result["fingerprint"]},
            waf={"engine": "0.9.0-3", "crs": "4.25.1"},
        )
        changed = json.loads(again)["result"]
        self.assertNotIn("unchanged", changed)
        self.assertEqual(changed["waf"]["engine"], "0.9.0-3")

    def test_the_listing_names_the_commit_its_head_was_made_on(self) -> None:
        """B411: the poller follows a rename only across one publish, which this tells it."""

        _, out, _ = self.run_helper(parent_resolver=lambda _repo, _commit: "c" * 40)
        self.assertEqual(assert_contract("haprion-objects", out)["result"]["parent"], "c" * 40)

        _, out, _ = self.run_helper()
        self.assertIsNone(assert_contract("haprion-objects", out)["result"]["parent"])

    def test_a_parent_that_cannot_be_read_does_not_fail_the_listing(self) -> None:
        def broken(_repo: Path, _commit: str) -> str | None:
            raise GitError("git rev-list failed")

        code, out, _ = self.run_helper(parent_resolver=broken)

        self.assertEqual(code, 0)
        self.assertIsNone(json.loads(out)["result"]["parent"])

    def test_it_reads_head_rather_than_the_published_release(self) -> None:
        """The base a publish checks its snapshot against.

        Inventory reads the commit the RELEASE stamp names, because it answers
        what a node is serving. A draft is made against what is committed, so
        recording anything else would compare it to a commit nobody publishes
        onto.
        """

        seen: list[tuple[Path, str]] = []

        def tree(repo: Path, commit: str) -> dict[str, bytes]:
            seen.append((repo, commit))
            return {"managed/proxies/shop.yaml": SHOP}

        code, out, _ = self.run_helper(tree_reader=tree)

        self.assertEqual(code, 0)
        self.assertEqual(seen[0][1], HEAD)
        document = assert_contract("haprion-objects", out)
        self.assertEqual(document["outcome"], "done")
        self.assertEqual(document["request_id"], REQUEST_ID)
        self.assertEqual(document["result"]["commit"], HEAD)
        self.assertEqual(document["result"]["objects"][0]["name"], "shop")

    def test_the_document_crosses_the_boundary_unchanged(self) -> None:
        _, out, _ = self.run_helper()

        document = json.loads(out)
        self.assertEqual(document["result"]["objects"][0]["document"], SHOP.decode())

    def test_a_tree_that_cannot_be_listed_is_a_structured_failed_envelope(self) -> None:
        code, out, _ = self.run_helper(
            tree_reader=lambda _repo, _commit: {"managed/proxies/nested/shop.yaml": SHOP}
        )

        self.assertEqual(code, 65)
        document = assert_contract("haprion-objects", out)
        self.assertEqual(document["outcome"], "failed")
        self.assertEqual(document["error"]["code"], "objects_invalid")

    def test_a_repository_that_is_not_on_a_branch_says_so(self) -> None:
        """Detached HEAD is refused upstream; the helper reports it rather than crashing."""

        from haprion.repo_snapshot import PublishError

        def detached(_repo: Path) -> tuple[str, str]:
            raise PublishError("the repository is not on a branch.")

        code, out, _ = self.run_helper(head_resolver=detached)

        self.assertEqual(code, 65)
        document = assert_contract("haprion-objects", out)
        self.assertEqual(document["error"]["code"], "objects_unavailable")

    def test_an_unknown_cluster_is_refused_in_the_frozen_envelope(self) -> None:
        code, out, err = self.run_helper(cluster="beta")

        self.assertEqual(code, 64)
        self.assertIn("unknown cluster", err)
        document = assert_contract("haprion-objects", out)
        self.assertEqual(document["error"]["code"], "bad_input")

    def test_protocol_and_argument_errors_do_not_cross_the_boundary(self) -> None:
        err = io.StringIO()

        code = objects_helper.main(
            ["-c", "alpha"],
            policy_path=self.runtime(),
            input_stream=io.BytesIO(request()),
            output_stream=io.StringIO(),
            error_stream=err,
            require_secure=False,
            require_root=False,
        )

        self.assertEqual(code, 64)
        self.assertIn("no command-line arguments", err.getvalue())

    # B222: a caller holding the current listing is told so, without a tree read.
    def test_the_fingerprint_sent_back_is_answered_as_unchanged(self) -> None:
        _, first, _ = self.run_helper()
        known = json.loads(first)["result"]["fingerprint"]
        reads: list[str] = []

        def tree(_repo: Path, commit: str) -> dict[str, bytes]:
            reads.append(commit)
            return {"managed/proxies/shop.yaml": SHOP}

        code, out, _ = self.run_helper(tree_reader=tree, parameters={"unchanged_since": known})

        self.assertEqual(code, 0)
        document = assert_contract("haprion-objects", out)
        self.assertIs(document["result"]["unchanged"], True)
        self.assertEqual(document["result"]["objects"], [])
        self.assertEqual(document["result"]["fingerprint"], known)
        self.assertEqual(reads, [])

    def test_a_new_commit_or_network_is_a_full_listing(self) -> None:
        _, first, _ = self.run_helper()
        known = json.loads(first)["result"]["fingerprint"]

        moved = lambda _repo: ("refs/heads/main", "b" * 40)  # noqa: E731
        _, out, _ = self.run_helper(head_resolver=moved, parameters={"unchanged_since": known})
        self.assertNotIn("unchanged", json.loads(out)["result"])
        self.assertEqual(json.loads(out)["result"]["objects"][0]["name"], "shop")

        network = self.root / "config/alpha/managed/network.yaml"
        network.parent.mkdir(parents=True)
        network.write_text(
            "vips:\n  internal:\n    address: 192.0.2.40\ndefault_vip: internal\n",
            encoding="utf-8",
        )
        _, out, _ = self.run_helper(parameters={"unchanged_since": known})
        self.assertNotIn("unchanged", json.loads(out)["result"])

    def test_a_fingerprint_that_is_not_one_is_refused(self) -> None:
        code, out, err = self.run_helper(parameters={"unchanged_since": "../../etc"})

        # Review 26-10-24, 06-10: the request is read, so the refusal is bound to it.
        self.assertEqual(code, exit_codes.USAGE)
        self.assertEqual(assert_contract("haprion-objects", out)["error"]["code"], "bad_input")
        self.assertIn("unchanged_since", err)

    # B222: the helper reads the network description the generator reads.

    def test_each_object_carries_its_vip_from_the_cluster_file(self) -> None:
        code, out, _ = self.run_helper()

        self.assertEqual(code, 0)
        entry = assert_contract("haprion-objects", out)["result"]["objects"][0]
        self.assertEqual(
            entry["vip"],
            {"name": "internal", "address": "192.0.2.20", "default": True, "tls": "intermediate"},
        )
        self.assertEqual(entry["servers"], ["192.0.2.10:8080"])

    def test_a_network_that_cannot_be_read_withholds_only_the_addresses(self) -> None:
        self.runtime()
        network = self.root / "config/alpha/managed/network.yaml"
        network.parent.mkdir(parents=True)
        network.write_text("vips: [this is not a table\n", encoding="utf-8")

        code, out, _ = self.run_helper()

        self.assertEqual(code, 0)
        document = assert_contract("haprion-objects", out)
        self.assertEqual(document["outcome"], "done")
        self.assertEqual([w["code"] for w in document["warnings"]], ["network_unreadable"])
        self.assertIsNone(document["result"]["objects"][0]["vip"])


NETWORK = """vips:
  internal:
    address: {address}
default_vip: internal
"""


class AnEarlierVersionTests(unittest.TestCase):
    """Pass 53: what a node still running an earlier version serves, from a real repository."""

    def setUp(self) -> None:
        self.helper = ObjectsHelperTests("run_helper")
        self.helper.setUp()
        self.addCleanup(self.helper.doCleanups)
        self.policy = self.helper.runtime()
        self.repo = self.helper.root / "config/alpha"
        self.git("init", "-q", "-b", "main")

    def git(self, *argv: str) -> str:
        named = ("-c", "user.name=admin", "-c", "user.email=admin@example.com")
        return subprocess.run(
            ["/usr/bin/git", "-C", str(self.repo), *named, *argv],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    def version(self, files: Mapping[str, str | None]) -> str:
        for name, text in files.items():
            path = self.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if text is None:
                path.unlink()
            else:
                path.write_text(text, encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "a version")
        return self.git("rev-parse", "HEAD")

    def ask(self, **parameters: object) -> tuple[int, dict[str, Any]]:
        out = io.StringIO()
        code = objects_helper.main(
            [],
            policy_path=self.policy,
            input_stream=io.BytesIO(request(parameters=parameters)),
            output_stream=out,
            error_stream=io.StringIO(),
            require_secure=False,
            require_root=False,
            waf_versions=lambda: {"engine": None, "crs": None},
        )
        return code, assert_contract("haprion-objects", out.getvalue())

    def two_versions(self) -> tuple[str, str]:
        first = self.version(
            {
                "managed/proxies/shop.yaml": SHOP.decode(),
                "managed/network.yaml": NETWORK.format(address="192.0.2.40"),
            }
        )
        second = self.version(
            {
                "managed/proxies/shop.yaml": None,
                "managed/proxies/blog.yaml": SHOP.decode().replace("shop", "blog"),
                "managed/network.yaml": NETWORK.format(address="192.0.2.50"),
            }
        )
        return first, second

    def test_the_objects_and_the_addresses_are_that_versions_own(self) -> None:
        first, second = self.two_versions()
        for commit, name, address in (
            (first, "shop", "192.0.2.40"),
            (second, "blog", "192.0.2.50"),
        ):
            with self.subTest(name=name):
                code, document = self.ask(commit=commit)
                result = document["result"]
                self.assertEqual((code, result["commit"]), (0, commit))
                self.assertEqual(
                    [(o["name"], o["vip"]["address"]) for o in result["objects"]],
                    [(name, address)],
                )
        # The newest one asked for by its commit is the listing without a commit.
        newest = self.ask()[1]["result"]
        named = self.ask(commit=second)[1]["result"]
        self.assertEqual({**named, "generated_at": ""}, {**newest, "generated_at": ""})

    def test_a_version_without_a_network_file_is_served_by_the_registry_s(self) -> None:
        first = self.version({"managed/proxies/shop.yaml": SHOP.decode()})
        self.version({"managed/network.yaml": NETWORK.format(address="192.0.2.50")})
        entry = self.ask(commit=first)[1]["result"]["objects"][0]
        self.assertEqual(entry["vip"]["address"], "192.0.2.20")

    def test_a_network_file_that_version_cannot_be_read_with_costs_the_addresses_only(self) -> None:
        first = self.version(
            {"managed/proxies/shop.yaml": SHOP.decode(), "managed/network.yaml": "vips: [no\n"}
        )
        self.version({"managed/network.yaml": NETWORK.format(address="192.0.2.50")})
        code, document = self.ask(commit=first)
        self.assertEqual(code, 0)
        self.assertEqual([w["code"] for w in document["warnings"]], ["network_unreadable"])
        self.assertIsNone(document["result"]["objects"][0]["vip"])

    def test_the_basis_is_the_same_for_every_version_and_follows_the_registry(self) -> None:
        first, second = self.two_versions()
        said = {self.ask(commit=commit)[1]["result"]["basis"] for commit in (first, second)}
        said.add(self.ask()[1]["result"]["basis"])
        self.assertEqual(len(said), 1)
        clusters = self.helper.root / "clusters.yaml"
        clusters.write_text(clusters.read_text().replace("192.0.2.20", "192.0.2.21"))
        self.assertNotIn(self.ask()[1]["result"]["basis"], said)

    def test_a_registry_that_changed_is_no_unchanged_listing(self) -> None:
        """Also where the version has a network of its own: an earlier one may have none."""

        self.two_versions()
        known = self.ask()[1]["result"]["fingerprint"]
        self.assertIs(self.ask(unchanged_since=known)[1]["result"].get("unchanged"), True)
        clusters = self.helper.root / "clusters.yaml"
        clusters.write_text(clusters.read_text().replace("192.0.2.20", "192.0.2.21"))
        self.assertNotIn("unchanged", self.ask(unchanged_since=known)[1]["result"])

    def test_a_network_that_is_in_no_version_yet_gives_no_basis(self) -> None:
        """The addresses are the working copy's then, and a caller that keeps versions must know."""

        self.two_versions()
        self.assertIn("basis", self.ask()[1]["result"])
        network = self.repo / "managed/network.yaml"
        network.write_text(NETWORK.format(address="192.0.2.60"))
        result = self.ask()[1]["result"]
        self.assertEqual(result["objects"][0]["vip"]["address"], "192.0.2.60")
        self.assertNotIn("basis", result)

    def test_a_commit_that_is_not_a_version_is_never_answered_with_the_newest(self) -> None:
        self.two_versions()
        self.git("checkout", "-q", "-b", "aside")
        aside = self.version({"managed/proxies/aside.yaml": SHOP.decode()})
        self.git("checkout", "-q", "main")
        for commit in (aside, "e" * 40):
            with self.subTest(commit=commit):
                code, document = self.ask(commit=commit)
                self.assertEqual(code, exit_codes.REFUSED)
                self.assertEqual(document["error"]["code"], "no_such_version")
                self.assertIsNone(document["result"])

    def test_only_a_full_hash_and_never_with_unchanged_since(self) -> None:
        first, _ = self.two_versions()
        for parameters in (
            {"commit": first[:12]},
            {"commit": "main"},
            {"commit": 1},
            {"commit": None},
            {"commit": None, "unchanged_since": "a" * 64},
            {"commit": first, "unchanged_since": None},
            {"commit": first, "unchanged_since": "a" * 64},
        ):
            with self.subTest(parameters=parameters):
                code, document = self.ask(**parameters)
                self.assertEqual(code, exit_codes.USAGE)
                self.assertEqual(document["error"]["code"], "bad_input")

    def command(self, *argv: str) -> tuple[int, str, str]:
        """The command over the helper itself, so that both give one answer."""

        def helper(
            _cluster: str, _request: str, **parameters: str
        ) -> subprocess.CompletedProcess[str]:
            code, document = self.ask(**parameters)
            return subprocess.CompletedProcess([], code, json.dumps(document), "")

        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(objects, "config_path", return_value=self.repo):
            code = objects.main(
                ["-c", "alpha", *argv], stream_out=out, stream_err=err, run_helper=helper
            )
        return code, out.getvalue(), err.getvalue()

    def test_the_command_takes_the_version_a_person_counts(self) -> None:
        first, _ = self.two_versions()
        code, out, _ = self.command("--version", "1")
        self.assertEqual(code, 0)
        self.assertIn("Version: 1\n", out)
        self.assertRegex(out, r"shop +http +192\.0\.2\.40")
        self.assertNotIn("blog", out)
        self.assertEqual(self.command("--version", "1", "--show", "shop")[1], SHOP.decode())
        said = json.loads(self.command("--version", "1", "--json")[1])["result"]
        asked = self.ask(commit=first)[1]["result"]
        self.assertEqual({**said, "generated_at": ""}, {**asked, "generated_at": ""})
        self.assertIn("web", self.command("--version", "1", "--path", "shop", "/")[1])
        code, _, err = self.command("--version", "1", "--show", "blog")
        self.assertEqual(code, exit_codes.NOT_FOUND)
        self.assertIn("version 1 has no object named blog", err)
        self.assertIn("haprion-objects -c alpha --version 1", err)

    def test_a_version_there_is_not_is_said_and_nothing_is_asked(self) -> None:
        self.two_versions()
        code, out, err = self.command("--version", "3")
        self.assertEqual((code, out), (exit_codes.REFUSED, ""))
        self.assertIn("cluster 'alpha' has no version 3", err)
        code, out, err = self.command("--version", "3", "--json")
        self.assertEqual((code, err), (exit_codes.REFUSED, ""))
        self.assertEqual(
            assert_contract("haprion-objects", out)["error"]["code"], "no_such_version"
        )
        for argv in (("--version",), ("--version", "one"), ("--show", "shop", "--version", "1")):
            with self.subTest(argv=argv), self.assertRaises(SystemExit) as stopped:
                self.command(*argv)
            self.assertEqual(stopped.exception.code, exit_codes.USAGE)

    def test_a_helper_that_failed_is_said_for_one_object_too(self) -> None:
        """It used to leave with the helper's code and not a word."""

        self.two_versions()
        self.git("checkout", "-q", "--detach")
        code, out, err = self.command("--show", "shop")
        self.assertEqual((code, out), (exit_codes.REFUSED, ""))
        self.assertIn("not on a branch", err)


def answer(**result: object) -> subprocess.CompletedProcess[str]:
    document = {
        "schema_version": 1,
        "ok": True,
        "outcome": "done",
        "operation": "objects",
        "cluster": "alpha",
        "request_id": REQUEST_ID,
        "result": {"commit": HEAD, "generated_at": "2026-09-02T08:05:00Z", "objects": [], **result},
        "warnings": [],
        "error": None,
    }
    return subprocess.CompletedProcess([], 0, json.dumps(document), "")


class ObjectsCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        patched = mock.patch.object(objects, "_version_of", return_value=None)
        patched.start()
        self.addCleanup(patched.stop)

    def run_command(
        self, argv: list[str], completed: subprocess.CompletedProcess[str]
    ) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        code = objects.main(
            argv,
            stream_out=out,
            stream_err=err,
            run_helper=lambda _cluster, _request: completed,
        )
        return code, out.getvalue(), err.getvalue()

    def readable(self) -> dict[str, object]:
        return {
            "name": "shop",
            "document": SHOP.decode(),
            "readable": True,
            "problem": None,
            "protocol": "http",
            "hostnames": ["shop.example.com"],
        }

    def test_the_listing_names_what_each_object_serves(self) -> None:
        code, out, _ = self.run_command(["-c", "alpha"], answer(objects=[self.readable()]))

        self.assertEqual(code, 0)
        self.assertIn("shop", out)
        self.assertIn("http", out)
        self.assertIn("shop.example.com", out)

    def test_the_listing_says_which_vip_and_an_older_helper_says_dash(self) -> None:
        on_vip = {
            **self.readable(),
            "vip": {"name": "dmz", "address": "198.51.100.20", "default": False},
        }
        _, out, _ = self.run_command(["-c", "alpha"], answer(objects=[on_vip]))
        _, older, _ = self.run_command(["-c", "alpha"], answer(objects=[self.readable()]))

        self.assertIn("http   198.51.100.20    shop.example.com", out)
        self.assertIn("http   -                shop.example.com", older)

    def test_an_unreadable_object_is_listed_with_what_is_wrong(self) -> None:
        """Hiding it would hide the one file somebody has to open."""

        broken = {
            "name": "half-written",
            "document": "schema: 1\n",
            "readable": False,
            "problem": "half-written.listen must be a mapping",
            "protocol": None,
            "hostnames": [],
        }

        code, out, _ = self.run_command(["-c", "alpha"], answer(objects=[broken]))

        self.assertEqual(code, 0)
        self.assertIn("half-written", out)
        self.assertIn("CANNOT READ", out)
        self.assertIn("must be a mapping", out)

    def test_show_prints_one_document_and_nothing_else(self) -> None:
        """So it can be piped or diffed without going through a browser."""

        code, out, _ = self.run_command(
            ["-c", "alpha", "--show", "shop"], answer(objects=[self.readable()])
        )

        self.assertEqual(code, 0)
        self.assertEqual(out, SHOP.decode())

    def test_advanced_says_where_each_line_goes_and_why_one_is_refused(self) -> None:
        entry = self.readable()
        entry["document"] = SHOP.decode() + (
            "advanced: |\n  http-request deny if { path /x }\n  bind :8080\n"
        )
        entry["readable"] = False

        code, out, _ = self.run_command(
            ["-c", "alpha", "--advanced", "shop"], answer(objects=[entry])
        )

        self.assertEqual(code, 65)
        self.assertIn("   1  placed   every pool", out)
        self.assertIn("   2  refused  -", out)
        self.assertIn("the address an object listens on is set in the form", out)

    def test_advanced_on_an_object_without_text_says_so(self) -> None:
        code, out, _ = self.run_command(
            ["-c", "alpha", "--advanced", "shop"], answer(objects=[self.readable()])
        )

        self.assertEqual((code, out), (0, "shop has no advanced config.\n"))

    def test_path_says_which_route_a_path_takes_as_the_page_does(self) -> None:
        """B496, 7: the sentence comes from `path_test`, the one the object's page shows."""

        code, out, err = self.run_command(
            ["-c", "alpha", "--path", "shop", "/basket?item=4"], answer(objects=[self.readable()])
        )

        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, "Route / · pool web · the server gets /basket?item=4\n")

    def test_path_writes_each_note_on_a_line_of_its_own(self) -> None:
        entry = self.readable()
        entry["document"] = SHOP.decode() + "maintenance:\n  message: Back at noon\n"

        code, out, _ = self.run_command(
            ["-c", "alpha", "--path", "shop", "/"], answer(objects=[entry])
        )

        self.assertEqual(code, 0)
        self.assertEqual(
            out.splitlines()[1], "Note: the maintenance page answers every path while it is on."
        )

    def test_path_refuses_a_path_a_client_would_not_send(self) -> None:
        code, out, err = self.run_command(
            ["-c", "alpha", "--path", "shop", "basket"], answer(objects=[self.readable()])
        )

        self.assertEqual((code, out), (65, ""))
        self.assertIn("A path starts with /", err)

    def test_path_for_a_name_that_is_not_there_says_so(self) -> None:
        code, _, err = self.run_command(
            ["-c", "alpha", "--path", "missing", "/"], answer(objects=[self.readable()])
        )

        self.assertEqual(code, 66)
        self.assertIn("missing", err)

    def test_show_for_a_name_that_is_not_there_says_so(self) -> None:
        code, out, err = self.run_command(
            ["-c", "alpha", "--show", "missing"], answer(objects=[self.readable()])
        )

        self.assertEqual(code, 66)
        self.assertEqual(out, "")
        self.assertIn("missing", err)

    def test_the_listing_names_the_version_not_the_git_hash(self) -> None:
        with mock.patch.object(objects, "_version_of", return_value=7):
            _, out, _ = self.run_command(["-c", "alpha"], answer(objects=[self.readable()]))

        self.assertIn("Version: 7\n", out)
        self.assertNotIn(HEAD, out)

    def test_a_cluster_with_nothing_saved_says_so_without_git_words(self) -> None:
        _, out, _ = self.run_command(["-c", "alpha"], answer(commit=None))

        self.assertIn("Version: none saved yet", out)
        self.assertNotIn("committed", out)

    def test_show_for_a_name_that_is_not_there_points_to_the_list(self) -> None:
        _, _, err = self.run_command(
            ["-c", "alpha", "--show", "missing"], answer(objects=[self.readable()])
        )

        self.assertIn("haprion-objects -c alpha", err)

    def test_a_refusal_from_the_helper_is_shown_as_it_was_said(self) -> None:
        refused = json.dumps(
            {
                "operation": "objects",
                "result": None,
                "error": {"code": "bad_input", "message": "cluster nosuch is not defined"},
            }
        )

        code, _, err = self.run_command(
            ["-c", "nosuch"], subprocess.CompletedProcess([], 64, refused, "")
        )

        self.assertEqual(code, 64)
        self.assertEqual(err, "ERROR: [bad_input] cluster nosuch is not defined\n")

    def test_a_cluster_with_no_objects_says_so_rather_than_printing_a_header(self) -> None:
        code, out, _ = self.run_command(["-c", "alpha"], answer())

        self.assertEqual(code, 0)
        self.assertIn("No stored objects.", out)

    def test_json_mode_passes_the_envelope_through(self) -> None:
        code, out, _ = self.run_command(
            ["-c", "alpha", "--json"], answer(objects=[self.readable()])
        )

        self.assertEqual(code, 0)
        assert_contract("haprion-objects", out)

    def test_a_helper_that_returned_nothing_is_reported_not_rendered(self) -> None:
        empty = subprocess.CompletedProcess([], 68, "", "sudo: a password is required")

        code, out, err = self.run_command(["-c", "alpha"], empty)

        self.assertEqual(code, 68)
        self.assertEqual(out, "")
        self.assertIn("password", err)


if __name__ == "__main__":
    unittest.main()
