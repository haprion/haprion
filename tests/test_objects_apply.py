"""``haprion-objects apply`` and ``remove``: the objects from files (Fas 23, B293)."""

from __future__ import annotations

import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from haprion import crs, exit_codes
from haprion.cli import changes_publish, objects, objects_apply
from tests.contract_schema import assert_contract
from tests.test_proxy_model import MINIMAL

HEAD = "a" * 40


def document(name: str, port: int = 8080) -> str:
    return (
        MINIMAL.decode()
        .replace("name: shop", f"name: {name}")
        .replace("shop.example.com", f"{name}.example.com")
        .replace("port: 8080", f"port: {port}")
    )


def room_for(count: int) -> int:
    """A request ceiling that holds exactly `count` of the `site000`... documents in one publish."""

    sites = {f"site{number:03d}": document(f"site{number:03d}") for number in range(count)}
    return changes_publish.parts_bytes(sites) + changes_publish.REQUEST_RESERVE


class Fakes:
    """The two helpers, answering as the installed ones do; nothing is run."""

    def __init__(self, stored: dict[str, str], head: str | None = HEAD) -> None:
        self.stored = dict(stored)
        self.head = head
        self.published: list[dict[str, Any]] = []
        self.refuse: dict[str, Any] | None = None
        self.unchecked = False

    def read(self, cluster: str, request_id: str) -> subprocess.CompletedProcess[str]:
        answer = {
            "schema_version": 1,
            "ok": True,
            "outcome": "done",
            "operation": "objects",
            "cluster": cluster,
            "request_id": request_id,
            "result": {
                "commit": self.head,
                "objects": [
                    {"name": name, "readable": True, "document": text}
                    for name, text in sorted(self.stored.items())
                ],
            },
            "warnings": [],
            "error": None,
        }
        return subprocess.CompletedProcess([], 0, json.dumps(answer), "")

    def publish(self, request: str) -> subprocess.CompletedProcess[str]:
        sent = json.loads(request)
        self.published.append(sent)
        if self.refuse is not None:
            answer = {"operation": changes_publish.OPERATION, "result": None, "error": self.refuse}
            return subprocess.CompletedProcess([], 65, json.dumps(answer), "")
        parameters = sent["parameters"]
        unchecked = (
            {
                "unchecked_nodes": ["node-b"],
                "unchecked_features": ["waf"],
                "unchecked_reason": "no_status_identity",
            }
            if self.unchecked
            else {}
        )
        if parameters["expected_head"] != self.head:
            answer = {
                "operation": changes_publish.OPERATION,
                "result": None,
                "error": {"code": "expected_target_changed", "message": "moved"},
            }
            return subprocess.CompletedProcess([], 75, json.dumps(answer), "")
        if parameters.get("check"):
            #
            # Asked everything and written nothing: the head and the objects stay.
            #
            answer = {
                "operation": changes_publish.OPERATION,
                "result": {
                    "changed": True,
                    "deployment_required": False,
                    "checked_only": True,
                    "version": 10,
                    "hash": self.head,
                    **unchecked,
                },
                "error": None,
            }
            return subprocess.CompletedProcess([], 0, json.dumps(answer), "")
        for name, text in parameters["objects"].items():
            if text is None:
                self.stored.pop(name)
            else:
                self.stored[name] = text
        self.head = f"{len(self.published):040x}"
        answer = {
            "operation": changes_publish.OPERATION,
            "result": {
                "changed": True,
                "deployment_required": True,
                "version": 10 + len(self.published),
                "hash": self.head,
                **unchecked,
            },
            "error": None,
        }
        return subprocess.CompletedProcess([], 0, json.dumps(answer), "")


class ObjectsFromFiles(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def write(self, name: str, text: str) -> Path:
        path = self.root / f"{name}.yaml"
        path.write_text(text)
        return path

    def run_cli(self, fakes: Fakes, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        code = objects.main(
            list(argv),
            stream_out=out,
            stream_err=err,
            run_helper=fakes.read,
            run_publish=fakes.publish,
        )
        return code, out.getvalue(), err.getvalue()

    def test_a_new_and_a_changed_object_are_one_version_fenced_on_the_head(self) -> None:
        fakes = Fakes({"api": document("api"), "kept": document("kept")})
        self.write("api", document("api", port=9090))
        self.write("shop", document("shop"))
        self.write("kept", document("kept"))

        code, out, _ = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root), "--json")

        self.assertEqual(code, 0)
        (sent,) = fakes.published
        self.assertEqual(sent["parameters"]["expected_head"], HEAD)
        self.assertEqual(sorted(sent["parameters"]["objects"]), ["api", "shop"])
        answer = assert_contract("haprion-objects-apply", out)
        self.assertEqual(answer["result"]["changed"], True)
        self.assertEqual(answer["result"]["deployment_required"], True)
        self.assertEqual(
            (answer["result"]["added"], answer["result"]["updated"], answer["result"]["unchanged"]),
            (["shop"], ["api"], ["kept"]),
        )

    def test_the_helper_s_answer_on_deployment_is_passed_on_unchanged_or_not(self) -> None:
        """Review 26-10-30, D4: a retry that repaired the release changed nothing and still needs a deploy."""

        plan = objects_apply.Plan(added=("shop",), changed=(), removed=(), unchanged=())
        for changed, required in ((False, True), (True, True), (False, False)):
            versions = [{"changed": changed, "deployment_required": required}]
            summary = objects_apply._summary(plan, check=False, versions=versions)
            self.assertEqual(summary["deployment_required"], required)

    def test_a_check_and_traffic_that_disagree_about_tls_are_a_warning(self) -> None:
        """The editor's warning (26-11-03), in the terminal too, and before a publish."""

        mismatch = (
            document("shop")
            .replace(
                "      type: disabled\n", "      type: http\n      path: /\n      tls: false\n"
            )
            .replace("    servers:\n", "    tls:\n      verify: none\n    servers:\n")
        )
        self.write("shop", mismatch)

        code, out, _ = self.run_cli(Fakes({}), "apply", "-c", "alpha", str(self.root), "--check")
        _, answer, _ = self.run_cli(
            Fakes({}), "apply", "-c", "alpha", str(self.root), "--check", "--json"
        )

        self.assertEqual(code, 0)
        self.assertIn(
            "WARNING: shop: The health check connects to port 8080 without TLS and the traffic with",
            out,
        )
        result = assert_contract("haprion-objects-apply", answer)["result"]
        self.assertEqual(len(result["check_tls_mismatches"]), 1)

    def test_a_rule_that_never_applies_is_a_warning_and_the_object_is_applied(self) -> None:
        self.write(
            "shop",
            document("shop") + "deny_rules:\n"
            "  - {name: admin, mode: deny, path: /admin}\n"
            "  - {name: export, mode: block, path: /admin/export}\n",
        )
        sentence = (
            "shop: The rule export never applies: admin, before it, already denies every request "
            "it matches"
        )

        code, out, _ = self.run_cli(Fakes({}), "apply", "-c", "alpha", str(self.root), "--check")
        _, answer, _ = self.run_cli(
            Fakes({}), "apply", "-c", "alpha", str(self.root), "--check", "--json"
        )

        self.assertEqual(code, 0)
        self.assertIn(f"WARNING: {sentence}\n", out)
        result = assert_contract("haprion-objects-apply", answer)["result"]
        self.assertEqual(result["shadowed_rules"], [sentence])

    def test_an_exception_another_covers_is_a_warning_and_the_object_is_applied(self) -> None:
        """B601: the model reads such an object as before; the terminal says it can be trimmed."""

        covered = document("shop") + (
            "waf:\n  mode: block\n  exceptions:\n"
            "    - {rule: 920230, field: 'ARGS:q'}\n"
            "    - {rule: 920230, field: 'ARGS:q', paths: [/search]}\n"
            "    - {rule: 942100}\n"
        )
        self.write("shop", covered)
        self.write("fine", document("fine"))
        sentence = (
            "shop: the exception for 920230 (parameter q on /search) is covered by the one on "
            "parameter q, every path; it lets nothing more through and can be removed."
        )

        code, out, _ = self.run_cli(Fakes({}), "apply", "-c", "alpha", str(self.root), "--check")
        _, answer, _ = self.run_cli(
            Fakes({}), "apply", "-c", "alpha", str(self.root), "--check", "--json"
        )
        (self.root / "shop.yaml").unlink()
        _, clean, _ = self.run_cli(
            Fakes({}), "apply", "-c", "alpha", str(self.root), "--check", "--json"
        )

        self.assertEqual(code, 0)
        self.assertEqual(out.count("WARNING: "), 1)
        self.assertIn(f"WARNING: {sentence}\n", out)
        result = assert_contract("haprion-objects-apply", answer)["result"]
        self.assertEqual(result["covered_exceptions"], [sentence])
        self.assertEqual(result["added"], ["fine", "shop"])
        self.assertEqual(
            assert_contract("haprion-objects-apply", clean)["result"]["covered_exceptions"], []
        )

    def test_an_exception_that_lets_nothing_through_is_a_warning_and_the_object_is_applied(
        self,
    ) -> None:
        """B605: one the object already had is not refused; the terminal and the document say it."""

        exceptions = (
            "    - {rule: 942100, field: 'ARGS_GET:q'}\n    - {rule: 942100, field: 'ARGS:q'}\n"
        )
        stored = document("shop") + "waf:\n  mode: block\n  exceptions:\n" + exceptions
        self.write("shop", stored.replace("mode: block", "mode: log"))
        sentence = (
            "shop: the exception for 942100 (parameter q, every path) lets nothing through: rule 942100 reads "
            "ARGS, not ARGS_GET, so an exception for ARGS_GET:q would change nothing."
        )
        arguments = ("apply", "-c", "alpha", str(self.root), "--check")

        with mock.patch("haprion.crs.installed_reads", return_value={942100: {"ARGS": None}}):
            code, out, _ = self.run_cli(Fakes({"shop": stored}), *arguments)
            _, answer, _ = self.run_cli(Fakes({"shop": stored}), *arguments, "--json")
            self.write("shop", stored)
            _, clean, _ = self.run_cli(Fakes({"shop": stored}), *arguments, "--json")
        with mock.patch("haprion.crs.installed_reads", return_value=None):
            self.write("shop", stored.replace("mode: block", "mode: log"))
            _, unread, _ = self.run_cli(Fakes({"shop": stored}), *arguments, "--json")

        self.assertEqual(code, 0)
        self.assertEqual(out.count("WARNING: "), 1)
        self.assertIn(f"WARNING: {sentence}\n", out)
        result = assert_contract("haprion-objects-apply", answer)["result"]
        self.assertEqual(result["unread_exceptions"], [sentence])
        # Nothing to apply, nothing to say; nor where the rule set cannot be read.
        for said in (clean, unread):
            self.assertEqual(
                assert_contract("haprion-objects-apply", said)["result"]["unread_exceptions"], []
            )

    def test_a_node_that_was_not_asked_is_a_warning_in_the_text_and_in_the_document(self) -> None:
        """W05: the publish could not check the nodes for what the object now needs."""

        self.write("shop", document("shop"))

        def unchecked() -> Fakes:
            fakes = Fakes({})
            fakes.unchecked = True
            return fakes

        _, out, _ = self.run_cli(unchecked(), "apply", "-c", "alpha", str(self.root))
        _, answer, _ = self.run_cli(unchecked(), "apply", "-c", "alpha", str(self.root), "--json")

        self.assertIn(
            "WARNING: No status identity is set up, so the WAF engine could not be checked on node-b",
            out,
        )
        result = assert_contract("haprion-objects-apply", answer)["result"]
        self.assertEqual(
            (result["unchecked_nodes"], result["unchecked_features"], result["unchecked_reason"]),
            (["node-b"], ["waf"], "no_status_identity"),
        )

    def test_no_answer_wins_over_no_status_identity(self) -> None:
        """N07: of two reasons, the one a person can act on at once is the one said."""

        no_identity = {"unchecked_reason": "no_status_identity"}
        no_answer = {"unchecked_reason": "no_answer"}
        for versions, checked, expected in (
            ([no_identity, no_answer], [], "no_answer"),
            ([no_answer, no_identity], [], "no_answer"),
            ([no_identity], [no_answer], "no_answer"),
            ([no_identity], [], "no_status_identity"),
            ([{}], [], None),
        ):
            with self.subTest(expected=expected, versions=versions, checked=checked):
                self.assertEqual(objects_apply._unchecked_reason(versions, checked), expected)

    def test_a_document_before_the_cluster_was_found_names_none(self) -> None:
        """W10: a file that cannot be read says nothing about a cluster; a refusal after the lookup does."""

        _, out, _ = self.run_cli(
            Fakes({}), "apply", "-c", "alpha", str(self.root / "gone"), "--json"
        )
        before = assert_contract("haprion-objects-apply", out)
        self.write("shop", document("shop"))
        fakes = Fakes({})
        fakes.refuse = {"code": "changes_invalid", "message": "no"}
        _, out, _ = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root), "--json")
        after = assert_contract("haprion-objects-apply", out)

        self.assertEqual((before["cluster"], after["cluster"]), (None, "alpha"))

    def test_the_same_files_again_change_nothing(self) -> None:
        fakes = Fakes({"shop": document("shop")})
        self.write("shop", document("shop"))

        code, out, _ = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root), "--json")

        self.assertEqual((code, fakes.published), (0, []))
        self.assertEqual(json.loads(out)["result"]["changed"], False)

    def test_check_without_a_helper_answer_says_nothing_was_published(self) -> None:
        fakes = Fakes({})
        self.write("shop", document("shop"))
        with mock.patch.object(
            fakes,
            "publish",
            return_value=subprocess.CompletedProcess([], 1, "", "sudo: a terminal is required"),
        ):
            _, _, err = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root), "--check")
        self.assertIn("helper gave no answer", err)
        self.assertIn("nothing was published", err)
        self.assertIn("sudo: a terminal is required", err)
        self.assertNotIn("whether it published is unknown", err)

    def test_check_shows_the_difference_and_asks_the_publish_to_write_nothing(self) -> None:
        fakes = Fakes({"shop": document("shop")})
        self.write("shop", document("shop", port=9090))

        code, out, _ = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root), "--check")

        self.assertEqual(code, 0)
        (asked,) = fakes.published
        self.assertTrue(asked["parameters"]["check"])
        self.assertEqual(fakes.stored, {"shop": document("shop")})
        self.assertNotIn("Published version", out)
        self.assertIn("Would change shop", out)
        self.assertIn("-        port: 8080", out)
        self.assertIn("+        port: 9090", out)

    def test_a_name_nobody_may_use_is_refused_with_the_reason(self) -> None:
        """The API and the helper say which character; the terminal said only that it was not a name."""

        fakes = Fakes({})
        (self.root / "Shop.yaml").write_text(document("shop"))

        code, _, err = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root))
        removal, _, said = self.run_cli(fakes, "remove", "-c", "alpha", "Shop")

        self.assertEqual((code, removal), (65, 65))
        self.assertIn("not a usable object name - capital letters are not allowed", err)
        self.assertIn("not a usable object name - capital letters are not allowed", said)

    def test_an_exception_for_the_field_of_an_upload_is_published(self) -> None:
        """Pass 42: the engine names the field since 0.9.2; refused before that (B604)."""

        upload = document("shop") + (
            "waf:\n  mode: block\n  exceptions:\n    - {rule: 933110, field: 'FILES:upload'}\n"
        )
        self.write("shop", upload)
        fakes = Fakes({})

        code, _, err = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root))

        self.assertEqual((code, len(fakes.published)), (0, 1), err)

    @unittest.skipIf(crs.installed_reads() is None, "the rule set is not installed here")
    def test_a_new_exception_on_a_collection_its_rule_does_not_read_is_refused(self) -> None:
        """B605: `ARGS_GET:q` on 942100 (which reads ARGS) changes nothing, so it is not taken."""

        def shop(exception: str) -> str:
            return document("shop") + f"waf:\n  mode: block\n  exceptions:\n    - {exception}\n"

        unread = shop("{rule: 942100, field: 'ARGS_GET:q'}")
        self.write("shop", unread)
        for wanted in (("--check",), ()):
            fakes = Fakes({})
            code, _, err = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root), *wanted)
            coded, answer, _ = self.run_cli(
                fakes, "apply", "-c", "alpha", str(self.root), "--json", *wanted
            )
            with self.subTest(wanted):
                self.assertEqual((code, coded), (65, 65))
                for said in (err, answer):
                    self.assertIn("shop.waf.exceptions[0].field rule 942100 reads ARGS", said)
                    self.assertIn("not ARGS_GET", said)
                self.assertEqual(fakes.published, [])
        # The collection the rule reads, and one 921151 reads, are taken.
        for exception in ("{rule: 942100, field: 'ARGS:q'}", "{rule: 921151, field: 'ARGS_GET:q'}"):
            self.write("shop", shop(exception))
            code, _, err = self.run_cli(
                Fakes({}), "apply", "-c", "alpha", str(self.root), "--check"
            )
            with self.subTest(exception):
                self.assertEqual(code, 0, err)
        # An object stored with one is read as before: the same exception is not new.
        self.write("shop", unread)
        code, _, err = self.run_cli(
            Fakes({"shop": unread}), "apply", "-c", "alpha", str(self.root), "--check"
        )
        self.assertEqual(code, 0, err)

    @unittest.skipIf(crs.installed_reads() is None, "the rule set is not installed here")
    def test_a_new_name_is_a_new_object_and_its_exceptions_are_new(self) -> None:
        """B606: apply knows no rename; the stored object under the old name is not the new file's earlier."""

        def shop(name: str) -> str:
            return (
                document(name)
                + "waf:\n  mode: block\n  exceptions:\n    - {rule: 942100, field: 'ARGS_GET:q'}\n"
            )

        (self.root / "bazaar.yaml").write_text(shop("bazaar"))
        fakes = Fakes({"shop": shop("shop")})
        code, _, err = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root))
        self.assertEqual(code, 65)
        self.assertIn("bazaar.waf.exceptions[0].field rule 942100 reads ARGS", err)
        self.assertIn("not ARGS_GET", err)
        self.assertEqual(fakes.published, [])

    def test_every_new_exception_that_changes_nothing_is_said_not_only_the_first(self) -> None:
        """Kosmetik 1: two are two sentences, so the first is not the only thing to fix."""

        self.write(
            "shop",
            document("shop")
            + "waf:\n  mode: block\n  exceptions:\n    - {rule: 942100, field: 'ARGS_GET:q'}\n"
            "    - {rule: 942100, field: 'ARGS_GET:y'}\n",
        )
        fakes = Fakes({})
        with mock.patch("haprion.crs.installed_reads", return_value={942100: {"ARGS": None}}):
            code, _, err = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root))
        self.assertEqual(code, 65)
        for field in ("ARGS_GET:q", "ARGS_GET:y"):
            self.assertIn(f"an exception for {field} would change nothing", err)
        self.assertEqual(fakes.published, [])

    def test_every_object_with_a_new_exception_that_changes_nothing_is_said(self) -> None:
        """Om-vända 1, S-3: two files are both named, not the first and then the next run's."""

        for name in ("shop", "store"):
            self.write(
                name,
                document(name)
                + "waf:\n  mode: block\n  exceptions:\n    - {rule: 942100, field: 'ARGS_GET:q'}\n",
            )
        fakes = Fakes({})
        with mock.patch("haprion.crs.installed_reads", return_value={942100: {"ARGS": None}}):
            code, _, err = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root))
        self.assertEqual(code, 65)
        for name in ("shop", "store"):
            self.assertIn(f"{name}.waf.exceptions[0].field rule 942100 reads ARGS", err)
        self.assertEqual(fakes.published, [])

    def test_every_refused_object_is_said_whatever_refused_it(self) -> None:
        """Om-vända 2, O2-S3: a model error in one file does not hide another file's exception."""

        self.write(
            "shop",
            document("shop")
            + "waf:\n  mode: block\n  exceptions:\n    - {rule: 942100, field: 'ARGS_GET:q'}\n",
        )
        # Read from the file, refused only as written: a range with host bits.
        self.write(
            "store", document("store").replace("routes:", "allow_from: [192.0.2.1/24]\nroutes:")
        )
        fakes = Fakes({})
        with mock.patch("haprion.crs.installed_reads", return_value={942100: {"ARGS": None}}):
            code, _, err = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root))
        self.assertEqual(code, 65)
        self.assertIn("shop.waf.exceptions[0].field rule 942100 reads ARGS", err)
        self.assertIn("host bits must be zero", err)
        self.assertEqual(fakes.published, [])

    def test_the_json_answer_carries_every_refusal_past_the_message_s_bound(self) -> None:
        """Om-vända 2, O2-S1: the message is cut at its bound; the details are not."""

        names = [f"shop{number:02d}" for number in range(20)]
        for name in names:
            self.write(
                name,
                document(name)
                + "waf:\n  mode: block\n  exceptions:\n    - {rule: 942100, field: 'ARGS_GET:q'}\n",
            )
        fakes = Fakes({})
        with mock.patch("haprion.crs.installed_reads", return_value={942100: {"ARGS": None}}):
            code, answer, _ = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root), "--json")
        self.assertEqual(code, 65)
        refusals = json.loads(answer)["error"]["details"]["refusals"]
        self.assertEqual([said.partition(":")[0] for said in refusals], names)

    def test_an_exception_for_a_response_rule_is_refused_with_the_models_reason(self) -> None:
        """B609: 950xxx to 956xxx never run, so an exception for one is refused as a model error."""

        self.write(
            "shop", document("shop") + "waf:\n  mode: block\n  exceptions:\n    - {rule: 951120}\n"
        )
        fakes = Fakes({})

        code, _, err = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root))

        self.assertEqual(code, 65)
        self.assertIn("951120 inspects the response, which the engine is not given", err)
        self.assertEqual(fakes.published, [])

    def test_check_refuses_what_the_publish_refuses(self) -> None:
        """K05: it said *Would add* for an object the publish then refused."""

        fakes = Fakes({})
        fakes.refuse = {
            "code": "changes_invalid",
            "message": "shop takes a port another object has",
        }
        self.write("shop", document("shop"))

        code, _, err = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root), "--check")

        self.assertEqual(code, 65)
        self.assertIn("another object has", err)

    def test_an_object_no_file_names_stays_unless_pruned(self) -> None:
        stored = {"shop": document("shop"), "old": document("old")}
        self.write("shop", document("shop"))

        kept = Fakes(stored)
        self.run_cli(kept, "apply", "-c", "alpha", str(self.root))
        pruned = Fakes(stored)
        code, _, _ = self.run_cli(pruned, "apply", "-c", "alpha", str(self.root), "--prune")

        self.assertEqual(kept.published, [])
        self.assertEqual(code, 0)
        self.assertEqual(pruned.published[0]["parameters"]["objects"], {"old": None})

    def test_an_export_s_empty_directory_changes_nothing(self) -> None:
        """Review 26-10-24, 15-04: the manual's playbook stopped on a cluster without objects."""

        fakes = Fakes({"shop": document("shop")})
        (self.root / ".gitkeep").write_text("")

        code, out, _ = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root), "--json")

        self.assertEqual((code, fakes.published), (0, []))
        self.assertFalse(assert_contract("haprion-objects-apply", out)["result"]["changed"])

    def test_an_empty_directory_with_prune_is_refused(self) -> None:
        fakes = Fakes({"shop": document("shop")})

        code, out, _ = self.run_cli(
            fakes, "apply", "-c", "alpha", str(self.root), "--prune", "--json"
        )

        self.assertEqual((code, fakes.published), (exit_codes.REFUSED, []))
        self.assertIn("--prune", assert_contract("haprion-objects-apply", out)["error"]["message"])

    def test_removing_what_is_not_stored_is_already_done(self) -> None:
        fakes = Fakes({"shop": document("shop")})

        code, out, _ = self.run_cli(fakes, "remove", "-c", "alpha", "gone", "shop", "--json")

        self.assertEqual(code, 0)
        self.assertEqual(fakes.published[0]["parameters"]["objects"], {"shop": None})
        self.assertEqual(json.loads(out)["result"]["unchanged"], ["gone"])
        code, out, _ = self.run_cli(fakes, "remove", "-c", "alpha", "shop", "--json")
        self.assertEqual((code, json.loads(out)["result"]["changed"]), (0, False))

    def test_a_wrong_file_is_named_before_the_manager_is_asked(self) -> None:
        fakes = Fakes({})
        self.write("shop", document("other"))

        code, _, err = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root))

        self.assertEqual(code, 65)
        self.assertIn("shop.yaml", err)
        self.assertEqual(fakes.published, [])

    def test_a_range_with_host_bits_is_refused_before_anything_is_published(self) -> None:
        """Review 26-10-24, 15-06: a file being applied is being written."""

        fakes = Fakes({})
        self.write(
            "shop", document("shop").replace("routes:", "allow_from: [192.0.2.1/24]\nroutes:")
        )

        code, _, err = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root))

        self.assertEqual(code, 65)
        self.assertIn("host bits must be zero", err)
        self.assertEqual(fakes.published, [])

    def test_an_address_with_a_zone_id_is_refused_before_anything_is_published(self) -> None:
        """B450, X01: a zone ID may hold a line break, and a line break is more configuration."""

        for value in ("2001:db8::1%x\\nglobal", "fe80::1%eth0", "2001:db8::1%a b"):
            with self.subTest(value=value):
                fakes = Fakes({})
                self.write(
                    "shop",
                    document("shop").replace("host: 192.0.2.10", f'host: "{value}"'),
                )

                code, _, err = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root))

                self.assertEqual(code, 65)
                self.assertIn("host", err)
                self.assertEqual(fakes.published, [])

    def test_more_than_one_publish_takes_is_batched_and_each_batch_fenced(self) -> None:
        count = 16
        fakes = Fakes({})
        for number in range(count):
            self.write(f"site{number:03d}", document(f"site{number:03d}"))

        with mock.patch.object(changes_publish, "MAX_REQUEST_BYTES", room_for(10)):
            code, out, _ = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root), "--json")

        self.assertEqual(code, 0)
        self.assertEqual(
            [len(sent["parameters"]["objects"]) for sent in fakes.published],
            [10, 6],
        )
        self.assertEqual(fakes.published[1]["parameters"]["expected_head"], f"{1:040x}")
        self.assertEqual(len(fakes.stored), count)
        self.assertEqual(len(json.loads(out)["result"]["versions"]), 2)

    def test_each_batch_is_as_large_as_one_request_takes(self) -> None:
        """B483: measured with the request the helper is sent, not guessed from a count."""

        documents: dict[str, str | None] = {
            f"s{number}": "x" * (300 + number % 700) for number in range(4000)
        }
        documents["gone"] = None
        room = changes_publish.room()

        cut = objects_apply.batches(documents)

        self.assertEqual([name for batch in cut for name in batch], list(documents))
        self.assertGreater(len(cut), 1)
        for number, batch in enumerate(cut):
            spent = changes_publish.parts_bytes({name: documents[name] for name in batch})
            self.assertLessEqual(spent, room)
            if number + 1 < len(cut):
                more = [*batch, cut[number + 1][0]]
                self.assertGreater(
                    changes_publish.parts_bytes({name: documents[name] for name in more}), room
                )

    def test_the_largest_object_in_the_widest_encoding_fits_a_batch_of_its_own(self) -> None:
        """`batches` takes it that every object fits one request: JSON at most triples a byte."""

        from haprion.proxy_model import MAX_MODEL_BYTES

        for character, size in (("é", 2), ("\U0001f600", 4), ("x", 1)):
            document_ = character * (MAX_MODEL_BYTES // size)
            self.assertLessEqual(len(document_.encode()), MAX_MODEL_BYTES)
            with self.subTest(character=character):
                self.assertLessEqual(
                    changes_publish.parts_bytes({"big": document_}), changes_publish.room()
                )
                self.assertEqual(objects_apply.batches({"big": document_}), [["big"]])

    def test_the_room_is_what_the_request_ceiling_leaves_the_parts(self) -> None:
        with mock.patch.object(changes_publish, "MAX_REQUEST_BYTES", 100_000):
            self.assertEqual(changes_publish.room(), 100_000 - changes_publish.REQUEST_RESERVE)

    def test_each_version_s_comment_names_only_its_own_objects(self) -> None:
        fakes = Fakes({})
        for number in range(16):
            self.write(f"site{number:03d}", document(f"site{number:03d}"))

        with mock.patch.object(changes_publish, "MAX_REQUEST_BYTES", room_for(10)):
            code, _, _ = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root))

        self.assertEqual(code, 0)
        first, second = (sent["parameters"]["comment"] for sent in fakes.published)
        self.assertIn("site009", first)
        self.assertNotIn("site010", first)
        self.assertTrue(first.endswith("(1 of 2)"))
        self.assertIn("site015", second)
        self.assertNotIn("site009", second)
        self.assertTrue(second.endswith("(2 of 2)"))

    def test_the_comment_counts_what_it_cannot_name(self) -> None:
        """The scale scenario, 26-11-05: the names of a few hundred new objects went over 4096 bytes."""

        few = objects_apply.Plan(added=("shop",), changed=("blog",), removed=(), unchanged=())
        many = objects_apply.Plan(
            added=tuple(f"site-{number:04d}" for number in range(600)),
            changed=(),
            removed=("old",),
            unchanged=(),
        )

        self.assertEqual(objects_apply._comment(few), "From the terminal: added shop; changed blog")
        self.assertEqual(
            objects_apply._comment(many), "From the terminal: added 600 objects; removed 1 object"
        )

    def test_what_is_removed_or_changed_goes_in_a_batch_before_what_is_added(self) -> None:
        """Code review 26-10-30 again, R11: a new object that took a removed one's name
        went in the first batch while the removed one was still there."""

        fakes = Fakes({"old": document("old"), "kept": document("kept")})
        for number in range(11):
            self.write(f"site{number:03d}", document(f"site{number:03d}"))
        self.write("kept", document("kept", port=9090))

        with mock.patch.object(changes_publish, "MAX_REQUEST_BYTES", room_for(10)):
            code, _, _ = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root), "--prune")

        self.assertEqual(code, 0)
        self.assertGreater(len(fakes.published), 1)
        first = list(fakes.published[0]["parameters"]["objects"])
        self.assertEqual(first[:2], ["old", "kept"])
        self.assertIsNone(fakes.published[0]["parameters"]["objects"]["old"])

    def test_an_object_stored_before_a_rule_applies_unchanged(self) -> None:
        """Code review 26-10-30 again, R12: an export of an object stored with a range
        that has host bits was refused whole, though the plan called it unchanged."""

        older = document("shop").replace("routes:", "allow_from: [192.0.2.1/24]\nroutes:")
        fakes = Fakes({"shop": older})
        self.write("shop", older)

        code, out, err = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root))

        self.assertEqual((code, err), (0, ""))
        self.assertIn("nothing to change", out)
        self.assertEqual(fakes.published, [])

    def test_a_later_batch_refused_is_partial_with_the_versions_published(self) -> None:
        """Review 2026-10-22, 4-2: the published versions were only in the message."""

        fakes = Fakes({})
        for number in range(16):
            self.write(f"site{number:03d}", document(f"site{number:03d}"))
        first = fakes.publish

        def refuse_the_second(request: str) -> subprocess.CompletedProcess[str]:
            if fakes.published:
                fakes.refuse = {"code": "changes_invalid", "message": "no VIP named edge"}
            return first(request)

        fakes.publish = refuse_the_second  # type: ignore[method-assign]

        with mock.patch.object(changes_publish, "MAX_REQUEST_BYTES", room_for(10)):
            code, out, err = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root), "--json")

        answer = assert_contract("haprion-objects-apply", out)
        self.assertEqual((code, answer["outcome"]), (exit_codes.PARTIAL, "partial"))
        self.assertEqual([v["version"] for v in answer["result"]["versions"]], [11])
        self.assertEqual(answer["warnings"][0]["code"], "changes_invalid")
        self.assertIn("1 earlier batch published", err)
        names = [f"site{number:03d}" for number in range(16)]
        self.assertEqual(answer["result"]["added"], names[:10])
        self.assertEqual(answer["result"]["not_published"], names[10:])

    def test_the_comment_looks_names_up_in_a_set(self) -> None:
        class Counting(list):  # type: ignore[type-arg]
            lookups = 0

            def __contains__(self, item: object) -> bool:
                Counting.lookups += 1
                return super().__contains__(item)

        plan = objects_apply.Plan(
            documents={"shop": document("shop"), "blog": document("blog")},
            added=("shop", "blog"),
            changed=(),
            removed=(),
            unchanged=(),
            diffs={},
        )

        said = objects_apply._comment(plan, Counting(["shop"]))

        self.assertEqual(said, "From the terminal: added shop")
        self.assertEqual(Counting.lookups, 0)

    def test_a_partial_run_names_a_few_of_the_unpublished_and_counts_the_rest(self) -> None:
        fakes = Fakes({})
        for number in range(30):
            self.write(f"site{number:03d}", document(f"site{number:03d}"))
        first = fakes.publish

        def refuse_the_second(request: str) -> subprocess.CompletedProcess[str]:
            if fakes.published:
                fakes.refuse = {"code": "changes_invalid", "message": "no VIP named edge"}
            return first(request)

        fakes.publish = refuse_the_second  # type: ignore[method-assign]

        with mock.patch.object(changes_publish, "MAX_REQUEST_BYTES", room_for(10)):
            code, out, _ = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root))

        self.assertEqual(code, exit_codes.PARTIAL)
        line = next(row for row in out.splitlines() if row.startswith("Not published:"))
        self.assertIn("20 objects", line)
        self.assertIn("site010", line)
        self.assertNotIn("site029", line)
        self.assertLess(len(line), 200)

    def test_a_batch_that_answered_nothing_is_not_said_to_be_unpublished(self) -> None:
        fakes = Fakes({})
        for number in range(30):
            self.write(f"site{number:03d}", document(f"site{number:03d}"))
        first = fakes.publish

        def go_silent_on_the_second(request: str) -> subprocess.CompletedProcess[str]:
            if fakes.published:
                fakes.published.append(json.loads(request))
                return subprocess.CompletedProcess([], 1, "", "")
            return first(request)

        fakes.publish = go_silent_on_the_second  # type: ignore[method-assign]

        with mock.patch.object(changes_publish, "MAX_REQUEST_BYTES", room_for(10)):
            code, out, _ = self.run_cli(fakes, "apply", "-c", "alpha", "--json", str(self.root))

        answer = json.loads(out)
        self.assertEqual(code, exit_codes.PARTIAL)
        names = [f"site{number:03d}" for number in range(30)]
        self.assertEqual(answer["result"]["added"], names[:10])
        self.assertEqual(answer["result"]["not_published"], names[20:])

    def test_a_partial_run_says_in_text_what_is_not_published(self) -> None:
        fakes = Fakes({})
        for number in range(16):
            self.write(f"site{number:03d}", document(f"site{number:03d}"))
        first = fakes.publish

        def refuse_the_second(request: str) -> subprocess.CompletedProcess[str]:
            if fakes.published:
                fakes.refuse = {"code": "changes_invalid", "message": "no VIP named edge"}
            return first(request)

        fakes.publish = refuse_the_second  # type: ignore[method-assign]

        with mock.patch.object(changes_publish, "MAX_REQUEST_BYTES", room_for(10)):
            code, out, _ = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root))

        self.assertEqual(code, exit_codes.PARTIAL)
        self.assertIn("Did add site009\n", out)
        self.assertNotIn("Did add site010", out)
        self.assertIn(
            "Not published: 6 objects (site010, site011, site012, site013, site014, ...)", out
        )
        self.assertIn("Run the same command again", out)

    def test_a_later_batch_refused_under_check_is_an_ordinary_refusal(self) -> None:
        fakes = Fakes({})
        for number in range(16):
            self.write(f"site{number:03d}", document(f"site{number:03d}"))
        first = fakes.publish

        def refuse_the_second(request: str) -> subprocess.CompletedProcess[str]:
            if fakes.published:
                fakes.refuse = {"code": "changes_invalid", "message": "no VIP named edge"}
            return first(request)

        fakes.publish = refuse_the_second  # type: ignore[method-assign]

        with mock.patch.object(changes_publish, "MAX_REQUEST_BYTES", room_for(10)):
            code, out, err = self.run_cli(
                fakes, "apply", "-c", "alpha", str(self.root), "--check", "--json"
            )

        answer = assert_contract("haprion-objects-apply", out)
        self.assertNotEqual(code, exit_codes.PARTIAL)
        self.assertNotEqual(answer["outcome"], "partial")
        self.assertNotIn("earlier batch", err)
        self.assertEqual(answer["error"]["code"], "changes_invalid")
        self.assertEqual(fakes.stored, {})

    def test_a_comment_with_no_room_for_the_batch_number_is_refused_before_anything(self) -> None:
        fakes = Fakes({})
        for number in range(16):
            self.write(f"site{number:03d}", document(f"site{number:03d}"))

        with mock.patch.object(changes_publish, "MAX_REQUEST_BYTES", room_for(10)):
            code, out, _ = self.run_cli(
                fakes, "apply", "-c", "alpha", str(self.root), "-m", "x" * 4090, "--json"
            )

        answer = assert_contract("haprion-objects-apply", out)
        self.assertEqual((code, answer["error"]["code"]), (exit_codes.REFUSED, "bad_input"))
        self.assertEqual(fakes.published, [])

    def test_a_comment_over_the_limit_or_with_a_line_separator_is_refused_before_anything(
        self,
    ) -> None:
        fakes = Fakes({})
        self.write("shop", document("shop"))

        for comment in ("\u00e4" * 2100, "one\u2028two"):
            with self.subTest(comment=comment[:5]):
                code, _, err = self.run_cli(
                    fakes, "apply", "-c", "alpha", str(self.root), "-m", comment
                )
                self.assertEqual(code, exit_codes.REFUSED)
                self.assertIn("the comment", err)
        self.assertEqual(fakes.published, [])

    def test_a_head_that_moved_is_blocked(self) -> None:
        fakes = Fakes({})
        fakes.head = "f" * 40
        self.write("shop", document("shop"))

        def read_the_old_head(cluster: str, request_id: str) -> subprocess.CompletedProcess[str]:
            fakes.head, seen = HEAD, fakes.head
            try:
                return Fakes.read(fakes, cluster, request_id)
            finally:
                fakes.head = seen

        fakes.read = read_the_old_head  # type: ignore[method-assign]

        code, out, _ = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root), "--json")

        answer = assert_contract("haprion-objects-apply", out)
        self.assertEqual((code, answer["outcome"]), (exit_codes.BLOCKED, "blocked"))
        self.assertEqual(answer["error"]["code"], "expected_target_changed")

    def test_a_refusal_is_the_helpers_own_words_and_exit(self) -> None:
        fakes = Fakes({})
        fakes.refuse = {"code": "changes_invalid", "message": "no VIP named edge"}
        self.write("shop", document("shop"))

        code, out, _ = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root), "--json")

        answer = assert_contract("haprion-objects-apply", out)
        self.assertEqual(code, exit_codes.REFUSED)
        self.assertEqual(
            (answer["error"]["code"], answer["error"]["message"]),
            ("changes_invalid", "no VIP named edge"),
        )

    def test_haproxy_s_words_on_a_refused_candidate_are_shown(self) -> None:
        # The install test (Fas 18): `apply` said the candidate was invalid
        # and not why, where `haprion-publish` shows HAProxy's text.
        fakes = Fakes({})
        words = "[ALERT] config : parsing [haproxy.cfg:12] : unknown keyword 'bogus'"
        fakes.refuse = {
            "code": "candidate_invalid",
            "message": "these changes did not produce a valid HAProxy candidate.",
            "details": {"diagnostics": words},
        }
        self.write("shop", document("shop"))

        code, _, err = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root))
        self.assertEqual(code, 65)
        self.assertIn(words, err)

        code, out, _ = self.run_cli(fakes, "apply", "-c", "alpha", str(self.root), "--json")
        answer = assert_contract("haprion-objects-apply", out)
        self.assertEqual(answer["error"]["details"], {"diagnostics": words})

    def test_reading_still_works_as_before(self) -> None:
        fakes = Fakes({"shop": document("shop")})

        code, out, _ = self.run_cli(fakes, "-c", "alpha", "--show", "shop")

        self.assertEqual((code, out), (0, document("shop")))


if __name__ == "__main__":
    unittest.main()


class ThroughTheRealHelper(unittest.TestCase):
    """Applied twice through the publish helper itself: one version, then none.

    The fakes above prove what is sent; this proves the helper stores a
    document exactly as sent, which is what makes the second run a no-op.
    """

    def test_the_same_files_twice_publish_once(self) -> None:
        import tempfile as temp

        from tests.test_changes_publish_network import NetworkPublishFixture
        from tests.test_publish_helper import git

        fixture = type("Fixture", (NetworkPublishFixture,), {"runTest": lambda self: None})()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        with temp.TemporaryDirectory() as raw, temp.TemporaryDirectory() as files:
            policy = fixture.runtime(Path(raw))
            self.assertEqual(fixture.publish_network(policy, fixture.request())[0], 0)
            Path(files, "shop.yaml").write_text(document("shop"))

            def read(cluster: str, request_id: str) -> subprocess.CompletedProcess[str]:
                folder = fixture.repo / "managed" / "proxies"
                stored = (
                    {path.stem: path.read_text() for path in folder.glob("*.yaml")}
                    if folder.is_dir()
                    else {}
                )
                fakes = Fakes(stored, head=git(fixture.repo, "rev-parse", "HEAD"))
                return fakes.read(cluster, request_id)

            def publish(request: str) -> subprocess.CompletedProcess[str]:
                code, answer, err = fixture.publish_network(policy, io.BytesIO(request.encode()))
                return subprocess.CompletedProcess([], code, json.dumps(answer), err)

            answers = []
            for _ in range(2):
                out = io.StringIO()
                code = objects.main(
                    ["apply", "-c", "alpha", files, "--json"],
                    stream_out=out,
                    run_helper=read,
                    run_publish=publish,
                )
                self.assertEqual(code, 0, out.getvalue())
                answers.append(json.loads(out.getvalue())["result"])

            self.assertEqual((answers[0]["changed"], answers[0]["added"]), (True, ["shop"]))
            self.assertEqual((answers[1]["changed"], answers[1]["unchanged"]), (False, ["shop"]))
            self.assertEqual(
                (fixture.repo / "managed/proxies/shop.yaml").read_text(), document("shop")
            )
