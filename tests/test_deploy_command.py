"""The two halves of the deploy command, and the seam between them.

The loop itself is tested against the harness in test_deploy_run. What is tested
here is the boundary: what the caller is allowed to say, what the privileged
half refuses to be told, and where each decision is actually taken.

The one property worth stating plainly, because it is the whole point of the
split: the caller cannot influence which nodes are touched. It sends a cluster
name and two booleans. The target, the status and the order are all resolved
inside the boundary.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

import yaml

from haprion import exit_codes, node_ssh
from haprion.cli import deploy, deploy_helper
from haprion.cluster_lock import hold
from haprion.cluster_status import ClusterStatus, NodeStatus, parse_status
from tests.contract_schema import assert_contract
from tests.node_harness import TARGET_HASH, pair

BASE = Path(__file__).resolve().parents[1]
REQUEST_ID = "44444444-4444-4444-8444-444444444444"


def request(cluster: str = "alpha", **parameters: bool | int | str) -> bytes:
    return json.dumps(
        {
            "schema_version": 1,
            "operation": "deploy_cluster",
            "cluster": cluster,
            "request_id": REQUEST_ID,
            "parameters": parameters,
        }
    ).encode()


DELIMITER = "-" * 5


def fingerprint(identifier: str) -> str:
    """What a node has to answer with to be current on this test certificate."""

    return hashlib.sha256(identifier.encode("ascii")).hexdigest()


def pem(identifier: str) -> str:
    """A PEM whose leaf is the ID itself, so its fingerprint is `fingerprint(id)`."""

    body = base64.b64encode(identifier.encode("ascii")).decode("ascii")
    return (
        f"{DELIMITER}BEGIN CERTIFICATE{DELIMITER}\n{body}\n{DELIMITER}END CERTIFICATE{DELIMITER}\n"
    )


#
# What examples/clusters.yaml has alpha referencing.
#
REFERENCED = ("example.com", "example.net")


class HelperFixture(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.cluster = pair()
        self.triggered: list[str] = []
        self.reads = 0

    def runtime(
        self,
        *,
        published_hash: str | None = TARGET_HASH,
        distributed: tuple[str, ...] | None = None,
        authorities: tuple[str, ...] = (),
        named: tuple[str, ...] | None = None,
    ) -> Path:
        """The policy, and with `distributed` a certificate root holding those IDs.

        Without it the policy names no certificate root, which is the shape
        every case before the preflight existed ran against, and which the
        preflight has to let through with a warning rather than refuse.

        `authorities` moves the cluster's certificates into a registry and adds
        those CA files to it (B276); with a registry the cluster's files are in
        its own directory under the root (B358), the CAs in its `ca/`.

        The release names the cluster's certificates in a certificate list and
        its CAs on a server line, as a generated one does; `named` names only
        those (code review 26-12-12, A2).
        """

        config_root = self.root / "config"
        publish_root = self.root / "published"
        cert_root = self.root / "certs"
        dist_root = self.root / "certdist"
        for directory in (config_root, publish_root, cert_root, dist_root):
            directory.mkdir(parents=True, exist_ok=True)
        (cert_root / "validation.pem").write_text("dummy PEM\n", encoding="utf-8")
        (config_root / "alpha").mkdir(exist_ok=True)
        directory = dist_root / "alpha" if authorities else dist_root
        (directory / "ca").mkdir(parents=True, exist_ok=True)
        for identifier in distributed or ():
            (directory / f"{identifier}.pem").write_text(pem(identifier), encoding="ascii")
        for identifier in authorities:
            (directory / "ca" / f"{identifier}.pem").write_text(pem(identifier), encoding="ascii")

        clusters = yaml.safe_load((BASE / "examples/clusters.yaml").read_text())
        entry = clusters["clusters"]["alpha"]
        carried = (*entry["certificate_ids"], *authorities)
        entry["config_path"] = str(config_root / "alpha")
        entry["publish_path"] = str(publish_root / "alpha")
        entry["validation_certs"] = str(cert_root)
        registry: dict[str, Any] | None = None
        if authorities:
            served = entry.pop("certificate_ids")
            entry["default_certificate"] = served[0]
            registry = {
                "schema_version": 1,
                "certificates": {
                    **{i: {"source": {"kind": "acme"}, "clusters": ["alpha"]} for i in served},
                    **{
                        i: {"source": {"kind": "authority"}, "clusters": ["alpha"]}
                        for i in authorities
                    },
                },
            }
            (self.root / "certificates.yaml").write_text(yaml.safe_dump(registry), encoding="utf-8")
        (self.root / "clusters.yaml").write_text(yaml.safe_dump(clusters), encoding="utf-8")

        if published_hash is not None:
            release = publish_root / "alpha" / "current" / entry["node_path"]
            release.mkdir(parents=True, exist_ok=True)
            (release / "RELEASE").write_text(
                f"schema=1\ncluster=alpha\nversion=8\nhash={published_hash}\n"
                "timestamp=2026-01-02T03:04:05+00:00\n",
                encoding="utf-8",
            )
            names = carried if named is None else named
            (release / "crt-lists").mkdir(exist_ok=True)
            (release / "crt-lists" / "1000-shop.crtlist").write_text(
                "".join(
                    f"/etc/haproxy/certs/{i}.pem [ssl-min-ver TLSv1.2] shop.example.com\n"
                    for i in names
                    if i not in authorities
                ),
                encoding="utf-8",
            )
            (release / "conf.d").mkdir(exist_ok=True)
            (release / "conf.d" / "0999-pools.cfg").write_text(
                "backend shop\n"
                + "".join(
                    f"    server s{n} 192.0.2.{n + 1}:443 ssl verify required "
                    f"ca-file /etc/haproxy/certs/ca/{i}.pem sni str(app.example.com)\n"
                    for n, i in enumerate(names)
                    if i in authorities
                ),
                encoding="utf-8",
            )

        policy = {
            "schema_version": 1,
            "cluster_file": str(self.root / "clusters.yaml"),
            "config_root": str(config_root),
            "publish_root": str(publish_root),
            "validation_certs_root": str(cert_root),
        }
        if distributed is not None:
            policy["certificate_root"] = str(dist_root)
        if registry is not None:
            policy["certificate_registry"] = str(self.root / "certificates.yaml")
        policy_path = self.root / "runtime-policy.yaml"
        policy_path.write_text(yaml.safe_dump(policy), encoding="utf-8")
        return policy_path

    def run_helper(
        self, payload: bytes, *, policy_path: Path | None = None
    ) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()

        def read_status() -> ClusterStatus:
            self.reads += 1
            return parse_status(self.cluster.read_status())

        def trigger(node: NodeStatus) -> int:
            self.triggered.append(node.name)
            return self.cluster.trigger(node.name)

        code = deploy_helper.main(
            [],
            policy_path=policy_path or self.runtime(),
            input_stream=io.BytesIO(payload),
            output_stream=out,
            error_stream=err,
            require_secure=False,
            require_root=False,
            lock_root=self.root / "locks",
            status_reader=read_status,
            node_trigger=trigger,
        )
        return code, out.getvalue(), err.getvalue()


class PublishedReleasesAreCleanedUpAfterTheDeploy(HelperFixture):
    """Review 26-10-30, D5: the deploy reads every node, so it is where pruning can be done."""

    def releases(self, policy_path: Path) -> set[str]:
        directory = self.root / "published" / "alpha" / "releases"
        return {entry.name for entry in directory.iterdir()}

    def fill(self) -> list[str]:
        base = self.root / "published" / "alpha" / "releases"
        names = [TARGET_HASH, *(f"{index:040x}" for index in range(1, 12))]
        for offset, name in enumerate(names):
            (base / name).mkdir(parents=True)
            stamp = 1_000_000 + 60 * offset
            os.utime(base / name, (stamp, stamp))
        return names

    def test_what_a_node_runs_stays_and_the_rest_beyond_ten_goes(self) -> None:
        policy_path = self.runtime()
        names = self.fill()

        code, _out, err = self.run_helper(request(), policy_path=policy_path)

        self.assertEqual(code, 0, err)
        # The oldest runs on both nodes after the deploy; the next oldest is the one beyond ten.
        self.assertEqual(self.releases(policy_path), set(names) - {names[1]})

    def test_the_cleanup_reads_no_node_the_deploy_did_not_read(self) -> None:
        """Review 26-10-30, E4: a reading after the run is outside the budget's reserve."""

        self.run_helper(request(), policy_path=self.runtime())
        without = self.reads
        self.reads = 0
        self.cluster = pair()
        self.fill()

        self.run_helper(request(), policy_path=self.runtime())

        self.assertEqual(self.reads, without)

    def test_an_unreadable_node_keeps_everything(self) -> None:
        policy_path = self.runtime()
        names = self.fill()
        self.cluster.node("node-b").reachable = False

        self.run_helper(request(), policy_path=policy_path)

        self.assertEqual(self.releases(policy_path), set(names))


class StatusIdentityTests(HelperFixture):
    """Reading a node and changing one are separate identities, or the run stops.

    The convenient default here would be to read status with the deploy
    identity, which is already configured and already reaches the node. That is
    exactly what must not happen: it would dissolve the separation at the one
    moment nobody is watching, and it would do it silently.
    """

    def test_deploy_refuses_to_run_without_a_status_identity(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        code = deploy_helper.main(
            [],
            policy_path=self.runtime(),
            input_stream=io.BytesIO(request()),
            output_stream=out,
            error_stream=err,
            require_secure=False,
            require_root=False,
            lock_root=self.root / "locks",
            node_trigger=lambda node: 0,
        )
        self.assertEqual(code, exit_codes.CONFIG)
        self.assertIn("status_identity", err.getvalue())
        self.assertNotIn("deploy_identity", err.getvalue())


class HelperBoundaryTests(HelperFixture):
    def test_the_helper_refuses_command_line_arguments(self) -> None:
        err = io.StringIO()
        code = deploy_helper.main(
            ["-c", "alpha"],
            input_stream=io.BytesIO(b""),
            output_stream=io.StringIO(),
            error_stream=err,
            require_root=False,
        )

        self.assertEqual(code, 64)
        self.assertIn("accepts no command-line arguments", err.getvalue())

    def test_the_helper_refuses_a_request_for_another_operation(self) -> None:
        payload = json.dumps(
            {
                "schema_version": 1,
                "operation": "publish_version",
                "cluster": "alpha",
                "request_id": REQUEST_ID,
                "parameters": {},
            }
        ).encode()

        code, _, err = self.run_helper(payload)

        self.assertEqual(code, 64)
        self.assertIn("operation is not allowed", err)

    def test_the_helper_refuses_an_unknown_parameter(self) -> None:
        payload = json.dumps(
            {
                "schema_version": 1,
                "operation": "deploy_cluster",
                "cluster": "alpha",
                "request_id": REQUEST_ID,
                "parameters": {"nodes": ["node-a"]},
            }
        ).encode()

        code, _, err = self.run_helper(payload)

        #
        # The caller must not be able to name nodes. If it could, the boundary
        # would only be moving the decision, not protecting it.
        #
        self.assertEqual(code, 65)
        self.assertIn("unknown field: nodes", err)
        self.assertEqual(self.triggered, [])

    def test_the_helper_refuses_a_non_boolean_option(self) -> None:
        code, out, err = self.run_helper(request(allow_vip_unknown="yes"))

        self.assertEqual(code, exit_codes.USAGE)
        self.assertIn("allow_vip_unknown must be a boolean", err)
        self.assertEqual(out, "", "JSON mode was not asked for")
        self.assertEqual(self.triggered, [])

    def test_a_refused_option_in_json_mode_is_answered_with_a_document(self) -> None:
        # Review 26-10-24, 06-10: the request is read, so the refusal is bound to it.
        code, out, _ = self.run_helper(request(allow_vip_unknown="yes", json=True))

        self.assertEqual(code, exit_codes.USAGE)
        document = assert_contract("haprion-deploy", out)
        self.assertEqual(document["request_id"], REQUEST_ID)
        self.assertEqual(document["error"]["code"], "bad_input")
        self.assertEqual(self.triggered, [])

    def test_an_unknown_cluster_is_refused_inside_the_boundary_too(self) -> None:
        code, _, err = self.run_helper(request(cluster="gamma"))

        self.assertEqual(code, 64)
        self.assertIn("gamma", err)
        self.assertEqual(self.triggered, [])


class HelperBehaviourTests(HelperFixture):
    def test_the_rollout_is_streamed_and_the_nodes_are_ordered(self) -> None:
        code, shown, _ = self.run_helper(request())

        self.assertEqual(code, 0)
        self.assertEqual(self.triggered, ["node-b", "node-a"])
        self.assertIn("=== Deploy: node-b ===", shown)
        self.assertIn("RESULT: OK", shown)

    def test_the_target_comes_from_the_published_tree_not_the_request(self) -> None:
        #
        # Both nodes already run the published hash, so a target resolved inside
        # the boundary means nothing is touched. A caller cannot ask for a
        # different one - there is no field for it.
        #
        for node in self.cluster.nodes:
            node.release_hash = TARGET_HASH

        code, shown, _ = self.run_helper(request())

        self.assertEqual(code, 0)
        self.assertEqual(self.triggered, [])
        self.assertIn("already runs this version", shown)

    def test_the_version_the_caller_saw_is_deployed(self) -> None:
        code, _shown, _ = self.run_helper(request(expected_version=8))

        self.assertEqual(code, 0)
        self.assertNotEqual(self.triggered, [])

    def test_a_version_published_since_the_caller_looked_is_not_rolled_out(self) -> None:
        #
        # Review 2026-09-26: a job queued while v7 was published ran after v8
        # was published from the command line, and deployed v8. The request
        # names what the page showed; the helper reads what is published, under
        # the lock, and refuses the difference without touching a node.
        #
        code, out, err = self.run_helper(request(expected_version=7, json=True))

        self.assertEqual(code, 75)
        document = assert_contract("haprion-deploy", out)
        self.assertEqual(document["outcome"], "blocked")
        self.assertEqual(document["error"]["code"], "expected_target_changed")
        self.assertIn("now v8, not v7", err)
        self.assertEqual(self.triggered, [])

    def test_nothing_published_is_refused_before_any_node(self) -> None:
        """Fas 18 finding 60: a new cluster's first deploy failed on a node, in rsync's words."""

        code, out, err = self.run_helper(
            request(json=True), policy_path=self.runtime(published_hash=None)
        )

        self.assertEqual(code, 75)
        document = assert_contract("haprion-deploy", out)
        self.assertEqual(document["outcome"], "blocked")
        self.assertEqual(document["error"]["code"], "nothing_published")
        self.assertIn("publish a change first", err)
        self.assertEqual(self.triggered, [])

    def test_without_an_expected_version_the_published_one_is_deployed(self) -> None:
        code, _shown, _ = self.run_helper(request())

        self.assertEqual(code, 0)
        self.assertNotEqual(self.triggered, [])

    def test_an_expected_version_that_is_not_a_version_is_refused(self) -> None:
        for value in (True, 0, -3, "8"):
            with self.subTest(value=value):
                code, out, err = self.run_helper(request(expected_version=value, json=True))
                self.assertEqual(code, exit_codes.USAGE)
                self.assertIn("expected_version must be a positive integer", err)
                self.assertEqual(
                    assert_contract("haprion-deploy", out)["error"]["code"], "bad_input"
                )
                self.assertEqual(self.triggered, [])

    def test_json_mode_prints_one_document_and_no_progress(self) -> None:
        code, shown, _ = self.run_helper(request(json=True))

        payload = json.loads(shown)
        self.assertEqual(code, 0)
        self.assertEqual(payload["operation"], "deploy")
        self.assertEqual(payload["outcome"], "done")
        self.assertEqual(payload["request_id"], REQUEST_ID)
        self.assertNotIn("=== Deploy", shown)

    def test_json_mode_keeps_a_refusing_nodes_own_words_as_diagnostics(self) -> None:
        # A node that rolls a release back says why; that sentence used to be
        # thrown away with the rollout text, and the jobs page showed only
        # deploy_failed (26-10-03). stderr is the job's diagnostics.
        key = self.root / "deploy-key"
        key.write_text("not a key\n", encoding="utf-8")
        policy_path = self.runtime()
        policy = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
        policy["deploy_identity"] = {"key": str(key)}
        policy["status_identity"] = {"key": str(key)}
        policy_path.write_text(yaml.safe_dump(policy), encoding="utf-8")

        class Refused:
            returncode = 1
            stdout = "ERROR: the WAF engine could not be started.\n"
            stderr = "Job for coraza-spoa.service failed.\n"

        with mock.patch.object(node_ssh, "run_bounded", lambda *_, **__: Refused()):
            out, err = io.StringIO(), io.StringIO()
            code = deploy_helper.main(
                [],
                policy_path=policy_path,
                input_stream=io.BytesIO(request(json=True)),
                output_stream=out,
                error_stream=err,
                require_secure=False,
                require_root=False,
                lock_root=self.root / "locks",
                status_reader=lambda: parse_status(self.cluster.read_status()),
            )

        payload = json.loads(out.getvalue())
        self.assertNotEqual(code, 0)
        self.assertEqual(payload["outcome"], "failed")
        self.assertIn("=== Deploy: node-b ===", err.getvalue())
        self.assertIn("ERROR: the WAF engine could not be started.", err.getvalue())
        self.assertIn("Job for coraza-spoa.service failed.", err.getvalue())

    def test_a_second_deploy_is_refused_while_one_is_running(self) -> None:
        from haprion.cluster_lock import hold

        with hold("alpha", root=self.root / "locks"):
            code, _, err = self.run_helper(request())

        self.assertEqual(code, 75)
        self.assertIn("another operation is already running", err)
        self.assertEqual(self.triggered, [])

    def test_the_override_reaches_the_decision(self) -> None:
        self.cluster.node("node-a").owns_vip = None

        blocked, _, _ = self.run_helper(request())
        self.assertEqual(blocked, exit_codes.BLOCKED)

        self.cluster = pair()
        self.cluster.node("node-a").owns_vip = None
        allowed, shown, _ = self.run_helper(request(allow_vip_unknown=True))

        self.assertEqual(allowed, 0)
        self.assertIn("explicit CLI override accepted", shown)

    def test_a_node_that_never_answers_is_a_failed_step_within_the_time(self) -> None:
        # Review 2026-10-03, I3: the call had no end, and the lifeline is read between nodes.
        asked: dict[str, Any] = {}

        def silent(argv: list[str], **options: Any) -> subprocess.CompletedProcess[str]:
            asked.update(options)
            raise subprocess.TimeoutExpired(argv, options["timeout"], output="Fetching...\n")

        with mock.patch.object(node_ssh, "run_bounded", silent):
            shown = io.StringIO()
            code = deploy_helper.run_trigger(["ssh", "node-a"], "node-a", shown)

        self.assertEqual(asked["timeout"], deploy_helper.TRIGGER_TIMEOUT_SECONDS)
        self.assertEqual(code, exit_codes.TIMED_OUT)
        self.assertIn("Fetching...", shown.getvalue())
        self.assertIn("node-a gave no answer within 300 seconds", shown.getvalue())
        self.assertIn("ServerAliveInterval=15", node_ssh.SSH_OPTIONS)


class TrafficStreamPreflightTests(HelperFixture):
    """A published release that logs to the traffic socket is not sent to an old node (B403)."""

    LOG_LINE = (
        "    log /var/lib/haproxy/dev/haprion-traffic len 2048 format local "
        "profile mgd-traffic-json local2\n"
    )

    def publish_logging(self, policy_path: Path, core: bool = False) -> None:
        """Publish the log line in conf.d, or, with `core`, in the core's haproxy.cfg."""

        root = self.root / "published" / "alpha" / "current" / "alpha"
        if core:
            (root / "haproxy.cfg").write_text("defaults\n" + self.LOG_LINE, encoding="utf-8")
            return
        conf = root / "conf.d"
        conf.mkdir(parents=True, exist_ok=True)
        (conf / "10-x.cfg").write_text("frontend x\n" + self.LOG_LINE, encoding="utf-8")

    def test_a_node_without_the_new_package_blocks_the_deploy_in_the_envelope(self) -> None:
        self.cluster.node("node-b").reports_traffic_stream = False
        policy_path = self.runtime()
        self.publish_logging(policy_path)

        code, out, _ = self.run_helper(request(json=True), policy_path=policy_path)

        self.assertEqual(code, exit_codes.BLOCKED)
        self.assertEqual(self.triggered, [])
        document = assert_contract("haprion-deploy", out)
        self.assertEqual(document["error"]["code"], "traffic_stream_not_prepared")
        self.assertEqual(document["error"]["details"]["nodes"], ["node-b"])

    def test_a_log_line_in_the_cores_haproxy_cfg_blocks_it_too(self) -> None:
        self.cluster.node("node-b").reports_traffic_stream = False
        policy_path = self.runtime()
        self.publish_logging(policy_path, core=True)

        code, out, _ = self.run_helper(request(json=True), policy_path=policy_path)

        self.assertEqual(code, exit_codes.BLOCKED)
        self.assertEqual(self.triggered, [])
        document = assert_contract("haprion-deploy", out)
        self.assertEqual(document["error"]["code"], "traffic_stream_not_prepared")

    def test_a_release_without_the_log_line_is_deployed_to_it(self) -> None:
        self.cluster.node("node-b").reports_traffic_stream = False

        code, _, _ = self.run_helper(request(json=True))

        self.assertEqual(code, 0)


class CertificatePreflightTests(HelperFixture):
    """The preflight resolves inside the boundary, from the distribution root.

    The loop's own behaviour is covered in test_deploy_run. What is tested here
    is the seam: the referenced certificates come from the policy's certificate
    root and the cluster's registry, never from the request, and every way the
    check can end is a frozen envelope the worker can file.
    """

    def carry(self, *identifiers: str) -> None:
        for node in self.cluster.nodes:
            node.certificates = tuple((i, fingerprint(i)) for i in identifiers)

    def test_a_node_behind_on_a_certificate_blocks_in_the_frozen_envelope(self) -> None:
        self.carry("example.com")

        code, out, err = self.run_helper(
            request(json=True), policy_path=self.runtime(distributed=REFERENCED)
        )

        self.assertEqual(code, exit_codes.BLOCKED)
        self.assertEqual(self.triggered, [])
        document = assert_contract("haprion-deploy", out)
        self.assertEqual(document["outcome"], "blocked")
        self.assertEqual(document["error"]["code"], "certificates_not_deployed")
        self.assertEqual(
            document["error"]["details"]["next_command"], "haprion-cert-deploy -c alpha"
        )
        self.assertEqual(
            document["error"]["details"]["nodes"],
            [
                {"node": "node-a", "missing": ["example.net"], "stale": []},
                {"node": "node-b", "missing": ["example.net"], "stale": []},
            ],
        )
        #
        # Nothing was deployed, and the result says so node by node rather
        # than being dropped: a blocked deploy still has a target and a
        # cluster picture worth recording.
        #
        self.assertFalse(document["result"]["converged"])
        self.assertTrue(
            all(node["outcome"] == "not_attempted" for node in document["result"]["nodes"])
        )

    def test_nodes_carrying_the_published_bytes_are_deployed(self) -> None:
        self.carry(*REFERENCED)

        code, out, _ = self.run_helper(
            request(json=True), policy_path=self.runtime(distributed=REFERENCED)
        )

        self.assertEqual(code, 0)
        self.assertEqual(self.triggered, ["node-b", "node-a"])
        document = assert_contract("haprion-deploy", out)
        self.assertEqual(document["outcome"], "done")
        self.assertEqual(document["warnings"], [])

    def test_a_certificate_the_manager_itself_lacks_is_refused_with_cert_deploys_code(
        self,
    ) -> None:
        #
        # `cert-deploy` would fail on the same missing file with the same
        # code; a refusal that sent somebody to it would be a loop.
        #
        self.carry(*REFERENCED)

        code, out, err = self.run_helper(
            request(json=True), policy_path=self.runtime(distributed=("example.com",))
        )

        self.assertEqual(code, exit_codes.BLOCKED)
        self.assertEqual(self.triggered, [])
        self.assertIn("[certificate_missing]", err)
        self.assertIn("example.net", err)
        document = assert_contract("haprion-deploy", out)
        self.assertEqual(document["error"]["code"], "certificate_missing")
        self.assertIsNone(document["result"])

    def test_without_a_certificate_root_the_deploy_runs_and_the_envelope_says_unchecked(
        self,
    ) -> None:
        code, out, _ = self.run_helper(request(json=True))

        self.assertEqual(code, 0)
        self.assertEqual(self.triggered, ["node-b", "node-a"])
        document = assert_contract("haprion-deploy", out)
        self.assertEqual(document["outcome"], "done")
        self.assertEqual(
            [warning["code"] for warning in document["warnings"]], ["certificates_unchecked"]
        )
        self.assertIn("example.com, example.net", document["warnings"][0]["message"])

    def test_a_node_carrying_an_older_ca_file_blocks_like_a_certificate(self) -> None:
        #
        # Review 2026-10-18, L1: the CA file passes HAProxy's own check on the
        # node, so a stale one is activated and the pool's TLS fails. It has to
        # be caught here, before the first node is touched.
        #
        self.carry(*REFERENCED)
        for node in self.cluster.nodes:
            node.authorities = (("corp-root", fingerprint("corp-root")),)
        self.cluster.node("node-b").authorities = (("corp-root", "c" * 64),)

        code, out, _ = self.run_helper(
            request(json=True),
            policy_path=self.runtime(distributed=REFERENCED, authorities=("corp-root",)),
        )

        self.assertEqual(code, exit_codes.BLOCKED)
        self.assertEqual(self.triggered, [])
        document = assert_contract("haprion-deploy", out)
        self.assertEqual(document["error"]["code"], "certificates_not_deployed")
        self.assertEqual(
            document["error"]["details"]["nodes"],
            [
                {
                    "node": "node-b",
                    "missing": [],
                    "stale": [],
                    "missing_authorities": [],
                    "stale_authorities": ["corp-root"],
                }
            ],
        )

    #
    # Code review 26-12-12, A2: a configuration deploy waits for the files its
    # release opens, read with the release under the cluster's lock; a
    # release whose certificates its text does not tell waits for all.
    #
    def test_a_ca_the_release_does_not_name_does_not_block_the_deploy(self) -> None:
        self.carry(*REFERENCED)
        for node in self.cluster.nodes:
            node.authorities = ()

        code, out, _ = self.run_helper(
            request(json=True),
            policy_path=self.runtime(
                distributed=REFERENCED, authorities=("corp-root",), named=REFERENCED
            ),
        )

        self.assertEqual(code, 0)
        self.assertEqual(self.triggered, ["node-b", "node-a"])
        self.assertEqual(assert_contract("haprion-deploy", out)["outcome"], "done")

    def test_a_ca_the_release_names_blocks_where_a_node_lacks_it(self) -> None:
        self.carry(*REFERENCED)
        for node in self.cluster.nodes:
            node.authorities = ()

        code, out, _ = self.run_helper(
            request(json=True),
            policy_path=self.runtime(distributed=REFERENCED, authorities=("corp-root",)),
        )

        self.assertEqual(code, exit_codes.BLOCKED)
        self.assertEqual(self.triggered, [])
        document = assert_contract("haprion-deploy", out)
        self.assertEqual(document["error"]["code"], "certificates_not_deployed")
        self.assertEqual(
            [node["missing_authorities"] for node in document["error"]["details"]["nodes"]],
            [["corp-root"], ["corp-root"]],
        )

    def test_a_certificate_the_release_does_not_name_does_not_block_the_deploy(self) -> None:
        self.carry("example.com")

        code, _, _ = self.run_helper(
            request(json=True),
            policy_path=self.runtime(distributed=REFERENCED, named=("example.com",)),
        )

        self.assertEqual(code, 0)
        self.assertEqual(self.triggered, ["node-b", "node-a"])

    def test_a_certificate_the_manager_lacks_and_the_release_does_not_name_stops_nothing(
        self,
    ) -> None:
        self.carry("example.com")

        code, _, _ = self.run_helper(
            request(json=True),
            policy_path=self.runtime(distributed=("example.com",), named=("example.com",)),
        )

        self.assertEqual(code, 0)

    def hand_written(self, line: str) -> Path:
        """A release naming only example.com, and a line of advanced config beside it."""

        policy_path = self.runtime(distributed=REFERENCED, named=("example.com",))
        release = next((self.root / "published" / "alpha" / "current").iterdir())
        (release / "conf.d" / "1001-shop.cfg").write_text(
            f"backend shop-advanced\n    {line}\n", encoding="utf-8"
        )
        self.carry("example.com")
        return policy_path

    def test_a_ca_hand_written_in_advanced_config_is_waited_for(self) -> None:
        policy_path = self.runtime(
            distributed=REFERENCED, authorities=("corp-root",), named=REFERENCED
        )
        release = next((self.root / "published" / "alpha" / "current").iterdir())
        (release / "conf.d" / "1001-shop.cfg").write_text(
            "backend shop\n    server s1 192.0.2.9:443 ssl verify required "
            '"ca-file" "/etc/haproxy/certs/ca/corp-root.pem"\n',
            encoding="utf-8",
        )
        self.carry(*REFERENCED)
        for node in self.cluster.nodes:
            node.authorities = ()

        code, out, _ = self.run_helper(request(json=True), policy_path=policy_path)

        self.assertEqual(code, exit_codes.BLOCKED)
        self.assertEqual(
            assert_contract("haprion-deploy", out)["error"]["code"], "certificates_not_deployed"
        )

    def test_a_release_whose_certificates_its_text_does_not_tell_waits_for_all(self) -> None:
        for line in (
            "bind :443 ssl crt /etc/haproxy/certs",
            "bind :443 ssl crt /etc/haproxy/certs/",
            "crt-base /etc/haproxy/certs",
            "bind :443 ssl crt /etc/haproxy/certs/*.pem",
        ):
            with self.subTest(line=line):
                self.triggered.clear()
                policy_path = self.hand_written(line)

                code, out, _ = self.run_helper(request(json=True), policy_path=policy_path)

                self.assertEqual(code, exit_codes.BLOCKED)
                self.assertEqual(self.triggered, [])
                self.assertEqual(
                    assert_contract("haprion-deploy", out)["error"]["details"]["nodes"][0][
                        "missing"
                    ],
                    ["example.net"],
                )

    def test_an_earlier_release_naming_a_certificate_on_its_bind_line_is_read(self) -> None:
        policy_path = self.hand_written("bind :443 ssl crt /etc/haproxy/certs/example.net.pem")

        code, out, _ = self.run_helper(request(json=True), policy_path=policy_path)

        self.assertEqual(code, exit_codes.BLOCKED)
        self.assertEqual(
            assert_contract("haprion-deploy", out)["error"]["details"]["nodes"][0]["missing"],
            ["example.net"],
        )

    def test_a_release_without_its_files_waits_for_everything_the_cluster_carries(self) -> None:
        policy_path = self.runtime(distributed=REFERENCED, named=("example.com",))
        self.carry("example.com")
        release = next((self.root / "published" / "alpha" / "current").iterdir())
        (release / "conf.d").chmod(0)
        self.addCleanup((release / "conf.d").chmod, 0o700)

        code, _, _ = self.run_helper(request(json=True), policy_path=policy_path)

        self.assertEqual(code, exit_codes.BLOCKED)

    def test_a_certificate_renewed_as_the_deploy_starts_is_judged_by_its_new_bytes(
        self,
    ) -> None:
        #
        # Read with the release under the lock: a renewal before that moment
        # is what the nodes are asked for, and one already pushed to them is
        # not a stale certificate.
        #
        policy_path = self.runtime(distributed=REFERENCED)
        for node in self.cluster.nodes:
            node.certificates = (
                ("example.com", fingerprint("example.com-renewed")),
                ("example.net", fingerprint("example.net")),
            )
        from haprion.status_collect import read_target

        def renewed_then_read(*arguments: Any) -> Any:
            (self.root / "certdist" / "example.com.pem").write_text(
                pem("example.com-renewed"), encoding="ascii"
            )
            return read_target(*arguments)

        with mock.patch.object(deploy_helper, "read_target", renewed_then_read):
            code, out, _ = self.run_helper(request(json=True), policy_path=policy_path)

        self.assertEqual(code, 0, out)
        self.assertEqual(self.triggered, ["node-b", "node-a"])

    def publish_blocklist_use(self, *, named: bool) -> Path:
        """A cluster holding the list `crowdsec`, and a release that does or does not load it."""

        policy_path = self.runtime(distributed=REFERENCED)
        (self.root / "certdist" / "blocklists").mkdir()
        (self.root / "certdist" / "blocklists" / "crowdsec.lst").write_bytes(b"192.0.2.0/24\n")
        release = self.root / "published" / "alpha" / "current"
        (conf := next(release.iterdir()) / "conf.d").mkdir(exist_ok=True)
        line = "acl denied src -f /etc/haproxy/blocklists/crowdsec.lst" if named else "# no list"
        (conf / "shop.cfg").write_text(f"frontend shop\n    {line}\n", encoding="utf-8")
        for node in self.cluster.nodes:
            node.certificates = tuple((i, fingerprint(i)) for i in REFERENCED)
            node.blocklists = ()
        return policy_path

    def test_a_list_the_release_does_not_name_does_not_block_the_deploy(self) -> None:
        policy_path = self.publish_blocklist_use(named=False)

        code, out, _ = self.run_helper(request(json=True), policy_path=policy_path)

        self.assertEqual(code, 0)
        self.assertEqual(self.triggered, ["node-b", "node-a"])
        self.assertEqual(assert_contract("haprion-deploy", out)["outcome"], "done")

    def test_a_list_the_release_names_blocks_where_a_node_lacks_it(self) -> None:
        policy_path = self.publish_blocklist_use(named=True)

        code, out, _ = self.run_helper(request(json=True), policy_path=policy_path)

        self.assertEqual(code, exit_codes.BLOCKED)
        self.assertEqual(self.triggered, [])
        document = assert_contract("haprion-deploy", out)
        self.assertEqual(document["error"]["code"], "certificates_not_deployed")
        self.assertEqual(
            [node["missing_blocklists"] for node in document["error"]["details"]["nodes"]],
            [["crowdsec"], ["crowdsec"]],
        )

    def test_a_list_the_release_names_blocks_a_node_package_without_lists(self) -> None:
        policy_path = self.publish_blocklist_use(named=True)
        for node in self.cluster.nodes:
            node.blocklists = None

        code, out, _ = self.run_helper(request(json=True), policy_path=policy_path)

        self.assertEqual(code, exit_codes.BLOCKED)
        self.assertEqual(self.triggered, [])
        document = assert_contract("haprion-deploy", out)
        self.assertEqual(document["error"]["code"], "blocklists_not_supported")
        self.assertEqual(document["error"]["details"]["nodes"], ["node-a", "node-b"])
        self.assertIn("update the node package", document["error"]["message"])

    def test_a_node_package_without_lists_is_deployed_to_when_the_release_names_none(self) -> None:
        policy_path = self.publish_blocklist_use(named=False)
        for node in self.cluster.nodes:
            node.blocklists = None

        code, out, _ = self.run_helper(request(json=True), policy_path=policy_path)

        self.assertEqual(code, 0)
        self.assertEqual(self.triggered, ["node-b", "node-a"])
        self.assertEqual(assert_contract("haprion-deploy", out)["outcome"], "done")

    def publish_vpatch_use(self, *, used: bool) -> Path:
        """A cluster holding the virtual patches, and a release that does or does not use them."""

        policy_path = self.runtime(distributed=REFERENCED)
        (self.root / "certdist" / "vpatch").mkdir()
        (self.root / "certdist" / "vpatch" / "rules.conf").write_bytes(b"SecRule A\n")
        if used:
            release = self.root / "published" / "alpha" / "current"
            waf = next(release.iterdir()) / "waf"
            waf.mkdir(exist_ok=True)
            (waf / "vpatch.yaml").write_text("applications: []\n", encoding="utf-8")
        for node in self.cluster.nodes:
            node.certificates = tuple((i, fingerprint(i)) for i in REFERENCED)
            node.vpatch_rules = ()
        return policy_path

    def test_virtual_patches_the_release_does_not_use_do_not_block_the_deploy(self) -> None:
        policy_path = self.publish_vpatch_use(used=False)
        for node in self.cluster.nodes:
            node.vpatch_rules = None

        code, out, _ = self.run_helper(request(json=True), policy_path=policy_path)

        self.assertEqual(code, 0, out)
        self.assertEqual(self.triggered, ["node-b", "node-a"])

    def test_a_release_that_uses_them_waits_for_a_node_that_lacks_them(self) -> None:
        policy_path = self.publish_vpatch_use(used=True)

        code, out, _ = self.run_helper(request(json=True), policy_path=policy_path)

        self.assertEqual(code, exit_codes.BLOCKED, out)
        self.assertEqual(self.triggered, [])
        document = assert_contract("haprion-deploy", out)
        self.assertEqual(document["error"]["code"], "certificates_not_deployed")
        self.assertEqual(
            [node["missing_vpatch_rules"] for node in document["error"]["details"]["nodes"]],
            [True, True],
        )

    def test_a_release_that_uses_them_is_refused_on_a_node_package_from_before(self) -> None:
        policy_path = self.publish_vpatch_use(used=True)
        for node in self.cluster.nodes:
            node.vpatch_rules = None

        code, out, _ = self.run_helper(request(json=True), policy_path=policy_path)

        self.assertEqual(code, exit_codes.BLOCKED, out)
        self.assertEqual(self.triggered, [])
        document = assert_contract("haprion-deploy", out)
        self.assertEqual(document["error"]["code"], "vpatch_not_supported")
        self.assertEqual(document["error"]["details"]["nodes"], ["node-a", "node-b"])

    def test_the_human_mode_names_the_command_to_run_next(self) -> None:
        self.carry("example.com")

        code, out, _ = self.run_helper(request(), policy_path=self.runtime(distributed=REFERENCED))

        self.assertEqual(code, exit_codes.BLOCKED)
        self.assertIn("ERROR: [certificates_not_deployed]", out)
        self.assertIn("Run haprion-cert-deploy -c alpha first, then deploy again", out)


class CallerTests(unittest.TestCase):
    def test_the_caller_sends_only_a_cluster_and_two_booleans(self) -> None:
        sent: list[bytes] = []

        class Completed:
            returncode = 0

        def fake_run(command: list[str], input: bytes, check: bool) -> Completed:
            sent.append(input)
            return Completed()

        with (
            mock.patch.object(subprocess, "run", fake_run),
            mock.patch.object(
                deploy, "_config_path", lambda cluster: Path("/configs/haproxy/alpha")
            ),
        ):
            code = deploy.main(["-c", "alpha", "--allow-vip-unknown"])

        payload = json.loads(sent[0])
        self.assertEqual(code, 0)
        self.assertEqual(payload["operation"], "deploy_cluster")
        self.assertEqual(payload["cluster"], "alpha")
        self.assertEqual(payload["parameters"], {"allow_vip_unknown": True, "json": False})

    def test_the_argument_contract(self) -> None:
        from contextlib import redirect_stderr, redirect_stdout

        for argv in (
            [],
            ["alpha"],
            ["-c"],
            ["-c", "alpha", "--force"],
            ["-c", "alpha", "--json", "--json"],
        ):
            shown, said = io.StringIO(), io.StringIO()
            with (
                self.assertRaises(SystemExit) as raised,
                redirect_stdout(shown),
                redirect_stderr(said),
            ):
                deploy.main(argv)
            self.assertEqual(raised.exception.code, 64, argv)
            self.assertEqual(shown.getvalue(), "")
            self.assertEqual(said.getvalue(), deploy.USAGE)


class RefusalContractTests(HelperFixture):
    """A refusal is a result too, and in JSON mode it has to look like one.

    These paths used to return an exit code and a line of stderr. A worker
    parsing that sees no document, and the only honest thing it can record is
    `unknown` - "the operation may have taken effect". For a run that stopped
    before it reached a node, that is the worst of the available answers: it is
    the one nothing may safely retry.
    """

    def test_an_unknown_cluster_is_refused_in_the_frozen_envelope(self) -> None:
        code, out, err = self.run_helper(request("beta", json=True))
        self.assertEqual(code, 64)
        self.assertIn("unknown cluster", err)

        document = assert_contract("haprion-deploy", out)
        self.assertEqual(document["operation"], "deploy")
        self.assertEqual(document["outcome"], "failed")
        self.assertEqual(document["request_id"], REQUEST_ID)
        self.assertEqual(document["error"]["code"], "bad_input")
        self.assertIsNone(document["result"])

    def test_a_missing_status_identity_is_refused_in_the_frozen_envelope(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        code = deploy_helper.main(
            [],
            policy_path=self.runtime(),
            input_stream=io.BytesIO(request(json=True)),
            output_stream=out,
            error_stream=err,
            require_secure=False,
            require_root=False,
            lock_root=self.root / "locks",
            node_trigger=lambda node: 0,
        )
        self.assertEqual(code, exit_codes.CONFIG)
        document = assert_contract("haprion-deploy", out.getvalue())
        self.assertEqual(document["error"]["code"], "dependency_unavailable")
        self.assertEqual(document["outcome"], "failed")

    def test_a_held_lock_is_blocked_rather_than_failed(self) -> None:
        with hold("alpha", operation="revert", root=self.root / "locks"):
            code, out, _ = self.run_helper(request(json=True))

        self.assertEqual(code, 75)
        document = assert_contract("haprion-deploy", out)
        self.assertEqual(document["outcome"], "blocked")
        self.assertEqual(document["error"]["code"], "operation_locked")
        self.assertEqual(self.triggered, [])

    def test_the_human_mode_still_prints_only_the_error(self) -> None:
        """No document without JSON mode. A person reading a terminal gets a
        sentence, and a stray envelope on stdout would be noise in the middle
        of a rollout."""

        code, out, err = self.run_helper(request("beta"))
        self.assertEqual(code, 64)
        self.assertEqual(out, "")
        self.assertIn("unknown cluster", err)


class TheNodesWordsReachATerminalAsText(unittest.TestCase):
    """Review 2026-10-22, 5-15: a node's escape sequences reached the operator's terminal."""

    def test_control_characters_are_shown_as_escapes_and_lines_kept(self) -> None:
        answer = subprocess.CompletedProcess(
            [], 0, stdout="applied\x1b[2K\x1b]0;title\x07\nnext\tline", stderr="\x9b31m"
        )
        written = io.StringIO()
        with mock.patch.object(node_ssh, "run_bounded", return_value=answer):
            code = deploy_helper.run_trigger(["ssh"], "node-a", written)

        self.assertEqual(code, 0)
        self.assertEqual(
            written.getvalue(),
            "applied\\x1b[2K\\x1b]0;title\\x07\nnext\tline\n\\x9b31m\n",
        )


if __name__ == "__main__":
    unittest.main()
