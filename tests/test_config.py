from __future__ import annotations

import ast
import copy
import grp
import io
import os
import tempfile
import unittest
from collections.abc import Callable, Iterator
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest import mock

import yaml

from haprion.cli.cluster_config import main as cluster_config_main
from haprion.config import (
    AbuseProtection,
    Cluster,
    ConfigError,
    PathPolicy,
    Receiver,
    RegisteredCertificate,
    RuntimeConfig,
    load_network,
    load_policy,
    load_registry,
    load_runtime_config,
    receiver_id_names_a_host,
    same_host,
    valid_cluster_id,
)

BASE = Path(__file__).resolve().parents[1]

# Changes a parsed YAML document in place before it is written back out.
Mutate = Callable[[dict[str, Any]], None]


class ConfigTests(unittest.TestCase):
    def test_generic_examples_load(self) -> None:
        policy = load_policy(BASE / "examples" / "runtime-policy.yaml", require_secure=False)
        policy = replace(policy, cluster_file=BASE / "examples" / "clusters.yaml")
        runtime = load_runtime_config(policy, require_secure=False)
        cluster = runtime.cluster("alpha")
        self.assertEqual(cluster.vip, "192.0.2.20")
        self.assertEqual([node.name for node in cluster.nodes], ["node-a", "node-b"])
        self.assertEqual(cluster.certificate_ids, ("example.com", "example.net"))
        self.assertEqual(cluster.trusted_proxy_cidrs, ("198.51.100.0/24",))
        self.assertFalse(cluster.traffic_logging)

    def test_traffic_logging_is_an_explicit_cluster_boolean(self) -> None:
        def enabled(data: dict[str, Any]) -> None:
            data["clusters"]["alpha"]["traffic_logging"] = True

        with self.temporary_runtime(enabled) as runtime:
            self.assertTrue(runtime.cluster("alpha").traffic_logging)

        def invalid(data: dict[str, Any]) -> None:
            data["clusters"]["alpha"]["traffic_logging"] = "yes"

        with (
            self.assertRaisesRegex(ConfigError, "must be true or false"),
            self.temporary_runtime(invalid),
        ):
            pass

    def test_the_address_prefix_has_to_fit_the_family_of_the_cluster_vip(self) -> None:
        # Review 26-11-05, XX08: a /64 on an IPv4 VIP is refused by keepalived on the node,
        # after the publish was reported done.
        def too_long(data: dict[str, Any]) -> None:
            data["clusters"]["alpha"]["address_prefix"] = 64

        with (
            self.assertRaisesRegex(ConfigError, "address_prefix must fit the vip"),
            self.temporary_runtime(too_long),
        ):
            pass

        def fits(data: dict[str, Any]) -> None:
            data["clusters"]["alpha"]["address_prefix"] = 24

        with self.temporary_runtime(fits) as runtime:
            self.assertEqual(runtime.cluster("alpha").address_prefix, 24)

    def write_config(self, directory: Path, mutate: Mutate | None = None) -> Path:
        clusters = yaml.safe_load((BASE / "examples" / "clusters.yaml").read_text())
        if mutate is not None:
            mutate(clusters)
        cluster_file = directory / "clusters.yaml"
        cluster_file.write_text(yaml.safe_dump(clusters, sort_keys=False), encoding="utf-8")
        policy = yaml.safe_load((BASE / "examples" / "runtime-policy.yaml").read_text())
        policy["cluster_file"] = str(cluster_file)
        policy_file = directory / "runtime-policy.yaml"
        policy_file.write_text(yaml.safe_dump(policy, sort_keys=False), encoding="utf-8")
        return policy_file

    @contextmanager
    def temporary_runtime(self, mutate: Mutate | None = None) -> Iterator[RuntimeConfig]:
        with tempfile.TemporaryDirectory() as raw:
            policy_file = self.write_config(Path(raw), mutate)
            policy = load_policy(policy_file, require_secure=False)
            yield load_runtime_config(policy, require_secure=False)

    def test_unknown_field_is_rejected(self) -> None:
        def mutate(data: dict[str, Any]) -> None:
            data["clusters"]["alpha"]["unexpected"] = True

        with self.assertRaisesRegex(ConfigError, "unknown field"), self.temporary_runtime(mutate):
            pass

    def test_boolean_schema_version_is_rejected(self) -> None:
        def mutate(data: dict[str, Any]) -> None:
            data["schema_version"] = True

        with self.assertRaisesRegex(ConfigError, "schema_version"), self.temporary_runtime(mutate):
            pass

    def test_path_escape_is_rejected(self) -> None:
        def mutate(data: dict[str, Any]) -> None:
            data["clusters"]["alpha"]["config_path"] = "/var/tmp/outside"

        with (
            self.assertRaisesRegex(ConfigError, "escapes its allowed root"),
            self.temporary_runtime(mutate),
        ):
            pass

    def test_the_published_tree_is_the_cluster_s_own_name_under_the_root(self) -> None:
        """The nodes ask for `<cluster>/current/`, and their key reads that tree alone (B358)."""

        for elsewhere in ("/srv/haprion/published/beta", "/srv/haprion/published/alpha/deeper"):

            def mutate(data: dict[str, Any], path: str = elsewhere) -> None:
                data["clusters"]["alpha"]["publish_path"] = path

            with (
                self.subTest(elsewhere),
                self.assertRaisesRegex(ConfigError, "fetch alpha/current/"),
                self.temporary_runtime(mutate),
            ):
                pass

    def test_duplicate_nodes_are_rejected(self) -> None:
        def mutate(data: dict[str, Any]) -> None:
            data["clusters"]["alpha"]["nodes"][1] = data["clusters"]["alpha"]["nodes"][0]

        with self.assertRaisesRegex(ConfigError, "unique names"), self.temporary_runtime(mutate):
            pass

    def test_a_name_cannot_carry_the_separator_the_traffic_files_use(self) -> None:
        """Review 2026-10-30, E4: `<cluster>--<node>--<day>` is split by prefix,
        so a node named `x--y` made `x`'s cleanup delete its files."""

        for name in ("node--a", "node-", "a---b"):

            def mutate(data: dict[str, Any], name: str = name) -> None:
                data["clusters"]["alpha"]["nodes"][1]["name"] = name

            with (
                self.subTest(name),
                self.assertRaisesRegex(ConfigError, "name is invalid"),
                self.temporary_runtime(mutate),
            ):
                pass
        for cluster in ("al--pha", "alpha-", "alpha--b"):
            self.assertFalse(valid_cluster_id(cluster), cluster)
        for cluster in ("alpha", "alpha-b", "a-b-c1"):
            self.assertTrue(valid_cluster_id(cluster), cluster)

    def test_a_cluster_has_between_one_and_eight_nodes(self) -> None:
        def nodes(count: int) -> Mutate:
            def mutate(data: dict[str, Any]) -> None:
                data["clusters"]["alpha"]["nodes"] = [
                    {"name": f"node-{index}", "mgmt_host": f"node-{index}.example.com"}
                    for index in range(count)
                ]

            return mutate

        for count in (1, 2, 3, 8):
            with self.subTest(count=count), self.temporary_runtime(nodes(count)) as runtime:
                self.assertEqual(len(runtime.cluster("alpha").nodes), count)
        for count in (0, 9):
            with (
                self.subTest(count=count),
                self.assertRaisesRegex(ConfigError, "between 1 and 8 nodes"),
                self.temporary_runtime(nodes(count)),
            ):
                pass

    def test_a_third_node_may_not_share_a_host_with_the_first(self) -> None:
        def mutate(data: dict[str, Any]) -> None:
            first = data["clusters"]["alpha"]["nodes"][0]
            data["clusters"]["alpha"]["nodes"].append(
                {"name": "node-c", "mgmt_host": first["mgmt_host"]}
            )

        with self.assertRaisesRegex(ConfigError, "unique names"), self.temporary_runtime(mutate):
            pass

    def test_a_management_host_is_unique_by_the_rule_every_comparison_uses(self) -> None:
        """Review 26-12-15, F-7: the load tells two spellings of one host apart as `same_host` does."""

        spellings = (
            ("node-a.example.com", "NODE-A.example.com"),
            ("Node-A.Example.com", "node-a.example.com"),
            ("192.0.2.10", "192.0.2.10"),
            ("2001:db8::A", "2001:DB8::a"),
        )
        for first, second in spellings:
            self.assertTrue(same_host(first, second), (first, second))

            def mutate(data: dict[str, Any], first: str = first, second: str = second) -> None:
                nodes = data["clusters"]["alpha"]["nodes"]
                nodes[0]["mgmt_host"] = first
                nodes[1]["mgmt_host"] = second

            with (
                self.subTest(first=first, second=second),
                self.assertRaisesRegex(ConfigError, "unique names and management hosts"),
                self.temporary_runtime(mutate),
            ):
                pass

    def test_a_management_host_written_with_a_final_dot_is_refused(self) -> None:
        """Review 26-12-15, F-6: OpenSSH keeps the dot, so `known_hosts` holds it as another name."""

        for host in ("node-c.example.com.", "NODE-C.example.com.", "node-c."):

            def mutate(data: dict[str, Any], host: str = host) -> None:
                data["clusters"]["alpha"]["nodes"][1]["mgmt_host"] = host

            with (
                self.subTest(host=host),
                self.assertRaisesRegex(ConfigError, "without the final dot"),
                self.temporary_runtime(mutate),
            ):
                pass
        self.assertFalse(same_host("node-c.example.com", "node-c.example.com."))

    def test_the_refusal_of_a_final_dot_says_where_what_and_what_becomes_of_the_key(self) -> None:
        """Review 26-12-15, N-2: file, cluster, node, value, the change, and the host key."""

        names: list[str] = []

        def mutate(data: dict[str, Any]) -> None:
            node = data["clusters"]["alpha"]["nodes"][1]
            names.append(node["name"])
            node["mgmt_host"] = "node-c.example.com."

        with self.assertRaises(ConfigError) as raised, self.temporary_runtime(mutate):
            pass
        message = str(raised.exception)
        for part in (
            "clusters.yaml",
            "cluster alpha",
            f"node {names[0]}",
            "'node-c.example.com.'",
            "without the dot",
            "known_hosts",
            "sudo haprion-node-key --again",
            "haprion-node add -c alpha --host",
        ):
            self.assertIn(part, message)
        # The way that goes in every cluster and takes no node out of service: no `remove`.
        self.assertNotIn("haprion-node remove", message)

    def test_no_reader_of_a_host_takes_a_final_dot(self) -> None:
        """K-3: `_host` has the one rule, also for a BMC's address."""

        from haprion import config

        for value in ("bmc-a.example.net.", "192.0.2.7."):
            with self.subTest(value=value), self.assertRaises(ConfigError):
                config._host(value, "address")
        self.assertEqual(config._host("bmc-a.example.net", "address"), "bmc-a.example.net")

    def test_trust_all_network_is_rejected(self) -> None:
        def mutate(data: dict[str, Any]) -> None:
            data["clusters"]["alpha"]["trusted_proxy_cidrs"] = ["192.0.2.0/0"]

        with (
            self.assertRaisesRegex(ConfigError, "entire address family"),
            self.temporary_runtime(mutate),
        ):
            pass

    def test_symlinked_policy_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            real = root / "real.yaml"
            real.write_text("schema_version: 1\n", encoding="utf-8")
            link = root / "policy.yaml"
            link.symlink_to(real)
            with self.assertRaisesRegex(ConfigError, "non-symlink"):
                load_policy(link, require_secure=False)

    def test_cluster_lookup_and_cli_output(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            policy_path = self.write_config(Path(raw))
            policy = load_policy(policy_path, require_secure=False)
            runtime = load_runtime_config(policy, require_secure=False)
            with self.assertRaisesRegex(ConfigError, "unknown cluster") as caught:
                runtime.cluster("beta")
            self.assertEqual(caught.exception.exit_code, 64)

            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = cluster_config_main(
                    ["-c", "alpha", "--field", "nodes"],
                    policy_path=policy_path,
                    require_secure=False,
                )
        self.assertEqual((code, stderr.getvalue()), (0, ""))
        self.assertEqual(
            stdout.getvalue().splitlines(),
            ["node-a\tnode-a.example.com", "node-b\tnode-b.example.com"],
        )

    def test_seed_writes_the_files_create_cluster_commits(self) -> None:
        """Step 1's clusters get the engine's layout, read from no policy (finding 53)."""

        from haprion.cluster_definition import seed_files

        with tempfile.TemporaryDirectory() as raw:
            seed = Path(raw) / "seed"
            seed.mkdir()
            code = cluster_config_main(
                ["--seed", str(seed), "--vip", "192.0.2.1", "--source", "192.0.2.2"],
                policy_path=Path(raw) / "missing.yaml",
            )
            written = {
                str(path.relative_to(seed)): path.read_bytes()
                for path in seed.rglob("*")
                if path.is_file()
            }
            self.assertEqual(code, 0)
            self.assertEqual(written, seed_files("192.0.2.1", "192.0.2.2"))

            stderr = io.StringIO()
            with redirect_stderr(stderr):
                again = cluster_config_main(["--seed", str(seed)])
            self.assertEqual(again, 73)
            self.assertIn("not an empty directory", stderr.getvalue())

    def test_seed_refuses_what_is_not_an_address(self) -> None:
        with tempfile.TemporaryDirectory() as raw, redirect_stderr(io.StringIO()):
            for argv in (
                ["--seed", raw, "--vip", "not-an-address"],
                ["--seed", raw, "--source", "192.0.2.2"],
                ["-c", "alpha", "--field", "vip", "--vip", "192.0.2.1"],
            ):
                with self.subTest(argv=argv), self.assertRaises(SystemExit):
                    cluster_config_main(argv)


if __name__ == "__main__":
    unittest.main()


class AFileTheCallerMayNotRead(unittest.TestCase):
    @unittest.skipIf(os.geteuid() == 0, "root reads every file")
    def test_the_refusal_says_which_group_reads_it(self) -> None:
        #
        # The registry directory is the config group's. An administrator in
        # %sudo but not in that group got "Permission denied" and nothing
        # more (prod 26-10-28, F35).
        #
        with tempfile.TemporaryDirectory() as directory:
            closed = Path(directory) / "registry"
            closed.mkdir()
            (closed / "clusters.yaml").write_text("schema_version: 1\n")
            #
            # Another of the caller's groups than its parent's, so the answer
            # cannot come from the wrong directory by coincidence.
            #
            others = [gid for gid in os.getgroups() if gid != Path(directory).stat().st_gid]
            if not others:
                self.skipTest("the caller has only one group")
            os.chown(closed, -1, others[0])
            group = grp.getgrgid(others[0]).gr_name
            closed.chmod(0)
            try:
                with self.assertRaises(ConfigError) as caught:
                    load_registry(closed / "clusters.yaml", require_secure=False)
            finally:
                closed.chmod(0o700)

        self.assertIn(f"sudo usermod -a -G {group} ", str(caught.exception))


class DeployIdentityTests(unittest.TestCase):
    """The deploy identity, which is configuration and never code.

    The account name and the key path identify a real installation, so they must
    not be compiled in - a repository meant to be public cannot carry either.
    """

    def policy(self, root: Path, identity: object) -> Path:
        body = {
            "schema_version": 1,
            "cluster_file": str(root / "clusters.yaml"),
            "config_root": str(root / "config"),
            "publish_root": str(root / "published"),
            "validation_certs_root": str(root / "certs"),
        }
        if identity is not None:
            body["deploy_identity"] = identity
        path = root / "runtime-policy.yaml"
        path.write_text(yaml.safe_dump(body), encoding="utf-8")
        return path

    def test_a_policy_without_one_is_valid(self) -> None:
        #
        # Every other command works without it. Requiring it everywhere would
        # mean a policy file that all of them reject until it is updated.
        #
        with tempfile.TemporaryDirectory() as raw:
            policy = load_policy(self.policy(Path(raw), None), require_secure=False)

        self.assertIsNone(policy.deploy_identity)

    def test_a_declared_identity_is_read(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            policy = load_policy(
                self.policy(Path(raw), {"key": "/root/.ssh/id_ed25519_example"}),
                require_secure=False,
            )

        assert policy.deploy_identity is not None
        self.assertEqual(policy.deploy_identity.user, "_haprion-trigger")
        self.assertEqual(policy.deploy_identity.key, Path("/root/.ssh/id_ed25519_example"))

    def test_a_named_account_is_refused(self) -> None:
        # B266: the account is fixed per identity; a policy naming one is from
        # an installation that has not been migrated.
        with tempfile.TemporaryDirectory() as raw, self.assertRaises(ConfigError):
            load_policy(
                self.policy(Path(raw), {"user": "_haprion-trigger", "key": "/root/.ssh/id"}),
                require_secure=False,
            )

    def test_a_relative_key_path_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as raw, self.assertRaises(ConfigError):
            load_policy(
                self.policy(Path(raw), {"key": ".ssh/id"}),
                require_secure=False,
            )

    def test_backup_identity_is_separate_and_optional(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            body = yaml.safe_load(self.policy(root, None).read_text(encoding="utf-8"))
            body["backup_identity"] = {
                "key": "/root/.ssh/id_ed25519_node_backup",
            }
            path = root / "runtime-policy.yaml"
            path.write_text(yaml.safe_dump(body), encoding="utf-8")
            policy = load_policy(path, require_secure=False)

        assert policy.backup_identity is not None
        self.assertEqual(policy.backup_identity.user, "_haprion-backup")
        self.assertEqual(policy.backup_identity.key, Path("/root/.ssh/id_ed25519_node_backup"))

    def test_the_accounts_are_fixed_and_no_longer_policy_fields(self) -> None:
        # B266: the worker and the two pull accounts are the installation's own,
        # with fixed names; a policy still naming one is refused, not obeyed.
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            policy = load_policy(self.policy(root, None), require_secure=False)
            self.assertEqual(policy.interface_account, "_haprion-worker")
            self.assertEqual(policy.pull_account, "_haprion-pull")
            self.assertEqual(policy.cert_pull_account, "_haprion-cert-pull")
            for field in ("interface_account", "pull_account", "cert_pull_account"):
                with self.subTest(field=field):
                    body = yaml.safe_load(self.policy(root, None).read_text(encoding="utf-8"))
                    body[field] = "svc-app"
                    path = root / "runtime-policy.yaml"
                    path.write_text(yaml.safe_dump(body), encoding="utf-8")
                    with self.assertRaises(ConfigError):
                        load_policy(path, require_secure=False)

    def test_an_unknown_field_in_the_identity_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as raw, self.assertRaises(ConfigError):
            load_policy(
                self.policy(Path(raw), {"key": "/root/id", "port": 22}),
                require_secure=False,
            )


_UNSET = object()


def _cluster(
    vips: object = _UNSET,
    default_vip: object = _UNSET,
    resolvers: object = _UNSET,
    networks: object = _UNSET,
    sources: object = _UNSET,
    unknown_host: object = _UNSET,
    abuse_protection: object = _UNSET,
) -> Cluster:
    """One cluster from the shipped example, with its address table replaced.

    Defaults to removing the section entirely, which is the deployment that
    exists today: one virtual address, named for it, no separate source.
    """

    clusters = yaml.safe_load((BASE / "examples" / "clusters.yaml").read_text())
    alpha = clusters["clusters"]["alpha"]
    alpha.pop("vips", None)
    alpha.pop("default_vip", None)
    #
    # Removed like the address table: the section is optional, and a test about
    # what a cluster without one does has to start from a cluster without one.
    #
    alpha.pop("abuse_protection", None)
    if vips is not _UNSET:
        alpha["vips"] = vips
    if default_vip is not _UNSET:
        alpha["default_vip"] = default_vip
    if resolvers is not _UNSET:
        alpha["resolvers"] = resolvers
    if networks is not _UNSET:
        alpha["networks"] = networks
    if sources is not _UNSET:
        alpha["sources"] = sources
    if unknown_host is not _UNSET:
        alpha["unknown_host"] = unknown_host
    if abuse_protection is not _UNSET:
        alpha["abuse_protection"] = abuse_protection

    with tempfile.TemporaryDirectory() as raw:
        directory = Path(raw)
        cluster_file = directory / "clusters.yaml"
        cluster_file.write_text(yaml.safe_dump(clusters, sort_keys=False), encoding="utf-8")
        policy = yaml.safe_load((BASE / "examples" / "runtime-policy.yaml").read_text())
        policy["cluster_file"] = str(cluster_file)
        policy_file = directory / "runtime-policy.yaml"
        policy_file.write_text(yaml.safe_dump(policy, sort_keys=False), encoding="utf-8")
        loaded = load_policy(policy_file, require_secure=False)
        return load_runtime_config(loaded, require_secure=False).cluster("alpha")


class TheClusterAddressTable(unittest.TestCase):
    """VIPs, and the source address each one connects to backends from.

    Optional, because a cluster with one address and no separate source is the
    normal deployment and should not have to describe one. Everything below is
    about the moment it stops being one address.
    """

    def test_a_cluster_without_the_section_has_one_vip_from_the_line_above(self) -> None:
        cluster = _cluster()

        self.assertEqual(cluster.default_vip, "main")
        self.assertEqual(cluster.vips["main"].address, cluster.vip)
        self.assertIsNone(cluster.vips["main"].source)

    def test_named_vips_carry_their_own_source_address(self) -> None:
        cluster = _cluster(
            vips={
                "internal": {"address": "192.0.2.20", "source": "192.0.2.25"},
                "dmz": {"address": "198.51.100.20"},
            },
            default_vip="internal",
        )

        self.assertEqual(cluster.default_vip, "internal")
        self.assertEqual(cluster.vips["internal"].source, "192.0.2.25")
        self.assertIsNone(cluster.vips["dmz"].source)

    def test_more_than_one_vip_must_say_which_is_the_default(self) -> None:
        """Otherwise the default is whichever one the file happened to list first."""

        with self.assertRaises(ConfigError) as raised:
            _cluster(
                vips={
                    "internal": {"address": "192.0.2.20"},
                    "dmz": {"address": "198.51.100.20"},
                }
            )

        self.assertIn("default_vip", str(raised.exception))

    def test_one_address_may_not_have_two_names(self) -> None:
        """Two names for one address is two frontends binding the same port.

        HAProxy validates that and then refuses to start, on the node, after a
        publish has already reported success.
        """

        with self.assertRaises(ConfigError) as raised:
            _cluster(
                vips={
                    "internal": {"address": "192.0.2.20"},
                    "same": {"address": "192.0.2.20"},
                },
                default_vip="internal",
            )

        self.assertIn("two names", str(raised.exception))

    def test_one_address_spelled_two_ways_is_still_one_address(self) -> None:
        """Review 2026-10-22, 1A-5: compared as strings, both spellings stood.

        HAProxy then binds both and shares the traffic between them.
        """

        with self.assertRaises(ConfigError) as raised:
            _cluster(
                vips={
                    "internal": {"address": "2001:db8::10"},
                    "same": {"address": "2001:DB8:0::10"},
                },
                default_vip="internal",
            )

        self.assertIn("two names", str(raised.exception))
        cluster = _cluster(
            vips={"internal": {"address": "2001:DB8:0::10", "source": "2001:db8:0:0::25"}},
            default_vip="internal",
        )
        self.assertEqual(
            (cluster.vips["internal"].address, cluster.vips["internal"].source),
            ("2001:db8::10", "2001:db8::25"),
        )

    def test_a_default_naming_no_vip_is_refused(self) -> None:
        with self.assertRaises(ConfigError) as raised:
            _cluster(vips={"internal": {"address": "192.0.2.20"}}, default_vip="dmz")

        self.assertIn("dmz", str(raised.exception))

    def test_a_source_that_is_not_an_address_is_refused(self) -> None:
        with self.assertRaises(ConfigError) as raised:
            _cluster(vips={"internal": {"address": "192.0.2.20", "source": "not-an-address"}})

        self.assertIn("source", str(raised.exception))


class TheVrrpRouterId(unittest.TestCase):
    """B313: set when the product created the cluster; one per cluster on this manager."""

    def load(self, **ids: object) -> dict[str, Cluster]:
        clusters = yaml.safe_load((BASE / "examples" / "clusters.yaml").read_text())
        #
        # A second cluster beside the example's one: its own paths and nodes,
        # so the only thing the two can share is what the test gives them.
        #
        beta = copy.deepcopy(clusters["clusters"]["alpha"])
        for key in ("config_path", "publish_path"):
            beta[key] = beta[key].replace("alpha", "beta")
        beta["node_path"] = "b"
        beta["nodes"] = [
            {"name": f"beta-{node['name']}", "mgmt_host": f"beta-{node['mgmt_host']}"}
            for node in beta["nodes"]
        ]
        clusters["clusters"]["beta"] = beta
        for name, value in ids.items():
            clusters["clusters"][name]["vrrp_router_id"] = value
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw)
            cluster_file = directory / "clusters.yaml"
            cluster_file.write_text(yaml.safe_dump(clusters, sort_keys=False), encoding="utf-8")
            policy = yaml.safe_load((BASE / "examples" / "runtime-policy.yaml").read_text())
            policy["cluster_file"] = str(cluster_file)
            policy_file = directory / "runtime-policy.yaml"
            policy_file.write_text(yaml.safe_dump(policy, sort_keys=False), encoding="utf-8")
            loaded = load_policy(policy_file, require_secure=False)
            return dict(load_runtime_config(loaded, require_secure=False).clusters)

    def test_absent_is_none_and_a_number_is_read(self) -> None:
        clusters = self.load(alpha=7)
        self.assertEqual(clusters["alpha"].vrrp_router_id, 7)
        self.assertIsNone(clusters["beta"].vrrp_router_id)

    def test_outside_1_to_255_or_not_a_number_is_refused(self) -> None:
        for value in (0, 256, "7", True):
            with self.subTest(value=value), self.assertRaises(ConfigError) as raised:
                self.load(alpha=value)
            self.assertIn("vrrp_router_id", str(raised.exception))

    def test_two_clusters_with_one_id_are_refused(self) -> None:
        with self.assertRaises(ConfigError) as raised:
            self.load(alpha=3, beta=3)
        self.assertIn("also alpha's", str(raised.exception))


class TheResolversSection(unittest.TestCase):
    def test_a_cluster_may_name_the_resolvers_section_its_servers_use(self) -> None:
        self.assertEqual(_cluster().resolvers, "cluster-dns")

    def test_a_name_that_is_not_a_section_name_is_refused(self) -> None:
        with self.assertRaises(ConfigError) as raised:
            _cluster(resolvers="not a section")

        self.assertIn("resolvers", str(raised.exception))


class NamedNetworksAndTheUnknownHostAnswer(unittest.TestCase):
    def test_networks_are_named_groups_of_cidrs(self) -> None:
        self.assertEqual(_cluster().networks["office"], ("198.51.100.0/24",))

    def test_a_group_meaning_everywhere_is_refused(self) -> None:
        """An allowlist that allows everything reads as a restriction and is none."""

        #
        # A documentation address with a zero prefix, the same spelling the
        # trusted-proxy test uses: it normalises to the whole address family
        # without putting a literal default route in the tree.
        #
        with self.assertRaises(ConfigError) as raised:
            _cluster(networks={"anywhere": ["192.0.2.0/0"]})

        self.assertIn("entire address family", str(raised.exception))

    def test_the_unknown_host_answer_is_a_status_or_a_redirect_not_both(self) -> None:
        unknown_host = _cluster().unknown_host
        assert unknown_host is not None
        self.assertEqual(unknown_host.status, 404)

        with self.assertRaises(ConfigError) as raised:
            _cluster(unknown_host={"status": 404, "redirect": "https://www.example.com/"})

        self.assertIn("exactly one", str(raised.exception))

    def test_a_redirect_must_be_an_absolute_url(self) -> None:
        with self.assertRaises(ConfigError) as raised:
            _cluster(unknown_host={"redirect": "/elsewhere"})

        self.assertIn("absolute", str(raised.exception))

    ADDRESSES = (
        "https://www.example.com/",
        "http://www.example.com",
        "https://www.example.com:8443/a?b=c#d",
        "https://192.0.2.7/",
        "https://[2001:db8::1]:8443/x",
        "https://user@www.example.com/",
        "https://user:secret@www.example.com/",
        "https://www.example.com@example.net/",
        "https://www.example.com\\@example.net/",
        "https://www.example.com/a b",
        "https://www.example.com/a'b",
        'https://www.example.com/a"b',
        "https://www.example.com/a%41#f",
        "https://www.example.com/a\tb",
        "https://www.example.com:0/",
        "https://www.example.com:99999/",
        "https:///destination",
        "http://",
        "https://-bad-.example.com/",
        "ftp://www.example.com/",
        "//www.example.com/",
        "/elsewhere",
    )

    def test_every_redirect_field_reads_an_address_as_a_route_does(self) -> None:
        """Review 26-12-15, F-10: no field takes an address another refuses (GA-04 and the rest)."""

        from haprion import proxy_model

        for target in self.ADDRESSES:
            with self.subTest(target=target):
                try:
                    proxy_model._redirect({"location": target}, "route")
                    route_takes = True
                except proxy_model.ModelError:
                    route_takes = False
                try:
                    _cluster(unknown_host={"redirect": target})
                    cluster_takes = True
                except ConfigError:
                    cluster_takes = False
                self.assertEqual(cluster_takes, route_takes)

    def test_a_user_name_before_the_host_is_refused_in_the_unknown_host_answer(self) -> None:
        for target in ("https://user@www.example.com/", "https://user:secret@www.example.com/"):
            with self.subTest(target=target), self.assertRaises(ConfigError) as raised:
                _cluster(unknown_host={"redirect": target})
            self.assertIn("user name before the host", str(raised.exception))


class NamedSourceAddresses(unittest.TestCase):
    def test_a_cluster_may_name_sources_beyond_the_ones_its_vips_pair_with(self) -> None:
        self.assertEqual(_cluster().sources["outbound"], "192.0.2.35")

    def test_a_source_that_is_not_an_address_is_refused(self) -> None:
        with self.assertRaises(ConfigError) as raised:
            _cluster(sources={"outbound": "not-an-address"})

        self.assertIn("sources.outbound", str(raised.exception))


class TheNetworkDescriptionInTheRepository(unittest.TestCase):
    """`managed/network.yaml`, and what changes once a cluster has one.

    The tables moved so that they could be edited in the interface without the
    web identities gaining any say over the engine's own configuration. What
    the move must not change is how strictly they are read: this file is
    written by the application rather than by root, which makes it less trusted
    than `clusters.yaml`, not more.
    """

    @contextmanager
    def repository(self, description: object) -> Iterator[Path]:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / "managed").mkdir()
            if description is not None:
                (root / "managed" / "network.yaml").write_text(
                    yaml.safe_dump(description, sort_keys=False), encoding="utf-8"
                )
            yield root

    def test_a_repository_without_the_file_answers_nothing_rather_than_failing(self) -> None:
        with self.repository(None) as root:
            self.assertIsNone(load_network(root, vip="192.0.2.20"))

    def test_a_cluster_falls_back_to_its_own_tables_while_the_file_is_absent(self) -> None:
        cluster = _cluster(vips={"internal": {"address": "192.0.2.20"}})

        network = cluster.network()

        self.assertEqual(network.default_vip, "internal")
        self.assertEqual(network.vips["internal"].address, "192.0.2.20")

    def test_the_file_decides_once_it_exists(self) -> None:
        with self.repository(
            {
                "vips": {"dmz": {"address": "198.51.100.20", "source": "198.51.100.25"}},
                "sources": {"outbound": "192.0.2.35"},
                "networks": {"office": ["198.51.100.0/24"]},
            }
        ) as root:
            network = load_network(root, vip="192.0.2.20")

        assert network is not None
        self.assertEqual(network.default_vip, "dmz")
        self.assertEqual(network.vips["dmz"].source, "198.51.100.25")
        self.assertEqual(network.sources["outbound"], "192.0.2.35")
        self.assertEqual(network.networks["office"], ("198.51.100.0/24",))

    def test_a_description_that_names_no_vip_means_the_one_the_cluster_already_had(self) -> None:
        with self.repository({"networks": {"office": ["198.51.100.0/24"]}}) as root:
            network = load_network(root, vip="192.0.2.20")

        assert network is not None
        self.assertEqual(network.vips["main"].address, "192.0.2.20")

    def test_the_repository_may_not_name_the_address_deploy_checks_ownership_against(self) -> None:
        #
        # The whole reason `vip` stayed behind. A file the interface can write
        # must not be able to move the check that decides which node deploy
        # believes is carrying traffic.
        #
        with self.repository({"vip": "203.0.113.20"}) as root, self.assertRaises(ConfigError):
            load_network(root, vip="192.0.2.20")

    def test_a_default_that_names_no_vip_in_the_file_is_refused(self) -> None:
        with (
            self.repository(
                {"vips": {"dmz": {"address": "198.51.100.20"}}, "default_vip": "internal"}
            ) as root,
            self.assertRaises(ConfigError),
        ):
            load_network(root, vip="192.0.2.20")

    def test_a_group_writable_file_is_read_where_clusters_yaml_would_be_refused(self) -> None:
        #
        # The one deliberate difference. `clusters.yaml` must be root-owned
        # because it decides what the engine may do; this file is owned by the
        # application and group-writable by design.
        #
        with self.repository({"sources": {"outbound": "192.0.2.35"}}) as root:
            (root / "managed" / "network.yaml").chmod(0o664)
            network = load_network(root, vip="192.0.2.20")

        assert network is not None
        self.assertEqual(network.sources["outbound"], "192.0.2.35")

    def test_a_symlink_is_refused_wherever_it_points(self) -> None:
        with self.repository({"sources": {"outbound": "192.0.2.35"}}) as root:
            target = root / "managed" / "network.yaml"
            elsewhere = root / "elsewhere.yaml"
            target.rename(elsewhere)
            target.symlink_to(elsewhere)
            with self.assertRaises(ConfigError):
                load_network(root, vip="192.0.2.20")


class AVipMayNameATlsPolicy(unittest.TestCase):
    """Named rather than written out: a cipher string is raw OpenSSL syntax."""

    def test_a_named_policy_is_carried(self) -> None:
        cluster = _cluster(vips={"internal": {"address": "192.0.2.20", "tls": "modern"}})

        self.assertEqual(cluster.vips["internal"].tls_policy, "modern")

    def test_absent_means_core_keeps_deciding(self) -> None:
        """Which is what every cluster does today, and the reason there is no default."""

        cluster = _cluster(vips={"internal": {"address": "192.0.2.20"}})

        self.assertIsNone(cluster.vips["internal"].tls_policy)

    def test_a_name_that_cannot_be_a_profile_is_refused_with_the_ones_that_exist(self) -> None:
        for name in ("Paranoid", "tls 1.0", "-x", "a" * 33, 3):
            with self.subTest(name=name), self.assertRaises(ConfigError) as raised:
                _cluster(vips={"internal": {"address": "192.0.2.20", "tls": name}})

            self.assertIn("intermediate", str(raised.exception))
            self.assertIn("modern", str(raised.exception))
            self.assertIn("TLS profiles", str(raised.exception))

    def test_a_profile_s_name_is_carried_for_the_generator_to_look_up(self) -> None:
        """The profiles are in managed/cluster.yaml, which this parser does not read (B579)."""

        cluster = _cluster(vips={"internal": {"address": "192.0.2.20", "tls": "paranoid"}})

        self.assertEqual(cluster.vips["internal"].tls_policy, "paranoid")


class TheBrakeOnAbusiveTraffic(unittest.TestCase):
    """A brake and not a ban list, because a reload empties the counters."""

    def protection(self, section: object) -> AbuseProtection | None:
        return _cluster(abuse_protection=section).abuse_protection

    def test_absent_means_nothing_is_generated(self) -> None:
        self.assertIsNone(_cluster().abuse_protection)

    def test_the_window_has_a_default_and_the_thresholds_do_not(self) -> None:
        protection = self.protection({"max_requests": 100})

        assert protection is not None
        self.assertEqual(protection.window, "10s")
        self.assertEqual(protection.max_requests, 100)
        self.assertIsNone(protection.max_errors)

    def test_a_flood_and_a_scanner_are_counted_separately(self) -> None:
        """Many ordinary requests and few requests that are nearly all errors."""

        protection = self.protection({"max_requests": 100, "max_errors": 20})

        assert protection is not None
        self.assertEqual((protection.max_requests, protection.max_errors), (100, 20))

    def test_a_section_with_no_threshold_is_refused(self) -> None:
        """It would count every visitor and refuse nobody."""

        with self.assertRaises(ConfigError) as raised:
            self.protection({"window": "10s"})

        self.assertIn("max_requests", str(raised.exception))

    def test_a_window_that_is_not_a_duration_is_refused(self) -> None:
        with self.assertRaises(ConfigError) as raised:
            self.protection({"window": "soon", "max_requests": 10})

        self.assertIn("duration", str(raised.exception))


class RegistryTestCase(unittest.TestCase):
    """A runtime loaded from the example registry, changed by the test first."""

    def setup(
        self,
        root: Path,
        mutate_registry: Mutate | None = None,
        mutate_clusters: Mutate | None = None,
    ) -> Path:
        registry = yaml.safe_load((BASE / "examples" / "certificates.yaml").read_text())
        if mutate_registry is not None:
            mutate_registry(registry)
        registry_file = root / "certificates.yaml"
        registry_file.write_text(yaml.safe_dump(registry, sort_keys=False), encoding="utf-8")

        clusters = yaml.safe_load((BASE / "examples" / "clusters.yaml").read_text())
        del clusters["clusters"]["alpha"]["certificate_ids"]
        if mutate_clusters is not None:
            mutate_clusters(clusters)
        cluster_file = root / "clusters.yaml"
        cluster_file.write_text(yaml.safe_dump(clusters, sort_keys=False), encoding="utf-8")

        policy = yaml.safe_load((BASE / "examples" / "runtime-policy.yaml").read_text())
        policy["cluster_file"] = str(cluster_file)
        policy["certificate_registry"] = str(registry_file)
        policy_file = root / "runtime-policy.yaml"
        policy_file.write_text(yaml.safe_dump(policy, sort_keys=False), encoding="utf-8")
        return policy_file

    def load(
        self, mutate_registry: Mutate | None = None, mutate_clusters: Mutate | None = None
    ) -> RuntimeConfig:
        with tempfile.TemporaryDirectory() as raw:
            policy_file = self.setup(Path(raw), mutate_registry, mutate_clusters)
            policy = load_policy(policy_file, require_secure=False)
            return load_runtime_config(policy, require_secure=False)


class TheCertificateRegistry(RegistryTestCase):
    """B135: one root-owned file says where every certificate comes from and goes.

    Declared in the runtime policy, and once declared it replaces the
    per-cluster allowlist rather than sitting beside it.
    """

    def test_the_example_registry_loads_and_derives_the_cluster_list(self) -> None:
        runtime = self.load()
        assert runtime.registry is not None
        self.assertEqual(runtime.cluster("alpha").certificate_ids, ("example.com", "example.net"))
        self.assertEqual(sorted(runtime.registry.receivers), ["lb-01.example.net"])
        entry = runtime.registry.certificates["lb-01.example.net"]
        self.assertEqual(entry.source.kind, "import")
        self.assertIsNone(entry.source.lineage)
        self.assertEqual(entry.clusters, ())
        self.assertEqual(entry.receivers, ("lb-01.example.net",))

    def test_an_acme_lineage_defaults_to_the_certificate_id(self) -> None:
        registry = self.load().registry
        assert registry is not None
        self.assertEqual(registry.certificates["example.net"].source.lineage, "example.net")
        self.assertEqual(
            registry.certificates["example.com"].source.lineage, "example.com-wildcard"
        )

    def test_an_acme_source_may_name_the_dns_profile_that_renews_it(self) -> None:
        def add_profile(data: dict[str, Any]) -> None:
            data["certificates"]["example.net"]["source"]["dns_profile"] = "cf-main"

        registry = self.load(mutate_registry=add_profile).registry
        assert registry is not None
        self.assertEqual(registry.certificates["example.net"].source.dns_profile, "cf-main")

        def put_profile_on_import(data: dict[str, Any]) -> None:
            data["certificates"]["lb-01.example.net"]["source"]["dns_profile"] = "cf-main"

        with self.assertRaisesRegex(ConfigError, "belongs to an acme source only"):
            self.load(mutate_registry=put_profile_on_import)

    def test_the_acme_block_is_read_and_held_to_its_three_keys(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            policy_file = self.setup(Path(raw), None, None)
            document = yaml.safe_load(policy_file.read_text())
            document["acme"] = {"dns_cloudflare_credentials": "/etc/example/cloudflare.ini"}
            policy_file.write_text(yaml.safe_dump(document))
            policy = load_policy(policy_file, require_secure=False)
            assert policy.acme is not None
            self.assertEqual(
                policy.acme.dns_cloudflare_credentials, Path("/etc/example/cloudflare.ini")
            )
            self.assertIsNone(policy.acme.webroot)
            self.assertIsNone(policy.acme.certbot)

            document["acme"]["certbot"] = "/opt/example-certbot/venv/bin/certbot"
            policy_file.write_text(yaml.safe_dump(document))
            policy = load_policy(policy_file, require_secure=False)
            assert policy.acme is not None
            self.assertEqual(policy.acme.certbot, Path("/opt/example-certbot/venv/bin/certbot"))

            document["acme"]["email"] = "admin@example.com"
            policy_file.write_text(yaml.safe_dump(document))
            with self.assertRaises(ConfigError):
                load_policy(policy_file, require_secure=False)

            document["acme"] = {"webroot": "relative/path"}
            policy_file.write_text(yaml.safe_dump(document))
            with self.assertRaises(ConfigError):
                load_policy(policy_file, require_secure=False)

    def test_an_import_source_may_name_the_ndes_profile_that_enrolled_it(self) -> None:
        def add_profile(data: dict[str, Any]) -> None:
            data["certificates"]["lb-01.example.net"]["source"]["ndes_profile"] = "certserver1"

        registry = self.load(mutate_registry=add_profile).registry
        assert registry is not None
        self.assertEqual(
            registry.certificates["lb-01.example.net"].source.ndes_profile, "certserver1"
        )
        self.assertIsNone(registry.certificates["example.net"].source.ndes_profile)

        def put_profile_on_acme(data: dict[str, Any]) -> None:
            data["certificates"]["example.net"]["source"]["ndes_profile"] = "certserver1"

        with self.assertRaisesRegex(ConfigError, "belongs to an import source only"):
            self.load(mutate_registry=put_profile_on_acme)

        def bad_id(data: dict[str, Any]) -> None:
            data["certificates"]["lb-01.example.net"]["source"]["ndes_profile"] = "Not Valid"

        with self.assertRaisesRegex(ConfigError, "not a profile ID"):
            self.load(mutate_registry=bad_id)

    def test_the_dns_profiles_block_names_a_directory_and_its_private_keys(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            policy_file = self.setup(Path(raw), None, None)
            document = yaml.safe_load(policy_file.read_text())
            document["acme"] = {
                "dns_profiles": {
                    "directory": "/etc/example/dns-profiles",
                    "private_keys": ["/srv/example/secrets/dns-profile-keys/0123.key"],
                }
            }
            policy_file.write_text(yaml.safe_dump(document))
            policy = load_policy(policy_file, require_secure=False)
            assert policy.acme is not None and policy.acme.dns_profiles is not None
            self.assertEqual(policy.acme.dns_profiles.directory, Path("/etc/example/dns-profiles"))
            self.assertEqual(
                policy.acme.dns_profiles.private_keys,
                (Path("/srv/example/secrets/dns-profile-keys/0123.key"),),
            )
            self.assertIsNone(policy.acme.dns_cloudflare_credentials)

            bad_blocks: list[dict[str, object]] = [
                {"directory": "/etc/example/dns-profiles"},
                {"directory": "/etc/example/dns-profiles", "private_keys": []},
                {"directory": "/etc/example/dns-profiles", "private_keys": ["relative.key"]},
                {"directory": "relative", "private_keys": ["/srv/example/a.key"]},
                {
                    "directory": "/etc/example/dns-profiles",
                    "private_keys": ["/srv/example/a.key", "/srv/example/a.key"],
                },
                {
                    "directory": "/etc/example/dns-profiles",
                    "private_keys": ["/srv/example/a.key"],
                    "public_key": "/srv/example/a.pub",
                },
            ]
            for block in bad_blocks:
                with self.subTest(block=block):
                    document["acme"] = {"dns_profiles": block}
                    policy_file.write_text(yaml.safe_dump(document))
                    with self.assertRaises(ConfigError):
                        load_policy(policy_file, require_secure=False)

    def test_the_allowlist_in_clusters_yaml_is_refused_once_the_registry_exists(self) -> None:
        """One answer, not two that can drift apart."""

        def keep_the_list(data: dict[str, Any]) -> None:
            data["clusters"]["alpha"]["certificate_ids"] = ["example.com"]

        with self.assertRaisesRegex(ConfigError, "has moved to the certificate registry"):
            self.load(mutate_clusters=keep_the_list)

    def test_a_cluster_no_certificate_names_loads_without_a_default(self) -> None:
        """B302: a new cluster starts without certificates and serves HTTP and TCP until then."""

        def nobody_names_alpha(data: dict[str, Any]) -> None:
            for entry in data["certificates"].values():
                entry.pop("clusters", None)

        def no_default(data: dict[str, Any]) -> None:
            for cluster in data["clusters"].values():
                cluster.pop("default_certificate", None)

        alpha = self.load(mutate_registry=nobody_names_alpha, mutate_clusters=no_default).clusters[
            "alpha"
        ]
        self.assertEqual(alpha.certificate_ids, ())
        self.assertIsNone(alpha.default_certificate)

    def test_no_clusters_at_all_is_a_manager_before_its_first(self) -> None:
        def none(data: dict[str, Any]) -> None:
            data["clusters"] = {}

        def nobody(data: dict[str, Any]) -> None:
            for entry in data["certificates"].values():
                entry.pop("clusters", None)

        self.assertEqual(dict(self.load(mutate_registry=nobody, mutate_clusters=none).clusters), {})

    def test_the_default_certificate_must_still_be_one_the_cluster_carries(self) -> None:
        def only_net(data: dict[str, Any]) -> None:
            data["certificates"]["example.com"]["clusters"] = []

        with self.assertRaisesRegex(ConfigError, "default_certificate is not allowlisted"):
            self.load(mutate_registry=only_net)

    def test_a_certificate_naming_an_unknown_cluster_is_refused(self) -> None:
        def typo(data: dict[str, Any]) -> None:
            data["certificates"]["example.net"]["clusters"] = ["alpha", "alhpa"]

        with self.assertRaisesRegex(ConfigError, "names unknown cluster: alhpa"):
            self.load(mutate_registry=typo)

    def test_a_certificate_naming_an_unregistered_receiver_is_refused(self) -> None:
        def typo(data: dict[str, Any]) -> None:
            data["certificates"]["lb-01.example.net"]["receivers"] = ["lb-02.example.net"]

        with self.assertRaisesRegex(ConfigError, "unregistered receiver"):
            self.load(mutate_registry=typo)

    def test_a_lineage_on_an_imported_certificate_is_refused(self) -> None:
        def contradiction(data: dict[str, Any]) -> None:
            data["certificates"]["lb-01.example.net"]["source"]["lineage"] = "x"

        with self.assertRaisesRegex(ConfigError, "belongs to an acme source only"):
            self.load(mutate_registry=contradiction)

    def test_a_receiver_path_must_be_absolute_and_its_owner_an_account(self) -> None:
        def relative(data: dict[str, Any]) -> None:
            data["receivers"]["lb-01.example.net"]["path"] = "receivers/lb-01"

        with self.assertRaisesRegex(ConfigError, "must be absolute"):
            self.load(mutate_registry=relative)

        def bad_owner(data: dict[str, Any]) -> None:
            data["receivers"]["lb-01.example.net"]["owner"] = "Not An Account"

        with self.assertRaisesRegex(ConfigError, "not a valid account name"):
            self.load(mutate_registry=bad_owner)

    def test_unknown_fields_are_refused_everywhere(self) -> None:
        for where in (
            lambda d: d.__setitem__("extra", 1),
            lambda d: d["receivers"]["lb-01.example.net"].__setitem__("extra", 1),
            lambda d: d["certificates"]["example.net"].__setitem__("extra", 1),
            lambda d: d["certificates"]["example.net"]["source"].__setitem__("extra", 1),
        ):
            with self.assertRaisesRegex(ConfigError, "unknown field"):
                self.load(mutate_registry=where)

    def test_the_interface_certificate_is_read_and_holds_no_target(self) -> None:
        def mark(data: dict[str, Any]) -> None:
            data["certificates"]["ui.example.net"] = {
                "source": {"kind": "import"},
                "interface": True,
            }

        registry = self.load(mutate_registry=mark).registry
        assert registry is not None
        self.assertTrue(registry.certificates["ui.example.net"].interface)
        self.assertFalse(registry.certificates["example.net"].interface)

        def with_cluster(data: dict[str, Any]) -> None:
            data["certificates"]["ui.example.net"] = {
                "source": {"kind": "import"},
                "interface": True,
                "clusters": ["alpha"],
            }

        with self.assertRaisesRegex(ConfigError, "cannot name clusters or receivers"):
            self.load(mutate_registry=with_cluster)

        def with_receiver(data: dict[str, Any]) -> None:
            data["certificates"]["lb-01.example.net"]["interface"] = True

        with self.assertRaisesRegex(ConfigError, "cannot name clusters or receivers"):
            self.load(mutate_registry=with_receiver)

    def test_only_one_certificate_is_the_interface_s(self) -> None:
        def two(data: dict[str, Any]) -> None:
            for name in ("ui-a.example.net", "ui-b.example.net"):
                data["certificates"][name] = {"source": {"kind": "import"}, "interface": True}

        with self.assertRaisesRegex(ConfigError, "ui-a.example.net is already the interface"):
            self.load(mutate_registry=two)

    def test_the_interface_flag_is_a_boolean(self) -> None:
        def text(data: dict[str, Any]) -> None:
            data["certificates"]["ui.example.net"] = {
                "source": {"kind": "import"},
                "interface": "yes",
            }

        with self.assertRaisesRegex(ConfigError, "interface must be true or false"):
            self.load(mutate_registry=text)

    def test_without_a_registry_the_allowlist_is_read_as_before(self) -> None:
        policy = load_policy(BASE / "examples" / "runtime-policy.yaml", require_secure=False)
        self.assertIsNone(policy.certificate_registry)
        policy = replace(policy, cluster_file=BASE / "examples" / "clusters.yaml")
        runtime = load_runtime_config(policy, require_secure=False)
        self.assertIsNone(runtime.registry)
        self.assertEqual(runtime.cluster("alpha").certificate_ids, ("example.com", "example.net"))


class AReceiverSaysHowItFetches(RegistryTestCase):
    """Transport, layout and format: defaults for what an entry leaves out, rules for the rest."""

    def receiver(self, **fields: object) -> Receiver:
        def mutate(data: dict[str, Any]) -> None:
            data["receivers"]["lb-01.example.net"].update(fields)

        registry = self.load(mutate_registry=mutate).registry
        assert registry is not None
        return registry.receivers["lb-01.example.net"]

    def test_an_entry_without_the_optional_fields_is_rsync_and_per_certificate(self) -> None:
        registry = self.load().registry
        assert registry is not None
        receiver = registry.receivers["lb-01.example.net"]
        self.assertEqual(
            (receiver.transport, receiver.layout, receiver.allow), ("rsync", "per-certificate", ())
        )
        entry = registry.certificates["lb-01.example.net"]
        self.assertEqual(entry.format_for("lb-01.example.net"), "pem")

    def test_transport_and_layout_are_kept_when_stated(self) -> None:
        receiver = self.receiver(transport="sftp", layout="per-certificate")
        self.assertEqual((receiver.transport, receiver.layout), ("sftp", "per-certificate"))

    def test_a_transport_or_layout_outside_the_set_is_refused(self) -> None:
        with self.assertRaisesRegex(ConfigError, "transport must be one of"):
            self.receiver(transport="scp")
        with self.assertRaisesRegex(ConfigError, "layout must be one of"):
            self.receiver(layout="one-big-file")
        with self.assertRaisesRegex(ConfigError, "layout must be one of"):
            self.receiver(layout="flat")

    def test_an_https_receiver_carries_a_whitelist_and_no_other_one_may(self) -> None:
        receiver = self.receiver(
            transport="https", owner="www-data", allow=["192.0.2.10", "198.51.100.0/24"]
        )
        self.assertEqual(receiver.allow, ("192.0.2.10", "198.51.100.0/24"))

        with self.assertRaisesRegex(ConfigError, "non-empty list for an https receiver"):
            self.receiver(transport="https", allow=[])
        with self.assertRaisesRegex(ConfigError, "non-empty list for an https receiver"):
            self.receiver(transport="https")
        with self.assertRaisesRegex(ConfigError, "belongs to an https receiver only"):
            self.receiver(allow=["192.0.2.10"])

    def test_a_whitelist_entry_must_be_an_address_or_a_network(self) -> None:
        for bad in ("lb-01.example.net", "192.0.2.300"):
            with self.assertRaisesRegex(ConfigError, "not an address or network"):
                self.receiver(transport="https", allow=[bad])
        with self.assertRaisesRegex(ConfigError, "host bits must be zero"):
            self.receiver(transport="https", allow=["192.0.2.1/24"])
        with self.assertRaisesRegex(ConfigError, "allow contains duplicates"):
            self.receiver(transport="https", allow=["192.0.2.10", "192.0.2.10"])


class ACertificateMaySayWhichFormAReceiverGets(RegistryTestCase):
    """B159: `{id, format}` beside the bare ID, which keeps meaning `pem`."""

    def certificate(self, receivers: object) -> RegisteredCertificate:
        def mutate(data: dict[str, Any]) -> None:
            data["certificates"]["lb-01.example.net"]["receivers"] = receivers

        registry = self.load(mutate_registry=mutate).registry
        assert registry is not None
        return registry.certificates["lb-01.example.net"]

    def test_a_mapping_element_names_the_format(self) -> None:
        entry = self.certificate([{"id": "lb-01.example.net", "format": "pkcs12"}])
        self.assertEqual(entry.receivers, ("lb-01.example.net",))
        self.assertEqual(entry.format_for("lb-01.example.net"), "pkcs12")

    def test_a_mapping_without_a_format_is_pem(self) -> None:
        entry = self.certificate([{"id": "lb-01.example.net"}])
        self.assertEqual(entry.format_for("lb-01.example.net"), "pem")

    def test_an_unknown_format_or_field_is_refused(self) -> None:
        with self.assertRaisesRegex(ConfigError, "format must be one of"):
            self.certificate([{"id": "lb-01.example.net", "format": "jks"}])
        with self.assertRaisesRegex(ConfigError, "unknown field"):
            self.certificate([{"id": "lb-01.example.net", "sftp": True}])

    def test_an_element_that_is_neither_an_id_nor_a_mapping_is_refused(self) -> None:
        with self.assertRaisesRegex(ConfigError, "must be a receiver ID or an"):
            self.certificate([["lb-01.example.net"]])

    def test_the_same_receiver_twice_is_refused_in_either_form(self) -> None:
        with self.assertRaisesRegex(ConfigError, "contains duplicates"):
            self.certificate(["lb-01.example.net", {"id": "lb-01.example.net", "format": "pkcs12"}])

    def test_a_mapping_element_is_still_held_to_the_registered_receivers(self) -> None:
        with self.assertRaisesRegex(ConfigError, "unregistered receiver"):
            self.certificate([{"id": "lb-02.example.net", "format": "pkcs12"}])


class AReceiverIdNamesAHost(unittest.TestCase):
    """B141: the ID is what `from=` and `allow` bind to, so it is a host."""

    def test_a_dns_name_or_an_ip_address_is_a_host(self) -> None:
        for value in ("lb-01.example.net", "192.0.2.10", "2001:db8::1"):
            self.assertTrue(receiver_id_names_a_host(value), value)

    def test_anything_else_is_not(self) -> None:
        for value in ("lb-01", "pve-cluster", "192.0.2.0/24", "lb-01.example.net."):
            self.assertFalse(receiver_id_names_a_host(value), value)


class AReceiverIdIsMatchedOncePerReceiver(unittest.TestCase):
    """Review 26-12-18, L-3: loading asks `RECEIVER_ID` once of a BMC, as of every other receiver."""

    def test_a_bmc_receiver_is_matched_once_and_a_bad_one_is_still_refused(self) -> None:
        from haprion import config

        real = config.RECEIVER_ID

        class Counting:
            def __init__(self) -> None:
                self.asked: list[str] = []

            def fullmatch(self, value: str) -> object:
                self.asked.append(value)
                return real.fullmatch(value)

        for receiver_id, refused in (
            ("bmc01.example.com", False),
            ("192.0.2.31", False),
            ("bmc01", True),
            ("bmc 01", True),
        ):
            with (
                self.subTest(receiver_id=receiver_id),
                tempfile.TemporaryDirectory() as raw,
            ):
                path = Path(raw) / "certificates.yaml"
                path.write_text(
                    yaml.safe_dump(
                        {
                            "schema_version": 1,
                            "receivers": {
                                receiver_id: {
                                    "transport": "redfish",
                                    "fingerprint_sha256": "a" * 64,
                                    "username": "admin",
                                }
                            },
                            "certificates": {},
                        }
                    )
                )
                counting = Counting()
                with mock.patch.object(config, "RECEIVER_ID", counting):
                    if refused:
                        with self.assertRaises(ConfigError):
                            load_registry(path, require_secure=False)
                    else:
                        self.assertIn(receiver_id, load_registry(path, require_secure=False).bmcs)
                self.assertEqual(counting.asked.count(receiver_id), 1)


class ABmcIdIsWrittenOnce(unittest.TestCase):
    """Review 26-12-15, K-5: "a BMC's ID" is `receiver_id_names_a_bmc`, in no reader's own words."""

    @staticmethod
    def written_by_hand(source: str) -> list[int]:
        """The lines of every `and`/`or` that asks both halves of the question in one expression.

        Not the function's own, which is where it is written.
        """

        def calls(node: ast.AST) -> set[str]:
            names = set()
            for part in ast.walk(node):
                if isinstance(part, ast.Call):
                    function = part.func
                    if isinstance(function, ast.Attribute) and isinstance(function.value, ast.Name):
                        names.add(f"{function.value.id}.{function.attr}")
                    elif isinstance(function, ast.Name):
                        names.add(function.id)
            return names

        tree = ast.parse(source)
        own = {
            id(part)
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef) and node.name == "receiver_id_names_a_bmc"
            for part in ast.walk(node)
        }
        return [
            node.lineno
            for node in ast.walk(tree)
            if isinstance(node, ast.BoolOp)
            and id(node) not in own
            and {"RECEIVER_ID.fullmatch", "receiver_id_names_a_host"} <= calls(node)
        ]

    def test_no_source_asks_both_halves_by_hand_but_the_function(self) -> None:
        self.assertEqual(
            self.written_by_hand("ok = RECEIVER_ID.fullmatch(x) and receiver_id_names_a_host(x)"),
            [1],
        )
        self.assertEqual(
            self.written_by_hand(
                "def receiver_id_names_a_bmc(x):\n    return RECEIVER_ID.fullmatch(x) and receiver_id_names_a_host(x)"
            ),
            [],
        )
        self.assertEqual(
            self.written_by_hand(
                "ok = not (RECEIVER_ID.fullmatch(x) or not receiver_id_names_a_host(x))"
            ),
            [1],
        )
        sources = sorted((BASE / "src").rglob("*.py")) + sorted((BASE / "ui" / "src").rglob("*.py"))
        for path in sources:
            text = path.read_text(encoding="utf-8")
            if "receiver_id_names_a_host" not in text:
                continue
            with self.subTest(path=str(path.relative_to(BASE))):
                self.assertEqual(self.written_by_hand(text), [])


class TheReceiverRoot(unittest.TestCase):
    """Where `haprion-cert-receiver` will create directories (C7, §9 choice 2)."""

    def policy(self, value: object = None) -> PathPolicy:
        with tempfile.TemporaryDirectory() as raw:
            data = yaml.safe_load((BASE / "examples" / "runtime-policy.yaml").read_text())
            if value is not None:
                data["receiver_root"] = value
            path = Path(raw) / "runtime-policy.yaml"
            path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
            return load_policy(path, require_secure=False)

    def test_it_is_optional_and_absent_in_the_example(self) -> None:
        self.assertIsNone(self.policy().receiver_root)

    def test_it_is_an_absolute_path_when_stated(self) -> None:
        self.assertEqual(
            self.policy("/srv/certdist/receivers").receiver_root, Path("/srv/certdist/receivers")
        )
        with self.assertRaisesRegex(ConfigError, "must be absolute"):
            self.policy("srv/certdist/receivers")
