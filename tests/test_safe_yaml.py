"""The engine's one YAML reader (review 2026-10-03, K7).

LibYAML's safe loader where it is installed, PyYAML's own where it is not. The
point of these cases is that the choice changes the speed and nothing else:
the same documents give the same values, and the same documents are refused.
"""

from __future__ import annotations

import importlib
import re
import unittest
from pathlib import Path
from unittest import mock

import yaml

from haprion import safe_yaml
from haprion.proxy_model import load_proxy

ACCEPTED = (
    "a: 1\nb: [x, y]\n",
    "anchors: &base {port: 80}\nuse: *base\n",
    "text: 'räksmörgås ✓'\n",
    "on: yes\noff: no\nnull_value: ~\nfloat: 1.5\noctal: 010\ntime: 2026-10-03T09:10:00Z\n",
    "﻿bom: true\n",
    "- 1\n- two\n",
    "",
)
#
# `yaml.load(` or `yaml.safe_load(`, and not `safe_yaml.load(`.
#
DIRECT = re.compile(r"(?<![\w.])yaml\.(?:safe_)?load\(")
REFUSED = (
    "a: [1, 2\n",
    "!!python/object/apply:os.system ['true']\n",
    "a: !!binary 'not base64 ***'\n",
    "\tbad: indentation\n",
)


class BothLoadersReadTheSame(unittest.TestCase):
    def test_libyaml_is_used_where_it_is_installed(self) -> None:
        self.assertIs(safe_yaml.SafeLoader, getattr(yaml, "CSafeLoader", yaml.SafeLoader))

    def test_the_same_documents_give_the_same_values(self) -> None:
        for document in ACCEPTED:
            with self.subTest(document=document):
                self.assertEqual(
                    safe_yaml.load(document), yaml.load(document, Loader=yaml.SafeLoader)
                )

    def test_the_same_documents_are_refused_as_yaml_errors(self) -> None:
        for document in REFUSED:
            with self.subTest(document=document):
                with self.assertRaises(yaml.YAMLError):
                    yaml.load(document, Loader=yaml.SafeLoader)
                with self.assertRaises(yaml.YAMLError):
                    safe_yaml.load(document)

    def test_a_key_given_twice_is_refused_with_its_line(self) -> None:
        """Review 26-10-24, 15-02: the second silently replaced the first."""

        for document in ("same: 1\nsame: 2\n", "vips:\n  a: {address: 1}\n  a: {address: 2}\n"):
            with self.subTest(document=document):
                with self.assertRaisesRegex(yaml.YAMLError, "a second time") as caught:
                    safe_yaml.load(document)
                self.assertIn("line", str(caught.exception))

    def test_a_merge_and_a_key_beside_it_are_not_a_repeat(self) -> None:
        document = "base: &b {port: 80, host: x}\nuse:\n  <<: *b\n  port: 81\n"
        self.assertEqual(safe_yaml.load(document)["use"], {"port": 81, "host": "x"})

    def test_only_safe_yaml_reads_yaml(self) -> None:
        """A reader beside it would take a repeated key again (15-02)."""

        root = Path(__file__).resolve().parents[1]
        found = [
            f"{path.relative_to(root)}:{number}"
            for tree in ("src", "ui/src", "install", "tools")
            for path in sorted((root / tree).rglob("*.py"))
            if path.name != "safe_yaml.py"
            for number, line in enumerate(path.read_text().splitlines(), start=1)
            if DIRECT.search(line)
        ]
        self.assertEqual(found, [])

    def test_without_libyaml_the_python_loader_reads_the_same(self) -> None:
        saved = yaml.__dict__.pop("CSafeLoader", None)
        try:
            fallback = importlib.reload(safe_yaml)
            self.assertIs(fallback.SafeLoader, yaml.SafeLoader)
            self.assertEqual(
                fallback.load(ACCEPTED[1]), {"anchors": {"port": 80}, "use": {"port": 80}}
            )
        finally:
            if saved is not None:
                yaml.__dict__["CSafeLoader"] = saved
            importlib.reload(safe_yaml)

    def test_every_golden_object_loads_to_the_same_model_either_way(self) -> None:
        goldens = sorted((Path(__file__).resolve().parent / "golden").rglob("*.yaml"))
        self.assertTrue(goldens)
        for path in goldens:
            text = path.read_text()
            with self.subTest(path.name):
                self.assertEqual(safe_yaml.load(text), yaml.load(text, Loader=yaml.SafeLoader))
        for path in (Path(__file__).resolve().parents[1] / "examples").rglob("*.yaml"):
            text = path.read_text()
            with self.subTest(path.name):
                self.assertEqual(safe_yaml.load(text), yaml.load(text, Loader=yaml.SafeLoader))

    def test_a_proxy_object_is_read_through_it(self) -> None:
        with mock.patch.object(safe_yaml, "load", wraps=safe_yaml.load) as read:
            load_proxy(
                "shop",
                b"schema: 1\nname: shop\nhostnames: [shop.example.com]\nlisten: {protocol: http}\n"
                b"routes: [{path: /, backend: web}]\n"
                b"backends: {web: {balance: roundrobin, health: {type: disabled},"
                b" servers: [{host: 192.0.2.10, port: 8080}]}}\n",
            )
        read.assert_called_once()


class OversizedIntegers(unittest.TestCase):
    bad = b"key: " + b"9" * 5000

    def test_managed_documents(self) -> None:
        from haprion import cluster_settings, managed_network, path_lists, reservations
        from haprion.config import ConfigError
        from haprion.proxy_model import ModelError

        for field in ("max_request_body", "max_path_length", "max_query_length"):
            with self.subTest(field), self.assertRaisesRegex(ModelError, "shop.*valid YAML"):
                load_proxy("shop", self.bad.replace(b"key", field.encode()))
        with self.assertRaisesRegex(ConfigError, cluster_settings.LOCATION):
            cluster_settings.load_document(self.bad)
        with self.assertRaisesRegex(ConfigError, path_lists.SNAPSHOT):
            path_lists.load_snapshot(self.bad)
        with self.assertRaisesRegex(ConfigError, "network.yaml"):
            managed_network.load_document(self.bad, ownership_vip="main", location="network.yaml")
        with self.assertRaisesRegex(ConfigError, "reservations.yaml"):
            reservations._load(self.bad, "reservations.yaml")

    def test_files_and_cluster_edits(self) -> None:
        from tempfile import TemporaryDirectory

        from haprion import cert_registry, config, golden
        from haprion import cluster_definition as cd
        from haprion import dns_provider_catalog as dns
        from haprion import ndes_servers as ndes
        from haprion import node_enrollment as nodes

        with TemporaryDirectory() as folder:
            root = Path(folder)
            path = root / golden.NETWORK
            path.write_bytes(self.bad)
            with self.assertRaisesRegex(config.ConfigError, path.name):
                config._secure_yaml(path, require_secure=False)
            with self.assertRaisesRegex(cert_registry.RegistryError, path.name):
                cert_registry.read_document(path)
            with self.assertRaisesRegex(config.ConfigError, path.name):
                golden.network(root)
            with (
                mock.patch.object(dns, "files") as files,
                self.assertRaisesRegex(dns.ProviderCatalogError, "dns-providers.yaml"),
            ):
                files.return_value.joinpath.return_value.read_text.return_value = self.bad.decode()
                dns.load_full_catalog()
            with self.assertRaisesRegex(ndes.NdesServerError, path.name):
                ndes._require_profile_key(path)
            with self.assertRaisesRegex(ndes.NdesServerError, path.name):
                ndes._remove("example.com", used_by=[], policy_path=path, ca_directory=root)
            with (
                mock.patch.object(ndes, "_require_profile_key"),
                mock.patch.object(
                    ndes, "authorities", return_value=[mock.Mock(sha256="a" * 64, pem="test")]
                ),
                mock.patch.object(ndes, "check_endpoint", return_value="example.com"),
                mock.patch.object(ndes, "locked"),
            ):
                with self.assertRaisesRegex(ndes.NdesServerError, path.name):
                    ndes.add("example.com", ["a" * 64], policy_path=path, ca_directory=root)
                self.assertEqual(list(root.iterdir()), [path])
                existing = ndes.ca_file("example.com", b"test", root)
                existing.write_bytes(b"test")
                with self.assertRaisesRegex(ndes.NdesServerError, path.name):
                    ndes.add("example.com", ["a" * 64], policy_path=path, ca_directory=root)
                self.assertEqual(existing.read_bytes(), b"test")
            policy = mock.Mock(
                cluster_file=path, config_root=root, publish_root=root, validation_certs_root=root
            )
            runtime = mock.Mock(clusters={})
            with self.assertRaisesRegex(nodes.EnrollmentError, path.name):
                cd.plan_add(
                    policy,
                    runtime,
                    mock.Mock(cluster="alpha", nodes=[]),
                    locations=mock.Mock(),
                    places=mock.Mock(),
                    tools=mock.Mock(),
                )
            runtime.clusters["alpha"] = mock.Mock()
            with self.assertRaisesRegex(nodes.EnrollmentError, path.name):
                cd.remove(policy, runtime, cluster="alpha")
        from collections.abc import Callable

        edits: tuple[Callable[[], object], ...] = (
            lambda: nodes.clusters_with(self.bad, "alpha", mock.Mock()),
            lambda: nodes.clusters_with_host(self.bad, "alpha", "node-a", "example.com"),
            lambda: nodes.clusters_without(self.bad, "alpha", "node-a"),
        )
        for edit in edits:
            with self.subTest(edit), self.assertRaisesRegex(nodes.EnrollmentError, "cluster file"):
                edit()

    def test_netplan_and_block_reader(self) -> None:
        from haprion import restore_plan as rp
        from haprion.cli import block_api_helper as block
        from haprion.config import NETWORK_FILE

        with (
            mock.patch.object(rp, "_netplan_files", return_value=[mock.Mock(path="netplan.yaml")]),
            mock.patch.object(rp, "_text", return_value=self.bad.decode()),
            self.assertRaisesRegex(rp.PlanError, "netplan.yaml"),
        ):
            rp._network(mock.Mock(), mock.Mock(), None)
        network = str(NETWORK_FILE)
        with (
            mock.patch.multiple(
                block,
                load_policy=mock.Mock(),
                load_runtime_config=mock.Mock(),
                resolve_head=mock.Mock(return_value=("main", "head")),
                read_tree_files=mock.Mock(return_value={network: self.bad}),
                find_object=mock.Mock(),
                managed_proxies=mock.Mock(),
                blocking=mock.Mock(),
            ),
            self.assertRaisesRegex(block.Refused, network),
        ):
            block.prepare("alpha", "shop", policy_path=Path("policy.yaml"), require_secure=False)


if __name__ == "__main__":
    unittest.main()
