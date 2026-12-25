"""Path lists and *Denied paths*: the model, the file root keeps, the version's copy, the generator (B527, B532)."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from collections.abc import Collection, Mapping
from pathlib import Path
from typing import Any
from unittest import mock

from haprion import path_lists, regeneration
from haprion.candidate_validation import DERIVED_LIMITS
from haprion.config import ConfigError
from haprion.generate import (
    BLOCK_REASON_BY_NAME,
    GeneratedLayer,
    GeneratorError,
    generate,
    rule_block_table,
)
from haprion.golden import CERTIFICATES, DEFAULT_VIPS
from haprion.managed_publish import managed_files
from haprion.proxy_model import MAX_DENIED_PATH, MAX_DENIED_PATHS, ModelError, Proxy, load_proxy
from tests.test_golden import _haproxy_check, _https
from tests.test_managed_publish import NETWORK, cluster
from tests.test_regeneration import COMMIT, KEY

SCANNERS = {"scanners": path_lists.Patterns(("/.env", "/wp-login.php"))}


def full_list(number: int) -> path_lists.Patterns:
    """A list at its limits: every path there may be, each as long as a path may be."""

    return path_lists.Patterns(
        tuple(
            f"/{number:02d}-{index:03d}/".ljust(MAX_DENIED_PATH, "a")
            for index in range(MAX_DENIED_PATHS)
        )
    )


def denied(body: str) -> Proxy:
    return _https("shop", f"deny_paths:\n{body}")


def layer(proxy: Proxy, lists: Mapping[str, path_lists.Patterns] = SCANNERS) -> GeneratedLayer:
    return generate(
        [proxy],
        vips=dict(DEFAULT_VIPS),
        default_vip="main",
        certificates=CERTIFICATES,
        path_lists=lists,
    )


def frontend(proxy: Proxy, lists: Mapping[str, path_lists.Patterns] = SCANNERS) -> list[str]:
    return layer(proxy, lists).configuration["1000-frontends.cfg"].split("\n")


class TheModel(unittest.TestCase):
    def test_lists_paths_mode_and_time_are_read(self) -> None:
        proxy = denied(
            "  mode: block\n  lists: [scanners]\n  paths: [/server-info, /server-info]\n"
            "  block_for: 1h\n"
        )
        assert proxy.deny_paths is not None
        self.assertEqual(proxy.deny_paths.lists, ("scanners",))
        self.assertEqual(proxy.deny_paths.paths, ("/server-info",))
        self.assertEqual((proxy.deny_paths.mode, proxy.deny_paths.block_for), ("block", "1h"))
        self.assertTrue(proxy.blocks_on_match)

    def test_log_only_is_what_an_absent_mode_means_and_blocks_nothing(self) -> None:
        proxy = denied("  lists: [scanners]\n")
        assert proxy.deny_paths is not None
        self.assertEqual((proxy.deny_paths.mode, proxy.deny_paths.block_for), ("log", None))
        self.assertFalse(proxy.blocks_on_match)

    def test_block_without_a_time_takes_the_rule_default(self) -> None:
        proxy = denied("  mode: block\n  paths: [/.git]\n")
        assert proxy.deny_paths is not None
        self.assertEqual(proxy.deny_paths.block_for, "30m")

    def test_block_without_a_time_takes_the_time_a_rule_would(self) -> None:
        # Review 26-11-24, PW06: the object's dynamic blocking, else the default.
        proxy = _https(
            "shop",
            "dynamic_block:\n  max_requests: 100\n  block_for: 2h\n"
            "deny_paths:\n  mode: block\n  paths: [/x]\n",
        )
        assert proxy.deny_paths is not None
        self.assertEqual(proxy.deny_paths.block_for, "2h")
        own = denied("  mode: block\n  paths: [/x]\n  block_for: 5m\n")
        assert own.deny_paths is not None
        self.assertEqual(own.deny_paths.block_for, "5m")

    def test_what_cannot_be_a_denied_path_is_refused(self) -> None:
        for body, said in (
            ("  mode: deny\n", "at least one path list or path"),
            ("  paths: [/]\n", "every path"),
            ("  paths: [relative]\n", "absolute path"),
            ("  paths: ['/a%2e']\n", "as it reads decoded"),
            ("  lists: [Scanners]\n", "a path list's name"),
            ("  lists: [a, a]\n", "the same list twice"),
            ("  mode: deny\n  paths: [/x]\n  block_for: 1h\n", "deny mode"),
            ("  mode: other\n  paths: [/x]\n", "mode must be one of"),
            ("  paths: [/x]\n  extra: 1\n", "extra"),
            (f"  paths: [/{'a' * 300}]\n", "longer than"),
        ):
            with self.subTest(body=body), self.assertRaisesRegex(ModelError, said):
                denied(body)

    def test_a_tcp_object_has_no_path_to_deny(self) -> None:
        with self.assertRaisesRegex(ModelError, "no path to refuse on"):
            load_proxy(
                "db",
                b"schema: 1\nname: db\nlisten:\n  protocol: tcp\n  port: 5432\n"
                b"deny_paths:\n  mode: deny\n  paths: [/x]\nbackend: pool\nbackends:\n  pool:\n"
                b"    balance: leastconn\n    health:\n      type: tcp\n    servers:\n"
                b"      - host: 198.51.100.10\n        port: 5432\n",
            )

    def test_a_rule_may_not_take_the_name_the_generator_writes(self) -> None:
        with self.assertRaisesRegex(ModelError, "written by the generator"):
            _https("shop", "deny_rules:\n  - name: deny-paths\n    mode: log\n    path: /x\n")


class TheGenerator(unittest.TestCase):
    def test_each_path_matches_itself_and_what_is_under_it_a_list_is_a_file(self) -> None:
        made = layer(denied("  mode: deny\n  lists: [scanners]\n  paths: [/Server-Info]\n"))
        acl = [
            line.strip()
            for line in made.configuration["1000-frontends.cfg"].split("\n")
            if "acl mgd-shop-deny-paths " in line
        ]
        self.assertEqual(
            acl,
            [
                "acl mgd-shop-deny-paths var(txn.access_path) -m str /server-info",
                "acl mgd-shop-deny-paths var(txn.access_path) -m beg /server-info/",
                "acl mgd-shop-deny-paths var(txn.access_path),concat(/) -m beg "
                "-f /etc/haproxy/maps/paths-scanners.lst",
            ],
        )
        self.assertEqual(
            made.map_files, {"paths-scanners.lst": "# Path list scanners\n/.env/\n/wp-login.php/\n"}
        )
        lines = made.configuration["1000-frontends.cfg"].split("\n")
        self.assertTrue(any("set-var(txn.access_path)" in line for line in lines))
        self.assertTrue(any("str(deny-paths:deny)" in line for line in lines))
        self.assertFalse(any("ruleblock" in line for line in lines))

    def test_a_path_that_cannot_be_decoded_is_refused_in_every_mode_that_reads_it(self) -> None:
        # Review 26-11-24, PW01: the variable is unset for such a path. PWA02:
        # and for a request with no path, which is not refused.
        for mode, verdict in (("deny", "deny"), ("block", "deny"), ("log", "log")):
            lines = frontend(denied(f"  mode: {mode}\n  lists: [scanners]\n"))
            with self.subTest(mode=mode):
                self.assertTrue(
                    any(
                        "acl mgd-shop-path-read var(txn.access_path) -m found" in line
                        for line in lines
                    )
                )
                self.assertIn("    acl mgd-shop-path-given path -m found", lines)
                self.assertEqual(
                    [line for line in lines if "!mgd-shop-path-read" in line],
                    [
                        line
                        for line in lines
                        if "mgd-shop-host mgd-shop-path-given !mgd-shop-path-read" in line
                    ],
                )
                refused = [
                    line
                    for line in lines
                    if "mgd-shop-host mgd-shop-path-given !mgd-shop-path-read" in line
                ]
                self.assertTrue(any(f"str(path-chars:{verdict})" in line for line in refused))
                self.assertEqual(
                    any(
                        "deny deny_status 400 if { var(txn.rule) -m str path-chars:deny }" in line
                        for line in lines
                    ),
                    mode != "log",
                )

    def test_a_list_named_by_a_thousand_objects_is_written_once(self) -> None:
        # Review 26-11-24, PW13: the frontend file grew with objects times paths.
        paths = tuple(f"/scanner-probe/path-number-{number:04d}.php" for number in range(500))
        proxies = [
            _https(f"shop{number}", "deny_paths:\n  mode: deny\n  lists: [scanners]\n")
            for number in range(1000)
        ]
        made = generate(
            proxies,
            vips=dict(DEFAULT_VIPS),
            default_vip="main",
            certificates=CERTIFICATES,
            path_lists={"scanners": path_lists.Patterns(paths)},
        )
        frontend_bytes = len(made.configuration["1000-frontends.cfg"].encode())
        self.assertLess(frontend_bytes, DERIVED_LIMITS.file_bytes // 10)
        self.assertEqual(list(made.map_files), ["paths-scanners.lst"])
        self.assertNotIn("path-number", made.configuration["1000-frontends.cfg"])
        self.assertEqual(made.map_files["paths-scanners.lst"].count("\n"), 501)

    def test_log_only_records_and_refuses_nothing(self) -> None:
        lines = frontend(denied("  lists: [scanners]\n"))
        verdict = [
            line for line in lines if "mgd-shop-deny-paths" in line and "http-request" in line
        ]
        self.assertEqual(len(verdict), 1)
        self.assertIn("str(deny-paths:log)", verdict[0])

    def test_block_places_the_address_in_the_rule_table_for_its_time_as_paths(self) -> None:
        proxy = denied("  mode: block\n  lists: [scanners]\n  block_for: 1h\n")
        lines = frontend(proxy)
        table = rule_block_table("shop", "1h")
        self.assertTrue(any(f"table {table}" in line and "track-sc" in line for line in lines))
        code = BLOCK_REASON_BY_NAME["paths"]
        self.assertTrue(any(f"sc-set-gpt(0,4) {code} " in line for line in lines))

    def test_never_blocked_is_spared_the_block(self) -> None:
        proxy = _https(
            "shop",
            "deny_paths:\n  mode: block\n  paths: [/.env]\nnever_blocked: [198.51.100.0/24]\n",
        )
        tracked = [line for line in frontend(proxy) if "track-sc4" in line]
        self.assertEqual(len(tracked), 1)
        self.assertIn("!mgd-shop-dynblock-exempt", tracked[0])

    def test_a_list_nobody_defined_is_refused(self) -> None:
        with self.assertRaisesRegex(GeneratorError, "path list missing, which does not exist"):
            frontend(denied("  mode: deny\n  lists: [missing]\n"), {})

    def test_an_object_without_denied_paths_is_generated_as_before(self) -> None:
        plain = frontend(_https("shop"), {})
        self.assertEqual(plain, frontend(_https("shop"), SCANNERS))
        self.assertFalse(any("deny-paths" in line for line in plain))

    def test_haproxy_takes_every_mode(self) -> None:
        for mode in ("log", "deny", "block"):
            proxy = denied(f"  mode: {mode}\n  lists: [scanners]\n  paths: [/server-info]\n")
            layer = generate(
                [proxy],
                vips=dict(DEFAULT_VIPS),
                default_vip="main",
                certificates=CERTIFICATES,
                path_lists=SCANNERS,
            )
            with self.subTest(mode=mode):
                result = _haproxy_check(
                    layer.configuration, layer.certificate_lists, layer.map_files
                )
                self.assertEqual(result.returncode, 0, result.stderr or result.stdout)


class TheModuleSaysWhatItOffers(unittest.TestCase):
    def test_every_name_another_module_reads_is_exported(self) -> None:
        # Review 26-11-24: `__all__` lacked what the helper, the form and the generator use.
        for name in (
            "build_request",
            "check_revision",
            "checked_paths",
            "digest",
            "lines",
            "map_file_name",
            "DESCRIPTION_MAX",
            "HELPER",
            "MAX_LISTS",
            "MAX_REVISION",
            "MAX_SNAPSHOT_BYTES",
            "OPERATION",
        ):
            with self.subTest(name):
                self.assertIn(name, path_lists.__all__)
        self.assertEqual(
            sorted(path_lists.__all__), sorted(set(path_lists.__all__)), "a name twice"
        )


class TheFileRootKeeps(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)

    def write(self, item: path_lists.PathList) -> Path:
        return path_lists.write(item, directory=self.directory, require_secure=False)

    def test_a_list_is_written_read_and_removed(self) -> None:
        item = path_lists.path_list("scanners", ["/.env", "/.env", "/wp-login.php"], "Scanners", 2)
        path = self.write(item)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(path_lists.read_all(directory=self.directory), {"scanners": item})
        self.assertEqual(item.paths, ("/.env", "/wp-login.php"))
        self.assertTrue(
            path_lists.remove("scanners", directory=self.directory, require_secure=False)
        )
        self.assertFalse(
            path_lists.remove("scanners", directory=self.directory, require_secure=False)
        )
        self.assertEqual(path_lists.read_all(directory=self.directory), {})

    def test_a_file_at_a_higher_revision_is_written_over_as_the_database_has_it(self) -> None:
        """Review 26-11-24, PW02: after a restored dump the row is what a person saw."""

        self.write(path_lists.path_list("scanners", ["/.env"], revision=3))
        notes: list[str] = []
        path_lists.write(
            path_lists.path_list("scanners", ["/.git"], revision=2),
            directory=self.directory,
            require_secure=False,
            warnings=notes,
        )
        written = path_lists.read_all(directory=self.directory)["scanners"]
        self.assertEqual((written.revision, written.paths), (2, ("/.git",)))
        (note,) = notes
        self.assertIn("revision_behind", note)
        self.assertIn("revision 3", note)

    def test_the_listing_gives_revision_and_digest_and_the_content_of_an_unknown_list(self) -> None:
        self.write(path_lists.path_list("scanners", ["/.env", "/.git"], "Scanners", 5))
        self.write(path_lists.path_list("other", ["/x"], revision=1))
        (self.directory / "broken.json").write_text("{")
        (self.directory / "Not-a-name.json").write_text("{}")
        listed = {
            entry["name"]: entry
            for entry in path_lists.listing(directory=self.directory, known={"other"})
        }
        self.assertEqual(sorted(listed), ["broken", "other", "scanners"])
        self.assertEqual(
            listed["scanners"],
            {
                "name": "scanners",
                "revision": 5,
                "digest": path_lists.content_digest("Scanners", ["/.env", "/.git"]),
                "description": "Scanners",
                "paths": ["/.env", "/.git"],
            },
        )
        self.assertEqual(set(listed["other"]), {"name", "revision", "digest"})
        self.assertEqual(listed["broken"], {"name": "broken", "revision": 0, "digest": ""})
        self.assertNotEqual(
            path_lists.content_digest("", ["/a", "/b"]), path_lists.content_digest("", ["/b", "/a"])
        )

    def test_the_directory_must_be_roots_alone(self) -> None:
        with self.assertRaisesRegex(path_lists.PathListError, "owned by root, mode 0700"):
            path_lists.write(path_lists.path_list("a", ["/x"]), directory=self.directory)

    def test_a_damaged_or_misplaced_file_is_refused(self) -> None:
        (self.directory / "other.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "revision": 1,
                    "name": "scanners",
                    "description": "",
                    "paths": ["/.env"],
                }
            )
        )
        with self.assertRaisesRegex(path_lists.PathListError, "holds the path list scanners"):
            path_lists.read_all(directory=self.directory)
        (self.directory / "other.json").write_text("{}")
        with self.assertRaisesRegex(path_lists.PathListError, "shape"):
            path_lists.read_all(directory=self.directory)

    def test_what_cannot_be_a_list_is_refused(self) -> None:
        for args, said in (
            (("Bad", ["/x"]), "name"),
            (("a", []), "at least one path"),
            (("a", ["/"]), "every path"),
            (("a", ["/x"], "line\nbreak"), "one line"),
            (("a", ["/x"], "", 0), "revision"),
        ):
            with self.subTest(args=args), self.assertRaisesRegex(path_lists.PathListError, said):
                path_lists.path_list(*args)

    def test_the_store_reader_gives_the_lists_named_and_refuses_a_missing_one(self) -> None:
        self.write(path_lists.path_list("scanners", ["/.env"]))
        reader = path_lists.store_reader(self.directory)
        self.assertEqual(reader({"scanners"}), {"scanners": path_lists.Patterns(("/.env",))})
        with self.assertRaisesRegex(ConfigError, "path list other does not exist"):
            reader({"other"})

    def test_another_lists_damaged_file_stops_nothing(self) -> None:
        # Review 26-11-24, PW04: only the files of the lists named are read.
        self.write(path_lists.path_list("scanners", ["/.env"]))
        (self.directory / "other.json").write_text("{")
        reader = path_lists.store_reader(self.directory)
        self.assertEqual(reader({"scanners"}), {"scanners": path_lists.Patterns(("/.env",))})
        with self.assertRaisesRegex(ConfigError, "other.json could not be read"):
            reader({"other"})
        with self.assertRaisesRegex(ConfigError, "a path list's name"):
            reader({"Bad Name"})

    def test_a_list_can_be_saved_over_its_damaged_file_and_says_so(self) -> None:
        (self.directory / "scanners.json").write_text("{")
        notes: list[str] = []
        path_lists.write(
            path_lists.path_list("scanners", ["/.env"], revision=1),
            directory=self.directory,
            require_secure=False,
            warnings=notes,
        )
        self.assertEqual(len(notes), 1)
        self.assertIn("could not be read", notes[0])
        self.assertEqual(
            path_lists.read_all(directory=self.directory)["scanners"].paths, ("/.env",)
        )

    def test_a_directory_that_cannot_be_read_is_an_error_not_a_crash(self) -> None:
        blocked = self.directory / "path-lists"
        blocked.write_text("a file where a directory belongs")
        with self.assertRaisesRegex(path_lists.PathListError, "could not be read"):
            path_lists.read_all(directory=blocked)
        self.assertEqual(path_lists.digest(directory=blocked), "unreadable")

    def test_a_damaged_file_no_object_names_changes_the_digest_by_its_name_only(self) -> None:
        self.write(path_lists.path_list("scanners", ["/.env"]))
        before = path_lists.digest(directory=self.directory)
        self.assertNotEqual(before, "unreadable")
        (self.directory / "other.json").write_text("{")
        after = path_lists.digest(directory=self.directory)
        self.assertNotIn(after, (before, "unreadable"))
        (self.directory / "other.json").write_text("{ ")
        self.assertEqual(after, path_lists.digest(directory=self.directory))

    def test_a_list_named_unreadable_always_counts_towards_the_digest(self) -> None:
        other = path_lists.path_list("other", ["fragment"], match="contains")
        self.write(other)
        for broken in (False, True):
            with self.subTest(broken=broken):
                if broken:
                    (self.directory / "broken.json").write_text("{")
                item = path_lists.path_list("unreadable", ["/a"])
                self.write(item)
                before = path_lists.digest(directory=self.directory)
                if not broken:
                    document = {i.name: i.patterns.document() for i in (item, other)}
                    encoded = json.dumps(document, sort_keys=True).encode("utf-8")
                    self.assertEqual(before, hashlib.sha256(encoded).hexdigest())
                self.write(path_lists.path_list("unreadable", ["/b"], revision=2))
                self.assertNotEqual(before, path_lists.digest(directory=self.directory))

    def test_the_digest_moves_with_the_paths(self) -> None:
        self.write(path_lists.path_list("scanners", ["/.env"]))
        before = path_lists.digest(directory=self.directory)
        self.write(path_lists.path_list("scanners", ["/.env", "/.git"], revision=2))
        self.assertNotEqual(before, path_lists.digest(directory=self.directory))


def object_document(extra: str) -> bytes:
    return (
        "schema: 1\nname: shop\nhostnames: [shop.example.com]\nlisten:\n  protocol: http\n"
        f"{extra}routes:\n- path: /\n  backend: web\nbackends:\n  web:\n    balance: roundrobin\n"
        "    health:\n      type: disabled\n    servers:\n    - host: 198.51.100.10\n"
        "      port: 8080\n"
    ).encode()


def reader(lists: Mapping[str, path_lists.Patterns]) -> path_lists.Reader:
    def read(names: Collection[str]) -> Mapping[str, path_lists.Patterns]:
        missing = sorted(set(names) - set(lists))
        if missing:
            raise ConfigError(f"the path list {missing[0]} does not exist")
        return {name: lists[name] for name in names}

    return read


class TheVersionCarriesACopy(unittest.TestCase):
    def publish(
        self, base: dict[str, bytes], lists: Mapping[str, path_lists.Patterns] | None
    ) -> dict[str, bytes]:
        return managed_files(
            {"managed/network.yaml": NETWORK, **base},
            network_document=NETWORK,
            cluster=cluster(),
            path_list_reader=reader(lists) if lists is not None else None,
        )

    def test_a_publish_copies_only_the_lists_named(self) -> None:
        document = object_document("deny_paths:\n  mode: deny\n  lists: [scanners]\n")
        files = self.publish(
            {"managed/proxies/shop.yaml": document},
            {**SCANNERS, "other": path_lists.Patterns(("/x",))},
        )
        self.assertEqual(
            path_lists.load_snapshot(files[path_lists.SNAPSHOT]), {"scanners": SCANNERS["scanners"]}
        )
        self.assertEqual(
            files["managed/maps/paths-scanners.lst"],
            b"# Path list scanners\n/.env/\n/wp-login.php/\n",
        )
        self.assertNotIn("managed/maps/paths-other.lst", files)

    def test_without_a_reader_the_versions_own_copy_is_taken(self) -> None:
        document = object_document("deny_paths:\n  mode: deny\n  lists: [scanners]\n")
        first = self.publish(
            {"managed/proxies/shop.yaml": document}, {"scanners": path_lists.Patterns(("/old",))}
        )
        again = self.publish({**first, "managed/proxies/shop.yaml": document}, None)
        self.assertEqual(again[path_lists.SNAPSHOT], first[path_lists.SNAPSHOT])
        self.assertIn(b"/old/", again["managed/maps/paths-scanners.lst"])

    def test_no_list_named_leaves_no_copy(self) -> None:
        named = object_document("deny_paths:\n  mode: deny\n  lists: [scanners]\n")
        first = self.publish({"managed/proxies/shop.yaml": named}, SCANNERS)
        files = self.publish({**first, "managed/proxies/shop.yaml": object_document("")}, SCANNERS)
        self.assertNotIn(path_lists.SNAPSHOT, files)
        self.assertNotIn("managed/maps/paths-scanners.lst", files)

    def test_a_list_that_is_gone_refuses_the_publish(self) -> None:
        document = object_document("deny_paths:\n  mode: deny\n  lists: [scanners]\n")
        with self.assertRaisesRegex(ConfigError, "path list scanners does not exist"):
            self.publish({"managed/proxies/shop.yaml": document}, {})

    def test_a_version_with_full_lists_takes_its_own_copy_back(self) -> None:
        # Review 26-11-24, PWA03: nine full lists made a copy over the old 1 MiB.
        # The version was written, and the next publish that took the version's
        # own copy - as a regeneration or a revert does - refused it.
        full = {f"full-{number}": full_list(number) for number in range(9)}
        document = object_document(
            f"deny_paths:\n  mode: deny\n  lists: [{', '.join(sorted(full))}]\n"
        )
        first = self.publish({"managed/proxies/shop.yaml": document}, full)
        self.assertGreater(len(first[path_lists.SNAPSHOT]), 1024 * 1024)
        again = self.publish(first, None)
        self.assertEqual(again[path_lists.SNAPSHOT], first[path_lists.SNAPSHOT])

    def test_the_copy_of_every_list_full_is_within_the_limit_both_ways(self) -> None:
        lists = {f"list-{number:02d}": full_list(number) for number in range(path_lists.MAX_LISTS)}
        content = path_lists.dump_snapshot(lists)
        self.assertLessEqual(len(content), path_lists.MAX_SNAPSHOT_BYTES)
        self.assertEqual(path_lists.load_snapshot(content), lists)
        with (
            mock.patch.object(path_lists, "MAX_SNAPSHOT_BYTES", len(content) - 1),
            self.assertRaisesRegex(ConfigError, "would exceed"),
        ):
            path_lists.dump_snapshot(lists)

    def test_a_damaged_copy_is_refused(self) -> None:
        for content, said in (
            (b"schema: 2\nlists: {}\n", "must hold schema"),
            (b"schema: 1\nlists:\n  scanners: [/]\n", "every path"),
            (b"[", "not valid YAML"),
        ):
            with self.subTest(content=content), self.assertRaisesRegex(ConfigError, said):
                path_lists.load_snapshot(content)


class ARegenerationSaysAListChanged(unittest.TestCase):
    def tree(self, lists: Mapping[str, path_lists.Patterns]) -> dict[str, bytes]:
        base = {
            "managed/network.yaml": NETWORK,
            "managed/proxies/shop.yaml": object_document(
                "deny_paths:\n  mode: deny\n  lists: [scanners]\n"
            ),
        }
        generated = managed_files(
            base, network_document=NETWORK, cluster=cluster(), path_list_reader=reader(lists)
        )
        return {
            **base,
            **generated,
            "core/haproxy.cfg": b"global\n",
            "manual/reservations.yaml": b"{}\n",
        }

    def regenerate(self, files: dict[str, bytes], lists: Mapping[str, path_lists.Patterns]) -> Any:
        from tests.test_regeneration import core_is_current

        with core_is_current():
            return regeneration.regenerate(
                files,
                cluster(),
                commit=COMMIT,
                version=3,
                key=KEY,
                addresses=(),
                installed_crs=None,
                rule_set=lambda: None,
                path_list_reader=reader(lists),
            )

    def test_a_changed_list_is_a_required_cause_naming_it(self) -> None:
        files = self.tree({"scanners": path_lists.Patterns(("/.env",))})
        result = self.regenerate(files, {"scanners": path_lists.Patterns(("/.env", "/.git"))})
        self.assertEqual(result["outcome"], "changed")
        self.assertTrue(result["required"])
        self.assertIn({"kind": "path_lists", "lists": ["scanners"]}, result["causes"])

    def test_match_alone_requires_regeneration(self) -> None:
        prefix = path_lists.Patterns(("/x",))
        contains = path_lists.Patterns(prefix.paths, "contains")
        for before, after in ((prefix, contains), (contains, prefix)):
            with self.subTest(match=after.match):
                result = self.regenerate(self.tree({"scanners": before}), {"scanners": after})
                self.assertTrue(result["required"])
                self.assertIn({"kind": "path_lists", "lists": ["scanners"]}, result["causes"])

    def test_the_same_list_changes_nothing(self) -> None:
        files = self.tree({"scanners": path_lists.Patterns(("/.env",))})
        self.assertEqual(
            self.regenerate(files, {"scanners": path_lists.Patterns(("/.env",))})["outcome"],
            "unchanged",
        )

    def test_the_fingerprint_moves_with_the_lists(self) -> None:
        def key(digest: str | None) -> str:
            return regeneration.fingerprint(COMMIT, cluster(), (), None, path_lists_digest=digest)

        self.assertNotEqual(key("a"), key("b"))


class ListMatches(unittest.TestCase):
    def test_form_lines_and_fragment_boundaries(self) -> None:
        for match in ("prefix", "contains"):
            for char in ("\x85", "\u2028", "\u2029"):
                with (
                    self.subTest(match=match, char=char),
                    self.assertRaisesRegex(path_lists.PathListError, "line 3"),
                ):
                    path_lists.lines("/a\r\n\n/b" + char + "/c", match=match)
            for paths in (None, [], ["/x"] * 501, ["/" + "x" * 256]):
                with (
                    self.subTest(match=match, paths=paths),
                    self.assertRaises(path_lists.PathListError),
                ):
                    path_lists.path_list("sample", paths, match=match)
        self.assertEqual(path_lists.lines("A\r\n\nB", match="contains"), ["A", "B"])
        for bad in [
            "",
            "'",
            " x",
            "x ",
            "#x",
            "\ud800",
            "\x7f",
            "\x85",
            "\u2028",
            "\u2029",
            *(chr(i) for i in range(32)),
        ]:
            with (
                self.subTest(bad=bad),
                self.assertRaisesRegex(path_lists.PathListError, r"paths\[1\]"),
            ):
                path_lists.path_list("sample", ["a", bad], match="contains")
        self.assertEqual(
            path_lists.path_list("sample", ["ÄZ", "Äz", "-"], match="contains").paths, ("Äz", "-")
        )

    def test_a_row_of_only_blanks_is_no_row_in_either_mode(self) -> None:
        """What a textarea ends in is not a fragment; a row with text keeps its ends to be refused."""

        for match in ("prefix", "contains"):
            with self.subTest(match=match):
                self.assertEqual(path_lists.lines("   ", match=match), [])
                self.assertEqual(path_lists.lines("\n  \n \n", match=match), [])
                self.assertEqual(path_lists.lines("/a\n   \n/b\n  ", match=match), ["/a", "/b"])
        self.assertEqual(path_lists.lines("a\n x\n", match="contains"), ["a", " x"])
        # A tab alone is a control: nothing a path's ends lose in a prefix list, an entry to refuse in a fragment list.
        self.assertEqual(path_lists.lines("a\n\t\n", match="contains"), ["a", "\t"])
        self.assertEqual(path_lists.lines("/a\n\t\n", match="prefix"), ["/a"])
        with self.assertRaisesRegex(path_lists.PathListError, r"paths\[1\]"):
            path_lists.path_list(
                "sample", path_lists.lines("a\n x\n", match="contains"), match="contains"
            )

    def test_a_row_of_only_invisible_characters_is_an_entry_to_refuse_not_a_blank_row(self) -> None:
        for match in ("prefix", "contains"):
            for character in ("\xa0", "\u3000", "\u200b", "\ufeff", "\u202e"):
                with self.subTest(match=match, character=character):
                    self.assertFalse(path_lists.blank_row(character, match))
                    self.assertFalse(path_lists.blank_row(f" {character} ", match))
                    rows = path_lists.lines(f"/a\n{character}\n/b", match=match)
                    self.assertEqual(len(rows), 3)
                    with self.assertRaisesRegex(path_lists.PathListError, r"paths\[1\]"):
                        path_lists.path_list("sample", rows, match=match)
            self.assertTrue(path_lists.blank_row("  ", match))

    def test_no_row_refuses_every_path_through_any_reader(self) -> None:
        """`/` begins and holds every path: refused as a prefix and as a fragment, wherever it is read."""

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for match in ("prefix", "contains"):
            as_yaml = (
                f"schema: 1\nlists:\n  sample:\n    match: {match}\n    paths: [/ok, /]\n"
            ).encode()
            as_file = {
                "schema_version": 1,
                "revision": 1,
                "name": "sample",
                "description": "",
                "paths": ["/ok", "/"],
                "match": match,
            }
            (root / "sample.json").write_text(json.dumps(as_file))
            readers: dict[str, Any] = {
                "checked_paths": lambda m=match: path_lists.checked_paths(["/ok", "/"], match=m),
                "path_list": lambda m=match: path_lists.path_list("sample", ["/ok", "/"], match=m),
                "lines": lambda m=match: path_lists.path_list(
                    "sample", path_lists.lines("/ok\n/\n", match=m), match=m
                ),
                "snapshot": lambda y=as_yaml: path_lists.load_snapshot(y),
                "file": lambda: path_lists.read_all(directory=root),
                "store_reader": lambda: path_lists.store_reader(root)(["sample"]),
            }
            for reader, read in readers.items():
                with (
                    self.subTest(match=match, reader=reader),
                    self.assertRaisesRegex(
                        (path_lists.PathListError, ConfigError),
                        r"is /, which would refuse every path the object serves",
                    ),
                ):
                    read()
            # Only the root is no fragment; anything longer is one.
            self.assertEqual(
                path_lists.checked_paths(
                    ["/a", "//"] if match == "contains" else ["/a"], match=match
                ),
                ("/a", "//") if match == "contains" else ("/a",),
            )

    def test_manager_snapshot_and_digests(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        versions = []
        for match in ("prefix", "contains"):
            item = path_lists.path_list("sample", ["/x"], match=match)
            file = path_lists.write(item, directory=root, require_secure=False)
            doc = json.loads(file.read_text())
            self.assertEqual("match" in doc, match == "contains")
            self.assertEqual(path_lists.read_all(directory=root)["sample"], item)
            lists = path_lists.store_reader(root)(["sample"])
            snapshot = path_lists.dump_snapshot(lists)
            self.assertEqual(
                path_lists.tree_reader({path_lists.SNAPSHOT: snapshot})(["sample"]), lists
            )
            versions.append(
                (
                    path_lists.digest(directory=root),
                    path_lists.listing(directory=root)[0]["digest"],
                    snapshot,
                )
            )
        for before, after in zip(*versions, strict=True):
            self.assertNotEqual(before, after)
        self.assertEqual(
            path_lists.changed(*[{path_lists.SNAPSHOT: v[2]} for v in versions]), ["sample"]
        )
        invalid: list[object] = ["exact", "", None, False, [], {}]
        mutations: list[dict[str, object]] = [{"extra": 1}]
        mutations.extend({"match": value} for value in invalid)
        for bad in mutations:
            file.write_text(json.dumps({**doc, **bad}))
            with self.subTest(bad=bad), self.assertRaises(path_lists.PathListError):
                path_lists.read_all(directory=root)
            with self.subTest(bad=bad), self.assertRaises(ConfigError):
                path_lists.load_snapshot(
                    json.dumps(
                        {"schema": 1, "lists": {"sample": {"paths": ["/x"], **bad}}}
                    ).encode()
                )

    def test_only_prefix_is_byte_identical(self) -> None:
        old = b"schema: 1\nlists:\n  alpha:\n  - /A\n  - /b\n  beta:\n  - /c\n"
        for value in (b"[/A, /b]", b"{paths: [/A, /b]}", b"{match: prefix, paths: [/A, /b]}"):
            with self.subTest(value=value):
                lists = path_lists.load_snapshot(
                    b"schema: 1\nlists:\n  beta: [/c]\n  alpha: " + value
                )
                self.assertEqual(path_lists.dump_snapshot(lists), old)

    def test_every_list_at_full_width(self) -> None:
        import yaml

        paths = [chr(0x10000 + n) * MAX_DENIED_PATH for n in range(MAX_DENIED_PATHS)]
        names = [f"list-{n}".ljust(40, "x") for n in range(path_lists.MAX_LISTS)]
        lists = {name: path_lists.Patterns(tuple(paths), "contains") for name in names}
        content = path_lists.dump_snapshot(lists)
        self.assertEqual(path_lists.load_snapshot(content), lists)
        export = {
            "path_lists": [
                {
                    "name": name,
                    "description": "😀" * path_lists.DESCRIPTION_MAX,
                    "match": "contains",
                    "paths": list(paths),
                }
                for name in names
            ]
        }
        data = yaml.safe_dump(export, sort_keys=False, allow_unicode=True).encode()
        self.assertLessEqual(len(data), path_lists.MAX_EXPORT_BYTES)
        from haprion import safe_yaml

        self.assertEqual(safe_yaml.load(data), export)

    def test_contains_alone_enables_the_guard_and_requires_its_file(self) -> None:
        item = path_lists.path_list("sample", ["ÄZ", "..\\", "/.../"], match="contains")
        for mode in ("deny", "log", "block"):
            with self.subTest(mode=mode):
                made = layer(
                    denied(f"  mode: {mode}\n  lists: [sample]\n"), {"sample": item.patterns}
                )
                self.assertEqual(
                    made.map_files["paths-sample.lst"], "# Path list sample\nÄz\n..\\\n/.../\n"
                )
                verdict = "log" if mode == "log" else "deny"
                self.assertIn(
                    f"str(path-chars:{verdict})", made.configuration["1000-frontends.cfg"]
                )
                missing = _haproxy_check(made.configuration, made.certificate_lists, {})
                self.assertNotEqual(missing.returncode, 0)
                self.assertIn("paths-sample.lst", missing.stderr + missing.stdout)

    def test_one_acl_name_for_each_mix_at_capacity(self) -> None:
        paths = [f"/p{i}" for i in range(MAX_DENIED_PATHS)]
        for fragments in range(21):
            lists = {
                f"list-{i}": path_lists.Patterns(
                    ("/abc",), "contains" if i < fragments else "prefix"
                )
                for i in range(20)
            }
            lines = frontend(
                denied(f"  mode: deny\n  lists: {list(lists)}\n  paths: {paths}\n"), lists
            )
            rules = [line for line in lines if "acl mgd-shop-deny-paths " in line]
            self.assertEqual(len(rules), 2 * len(paths) + 20 + fragments)
            self.assertEqual(sum(" -m sub -f " in line for line in rules), 2 * fragments)
            self.assertEqual(sum(" -m beg -f " in line for line in rules), 20 - fragments)


class ADescriptionNamesItsControlCharacter(unittest.TestCase):
    """A refused description says which character (review 26-12-21, F4-P3-3)."""

    def test_each_control_character_is_named(self) -> None:
        for code in (*range(0x20), 0x7F):
            with (
                self.subTest(code=f"{code:04X}"),
                self.assertRaises(path_lists.PathListError) as raised,
            ):
                path_lists.checked_description(f"a{chr(code)}b")
            self.assertIn(f"(U+{code:04X})", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
