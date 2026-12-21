"""Every tool that reads a file somebody wrote says what is wrong with it and where.

`not UTF-8 text at line N` for bytes that are not UTF-8, `not valid YAML at line
N: <what the parser found>` for a YAML error: one wording, from `safe_yaml.failure`,
in each engine reader the apply tools and the publish go through.
"""

from __future__ import annotations

import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path

from haprion import cluster_settings, managed_network, objects, path_lists
from haprion.cli import network_apply, objects_apply

BAD_UTF8 = b"first: 1\nsecond: \xff\n"
BAD_YAML = b"first: 1\nsecond: [unclosed\n"
DUPLICATE = b"first: 1\nsecond: 2\nfirst: 3\n"


def through_files(read: Callable[[Path], object]) -> Callable[[bytes], object]:
    def run(content: bytes) -> object:
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "file.yaml"
            path.write_bytes(content)
            return read(path)

    return run


def network(content: bytes) -> object:
    return managed_network.load_document(
        content, ownership_vip="192.0.2.20", location="managed/network.yaml"
    )


READERS: dict[str, Callable[[bytes], object]] = {
    "network apply": through_files(network_apply.read_file),
    "managed network": network,
    "cluster settings": cluster_settings.load_document,
    "path list snapshot": path_lists.load_snapshot,
    "objects": lambda content: objects._document(content, "shop.yaml"),
    "objects apply": through_files(lambda path: objects_apply.read_files([str(path)])),
}


class EveryReaderNamesTheLine(unittest.TestCase):
    def test_bytes_that_are_not_utf8_name_their_line(self) -> None:
        for reader, read in READERS.items():
            with (
                self.subTest(reader=reader),
                self.assertRaisesRegex(Exception, r"not UTF-8 text at line 2"),
            ):
                read(BAD_UTF8)

    def test_a_yaml_error_names_its_line_and_what_was_found(self) -> None:
        for reader in ("managed network", "cluster settings", "path list snapshot"):
            with (
                self.subTest(reader=reader),
                self.assertRaisesRegex(Exception, r"not valid YAML at line \d+: "),
            ):
                READERS[reader](BAD_YAML)

    def test_a_key_given_twice_says_so(self) -> None:
        for reader in ("managed network", "cluster settings", "path list snapshot"):
            with (
                self.subTest(reader=reader),
                self.assertRaisesRegex(Exception, r"not valid YAML at line 3: .*second time"),
            ):
                READERS[reader](DUPLICATE)
