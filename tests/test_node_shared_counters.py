"""Whether a node's HAProxy keeps its counters across a reload (N3, 2026-10-09).

A reload starts `Uptime_sec` from nought whether or not `shm-stats-file` is in
use, so the node says which it is, read from what runs: the path the running
release's `global` names, and whether HAProxy's worker has that file mapped
shared. The functions are extracted from `install/node/haprion-node-status`
verbatim, as `test_node_runtime_stat` does, because the script is installed on
the nodes rather than imported.

The mapping lines are in the form measured on 3.4.6 (`/proc/<pid>/maps` of a
worker with the directive set, 2026-10-09).
"""

from __future__ import annotations

import re
import shutil
import struct
import tempfile
import unittest
from pathlib import Path
from typing import Any

SCRIPT = Path(__file__).resolve().parents[1] / "install" / "node" / "haprion-node-status"
PART = re.compile(r"^SHM_STATS_FILE = .*?(?=^#\n# A pool's own row)", re.DOTALL | re.MULTILINE)

SHM = "/run/haproxy/stats.shm"


def head(*pids: int, minor: int = 2) -> bytes:
    """The head of a shared counters file these workers count in, as 3.4.11 writes it."""

    places = [*pids, *[0] * (64 - len(pids))]
    return struct.pack("=BB22x", 1, minor) + b"".join(struct.pack("=iI", pid, 7) for pid in places)


MAPPED = (
    "5d1c2a000000-5d1c2a0b2000 r--p 00000000 fd:00 1048601                    /usr/sbin/haproxy\n"
    "73fcbdc79000-73fcbdc89000 rw-s 00000000 00:01 6092                       "
    "[anon_shmem:errors:startup_logs]\n"
    f"73fcbccf2000-73fcbce00000 rw-s 00000000 00:2c 3393728                    {SHM}\n"
)
UNMAPPED = MAPPED.splitlines(keepends=True)[0]

CORE = """global
    log /dev/log local0
    chroot /var/lib/haproxy
    shm-stats-file {path}
    default-path config

defaults
    mode http
"""


class WhatTheNodeSaysAboutItsCounters(unittest.TestCase):
    def setUp(self) -> None:
        found = PART.search(SCRIPT.read_text())
        assert found, "the function is no longer where the test extracts it from"
        namespace: dict[str, Any] = {"re": re, "Path": Path, "struct": struct, "Any": Any}
        exec(found.group(0), namespace)  # noqa: S102 - the file under test, read from disk
        self.path = namespace["shm_stats_path"]
        self.shared = namespace["shared_counters"]
        self.file = namespace["counters_file"]
        self.without = namespace["without_counters"]
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)

    def node(
        self,
        config: str | None,
        maps: str | None,
        pid: int = 4242,
        file: bytes | None = None,
        *,
        ask: Any = None,
    ) -> Any:
        """What the node says, with `SHM` standing for a file that holds `file`."""

        shm = self.root / "stats.shm"
        shm.write_bytes(head(4242) if file is None else file)
        config = config and config.replace(SHM, str(shm))
        maps = maps and maps.replace(SHM, str(shm))
        root = Path(tempfile.mkdtemp(dir=self.root))
        release = root / "releases" / "20261009-080943"
        release.mkdir(parents=True, exist_ok=True)
        if config is not None:
            (release / "haproxy.cfg").write_text(config)
        if maps is not None:
            (root / "proc" / str(pid)).mkdir(parents=True)
            (root / "proc" / str(pid) / "maps").write_text(maps)
        return (ask or self.shared)(pid, release / "RELEASE", root / "proc")

    def test_the_worker_holding_the_named_file_keeps_its_counters(self) -> None:
        self.assertIs(self.node(CORE.format(path=SHM), MAPPED), True)

    def test_a_file_the_worker_mapped_and_refused_is_no(self) -> None:
        """Another branch of HAProxy made it: mapped, and no place in it (3.4.11, 3.5.2)."""

        config = CORE.format(path=SHM)

        self.assertIs(self.node(config, MAPPED, file=head(17, 23, minor=3)), False)
        self.assertIs(self.node(config, MAPPED, file=head(17, 4242, minor=3)), True)

    def test_a_refused_file_is_told_from_one_not_in_use(self) -> None:
        """Only a worker that refused the file answers with counters that are not its own."""

        config, removed = CORE.format(path=SHM), MAPPED.replace(SHM, f"{SHM} (deleted)")
        for expected, asked in (
            ("used", (config, MAPPED, 4242, None)),
            ("refused", (config, MAPPED, 4242, head(17, minor=3))),
            ("refused", (config, removed, 4242, None)),
            ("none", (config, UNMAPPED, 4242, None)),
            ("none", (CORE.replace("    shm-stats-file {path}\n", ""), MAPPED, 4242, None)),
            (None, (None, MAPPED, 4242, None)),
        ):
            with self.subTest(expected, asked=asked[1:]):
                self.assertEqual(self.node(*asked, ask=self.file), expected)

    def test_its_counters_are_given_as_unknown_and_the_rest_as_it_is(self) -> None:
        stats = {
            "frontends": [{"frontend": "web", "status": "OPEN", "counters": {"stot": 7}}],
            "servers": [
                {"backend": "web", "server": "s1", "status": "UP", "counters": {"stot": 7}}
            ],
        }

        given = self.without(stats)

        self.assertEqual(given["frontends"][0]["counters"], {"stot": None})
        self.assertEqual(given["servers"][0]["counters"], {"stot": None})
        self.assertEqual(given["servers"][0]["status"], "UP")

    def test_a_file_without_its_head_is_unknown(self) -> None:
        self.assertIsNone(self.node(CORE.format(path=SHM), MAPPED, file=b"\x01\x02"))

    def test_no_directive_means_no(self) -> None:
        self.assertIs(self.node(CORE.replace("    shm-stats-file {path}\n", ""), MAPPED), False)

    def test_a_directive_the_running_worker_did_not_take_is_no(self) -> None:
        """Written but not in force, e.g. before the reload that reads it."""

        self.assertIs(self.node(CORE.format(path=SHM), UNMAPPED), False)

    def test_a_different_file_mapped_is_no(self) -> None:
        self.assertIs(self.node(CORE.format(path="/run/haproxy/other.shm"), MAPPED), False)

    def test_what_cannot_be_read_is_unknown_not_no(self) -> None:
        self.assertIsNone(self.node(CORE.format(path=SHM), None))
        self.assertIsNone(self.node(None, MAPPED))
        self.assertIsNone(self.shared(None, self.root / "RELEASE", self.root / "proc"))
        self.assertIsNone(self.shared(4242, None, self.root / "proc"))

    def test_the_line_counts_without_indentation(self) -> None:
        """HAProxy reads none, and takes the keyword under `global` alone (3.4.11, 3.5.2)."""

        self.assertEqual(self.path(CORE.format(path=SHM).replace("    ", "")), SHM)
        self.assertIsNone(self.path(CORE.replace("    shm-stats", "    # shm-stats")))

    def test_a_relative_path_is_the_masters_working_directory(self) -> None:
        """systemd starts HAProxy in `/`; measured that the name is opened relative to it."""

        self.assertEqual(self.path(CORE.format(path="stats.shm")), "/stats.shm")
        self.assertEqual(self.path(CORE.format(path=SHM)), SHM)

    def test_a_trailing_comment_is_not_part_of_the_path(self) -> None:
        self.assertEqual(self.path(CORE.format(path=f"{SHM}  # carried over reloads")), SHM)
