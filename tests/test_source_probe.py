"""The package sources are tried before the setup changes anything (26-12-04).

A repository that did not answer was found half way: on the manager after
step 1's accounts, directories and repositories, on a node after its
accounts. `probe_sources` asks apt itself, against a source list and list
directory of its own, and `require_sources` (a node) and
`setup_check_sources` (haprion-setup) stop on what it found. apt is a stub
here; the install test asks the real repositories.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from haprion.haproxy_versions import FLOOR

BASE = Path(__file__).resolve().parents[1]
INSTALL = BASE / "install"
NODE_LIB = INSTALL / "node-lib.sh"
LIB = INSTALL / "lib.sh"
SETUP = INSTALL / "setup.sh"

#
# apt-get records its arguments and keeps the probe's list directory and
# settings for the test to read; apt-cache madison answers from $OFFERED, one
# `package|version|source` a line; dpkg-query from $INSTALLED, `package=version`.
#
STUBS = (
    'apt-get() { printf "%s\\n" "$@" > "$CALLS"; '
    'local next=""; for a in "$@"; do '
    '[[ "$next" == c ]] && cp "$a" "$CALLS.conf"; '
    '[[ "$a" == Dir::State::Lists=* ]] && echo "${a#*=}" > "$CALLS.lists"; '
    '[[ "$a" == Dir::Etc::SourceParts=* ]] && cat "${a#*=}"/* > "$CALLS.sources"; '
    'next=""; [[ "$a" == -c ]] && next=c; done; '
    'printf "%s\\n" "$UPDATE_LOG"; }; '
    'apt-cache() { local package="${!#}" line; '
    'while IFS= read -r line; do [[ -n "$line" ]] || continue; '
    'IFS="|" read -r p v s <<<"$line"; [[ "$p" == "$package" ]] || continue; '
    'echo "  $p | $v | $s Packages"; done <<<"$OFFERED"; }; '
    'dpkg-query() { local package="${!#}" line; '
    'for line in $INSTALLED; do [[ "${line%%=*}" == "$package" ]] && { echo "${line#*=}"; return 0; }; done; '
    "return 1; }; "
    'pg_lsclusters() { printf "%s" "$CLUSTERS"; }; '
    "chown() { :; }; "
)

PPA = "https://ppa.launchpadcontent.net/vbernat/haproxy-3.4/ubuntu"
PDNS = "https://repo.powerdns.com/ubuntu resolute-dnsdist-21/main amd64"
HAPRION = "https://haprion.example/haprion"


class Probe:
    """One run of probe_sources or require_sources in a scratch machine."""

    def __init__(self, case: unittest.TestCase, distribution: str = "ubuntu") -> None:
        self.work = Path(tempfile.mkdtemp())
        case.addCleanup(shutil.rmtree, self.work)
        self.calls = self.work / "apt-get"
        self.os_release = self.work / "os-release"
        self.os_release.write_text(
            "ID=ubuntu\nVERSION_CODENAME=resolute\n"
            if distribution == "ubuntu"
            else "ID=debian\nVERSION_CODENAME=trixie\n"
        )
        self.haprion_source = self.work / "haprion.sources"

    def with_haprion_source(self) -> None:
        self.haprion_source.write_text(
            f"Types: deb\nURIs: {HAPRION}\nSuites: ubuntu26.04\nComponents: main\n"
        )

    def run(
        self,
        command: str,
        role: str,
        *,
        offered: str = "",
        installed: str = "",
        clusters: str = "",
        update_log: str = "",
        library: Path = NODE_LIB,
    ) -> subprocess.CompletedProcess[str]:
        script = (
            f'source "{library}"; cd "{INSTALL}"; {STUBS}{command} "$1"; '
            'echo "asked=$PROBE_ASKED"; printf "P:%s\\n" "${PROBE_PROBLEMS[@]}"'
        )
        return subprocess.run(  # fixed interpreter, the repository's library
            ["/bin/bash", "-c", script, "bash", role],
            capture_output=True,
            text=True,
            check=False,
            env={
                **os.environ,
                "OS_RELEASE": str(self.os_release),
                "HAPRION_SOURCE": str(self.haprion_source),
                "CALLS": str(self.calls),
                "OFFERED": offered,
                "INSTALLED": installed,
                "CLUSTERS": clusters,
                "UPDATE_LOG": update_log,
            },
        )

    def problems(self, done: subprocess.CompletedProcess[str]) -> list[str]:
        return [line[2:] for line in done.stdout.splitlines() if line.startswith("P:") and line[2:]]

    def asked(self, done: subprocess.CompletedProcess[str]) -> int:
        found = re.search(r"^asked=(\d+)$", done.stdout, re.MULTILINE)
        assert found, done.stdout + done.stderr
        return int(found.group(1))


EVERYTHING = "\n".join(
    (
        f"haproxy|{FLOOR}-1ppa1~resolute|{PPA} resolute/main amd64",
        f"dnsdist|2.1.4-1pdns.ubuntu26.04|{PDNS}",
        f"haprion-cli|1.3.8|{HAPRION} ubuntu26.04/main amd64",
        f"haprion-node|1.3.8|{HAPRION} ubuntu26.04/main amd64",
        "postgresql-18|18.1-1.pgdg13+1|https://apt.postgresql.org/pub/repos/apt trixie-pgdg/main amd64",
    )
)


class WhatIsAsked(unittest.TestCase):
    def test_a_new_manager_asks_haproxy_dnsdist_and_haprion(self) -> None:
        probe = Probe(self)
        probe.with_haprion_source()
        done = probe.run("probe_sources", "manager", offered=EVERYTHING)

        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(probe.asked(done), 3)
        self.assertEqual(probe.problems(done), [])
        sources = Path(str(probe.calls) + ".sources").read_text()
        self.assertIn(f"URIs: {PPA}\n", sources)
        self.assertIn("https://repo.powerdns.com/ubuntu resolute-dnsdist-21 main", sources)
        self.assertIn(f"URIs: {HAPRION}\n", sources)

    def test_a_machine_with_everything_installed_asks_nothing(self) -> None:
        probe = Probe(self)
        done = probe.run(
            "probe_sources",
            "node",
            installed=f"haproxy={FLOOR}-1ppa1~resolute dnsdist=2.1.4-1pdns.ubuntu26.04",
        )

        self.assertEqual(probe.asked(done), 0)
        self.assertFalse(probe.calls.exists(), "apt was asked with nothing to ask")

    def test_haproxy_below_the_floor_is_asked_for_again(self) -> None:
        probe = Probe(self)
        done = probe.run(
            "probe_sources",
            "node",
            installed="haproxy=3.4.6-1ppa1~resolute dnsdist=2.1.4-1",
            offered=EVERYTHING,
        )

        self.assertEqual(probe.asked(done), 1)
        self.assertIn(f"URIs: {PPA}\n", Path(str(probe.calls) + ".sources").read_text())

    def test_a_node_asks_for_its_own_package(self) -> None:
        probe = Probe(self)
        probe.with_haprion_source()
        done = probe.run(
            "probe_sources",
            "node",
            installed=f"haproxy={FLOOR}-1 dnsdist=2.1.4-1",
            offered=f"haprion-cli|1.3.8|{HAPRION} ubuntu26.04/main amd64",
        )

        self.assertEqual(probe.asked(done), 1)
        self.assertEqual(
            probe.problems(done),
            [
                f"{HAPRION} did not answer with haprion-node",
                "apt fetched no list from it",
                f"check that this machine reaches {HAPRION} (a firewall, a proxy in apt's "
                "settings, DNS), then run this again",
            ],
        )

    def test_the_postgresql_project_on_a_debian_manager_without_a_database(self) -> None:
        probe = Probe(self, "debian")
        done = probe.run(
            "probe_sources",
            "manager",
            installed=f"haproxy={FLOOR}-1 dnsdist=2.1.4-1",
            offered=EVERYTHING,
        )

        self.assertEqual(probe.asked(done), 1)
        sources = Path(str(probe.calls) + ".sources").read_text()
        self.assertIn(
            "URIs: https://apt.postgresql.org/pub/repos/apt\nSuites: trixie-pgdg\n", sources
        )

    def test_not_where_a_database_runs_nor_on_a_node(self) -> None:
        installed = f"haproxy={FLOOR}-1 dnsdist=2.1.4-1"
        for role, clusters in (("manager", "18 main 5432 online x\n"), ("node", "")):
            with self.subTest(role=role):
                probe = Probe(self, "debian")
                done = probe.run("probe_sources", role, installed=installed, clusters=clusters)
                self.assertEqual(probe.asked(done), 0)


class TheMachineIsNotTouched(unittest.TestCase):
    def test_apt_reads_only_the_probes_own_sources_and_lists(self) -> None:
        probe = Probe(self)
        probe.run("probe_sources", "manager", offered=EVERYTHING)

        arguments = probe.calls.read_text().splitlines()
        self.assertIn("Dir::Etc::SourceList=/dev/null", arguments)
        lists = Path(str(probe.calls) + ".lists").read_text().strip()
        self.assertNotEqual(lists, "/var/lib/apt/lists")
        self.assertFalse(Path(lists).exists(), "the probe's directory was left behind")
        self.assertIn("update", arguments)

    def test_the_hooks_an_update_runs_are_cleared(self) -> None:
        probe = Probe(self)
        probe.run("probe_sources", "manager", offered=EVERYTHING)

        conf = Path(str(probe.calls) + ".conf").read_text()
        for hook in ("Pre-Invoke", "Post-Invoke", "Post-Invoke-Success"):
            self.assertIn(f"#clear APT::Update::{hook};", conf)


class WhatIsSaid(unittest.TestCase):
    def test_a_source_that_did_not_answer_is_named_with_apts_reason(self) -> None:
        probe = Probe(self)
        done = probe.run(
            "probe_sources",
            "manager",
            installed="dnsdist=2.1.4-1",
            update_log=f"W: Failed to fetch {PPA}/dists/resolute/InRelease  503  Service Unavailable",
        )

        self.assertEqual(
            probe.problems(done)[:2],
            [
                f"{PPA} did not answer with HAProxy {FLOOR} or newer",
                f"Failed to fetch {PPA}/dists/resolute/InRelease  503  Service Unavailable",
            ],
        )

    def test_a_source_without_the_version_says_what_it_offers(self) -> None:
        probe = Probe(self)
        done = probe.run(
            "probe_sources",
            "manager",
            installed="dnsdist=2.1.4-1",
            offered=f"haproxy|3.4.7-1ppa1~resolute|{PPA} resolute/main amd64",
        )

        self.assertEqual(
            probe.problems(done)[:2],
            [f"{PPA} offers no HAProxy {FLOOR} or newer", "it offers 3.4.7-1ppa1~resolute"],
        )

    def test_dnsdist_must_be_the_2_1_series(self) -> None:
        probe = Probe(self)
        done = probe.run(
            "probe_sources",
            "manager",
            installed=f"haproxy={FLOOR}-1",
            offered=f"dnsdist|1.9.10-1pdns|{PDNS}",
        )

        self.assertEqual(
            probe.problems(done)[0], "https://repo.powerdns.com/ offers no dnsdist 2.1"
        )


class WhereItStops(unittest.TestCase):
    def test_a_node_step_names_every_problem_and_stops(self) -> None:
        probe = Probe(self)
        done = probe.run("require_sources", "node")

        self.assertEqual(done.returncode, 1)
        self.assertEqual(done.stderr.count("ERROR: "), 2, done.stderr)
        self.assertEqual(done.stderr.count("WHY: "), 2)
        self.assertEqual(done.stderr.count("TODO: "), 2)

    def test_a_node_step_that_finds_nothing_goes_on(self) -> None:
        probe = Probe(self)
        done = probe.run("require_sources", "node", offered=EVERYTHING)

        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("ok       2 package sources answered", done.stdout)

    def test_haprion_setup_lists_them_with_its_other_problems(self) -> None:
        probe = Probe(self)
        done = probe.run(
            f'source "{SETUP}"; setup_check_sources manager; setup_report_problems; :',
            "",
            library=LIB,
        )

        self.assertIn("haprion-setup changed nothing: 2 things need fixing first.", done.stdout)
        self.assertIn(f"What is wrong:  {PPA} did not answer with HAProxy {FLOOR}", done.stdout)

    def test_each_runs_before_the_first_change(self) -> None:
        prepare = (INSTALL / "04-node-prepare").read_text()
        self.assertLess(
            prepare.index("require_sources node"), prepare.index('step "Service accounts"')
        )
        setup = (INSTALL / "haprion-setup").read_text()
        report = setup.index("setup_report_problems ||", setup.index("setup_check_sources"))
        self.assertLess(report, setup.index("./01-manager-prepare"))


class TheSourcesAreTheDocumentsAndTheSteps(unittest.TestCase):
    """The probe's sources, the steps' and install.md's table say the same hosts."""

    def test_the_postgresql_major_is_the_one_the_step_installs(self) -> None:
        lib = NODE_LIB.read_text()
        step = (INSTALL / "platform" / "ensure-postgresql").read_text()
        probed = re.search(r"^PROBE_PG_MAJOR=(\d+)$", lib, re.MULTILINE)
        installed = re.search(r"^PG_MAJOR=(\d+)$", step, re.MULTILINE)
        assert probed and installed
        self.assertEqual(probed.group(1), installed.group(1))

    def test_every_probed_host_is_in_the_table_of_what_the_machines_reach(self) -> None:
        document = (BASE / "docs" / "install.md").read_text()
        section = document.split("### What the machines must reach", 1)[1]
        table = next(part for part in section.split("\n\n") if part.startswith("| From"))
        lib = NODE_LIB.read_text()
        for host in (
            "ppa.launchpadcontent.net",
            "haproxy.debian.net",
            "repo.powerdns.com",
            "apt.postgresql.org",
        ):
            with self.subTest(host=host):
                self.assertIn(host, lib)
                self.assertIn(f"`{host}`", table)
        self.assertIn("`haprion.github.io`", table)


if __name__ == "__main__":
    unittest.main()
