"""The package sources are tried before the setup changes anything (26-12-04).

A repository that did not answer was found half way: on the manager after
step 1's accounts, directories and repositories, on a node after its
accounts. `probe_sources` asks apt itself, against a source list and list
directory of its own, and `require_sources` (a node) and
`setup_check_sources` (haprion-setup) stop on what it found. Haprion's own
source only gives a note: no step fetches from it (review 26-12-04, P2-2).
apt is a stub here; the install test asks the real repositories.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from haprion.haproxy_versions import BRANCH, FLOOR

BASE = Path(__file__).resolve().parents[1]
INSTALL = BASE / "install"
NODE_LIB = INSTALL / "node-lib.sh"
LIB = INSTALL / "lib.sh"
SETUP = INSTALL / "setup.sh"

#
# apt-get records its arguments and keeps the probe's list directory and
# settings for the test to read; apt-cache policy answers $PG_CANDIDATE, and
# madison from $OFFERED, one `package|version|source` a line; dpkg-query from
# $INSTALLED, `package=version`.
#
STUBS = (
    'apt-get() { printf "%s\\n" "$@" > "$CALLS"; '
    'local next=""; for a in "$@"; do '
    '[[ "$next" == c ]] && cp "$a" "$CALLS.conf"; '
    '[[ "$a" == Dir::State::Lists=* ]] && echo "${a#*=}" > "$CALLS.lists"; '
    '[[ "$a" == Dir::Etc::SourceParts=* ]] && cat "${a#*=}"/* > "$CALLS.sources"; '
    'next=""; [[ "$a" == -c ]] && next=c; done; '
    'printf "%s\\n" "$UPDATE_LOG"; }; '
    'apt-cache() { if [[ " $* " == *" policy "* ]]; then echo "  Candidate: $PG_CANDIDATE"; '
    "return 0; fi; "
    'local package="${!#}" line; '
    'while IFS= read -r line; do [[ -n "$line" ]] || continue; '
    'IFS="|" read -r p v s <<<"$line"; [[ "$p" == "$package" ]] || continue; '
    'echo "  $p | $v | $s Packages"; done <<<"$OFFERED"; }; '
    'dpkg-query() { local package="${!#}" line; '
    'for line in $INSTALLED; do [[ "${line%%=*}" == "$package" ]] && '
    '{ echo "${line#*=}"; return 0; }; done; '
    "return 1; }; "
    'pg_lsclusters() { printf "%s" "$CLUSTERS"; }; '
    "chown() { :; }; "
)

PPA = f"https://ppa.launchpadcontent.net/vbernat/haproxy-{BRANCH}/ubuntu"
PDNS = "https://repo.powerdns.com/ubuntu resolute-dnsdist-21/main amd64"
HAPRION = "https://haprion.example/haprion"
MIRROR = "https://mirror.example/haprion"
INSTALLED_ALL = f"haproxy={FLOOR}-1 dnsdist=2.1.4-1"


class Probe:
    """One run of probe_sources or require_sources in a scratch machine."""

    def __init__(self, case: unittest.TestCase, distribution: str = "ubuntu") -> None:
        self.work = Path(tempfile.mkdtemp())
        case.addCleanup(shutil.rmtree, self.work)
        self.calls = self.work / "apt-get"
        self.tmp = self.work / "tmp"
        self.tmp.mkdir()
        self.os_release = self.work / "os-release"
        self.os_release.write_text(
            "ID=ubuntu\nVERSION_CODENAME=resolute\n"
            if distribution == "ubuntu"
            else "ID=debian\nVERSION_CODENAME=trixie\n"
        )
        self.haprion_source = self.work / "haprion.sources"

    def with_haprion_source(self, *uris: str) -> None:
        self.haprion_source.write_text(
            "".join(
                f"Types: deb\nURIs: {uri}\nSuites: ubuntu26.04\nComponents: main\n\n"
                for uri in (uris or (HAPRION,))
            )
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
        pg_candidate: str = "18.1-1.pgdg",
        install: Path = INSTALL,
        apt_get: str = "",
    ) -> subprocess.CompletedProcess[str]:
        script = (
            f'source "{library}"; cd "{install}"; {STUBS}{apt_get}{command} "$1"; '
            'echo "asked=$PROBE_ASKED"; printf "P:%s\\n" "${PROBE_PROBLEMS[@]}"; '
            'printf "N:%s\\n" "${PROBE_NOTES[@]}"'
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
                "PG_CANDIDATE": pg_candidate,
                "TMPDIR": str(self.tmp),
            },
        )

    @staticmethod
    def problems(done: subprocess.CompletedProcess[str]) -> list[str]:
        return [line[2:] for line in done.stdout.splitlines() if line.startswith("P:") and line[2:]]

    @staticmethod
    def notes(done: subprocess.CompletedProcess[str]) -> list[str]:
        return [line[2:] for line in done.stdout.splitlines() if line.startswith("N:") and line[2:]]

    @staticmethod
    def asked(done: subprocess.CompletedProcess[str]) -> int:
        found = re.search(r"^asked=(\d+)$", done.stdout, re.MULTILINE)
        assert found, done.stdout + done.stderr
        return int(found.group(1))

    def sources(self) -> str:
        return Path(str(self.calls) + ".sources").read_text()

    def left_behind(self) -> list[str]:
        return sorted(path.name for path in self.tmp.iterdir())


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
        self.assertEqual((probe.problems(done), probe.notes(done)), ([], []))
        sources = probe.sources()
        self.assertIn(f"URIs: {PPA}\n", sources)
        self.assertIn("https://repo.powerdns.com/ubuntu resolute-dnsdist-21 main", sources)
        self.assertIn(f"URIs: {HAPRION}\n", sources)

    def test_a_machine_with_everything_installed_asks_nothing(self) -> None:
        probe = Probe(self)
        done = probe.run("probe_sources", "node", installed=INSTALLED_ALL)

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
        # On the branch it runs, as ensure_haproxy does.
        self.assertIn("vbernat/haproxy-3.4/ubuntu\n", probe.sources())

    def test_haproxy_on_a_new_machine_is_asked_for_from_the_newer_branch(self) -> None:
        probe = Probe(self)
        done = probe.run("probe_sources", "node", installed="dnsdist=2.1.4-1", offered=EVERYTHING)

        self.assertEqual(probe.asked(done), 1)
        self.assertIn(f"URIs: {PPA}\n", probe.sources())

    def test_the_postgresql_project_where_the_lists_offer_no_18_and_nothing_runs(self) -> None:
        probe = Probe(self, "debian")
        done = probe.run(
            "probe_sources",
            "manager",
            installed=INSTALLED_ALL,
            offered=EVERYTHING,
            pg_candidate="(none)",
        )

        self.assertEqual(probe.asked(done), 1)
        self.assertIn(
            "URIs: https://apt.postgresql.org/pub/repos/apt\nSuites: trixie-pgdg\n", probe.sources()
        )

    def test_not_on_ubuntu_whose_lists_are_merely_empty_before_the_update(self) -> None:
        """Re-review 26-12-04: Ubuntu 26.04 has 18; step 1 updates its lists first."""

        probe = Probe(self)
        done = probe.run("probe_sources", "manager", installed=INSTALLED_ALL, pg_candidate="(none)")

        self.assertEqual(probe.asked(done), 0)

    def test_not_where_a_database_runs_where_the_lists_offer_it_nor_on_a_node(self) -> None:
        for role, clusters, candidate in (
            ("manager", "18 main 5432 online x\n", "(none)"),
            ("manager", "", "18.1-1"),
            ("node", "", "(none)"),
        ):
            with self.subTest(role=role, clusters=clusters, candidate=candidate):
                probe = Probe(self, "debian")
                done = probe.run(
                    "probe_sources",
                    role,
                    installed=INSTALLED_ALL,
                    clusters=clusters,
                    pg_candidate=candidate,
                )
                self.assertEqual(probe.asked(done), 0)


class HaprionsOwnSourceIsANote(unittest.TestCase):
    """No step fetches from it; a node restore installs from its archive on purpose."""

    def test_silence_there_is_a_note_not_a_problem(self) -> None:
        probe = Probe(self)
        probe.with_haprion_source()
        done = probe.run("probe_sources", "node", installed=INSTALLED_ALL)

        self.assertEqual(probe.asked(done), 1)
        self.assertEqual(probe.problems(done), [])
        self.assertEqual(
            probe.notes(done),
            [
                f"{HAPRION} did not answer with haprion-node, so updates of Haprion will not "
                "reach this machine from it"
            ],
        )

    def test_a_node_step_says_it_and_goes_on(self) -> None:
        probe = Probe(self)
        probe.with_haprion_source()
        done = probe.run("require_sources", "node", installed=INSTALLED_ALL)

        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(f"WARNING: {HAPRION} did not answer with haprion-node", done.stderr)

    def test_any_of_its_addresses_answers_for_it(self) -> None:
        probe = Probe(self)
        probe.with_haprion_source(HAPRION, MIRROR)
        done = probe.run(
            "probe_sources",
            "manager",
            installed=INSTALLED_ALL,
            offered=f"haprion-cli|1.3.8|{MIRROR} ubuntu26.04/main amd64",
        )

        self.assertEqual(probe.notes(done), [])


class TheMachineIsNotTouched(unittest.TestCase):
    def test_apt_reads_only_the_probes_own_sources_and_lists(self) -> None:
        probe = Probe(self)
        probe.run("probe_sources", "manager", offered=EVERYTHING)

        arguments = probe.calls.read_text().splitlines()
        self.assertIn("Dir::Etc::SourceList=/dev/null", arguments)
        lists = Path(str(probe.calls) + ".lists").read_text().strip()
        self.assertTrue(lists.startswith(str(probe.tmp)), lists)
        self.assertIn("update", arguments)

    def test_the_hooks_an_update_runs_are_cleared(self) -> None:
        probe = Probe(self)
        probe.run("probe_sources", "manager", offered=EVERYTHING)

        conf = Path(str(probe.calls) + ".conf").read_text()
        for hook in ("Pre-Invoke", "Post-Invoke", "Post-Invoke-Success"):
            self.assertIn(f"#clear APT::Update::{hook};", conf)

    def test_its_directory_goes_whether_it_ends_or_is_cut_short(self) -> None:
        """Review 26-12-04, P3-3: only the finished probe cleaned up after itself."""

        for apt_get, code in (("", 0), ("apt-get() { exit 3; }; ", 3)):
            with self.subTest(cut_short=bool(apt_get)):
                probe = Probe(self)
                done = probe.run("probe_sources", "manager", apt_get=apt_get)
                self.assertEqual(done.returncode, code, done.stderr)
                self.assertEqual(probe.left_behind(), [])

    def test_a_callers_own_trap_is_put_back(self) -> None:
        probe = Probe(self)
        done = probe.run(
            "trap 'echo mine' TERM; probe_sources manager; trap -p TERM; :", "", offered=EVERYTHING
        )

        self.assertIn("trap -- 'echo mine' SIGTERM", done.stdout)

    def test_it_leaves_no_trap_behind(self) -> None:
        probe = Probe(self)
        done = probe.run("probe_sources manager; trap -p; :", "", offered=EVERYTHING)

        self.assertNotIn("EXIT", done.stdout)
        self.assertNotIn("TERM", done.stdout)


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
            probe.problems(done),
            [
                f"{PPA} did not answer with HAProxy {FLOOR} or newer",
                f"Failed to fetch {PPA}/dists/resolute/InRelease  503  Service Unavailable",
                f"check that this machine reaches {PPA} (a firewall, a proxy in apt's settings, "
                "DNS), then run this again",
            ],
        )

    def test_a_signature_apt_could_not_check_is_not_called_unreachable(self) -> None:
        """Review 26-12-04, P3-1."""

        probe = Probe(self)
        done = probe.run(
            "probe_sources",
            "manager",
            installed="dnsdist=2.1.4-1",
            update_log=(
                f"E: The repository '{PPA} resolute InRelease' is not signed. "
                "NO_PUBKEY 4F4EA0AAE5267A6C"
            ),
        )

        problems = probe.problems(done)
        self.assertEqual(problems[0], f"{PPA} answered, and apt could not check its signature")
        self.assertIn("NO_PUBKEY", problems[1])
        self.assertIn("reinstall haprion-ui", problems[2])
        self.assertNotIn("reaches", problems[2])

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


class AKeyMissingFromBesideTheSteps(unittest.TestCase):
    """Review 26-12-04, P3-2: `readlink -f ""` answered the working directory, and the probe went on."""

    def copy_without(self, name: str) -> Path:
        work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, work)
        install = work / "install"
        shutil.copytree(INSTALL, install, symlinks=True)
        shutil.rmtree(work / "install" / "apt-keys")
        keys = install / "apt-keys"
        keys.mkdir()
        for found in (INSTALL / "apt-keys").iterdir():
            if found.name != name:
                shutil.copy(found, keys / found.name)
        return install

    def test_haproxys_is_named_as_the_package_s_fault(self) -> None:
        install = self.copy_without("haproxy-ubuntu-ppa.asc")
        probe = Probe(self)
        done = probe.run(
            "probe_sources",
            "node",
            installed="dnsdist=2.1.4-1",
            install=install,
            library=install / "node-lib.sh",
        )

        self.assertEqual(
            probe.problems(done),
            [
                "the HAProxy repository's key haproxy-ubuntu-ppa.asc is not beside the installation "
                "steps",
                "the steps check the repository against the key their package carries",
                "reinstall the package: apt install --reinstall haprion-node, then run this again",
            ],
        )
        self.assertNotIn("ERROR", done.stderr)

    def test_dnsdists_too(self) -> None:
        install = self.copy_without("powerdns-dnsdist.asc")
        probe = Probe(self)
        done = probe.run(
            "probe_sources",
            "manager",
            installed=f"haproxy={FLOOR}-1",
            install=install,
            library=install / "node-lib.sh",
        )

        self.assertEqual(
            probe.problems(done)[0],
            "dnsdist's repository key powerdns-dnsdist.asc is not beside the installation steps",
        )
        self.assertEqual(probe.asked(done), 0)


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
        probe.with_haprion_source()
        done = probe.run(
            f'source "{SETUP}"; setup_check_sources manager; setup_report_problems || :; '
            'printf "NOTE:%s\\n" "${SETUP_NOTES[@]}"; :',
            "",
            library=LIB,
        )

        self.assertIn("haprion-setup changed nothing: 2 things need fixing first.", done.stdout)
        self.assertIn(f"What is wrong:  {PPA} did not answer with HAProxy {FLOOR}", done.stdout)
        self.assertIn(f"NOTE:{HAPRION} did not answer with haprion-cli", done.stdout)

    def test_each_runs_before_the_first_change(self) -> None:
        prepare = (INSTALL / "04-node-prepare").read_text()
        self.assertLess(
            prepare.index("require_sources node"), prepare.index('step "Service accounts"')
        )
        setup = (INSTALL / "haprion-setup").read_text()
        report = setup.index("setup_report_problems ||", setup.index("setup_check_sources"))
        self.assertLess(report, setup.index("./01-manager-prepare"))


class TheSourcesAreTheDocumentsAndTheSteps(unittest.TestCase):
    """The probe and the steps ask one predicate per source; install.md's table names the hosts."""

    def test_the_steps_ask_the_probes_questions(self) -> None:
        lib = NODE_LIB.read_text()
        ensure_haproxy = lib.split("\nensure_haproxy() {", 1)[1].split("\n}\n", 1)[0]
        self.assertIn('if ! haproxy_wanted "$installed"; then', ensure_haproxy)
        postgresql = (INSTALL / "platform" / "ensure-postgresql").read_text()
        self.assertIn("if pgdg_wanted; then", postgresql)
        self.assertNotRegex(postgresql, r"^PG_MAJOR=", "one PostgreSQL major, node-lib.sh's")
        self.assertEqual(re.findall(r"^PG_MAJOR=(\d+)$", lib, re.MULTILINE), ["18"])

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
