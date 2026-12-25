"""The installers' shared shell functions, run by bash as the installers run them."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from haprion.haproxy_versions import BRANCH

BASE = Path(__file__).resolve().parents[1]
LIB = BASE / "install" / "lib.sh"


def stamp(days_ago: float) -> str:
    return time.strftime("%Y%m%d-%H%M%S", time.localtime(time.time() - days_ago * 86400))


class RollbackCopies(unittest.TestCase):
    """`.replaced-` copies are kept 30 days; the newest per file always stays."""

    def setUp(self) -> None:
        self.work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.work)
        self.file = self.work / "node.conf"
        self.file.write_text("same\n")

    def copy(self, days_ago: float, path: Path | None = None) -> Path:
        copy = Path(f"{path or self.file}.replaced-{stamp(days_ago)}")
        copy.write_text("old\n")
        return copy

    def install_file(self, content: str = "same") -> str:
        owner = f"{os.getuid()}:{os.getgid()}"
        return subprocess.run(  # fixed interpreter, the repository's library
            [
                "/bin/bash",
                "-c",
                'source "$0"; install_file "$1" "$2" 600 "$3"',
                str(LIB),
                str(self.file),
                owner,
                content,
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout

    def left(self) -> list[str]:
        return sorted(path.name for path in self.work.iterdir())

    def test_copies_past_thirty_days_go_and_the_newest_stays(self) -> None:
        old, older, recent = self.copy(40), self.copy(60), self.copy(10)
        printed = self.install_file()
        self.assertEqual(self.left(), sorted(["node.conf", recent.name]))
        self.assertIn(f"pruned   {old}", printed)
        self.assertIn(f"pruned   {older}", printed)

    def test_the_newest_copy_stays_however_old(self) -> None:
        self.copy(90)
        newest = self.copy(40)
        self.install_file()
        self.assertEqual(self.left(), sorted(["node.conf", newest.name]))

    def test_a_write_prunes_too_and_keeps_the_copy_it_just_made(self) -> None:
        self.copy(40)
        self.copy(50)
        self.install_file("changed")
        names = self.left()
        self.assertEqual(len(names), 2, names)
        self.assertEqual(self.file.read_text(), "changed\n")

    def test_only_this_file_s_dated_copies_are_touched(self) -> None:
        other = self.copy(40, self.work / "node-installation.json")
        odd = self.work / "node.conf.replaced-by-hand"
        odd.write_text("kept\n")
        self.copy(40)
        self.copy(35)
        self.install_file()
        self.assertIn(other.name, self.left())
        self.assertIn(odd.name, self.left())


def run_lib(script: str, *args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # fixed interpreter, the repository's library
        ["/bin/bash", "-c", f'source "$0"; {script}', str(LIB), *args],
        capture_output=True,
        text=True,
        check=False,
        cwd=cwd,
    )


class ATableInUiToml(unittest.TestCase):
    """Review 26-10-24, 15-05: steps 13, 15 and 17 looked for their ui.toml table
    with a line match. `[oidc]  # comment` is a table it missed, and the step then
    added a second one, which the web refuses to start with."""

    def setUp(self) -> None:
        self.config = Path(tempfile.mkdtemp()) / "ui.toml"
        self.addCleanup(shutil.rmtree, self.config.parent)

    def ask(self, text: str, key: str = "public_key") -> tuple[int, str]:
        self.config.write_text(text)
        done = run_lib(
            'status=0; ui_toml_table "$1" oidc "$2" || status=$?; '
            'printf "%s %s" "$status" "$UI_TOML_VALUE"',
            str(self.config),
            key,
        )
        return done.returncode, done.stdout + done.stderr

    def test_the_table_is_found_however_it_is_written(self) -> None:
        for text in (
            '[oidc]  # the key the web seals with\npublic_key = "/etc/haprion/oidc-keys/a.pub"\n',
            '[ oidc ]\npublic_key = "/etc/haprion/oidc-keys/a.pub"\n',
            'oidc.public_key = "/etc/haprion/oidc-keys/a.pub"\n',
        ):
            with self.subTest(text=text):
                self.assertEqual(self.ask(text), (0, "0 /etc/haprion/oidc-keys/a.pub"))

    def test_a_table_without_the_key_and_no_table_are_told_apart(self) -> None:
        self.assertEqual(self.ask("[oidc]\nissuer = 1\n"), (0, "0 "))
        self.assertEqual(self.ask('[session]\nname = "oidc"\n# [oidc]\n'), (0, "1 "))

    def test_a_file_that_does_not_parse_stops_the_step(self) -> None:
        code, said = self.ask("[oidc\n")
        self.assertNotEqual(code, 0)
        self.assertIn("does not parse", said)

    def test_a_table_is_added_only_when_the_result_parses(self) -> None:
        added = (
            'install_file() { printf "%s\\n" "$4" > "$1"; }; '
            'add_ui_toml_table "$1" oidc "public_key = \\"$2\\""'
        )
        self.config.write_text('[session]\nname = "x"\n')
        done = run_lib(added, str(self.config), "/etc/haprion/oidc-keys/a.pub")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.ask(self.config.read_text()), (0, "0 /etc/haprion/oidc-keys/a.pub"))
        self.config.write_text('oidc.issuer = "x"\n')
        refused = run_lib(added, str(self.config), "/etc/haprion/oidc-keys/a.pub")
        self.assertNotEqual(refused.returncode, 0)
        self.assertEqual(self.config.read_text(), 'oidc.issuer = "x"\n')

    def test_no_step_finds_a_table_with_a_line_match(self) -> None:
        for step in ("13-platform-traffic-collector", "15-platform-dns-keys", "17-platform-oidc"):
            with self.subTest(step=step):
                text = (BASE / "install/platform" / step).read_text()
                self.assertNotIn("grep -Eq '^", text)
                self.assertIn("if ui_toml_table ", text)
                self.assertIn("add_ui_toml_table ", text)


class TheInterfacesHsts(unittest.TestCase):
    """Review 26-10-24, 09-03: HSTS added to the site by hand was lost at every
    update. It is HSTS= in ui-tls.conf, written as a snippet the site includes."""

    def snippet(self, value: str) -> subprocess.CompletedProcess[str]:
        return run_lib('hsts_snippet "$1"', value)

    def test_yes_sends_the_header_and_no_or_nothing_does_not(self) -> None:
        header = 'add_header Strict-Transport-Security "max-age=31536000" always;'
        self.assertIn(header, self.snippet("yes").stdout)
        for value in ("no", ""):
            with self.subTest(value=value):
                done = self.snippet(value)
                self.assertEqual(done.returncode, 0)
                self.assertNotIn("Strict-Transport-Security", done.stdout)
        self.assertNotEqual(self.snippet("maybe").returncode, 0)

    def test_haprion_tls_writes_the_same_lines(self) -> None:
        function = re.compile(r"^hsts_snippet\(\) \{\n.*?^\}\n", re.M | re.S)
        texts = {
            path.name: function.search(path.read_text())
            for path in (LIB, BASE / "install/platform/bin/haprion-tls")
        }
        found = {name: match.group(0) for name, match in texts.items() if match}
        self.assertEqual(len(found), 2)
        self.assertEqual(len(set(found.values())), 1)


class AFileInADirectoryNotThereYet(unittest.TestCase):
    """/etc/haprion did not exist on a new node when the step wrote into it (Fas 18, finding 22)."""

    def test_the_directory_is_made_and_the_file_written(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            target = Path(raw) / "etc" / "haprion" / "node-installation.json"
            # Not root: chown is what the step does as root, so it is left out here.
            done = run_lib('chown() { :; }; install_file "$1" root:root 644 "{}"', str(target))
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            self.assertEqual(target.read_text(), "{}\n")
            self.assertEqual(target.parent.stat().st_mode & 0o777, 0o755)


class NoOwnerOrModeIsChangedThroughALink(unittest.TestCase):
    """Review 2026-10-22, 5-14: chown and chmod follow a link an account put in its own directory."""

    def test_ensure_dir_refuses_a_link_and_leaves_its_target_alone(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            target = Path(raw) / "target"
            target.mkdir(mode=0o700)
            link = Path(raw) / "link"
            link.symlink_to(target)
            done = run_lib('ensure_dir "$1" root:root 755', str(link))
            self.assertNotEqual(done.returncode, 0)
            self.assertIn("is a symbolic link", done.stderr)
            self.assertEqual(target.stat().st_mode & 0o777, 0o700)

    def test_refuse_link_refuses_any_of_the_paths_it_is_given(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            plain = Path(raw) / "key"
            plain.write_text("x")
            link = Path(raw) / "key.pub"
            link.symlink_to("/etc/passwd")
            self.assertEqual(run_lib('refuse_link "$1"', str(plain)).returncode, 0)
            self.assertNotEqual(
                run_lib('refuse_link "$1" "$2"', str(plain), str(link)).returncode, 0
            )

    def test_the_identity_directories_are_root_s_and_their_files_checked(self) -> None:
        collector = (BASE / "install/platform/13-platform-traffic-collector").read_text()
        self.assertIn('ensure_dir "$IDENTITY_DIR" "root:${COLLECTOR_USER}" 550', collector)
        self.assertLess(
            collector.index('refuse_link "$COLLECTOR_KEY"'),
            collector.index('chown "${COLLECTOR_USER}:root" "$COLLECTOR_KEY"'),
        )
        oidc = (BASE / "install/platform/17-platform-oidc").read_text()
        self.assertIn('chown "root:${OIDC_USER}" "$KEY_DIR"', oidc)
        self.assertNotIn('chown "${OIDC_USER}:${OIDC_USER}" "$KEY_DIR"', oidc)
        self.assertLess(
            oidc.index('refuse_link "$file"'),
            oidc.index('chown "${OIDC_USER}:${OIDC_USER}" "$file"'),
        )


class ThePackagesOwnConfigurationFile(unittest.TestCase):
    """is_packaged_conffile: only bytes dpkg itself recorded count as the package's sample."""

    def setUp(self) -> None:
        self.work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.work)
        self.file = self.work / "haproxy.cfg"
        self.file.write_text("global\n")
        digest = subprocess.run(  # fixed tool
            ["/usr/bin/md5sum", str(self.file)], capture_output=True, text=True, check=True
        )
        self.sample_md5 = digest.stdout.split()[0]

    def packaged(self, recorded: str) -> bool:
        # dpkg-query's ${Conffiles}: one " <path> <md5>" line per file.
        fake = 'dpkg-query() { printf " %s %s\\n" /etc/other 0000 "$FILE" "$SUM"; }; '
        done = subprocess.run(  # fixed interpreter, the repository's library
            [
                "/bin/bash",
                "-c",
                f'source "$0"; {fake} is_packaged_conffile haproxy "$FILE"',
                str(LIB),
            ],
            capture_output=True,
            text=True,
            check=False,
            env={**os.environ, "FILE": str(self.file), "SUM": recorded},
        )
        return done.returncode == 0

    def test_the_unchanged_sample_is_the_package_s(self) -> None:
        self.assertTrue(self.packaged(self.sample_md5))

    def test_a_changed_file_is_the_operator_s(self) -> None:
        self.file.write_text("global\n    maxconn 10\n")
        self.assertFalse(self.packaged(self.sample_md5))

    def test_a_link_or_an_unknown_package_is_not(self) -> None:
        self.assertFalse(self.packaged(""))
        target = self.work / "elsewhere.cfg"
        self.file.rename(target)
        self.file.symlink_to(target)
        self.assertFalse(self.packaged(self.sample_md5))


class TheSystemBusIsStarted(unittest.TestCase):
    """A bus apt has just installed is not running until the next boot (finding 46)."""

    def run_with(self, active: bool) -> list[str]:
        fake = (
            'systemctl() { echo "$*" >> "$CALLS"; '
            f'[[ "$1" != is-active ]] || {"true" if active else "false"}; }}; '
        )
        with tempfile.NamedTemporaryFile("r") as calls:
            done = subprocess.run(  # fixed interpreter, the repository's library
                ["/bin/bash", "-c", f'source "$0"; {fake} ensure_system_bus', str(LIB)],
                capture_output=True,
                text=True,
                check=False,
                env={**os.environ, "CALLS": calls.name},
            )
            self.assertEqual(done.returncode, 0, done.stderr)
            return calls.read().splitlines()

    def test_an_inactive_bus_is_started(self) -> None:
        self.assertIn("start dbus.socket", self.run_with(active=False))

    def test_a_running_one_is_left_alone(self) -> None:
        self.assertNotIn("start dbus.socket", self.run_with(active=True))


class ThePackagesOwnEmptyDirectory(unittest.TestCase):
    """is_packaged_empty_dir: empty, and dpkg names the package among its owners."""

    def setUp(self) -> None:
        self.work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.work)
        self.directory = self.work / "conf.d"
        self.directory.mkdir()

    def packaged(self, owners: str) -> bool:
        # dpkg-query -S: "<package>[, <package>...]: <path>"
        fake = 'dpkg-query() { [[ -n "$OWNERS" ]] && printf "%s: %s\\n" "$OWNERS" "$DIR"; }; '
        done = subprocess.run(  # fixed interpreter, the repository's library
            [
                "/bin/bash",
                "-c",
                f'source "$0"; {fake} is_packaged_empty_dir haproxy "$DIR"',
                str(LIB),
            ],
            capture_output=True,
            text=True,
            check=False,
            env={**os.environ, "DIR": str(self.directory), "OWNERS": owners},
        )
        return done.returncode == 0

    def test_an_empty_directory_of_the_package_s_is_its(self) -> None:
        self.assertTrue(self.packaged("haproxy"))
        self.assertTrue(self.packaged("other, haproxy"))

    def test_one_with_a_file_in_it_or_of_another_package_is_not(self) -> None:
        self.assertFalse(self.packaged(""))
        self.assertFalse(self.packaged("haproxy-other"))
        (self.directory / "mine.cfg").write_text("mine\n")
        self.assertFalse(self.packaged("haproxy"))


class TheRepositoryFollowsTheBranch(unittest.TestCase):
    """follow_haproxy_branch: the floor's branch exchanged for the product's (26-12-25)."""

    SYSTEMS = (("debian", "13", "trixie"), ("ubuntu", "26.04", "resolute"))
    TRAFFIC = (
        "    log /var/lib/haproxy/dev/haprion-traffic len 8192 profile mgd-traffic-json local1\n"
    )

    def setUp(self) -> None:
        self.work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.work)
        self.apt = self.work / "etc/apt"
        self.system(*self.SYSTEMS[1])

    def system(self, os_id: str, version: str, codename: str) -> None:
        self.release = {"ID": os_id, "VERSION_ID": version, "VERSION_CODENAME": codename}
        (self.work / "os-release").write_text(f"ID={os_id}\nVERSION_CODENAME={codename}\n")
        shutil.rmtree(self.apt, ignore_errors=True)
        for written in self.made("3.4").items():
            path = self.apt / written[0]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(written[1])

    def made(self, branch: str) -> dict[str, bytes]:
        """What a restore writes for the branch: the same bytes, from the other implementation."""

        from haprion import haproxy_repository

        return {
            written.path.removeprefix("/etc/apt/"): written.data
            for written in haproxy_repository.repository_files(self.release, branch)
        }

    def serve(self, text: str) -> None:
        release = self.work / "20261225-120000"
        (release / "conf.d").mkdir(parents=True, exist_ok=True)
        (release / "haproxy.cfg").write_text("global\n    daemon\n")
        (release / "conf.d" / "1000-cluster.cfg").write_text(text)
        current = self.work / "current"
        current.unlink(missing_ok=True)
        current.symlink_to(release)

    def follow(self, role: str = "", before: str = "") -> tuple[int, str]:
        done = subprocess.run(  # fixed interpreter, the repository's library
            [
                "/bin/bash",
                "-c",
                f'source "$0"; cd "$(dirname "$0")"; {before} follow_haproxy_branch "$1" || exit 1',
                str(LIB),
                role,
            ],
            capture_output=True,
            text=True,
            check=False,
            env={
                **os.environ,
                "APT_ROOT": str(self.work),
                "OS_RELEASE": str(self.work / "os-release"),
                "HAPROXY_CURRENT": str(self.work / "current"),
            },
        )
        return done.returncode, done.stdout + done.stderr

    def files(self) -> dict[str, bytes]:
        return {
            path.relative_to(self.apt).as_posix(): path.read_bytes()
            for path in self.apt.rglob("*")
            if path.is_file()
        }

    def test_haprions_own_files_are_exchanged_for_the_new_branch_s(self) -> None:
        for system in self.SYSTEMS:
            with self.subTest(system=system):
                self.system(*system)
                code, output = self.follow()
                self.assertEqual((code, self.files()), (0, self.made(BRANCH)), output)
                self.assertIn(f"from 3.4 to {BRANCH}", output)
                for path in self.apt.rglob(f"haproxy-{BRANCH}.*"):
                    self.assertEqual(path.stat().st_mode & 0o777, 0o644)
                self.assertEqual(self.follow(), (0, ""))

    def test_a_source_from_before_ubuntu_had_a_pin_is_haprions(self) -> None:
        (self.apt / "preferences.d/haproxy-3.4.pref").unlink()
        code, output = self.follow()
        self.assertEqual((code, self.files()), (0, self.made(BRANCH)), output)

    def test_a_file_changed_by_hand_is_left_and_named(self) -> None:
        for name in ("sources.list.d/haproxy-3.4.sources", "preferences.d/haproxy-3.4.pref"):
            with self.subTest(name=name):
                self.system(*self.SYSTEMS[1])
                with (self.apt / name).open("a") as stream:
                    stream.write("# stays on 3.4\n")
                before = self.files()
                code, output = self.follow()
                self.assertEqual((code, self.files()), (0, before), output)
                self.assertIn("changed by hand", output)

    def test_a_source_of_the_new_branch_that_is_somebody_elses_is_not_written_over(self) -> None:
        (self.apt / f"sources.list.d/haproxy-{BRANCH}.sources").write_text("Types: deb\n")
        before = self.files()
        code, output = self.follow()
        self.assertEqual((code, self.files()), (0, before), output)
        self.assertIn("is not Haprion's", output)

    def test_a_machine_without_the_old_source_or_of_another_system_is_left(self) -> None:
        (self.work / "os-release").write_text("ID=fedora\nVERSION_CODENAME=\n")
        before = self.files()
        self.assertEqual(self.follow(), (0, ""))
        self.assertEqual(self.files(), before)
        shutil.rmtree(self.apt)
        self.assertEqual(self.follow(), (0, ""))

    def test_a_node_waits_for_a_release_the_new_branch_can_log_from(self) -> None:
        self.serve(f"global\n{self.TRAFFIC}    # chroot /var/lib/haproxy\n")
        before = self.files()
        code, output = self.follow("node")
        self.assertEqual((code, self.files()), (0, before), output)
        self.assertIn("publish the cluster again", output)
        self.serve(f"global\n    chroot /var/lib/haproxy\n{self.TRAFFIC}")
        code, output = self.follow("node")
        self.assertEqual((code, self.files()), (0, self.made(BRANCH)), output)

    def test_a_node_with_no_release_or_no_traffic_log_does_not_wait(self) -> None:
        self.assertEqual(self.follow("node")[0], 0)
        self.assertEqual(self.files(), self.made(BRANCH))
        self.system(*self.SYSTEMS[1])
        self.serve("global\n    log /dev/log local0\n")
        self.assertEqual(self.follow("node")[0], 0)
        self.assertEqual(self.files(), self.made(BRANCH))

    def test_a_run_cut_short_keeps_the_old_source_and_the_next_finishes(self) -> None:
        old = self.made("3.4")
        for call in ("mv", "rm"):
            with self.subTest(call=call):
                self.system(*self.SYSTEMS[1])
                code, output = self.follow(before=f"{call}() {{ return 1; }};")
                self.assertEqual(code, 1, output)
                for name, data in old.items():
                    self.assertEqual(self.files().get(name), data)
                self.assertEqual(self.follow()[0], 0)
                left = {k: v for k, v in self.files().items() if not k.endswith(".new")}
                self.assertEqual(left, self.made(BRANCH))


if __name__ == "__main__":
    unittest.main()


#
# ensure_haproxy with what it installs recorded under a scratch root and apt
# left out; dpkg-query answers from a file, the version before the install and
# then the one after it.
#
ENSURE_HAPROXY = (
    'source "$0"; cd "$(dirname "$0")"; '
    'install_file() { mkdir -p "$ROOT$(dirname "$1")"; printf "%s\\n" "$4" > "$ROOT$1"; }; '
    "install() { :; }; apt_update() { :; }; "
    #
    # apt-get -s answers as apt does for a version in $UNINSTALLABLE: its
    # solver's lines and exit 100; apt-cache madison lists $OFFERED.
    #
    'apt-get() { echo "$*" >> "$APT_CALLS"; [[ " $* " == *" -s "* ]] || return 0; '
    'local asked="${!#}" version; version="${asked#haproxy=}"; '
    '[[ "$asked" == haproxy ]] && version="$CANDIDATE"; '
    '[[ " $UNINSTALLABLE " == *" $version "* ]] || return 0; '
    'echo "E: Unable to correct problems, you have held broken packages."; '
    'echo "   2. haproxy:amd64=$version Depends libpcre2-8-0 (>= 10.47)"; return 100; }; '
    'apt-cache() { if [[ "$1" == madison ]]; then local v; for v in $OFFERED; do '
    'echo "   haproxy | $v | https://haproxy.example/ trixie-backports-3.4/main amd64 Packages"; done; '
    'else echo "  Candidate: ${CANDIDATE}"; fi; }; '
    'systemctl() { echo "$*" >> "$CALLS"; }; '
    'dpkg-query() { local first; first="$(head -n 1 "$ANSWERS")"; sed -i 1d "$ANSWERS"; '
    'echo "$first"; }; '
    'ensure_haproxy "$1"'
)


class HaproxyFromItsMaintainer(unittest.TestCase):
    """ensure_haproxy writes what a restored node gets (haproxy_repository), byte for byte."""

    def run_step(
        self,
        os_id: str,
        codename: str,
        before: str,
        role: str = "",
        serving: bool = False,
        candidate: str = "3.5.2-1",
        offered: str = "",
        uninstallable: str = "",
        after: str = "3.5.2-1",
    ) -> tuple[int, str, dict[str, bytes]]:
        work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, work)
        root = work / "root"
        root.mkdir()
        self.calls = work / "systemctl"
        self.calls.touch()
        self.apt_calls = work / "apt-get"
        self.apt_calls.touch()
        answers = work / "dpkg"
        answers.write_text(f"{before}\n{after}\n")
        os_release = work / "os-release"
        os_release.write_text(f"ID={os_id}\nVERSION_CODENAME={codename}\n")
        current = work / "current"
        if serving:
            (work / "20261015-120000").mkdir()
            current.symlink_to(work / "20261015-120000")
        done = subprocess.run(  # fixed interpreter, the repository's library
            ["/bin/bash", "-c", ENSURE_HAPROXY, str(LIB), role],
            capture_output=True,
            text=True,
            check=False,
            env={
                **os.environ,
                "ROOT": str(root),
                "ANSWERS": str(answers),
                "OS_RELEASE": str(os_release),
                "HAPROXY_CURRENT": str(current),
                "CALLS": str(self.calls),
                "APT_CALLS": str(self.apt_calls),
                "CANDIDATE": candidate,
                "OFFERED": offered or candidate,
                "UNINSTALLABLE": uninstallable,
            },
        )
        files = {
            "/" + path.relative_to(root).as_posix(): path.read_bytes()
            for path in root.rglob("*")
            if path.is_file()
        }
        return done.returncode, done.stdout + done.stderr, files

    def test_each_distribution_gets_what_a_restore_writes(self) -> None:
        from haprion import haproxy_repository

        for os_id, version, codename in (
            ("debian", "13", "trixie"),
            ("ubuntu", "26.04", "resolute"),
        ):
            with self.subTest(os_id=os_id):
                code, output, files = self.run_step(os_id, codename, "3.0.11-1+deb13u3")
                self.assertEqual(code, 0, output)
                expected = {
                    written.path: written.data
                    for written in haproxy_repository.repository_files(
                        {"ID": os_id, "VERSION_ID": version, "VERSION_CODENAME": codename},
                        BRANCH,
                    )
                }
                self.assertEqual(files, expected)
                self.assertIn("ok       haproxy 3.5.2-1", output)

    def test_a_new_machine_gets_the_branch_new_installations_do(self) -> None:
        for os_id, codename in (("debian", "trixie"), ("ubuntu", "resolute")):
            with self.subTest(os_id=os_id):
                code, output, files = self.run_step(os_id, codename, "")
                self.assertEqual(code, 0, output)
                self.assertIn(f"/etc/apt/sources.list.d/haproxy-{BRANCH}.sources", files)
                self.assertIn(f"/etc/apt/preferences.d/haproxy-{BRANCH}.pref", files)

    def test_a_host_already_on_the_floor_is_left_as_it_is(self) -> None:
        code, output, files = self.run_step("ubuntu", "resolute", "3.4.8-1ppa1~resolute")
        self.assertEqual((code, files), (0, {}), output)
        self.assertIn("ok       haproxy 3.4.8-1ppa1~resolute", output)

    def test_a_host_on_a_newer_branch_is_left_as_it_is(self) -> None:
        code, output, files = self.run_step("ubuntu", "resolute", "3.5.2-1ppa1~resolute")
        self.assertEqual((code, files), (0, {}), output)

    def test_a_host_on_the_floors_branch_below_it_is_brought_up_on_that_branch(self) -> None:
        # 3.4.0-3.4.7 cannot carry a backend's own counters (haproxy/haproxy#3527).
        # Not to 3.5: a manager would then check with a newer HAProxy than its nodes'.
        code, output, files = self.run_step(
            "ubuntu",
            "resolute",
            "3.4.6-1ppa1~resolute",
            candidate="3.4.9-1",
            after="3.4.9-1",
        )
        self.assertEqual(code, 0, output)
        self.assertIn("/etc/apt/sources.list.d/haproxy-3.4.sources", files)
        self.assertIn("ok       haproxy 3.4.9-1", output)

    def test_a_node_serving_a_release_below_the_floor_is_named_and_left(self) -> None:
        code, output, files = self.run_step(
            "ubuntu", "resolute", "3.4.7-1ppa1~resolute", role="node", serving=True
        )
        self.assertNotEqual(code, 0)
        self.assertEqual(files, {})
        self.assertIn("HAProxy 3.4.7-1ppa1~resolute is older than 3.4.8", output)
        self.assertIn("upgrade HAProxy to 3.4.8 or newer in a maintenance window", output)

    def test_a_node_serving_a_release_is_not_upgraded(self) -> None:
        code, output, files = self.run_step(
            "debian", "trixie", "3.0.11-1", role="node", serving=True
        )
        self.assertNotEqual(code, 0)
        self.assertEqual(files, {})
        self.assertIn("this node serves a release", output)

    def test_a_new_node_is(self) -> None:
        code, output, files = self.run_step("debian", "trixie", "3.0.11-1", role="node")
        self.assertEqual(code, 0, output)
        self.assertIn("/etc/apt/sources.list.d/haproxy-3.5.sources", files)

    def test_the_upgraded_haproxy_is_started_again_from_its_new_unit(self) -> None:
        # Debian's 3.0 master kept reloading 3.4 without conf.d (install test, 26-10-15).
        code, output, _ = self.run_step("debian", "trixie", "3.0.11-1", role="node")
        self.assertEqual(code, 0, output)
        self.assertEqual(
            self.calls.read_text().splitlines(),
            ["daemon-reload", "is-active --quiet haproxy", "restart haproxy"],
        )

    def test_one_already_on_the_branch_is_not_restarted(self) -> None:
        self.run_step("ubuntu", "resolute", "3.4.8-1ppa1~resolute")
        self.assertEqual(self.calls.read_text(), "")

    def test_a_repository_that_did_not_answer_installs_nothing_older(self) -> None:
        # apt-get update exits 0 when a source answers 503, and the
        # distribution's 3.2 is then the candidate (26-10-21).
        code, output, _ = self.run_step("ubuntu", "resolute", "", candidate="3.2.9-1ubuntu2.2")
        self.assertNotEqual(code, 0)
        self.assertIn(
            "ppa.launchpadcontent.net/vbernat/haproxy-3.5/ubuntu offers no 3.4.8 or newer", output
        )
        self.assertIn("apt would install '3.2.9-1ubuntu2.2'", output)
        self.assertEqual(self.apt_calls.read_text(), "")
        self.assertEqual(self.calls.read_text(), "")

    def test_the_candidate_is_installed_when_apt_can(self) -> None:
        code, output, _ = self.run_step("debian", "trixie", "3.0.11-1+deb13u3")
        self.assertEqual(code, 0, output)
        installs = [line for line in self.apt_calls.read_text().splitlines() if "-y" in line]
        self.assertEqual(len(installs), 1)
        self.assertTrue(installs[0].endswith("install -y -q haproxy=3.5.2-1"), installs[0])
        self.assertNotIn("WARNING", output)

    def test_a_build_the_distribution_cannot_take_falls_back_to_the_newest_that_it_can(
        self,
    ) -> None:
        # haproxy.debian.net's 3.4.9-1~bpo13+1 asked for libpcre2-8-0 10.47 on
        # Debian 13, which had 10.46 (26-11-28): every new installation stopped.
        code, output, _ = self.run_step(
            "debian",
            "trixie",
            "3.0.11-1+deb13u3",
            candidate="3.4.9-1~bpo13+1",
            offered="3.4.9-1~bpo13+1 3.4.7-1~bpo13+1 3.4.8-1~bpo13+1 3.0.11-1+deb13u3",
            uninstallable="3.4.9-1~bpo13+1",
            after="3.4.8-1~bpo13+1",
        )
        self.assertEqual(code, 0, output)
        installs = [line for line in self.apt_calls.read_text().splitlines() if "-y" in line]
        self.assertEqual(len(installs), 1)
        self.assertTrue(installs[0].endswith("install -y -q haproxy=3.4.8-1~bpo13+1"), installs[0])
        self.assertIn("WARNING: HAProxy 3.4.9-1~bpo13+1 from https://haproxy.debian.net", output)
        self.assertIn("so 3.4.8-1~bpo13+1 is", output)
        self.assertIn("Depends libpcre2-8-0 (>= 10.47)", output)
        self.assertIn("apt upgrade takes 3.4.9-1~bpo13+1 once the repository mends it", output)
        self.assertIn("ok       haproxy 3.4.8-1~bpo13+1", output)

    def test_no_version_of_the_branch_that_can_be_installed_stops_with_apts_reason(
        self,
    ) -> None:
        code, output, _ = self.run_step(
            "debian",
            "trixie",
            "3.0.11-1+deb13u3",
            candidate="3.4.9-1~bpo13+1",
            offered="3.4.9-1~bpo13+1 3.4.8-1~bpo13+1 3.0.11-1+deb13u3",
            uninstallable="3.4.9-1~bpo13+1 3.4.8-1~bpo13+1",
        )
        self.assertNotEqual(code, 0)
        self.assertIn("neither it nor an older one from 3.4.8 on can be installed here", output)
        self.assertIn("WHY: haproxy:amd64=3.4.9-1~bpo13+1 Depends libpcre2-8-0 (>= 10.47)", output)
        self.assertNotIn("-y", self.apt_calls.read_text())
        self.assertEqual(self.calls.read_text(), "")

    def test_a_repository_offering_only_the_branch_below_the_floor_installs_nothing(
        self,
    ) -> None:
        code, output, _ = self.run_step(
            "ubuntu", "resolute", "3.2.9-1ubuntu2.2", candidate="3.4.7-1ppa1~resolute"
        )
        self.assertNotEqual(code, 0)
        self.assertIn("offers no 3.4.8 or newer", output)
        self.assertIn("apt would install '3.4.7-1ppa1~resolute'", output)
        self.assertEqual(self.apt_calls.read_text(), "")

    def test_the_fallback_never_goes_below_the_floor(self) -> None:
        # The candidate cannot be installed and only 3.4.7 could: nothing is.
        code, output, _ = self.run_step(
            "debian",
            "trixie",
            "3.0.11-1+deb13u3",
            candidate="3.4.9-1~bpo13+1",
            offered="3.4.9-1~bpo13+1 3.4.7-1~bpo13+1 3.0.11-1+deb13u3",
            uninstallable="3.4.9-1~bpo13+1",
        )
        self.assertNotEqual(code, 0)
        self.assertIn("neither it nor an older one from 3.4.8 on can be installed here", output)
        self.assertNotIn("-y", self.apt_calls.read_text())

    def test_another_distribution_is_refused(self) -> None:
        code, output, files = self.run_step("debian", "bookworm", "2.6.12-1")
        self.assertNotEqual(code, 0)
        self.assertEqual(files, {})
        self.assertIn("not a supported distribution", output)


ENSURE_DNSDIST = (
    'source "$0"; cd "$(dirname "$0")"; '
    'install_file() { printf "%s\\n%s\\n---\\n" "$1" "$4" >> "$APT_CALLS.files"; }; '
    "install() { :; }; apt_update() { :; }; systemctl() { :; }; "
    'apt-get() { echo "$*" >> "$APT_CALLS"; }; '
    'apt-cache() { echo "  Candidate: ${CANDIDATE}"; }; '
    'dnsdist() { echo "dnsdist 2.1.3 (Lua 5.4)"; }; '
    "ensure_dnsdist"
)


class DnsdistFromPowerDns(unittest.TestCase):
    def run_step(self, candidate: str) -> tuple[int, str, str]:
        work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, work)
        calls = work / "apt-get"
        calls.touch()
        self.last_calls = str(calls)
        done = subprocess.run(  # fixed interpreter, the repository's library
            ["/bin/bash", "-c", ENSURE_DNSDIST, str(LIB)],
            capture_output=True,
            text=True,
            check=False,
            env={**os.environ, "APT_CALLS": str(calls), "CANDIDATE": candidate},
        )
        return done.returncode, done.stdout + done.stderr, calls.read_text()

    def test_the_2_1_series_is_installed(self) -> None:
        code, output, calls = self.run_step("2.1.3-1pdns.ubuntu26.04")
        self.assertEqual(code, 0, output)
        self.assertIn("install -y -q dnsdist", calls)

    def test_the_source_is_https_and_trusted_for_dnsdist_alone(self) -> None:
        """Review 2026-10-22, 5-15: over http, and pinned for nothing but dnsdist."""

        code, output, _ = self.run_step("2.1.3-1pdns.ubuntu26.04")
        self.assertEqual(code, 0, output)
        files = Path(self.last_calls + ".files").read_text()
        self.assertIn("https://repo.powerdns.com/", files)
        self.assertNotIn("http://repo.powerdns.com/", files)
        self.assertIn(
            "Package: dnsdist*\nPin: origin repo.powerdns.com\nPin-Priority: 600\n\n"
            "Package: *\nPin: origin repo.powerdns.com\nPin-Priority: 100\n",
            files,
        )

    def test_a_repository_that_did_not_answer_installs_nothing_older(self) -> None:
        # apt-get update exits 0 when a source does not answer (26-10-21).
        code, output, calls = self.run_step("1.9.10-1")
        self.assertNotEqual(code, 0)
        self.assertIn("repo.powerdns.com offers no 2.1 (apt would install '1.9.10-1')", output)
        self.assertEqual(calls, "")


class TheCommentsOfTheLibraryAreReadable(unittest.TestCase):
    """A comment line is wrapped before it is longer than a screen holds (review 26-12-07, cosmetic 3)."""

    LONGEST = 120

    def test_no_comment_line_of_the_library_is_longer_than_a_screen(self) -> None:
        long = [
            f"{number}: {len(line)}"
            for number, line in enumerate(LIB.read_text().splitlines(), start=1)
            if line.lstrip().startswith("#") and len(line) > self.LONGEST
        ]
        self.assertEqual(long, [])
