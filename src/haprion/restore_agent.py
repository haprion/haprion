"""The half of a node restore that runs on the target, as root, over SSH.

The management host sends this file's source with every session and runs it
with the target's own ``python3``; nothing is installed on the target first.  It
therefore uses the standard library only and imports nothing from this package.

Each session is one operation.  Stdin carries one JSON header line and, for the
operations that write, a tar stream of the files to place.  Stdout carries one
JSON result document; stderr carries progress lines for the operator's log.

``inspect``  reads: OS, interface, host key, accounts.  Writes nothing.
``apply``    groups and accounts with the archive's IDs, password hashes where
             an account has none (B173), APT sources and the product's
             packages, the files, the
             HAProxy release layout, the service states, the hostname - then
             the release's node package and its 04-node-prepare with answers
             derived from the archive, and the traffic log if it was on.
``network``  Netplan, under a timer that puts the previous Netplan back unless
             the next session cancels it from the node's new address.
``finish``   cancels that timer, pulls configuration and certificates the way
             a deploy does, starts the services, and writes root's
             ``authorized_keys`` last - which removes the one-time key this
             restore is connected with.
``rollback`` an overwrite only: puts back the copy ``apply`` took.

Overwriting a running node (B172, B183) adds a copy: before its first write,
``apply`` stores every path it or 04-node-prepare may change, and a failure in
``apply`` or ``finish`` puts that copy back in the same session - the node is
then as it was, its keepalived started again. A failure in ``network`` is put
back by the timer first and then by ``rollback``, from the manager, once the
node answers again. The node's own software is left as it is: no repository
file is written, only a missing product package is installed, the node package
is not replaced - its own 04-node-prepare runs - and the HAProxy release layout
is not touched.

Every check an operation makes happens before its first write.  A directory the
plan names in ``equal_directories`` is made equal to the archive; what was there
and is not in the archive is moved to a quarantine directory, not deleted; the
run's directory, quarantine and all, goes after RUN_KEPT_DAYS (`prune_runs`).  A
new VM's plan names none (B178): the product's files are written beside the
target's own.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import io
import ipaddress
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import IO, Any


class file_state:
    """`haprion.file_state`'s five questions, which this file cannot import: Python 3.13's answers on every
    Python. A copy, held to the module by `tests/test_file_state_use.py`."""

    @staticmethod
    def exists(path: str | os.PathLike[str]) -> bool:
        """`Path.exists`: something is there, a link followed."""

        try:
            os.stat(path)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP):
                return False
            raise
        except ValueError:
            return False
        return True

    @staticmethod
    def lexists(path: str | os.PathLike[str]) -> bool:
        """`os.path.lexists` as a question that raises: something is there, a link not followed."""

        try:
            os.lstat(path)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP):
                return False
            raise
        except ValueError:
            return False
        return True

    @staticmethod
    def is_file(path: str | os.PathLike[str]) -> bool:
        """`Path.is_file`: a regular file, a link followed."""

        try:
            return stat.S_ISREG(os.stat(path).st_mode)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP):
                return False
            raise
        except ValueError:
            return False

    @staticmethod
    def is_dir(path: str | os.PathLike[str]) -> bool:
        """`Path.is_dir`: a directory, a link followed."""

        try:
            return stat.S_ISDIR(os.stat(path).st_mode)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP):
                return False
            raise
        except ValueError:
            return False

    @staticmethod
    def is_symlink(path: str | os.PathLike[str]) -> bool:
        """`Path.is_symlink`."""

        try:
            return stat.S_ISLNK(os.lstat(path).st_mode)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP):
                return False
            raise
        except ValueError:
            return False

    @staticmethod
    def glob(directory: str | os.PathLike[str], pattern: str) -> list[Path]:
        """`Path.glob` for plain segments (no `**`), in path order; an unreadable directory raised."""

        import fnmatch

        found = [Path(directory)]
        for part in pattern.split("/"):
            if part in ("", ".", "..") or "**" in part:
                raise ValueError(f"not a pattern of plain segments: {pattern!r}")
            matched: list[Path] = []
            for base in found:
                try:
                    with os.scandir(base) as entries:
                        names = [entry.name for entry in entries]
                except (FileNotFoundError, NotADirectoryError):
                    continue
                matched.extend(base / name for name in names if fnmatch.fnmatchcase(name, part))
            found = matched
        return sorted(found)

    @staticmethod
    def rglob(directory: str | os.PathLike[str], pattern: str = "*") -> list[Path]:
        """`Path.rglob`, in path order; an unreadable directory raised, a link to one not entered."""

        import fnmatch

        top = os.fspath(directory)

        def fail(error: OSError) -> None:
            if error.filename == top and isinstance(error, (FileNotFoundError, NotADirectoryError)):
                return
            raise error

        found: list[Path] = []
        for base, directories, files in os.walk(top, onerror=fail):
            found.extend(
                Path(base) / name
                for name in (*directories, *files)
                if fnmatch.fnmatchcase(name, pattern)
            )
        return sorted(found)


STATE = "/var/lib/haprion-restore"
#
# The packages whose presence means the VM is not empty. A restore installs
# them itself with their services held off; one already there has run with the
# package's defaults and owns accounts made with whatever IDs were free.
# rsyslog and openssh-server are not here: every image has them.
#
NOT_EMPTY_IF_INSTALLED = ("haproxy", "keepalived")
NETPLAN = "/etc/netplan"
ROOT_KEYS = "/root/.ssh/authorized_keys"
#
# The archive's sshd drop-in has sshd listen on the node's own address
# (B310). On a target reached at another address - a new VM, a test - sshd
# would stop answering there the moment apply reloads it, and the network
# session after it could never connect (R2, 26-10-27). So sshd listens on the
# temporary address as well until finish, which comes in on the final one.
# It sorts before the product's own drop-in, and ListenAddress adds up.
#
# And on the final address too, named here rather than left to the archive:
# a node whose address sshd took from the operator's own drop-in - which a
# restore does not carry - would otherwise listen on the temporary address
# alone, and the network change was never confirmed and rolled back
# (26-11-03). The archive's sysctl has `ip_nonlocal_bind` on before sshd
# restarts, so it binds the final address before the node has it.
#
SSHD_TEMPORARY = "/etc/ssh/sshd_config.d/04-haprion-restore-listen.conf"
# The product's own listen drop-in, as install/04-node-prepare names it (B310).
SSHD_LISTEN = "/etc/ssh/sshd_config.d/05-haprion-listen.conf"
SSHD_LISTEN_WAIT = 5.0
#
# What keepalived's notify script writes on each state it enters. 04-node-prepare
# warns when it is missing - which it always is when the preparation runs inside
# `apply`, before `finish` starts keepalived. So that warning is held back there
# and the question is asked again once keepalived has started.
#
KEEPALIVED_STATE = "/run/haproxy/keepalived.state"
KEEPALIVED_STATE_MISSING = f"{KEEPALIVED_STATE} does not exist yet."
KEEPALIVED_STATE_WAIT = 10.0
POLICY_RC = "/usr/sbin/policy-rc.d"
#
# Wait for the package lock rather than fail on it: a freshly installed VM runs
# Ubuntu's unattended upgrades on its first boot, which hold the lock for
# minutes, and a node preparation stopped on it once (26-10-08). apt 3.2's
# `DPkg::Lock::Timeout`, ten minutes, as `install/node-lib.sh` has it - for
# `apt-get install`. `apt-get update` takes the lists lock, which that option
# does not cover (measured 26-10-08), and waits in `_apt_update` instead.
#
APT_LOCK_SECONDS = 600
APT_LOCK_PAUSE = 10.0
APT_WAIT = ("-o", f"DPkg::Lock::Timeout={APT_LOCK_SECONDS}")
APT_LOCKED = "Could not get lock"
NODE_CONF = "/etc/haprion/node.conf"
#
# The release's node package (B180, B266), sent in the apply payload at this
# name in the run's own directory. Installed on a new node; its
# 04-node-prepare, where the package puts it, writes what the product owns on
# a node. The version is the shape the package builder gives it; a test holds
# the two together.
#
PACKAGE_FILE = "haprion-node.deb"
PACKAGE_VERSION = re.compile(r"(\d+\.\d+\.\d+)\+git(\d{14})\.([0-9a-f]{12})")
#
# The WAF engine, carried when the node ran it (`haprion.waf_engine_package`;
# a test holds the names together): the cluster's release may carry WAF
# rules, which the node's pull-deploy refuses without the engine.
#
WAF_ENGINE_FILE = "haprion-coraza-spoa.deb"
WAF_ENGINE_VERSION = re.compile(r"\d+\.\d+\.\d+-\d+")
#
# Virtual patching's engine (B628), which the node package depends on as it
# does the WAF engine (`haprion.vpatch_engine_package`).
#
VPATCH_ENGINE_FILE = "haprion-vpatch-spoa.deb"
VPATCH_ENGINE = "/usr/sbin/vpatch-spoa"
#
# The two engines: the header's key, the file, the step and its name in words.
#
ENGINES = (
    ("waf_engine", WAF_ENGINE_FILE, "waf-engine", "WAF engine"),
    ("vpatch_engine", VPATCH_ENGINE_FILE, "vpatch-engine", "virtual patching engine"),
)
#
# The repository key, which the node package depends on, carried to a new VM
# the repository is not given to (`haprion.keyring_package`, B339).
#
KEYRING_FILE = "haprion-archive-keyring.deb"
KEYRING_VERSION = re.compile(r"\d{4}\.\d{1,2}\.\d{1,2}")
NODE_PREPARE = "/usr/share/haprion-node/install/04-node-prepare"
#
# The engine's cluster ID (`haprion.config.CLUSTER_ID`), copied because this
# runs on the node with the standard library alone; a test holds the two equal.
#
CLUSTER_ID = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
#
# Turns the traffic log on in the release's version: the rsyslog rule, the
# AppArmor snippet and the retention timer, enabled. Run when the archive
# shows the log was on; the archive's own copies are not written.
#
TRAFFIC_LOG_ENABLE = "/usr/sbin/haprion-traffic-log-enable"
#
# What a test restore leaves for `haprion-pull-deploy` (the same path there; a
# test holds the two together): this node is a copy under another name and
# address, in no release, so a deploy installs the release and leaves
# keepalived's files as the plan rewrote them instead of taking the node for
# one removed from its cluster. Any other restore takes it away, so a VM that
# served a test and is restored for real is a member again.
#
TEST_RESTORE_MARKER = "/etc/haprion/test-restore"
TEST_RESTORE_TEXT = (
    "A node restored in test mode: in no cluster's release, keepalived masked.\n"
    "haprion-pull-deploy installs the release and leaves keepalived's files alone.\n"
)
#
# What `haprion-pull-deploy` leaves on a node it found missing from the
# published release (B319): HAProxy and keepalived stopped and disabled. It
# ends 0, as that is what it was asked for on a removed node; a restore that
# meets it has to say so, not report the stopped services.
#
LEFT_MARKER = "/etc/haprion/left-cluster"
HAPROXY = "/etc/haproxy"
EMPTY_RELEASE = "00000000-000000"
BOOTSTRAP_SOCKET = "/run/haprion-restore-bootstrap.sock"
#
# The release `current` points at until the first deploy. 04-node-prepare
# leaves an empty haproxy.cfg there, and on a fresh node that is a dead end:
# `haproxy -c` answers 2 on a configuration without a listener, so cert-pull
# refuses to validate against it, and HAProxy will not start on it, so neither
# script can reload. The published configuration names its certificates by
# absolute path, so it cannot be validated before they are there either.
# One listener on a root-only unix socket breaks the circle: HAProxy runs,
# cert-pull validates and reloads, pull-deploy replaces the release. Nothing
# can reach it, and it is gone with the first deploy.
#
BOOTSTRAP_CONFIG = f"""# Written by a node restore. Replaced by the first deploy.
defaults
    mode tcp
    timeout connect 5s
    timeout client 30s
    timeout server 30s

frontend restore-bootstrap
    bind unix@{BOOTSTRAP_SOCKET} mode 600
"""
#
# What an overwrite copies before its first write, besides the paths it writes
# itself: the account files, and what 04-node-prepare and
# haprion-traffic-log-enable write - their files and the directories they fill.
# A test holds the list to the two scripts.
#
SNAPSHOT_FILES = (
    "/etc/passwd",
    "/etc/group",
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/hostname",
    "/etc/sudoers.d/haprion-node",
    "/etc/sysctl.d/60-haproxy.conf",
    "/etc/tmpfiles.d/haprion-waf.conf",
    "/etc/tmpfiles.d/haprion-waf-engine.conf",
    "/etc/tmpfiles.d/haprion-dns.conf",
    "/etc/logrotate.d/haprion-rsyslog-stats",
    "/etc/rsyslog.d/47-haprion-forward.conf",
    "/etc/rsyslog.d/48-haprion-traffic.conf",
    "/etc/apparmor.d/rsyslog.d/haprion-haproxy-log",
    "/etc/apparmor.d/rsyslog.d/haprion-traffic",
    "/etc/ssh/sshd_config.d/05-haprion-listen.conf",
    "/etc/systemd/system/coraza-spoa.service.d/haprion.conf",
    "/etc/systemd/system/vpatch-spoa.service.d/haprion.conf",
    "/etc/systemd/system/dnsdist.service.d/haprion.conf",
    "/etc/systemd/system/haproxy.service.d/haprion-server-state.conf",
    "/etc/systemd/system/haprion-haproxy-log.socket",
    "/etc/systemd/system/haprion-traffic-log.socket",
    "/etc/systemd/system/haprion-traffic-log-prune.service",
    "/etc/systemd/system/haprion-traffic-log-prune.timer",
)
SNAPSHOT_TREES = ("/etc/haprion",)
#
# 04-node-prepare's rollback copies, `<file>.replaced-<date>-<time>`: the node's
# own history. Quarantine leaves them where they are (B178); the plan's pattern.
#
REPLACED = re.compile(r"\.replaced-\d{8}-\d{6}$")
HOSTNAME = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
APT_DIRECTORIES = ("/etc/apt/sources.list.d", "/etc/apt/preferences.d", "/etc/apt/keyrings")
#
# The project repository's key, where docs/install.md puts it and its package
# keeps it (`haprion.haprion_repository`, B339): placed with the sources,
# before the update that reads them.
#
REPOSITORY_KEYS = ("/usr/share/keyrings/haprion-archive-keyring.asc",)
#
# `apt-get update` against the distribution's own mirrors: three tries, and
# APT's own retries inside each. A mirror caught mid-sync answers with a hash
# mismatch for a while and then does not (seen on security.ubuntu.com
# 2026-09-24, for an AppStream index no package install reads).
#
APT_UPDATE_TRIES = 3
APT_UPDATE_PAUSE = 20.0
FETCH_FAILED = re.compile(r"^(?:Err:\d+|E: Failed to fetch)\s+(\S+)", re.MULTILINE)
RUN_ID = re.compile(r"^[a-z0-9][a-z0-9-]{7,39}$")
#
# How long a run's directory stays on the node: its `before/` copy, its
# quarantine and the node package it installed. The copy is for the days after a
# run, until it has proved itself; after that the nightly state backup is the
# node's history. Removed when a later run begins writing - the only time the
# directory grows - so nothing else has to run on the node for it.
#
RUN_KEPT_DAYS = 30
DATED_RUN = re.compile(r"^r(\d{6})-")
NAME = re.compile(r"^[a-z_][a-z0-9_-]{0,31}\$?$")
CERTIFICATE_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,254}$")
#
# A blocklist's name, as `haprion.blocklists.NAME` has it; this agent imports
# nothing from the package, and a test holds the two alike.
#
BLOCKLIST_NAME = re.compile(r"^[a-z][a-z0-9-]{0,39}$")
MAX_HEADER = 1024 * 1024
MAX_PAYLOAD = 64 * 1024 * 1024
ENVIRONMENT = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    "LANG": "C.UTF-8",
    "DEBIAN_FRONTEND": "noninteractive",
}


class Refused(RuntimeError):
    """The target is not in a state this operation may write to."""


class Failed(RuntimeError):
    """A step that had begun writing did not complete."""


class RolledBack(Failed):
    """An overwrite failed and the node was put back from its copy."""


def log(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


class Host:
    """The target machine.  Tests replace it with a directory and a recorder."""

    def __init__(self, root: str = "/") -> None:
        self.root = Path(root)

    def path(self, path: str) -> Path:
        return self.root / path.lstrip("/")

    def run(
        self, argv: list[str], *, stdin: str | None = None, check: bool = True
    ) -> subprocess.CompletedProcess[str]:
        completed = subprocess.run(  # noqa: S603 - fixed argv built by this agent
            argv,
            input=stdin,
            capture_output=True,
            text=True,
            check=False,
            env=ENVIRONMENT,
            timeout=900,
        )
        if check and completed.returncode != 0:
            detail = (completed.stderr or completed.stdout).strip().splitlines()[-5:]
            raise Failed(
                f"{' '.join(argv[:3])} exited {completed.returncode}: {' / '.join(detail)}"
            )
        return completed

    def chown(self, path: Path, uid: int, gid: int) -> None:
        os.lchown(path, uid, gid)


# --------------------------------------------------------------------------
# Reading the target
# --------------------------------------------------------------------------


def _colon_file(host: Host, path: str) -> list[list[str]]:
    target = host.path(path)
    if not file_state.exists(target):
        return []
    return [line.split(":") for line in target.read_text(encoding="utf-8").splitlines() if line]


def local_accounts(host: Host) -> dict[str, tuple[int, int, str]]:
    """Each account in /etc/passwd: UID, GID and home. No password is in that file."""

    return {
        fields[0]: (int(fields[2]), int(fields[3]), fields[5])
        for fields in _colon_file(host, "/etc/passwd")
        if len(fields) >= 7
    }


def groups(host: Host) -> dict[str, int]:
    return {
        fields[0]: int(fields[2]) for fields in _colon_file(host, "/etc/group") if len(fields) >= 3
    }


def usable_password(host: Host) -> dict[str, bool]:
    return {
        fields[0]: bool(fields[1]) and fields[1][0] not in "!*"
        for fields in _colon_file(host, "/etc/shadow")
        if len(fields) >= 2
    }


def os_release(host: Host) -> dict[str, str]:
    values: dict[str, str] = {}
    target = host.path("/etc/os-release")
    if file_state.exists(target):
        for line in target.read_text(encoding="utf-8").splitlines():
            key, separator, value = line.partition("=")
            if separator and key.isidentifier():
                values[key] = value.strip().strip('"').strip("'")
    return values


def _interface(host: Host) -> dict[str, Any]:
    route = json.loads(host.run(["ip", "-j", "route", "show", "default"]).stdout or "[]")
    if len(route) != 1 or "dev" not in route[0]:
        raise Refused("the target does not have exactly one default route")
    device = route[0]["dev"]
    link = json.loads(host.run(["ip", "-j", "link", "show", "dev", device]).stdout)[0]
    addresses = json.loads(host.run(["ip", "-j", "-4", "addr", "show", "dev", device]).stdout)
    return {
        "name": device,
        "mac": str(link.get("address", "")).lower(),
        "addresses": [
            f"{item['local']}/{item['prefixlen']}"
            for entry in addresses
            for item in entry.get("addr_info", [])
        ],
    }


def _fingerprints(host: Host) -> dict[str, str]:
    prints: dict[str, str] = {}
    for kind in ("ed25519", "ecdsa", "rsa"):
        public = f"/etc/ssh/ssh_host_{kind}_key.pub"
        if file_state.exists(host.path(public)):
            output = host.run(["ssh-keygen", "-lf", public]).stdout.split()
            if len(output) >= 2:
                prints[kind] = output[1]
    return prints


def installed(host: Host, packages: tuple[str, ...]) -> list[str]:
    """Which of these packages dpkg says are installed; unknown ones are not."""

    listed = host.run(
        ["dpkg-query", "-W", "-f", "${Package}\t${db:Status-Status}\n", *packages], check=False
    ).stdout
    rows = (line.split("\t", 1) for line in listed.splitlines() if "\t" in line)
    return sorted(name for name, status in rows if status == "installed")


def network_managers(host: Host) -> dict[str, list[str]]:
    """What configures the network here: Netplan's files, and interfaces ifupdown brings up.

    A restore writes the network as Netplan. A VM whose interfaces ifupdown
    configures - a Debian installed from its installer rather than a cloud
    image - would have both after the restore, each configuring the interface.
    """

    netplan = host.path(NETPLAN)
    files = (
        sorted(p.name for p in file_state.glob(netplan, "*.yaml"))
        if file_state.is_dir(netplan)
        else []
    )
    sources = [host.path("/etc/network/interfaces")]
    directory = host.path("/etc/network/interfaces.d")
    if file_state.is_dir(directory):
        sources.extend(sorted(p for p in directory.iterdir() if file_state.is_file(p)))
    interfaces: set[str] = set()
    for source in sources:
        if not file_state.is_file(source):
            continue
        for line in source.read_text(encoding="utf-8", errors="replace").splitlines():
            words = line.split("#", 1)[0].split()
            if len(words) >= 2 and words[0] == "iface" and words[1] != "lo":
                interfaces.add(words[1])
    return {"netplan": files, "ifupdown": sorted(interfaces)}


def inspect(host: Host, header: dict[str, Any], _payload: IO[bytes]) -> dict[str, Any]:
    names = set(header.get("names", []))
    ids = set(header.get("ids", []))
    users = local_accounts(host)
    return {
        "os_release": os_release(host),
        "hostname": host.path("/etc/hostname").read_text(encoding="utf-8").strip()
        if file_state.exists(host.path("/etc/hostname"))
        else "",
        "interface": _interface(host),
        "host_keys": _fingerprints(host),
        "accounts": {
            name: list(value[:2])
            for name, value in users.items()
            if name in names or value[0] in ids
        },
        "groups": {name: gid for name, gid in groups(host).items() if name in names or gid in ids},
        "previous_restore": file_state.exists(host.path(STATE)),
        "installed": installed(host, NOT_EMPTY_IF_INSTALLED),
        "network": network_managers(host),
        # The target's clock, for the preview to compare with the manager's:
        # a VM behind by days - a snapshot put back - has apt refuse every
        # repository as "not valid yet", and a restore stops half-way.
        "clock": time.time(),
        **_holdings(host, header),
    }


def _sha256(path: Path, *, without: str | None = None) -> str | None:
    """The file's digest; `without` leaves out the lines that end with it.

    Used for root's keys at an overwrite's preview: the paste has appended this
    run's one-time key, which the restore takes away again, so it is not a
    difference between the node and its archive.
    """

    if file_state.is_symlink(path) or not file_state.is_file(path):
        return None
    data = path.read_bytes()
    if without is not None:
        marker = without.encode()
        data = b"".join(
            line for line in data.splitlines(keepends=True) if not line.rstrip().endswith(marker)
        )
    return hashlib.sha256(data).hexdigest()


def _fault(error: OSError) -> None:
    """`os.walk`'s `onerror`: a directory that cannot be read is said, not passed over (B590)."""

    raise error


def _tree(host: Host, directory: str) -> list[str]:
    """Every path under `directory`, as absolute paths on the node; empty if it is not one."""

    base = host.path(directory)
    if file_state.is_symlink(base) or not file_state.is_dir(base):
        return []
    return sorted("/" + str(path.relative_to(host.root)) for path in file_state.rglob(base))


def _holdings(host: Host, header: dict[str, Any]) -> dict[str, Any]:
    """For an overwrite's preview (B183): what the node holds at the paths it names."""

    if not any(key in header for key in ("hash", "list", "packages")):
        return {}
    for key in ("hash", "list", "packages"):
        values = header.get(key, [])
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            raise Refused(f"the inspect header's {key} is not a list of names")
    listing = {directory: _tree(host, directory) for directory in header.get("list", [])}
    wanted = set(header.get("hash", [])) | {p for paths in listing.values() for p in paths}
    run = str(header.get("run", ""))
    one_time = f" haprion-restore-{run}" if RUN_ID.fullmatch(run) else None
    return {
        "hashes": {
            path: _sha256(host.path(path), without=one_time if path == ROOT_KEYS else None)
            for path in sorted(wanted)
        },
        "listing": listing,
        "product_installed": installed(host, tuple(header.get("packages", []))),
    }


# --------------------------------------------------------------------------
# The payload
# --------------------------------------------------------------------------


@dataclass(slots=True)
class Item:
    path: str
    kind: str
    mode: int
    uid: int
    gid: int
    data: bytes = b""
    link: str = ""


def _clean(name: str) -> str:
    path = PurePosixPath("/" + name.lstrip("/"))
    if ".." in path.parts or name.startswith("//"):
        raise Refused(f"the payload names an unsafe path: {name!r}")
    return path.as_posix()


def read_payload(stream: IO[bytes]) -> list[Item]:
    raw = stream.read(MAX_PAYLOAD + 1)
    if len(raw) > MAX_PAYLOAD:
        raise Refused("the payload is larger than a restore carries")
    if not raw:
        return []
    items: list[Item] = []
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for member in archive.getmembers():
            path = _clean(member.name)
            if member.isdir():
                kind, data, link = "directory", b"", ""
            elif member.issym():
                kind, data, link = "symlink", b"", member.linkname
            elif member.isfile():
                source = archive.extractfile(member)
                if source is None:
                    raise Refused(f"the payload cannot read {path}")
                kind, data, link = "file", source.read(), ""
            else:
                raise Refused(f"the payload has an unsupported entry at {path}")
            items.append(Item(path, kind, member.mode & 0o7777, member.uid, member.gid, data, link))
    return items


# --------------------------------------------------------------------------
# Writing
# --------------------------------------------------------------------------


@dataclass(slots=True)
class Report:
    steps: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def step(self, name: str, **detail: Any) -> None:
        self.steps.append({"step": name, **detail})
        log(f"[{name}] " + ", ".join(f"{key}={value}" for key, value in detail.items()))


def _ensure_parents(host: Host, path: str) -> None:
    """Create a missing parent as root 0755; an existing one is left exactly as it is."""

    missing: list[Path] = []
    parent = host.path(path).parent
    while not file_state.exists(parent) and parent != host.root:
        missing.append(parent)
        parent = parent.parent
    for directory in reversed(missing):
        directory.mkdir(mode=0o755)
        directory.chmod(0o755)
        host.chown(directory, 0, 0)


def place(host: Host, item: Item) -> None:
    target = host.path(item.path)
    _ensure_parents(host, item.path)
    if item.kind == "directory":
        if file_state.is_symlink(target) or (
            file_state.exists(target) and not file_state.is_dir(target)
        ):
            raise Failed(f"{item.path} exists and is not a directory")
        target.mkdir(mode=0o700, exist_ok=True)
        host.chown(target, item.uid, item.gid)
        target.chmod(item.mode)
        return
    if file_state.is_dir(target) and not file_state.is_symlink(target):
        raise Failed(f"{item.path} is a directory on the target and a file in the archive")
    descriptor, temporary = tempfile.mkstemp(dir=target.parent, prefix=".restore-")
    os.close(descriptor)
    staged = Path(temporary)
    try:
        if item.kind == "symlink":
            staged.unlink()
            staged.symlink_to(item.link)
        else:
            staged.write_bytes(item.data)
            staged.chmod(item.mode)
        host.chown(staged, item.uid, item.gid)
        if item.kind == "file":
            staged.chmod(item.mode)
        staged.replace(target)
    except BaseException:
        if file_state.exists(staged) or file_state.is_symlink(staged):
            staged.unlink()
        raise


def quarantine(
    host: Host, directory: str, keep: Iterable[str], run: str, report: Report
) -> list[str]:
    """Move what is in `directory` and not in `keep` aside; return what moved."""

    base = host.path(directory)
    if not file_state.is_dir(base) or file_state.is_symlink(base):
        return []
    kept = set(keep)
    ancestors = {str(PurePosixPath(path).parent) for path in kept}
    while True:
        more = {str(PurePosixPath(path).parent) for path in ancestors} - ancestors
        if not more:
            break
        ancestors |= more
    moved: list[str] = []
    for current, subdirectories, files in os.walk(base, topdown=True, onerror=_fault):
        relative = "/" + str(Path(current).relative_to(host.root))
        for name in sorted([*files, *subdirectories]):
            path = f"{relative.rstrip('/')}/{name}"
            if path in kept or path in ancestors or REPLACED.search(name):
                continue
            destination = host.path(f"{STATE}/{run}/quarantine{path}")
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            shutil.move(str(host.path(path)), destination)
            moved.append(path)
        subdirectories[:] = [
            name for name in subdirectories if f"{relative.rstrip('/')}/{name}" in kept | ancestors
        ]
    if moved:
        report.step("quarantine", directory=directory, moved=len(moved))
    return moved


# --------------------------------------------------------------------------
# The overwrite's copy (B172, B183)
# --------------------------------------------------------------------------


#
# Everything `serve` would answer as a failure. Caught here first, in an
# overwrite, so that no failure `serve` reports leaves the node half written.
#
OVERWRITE_FAILURES = (
    Failed,
    OSError,
    tarfile.TarError,
    subprocess.SubprocessError,
    ValueError,
    KeyError,
    TypeError,
)


def _before(run: str) -> str:
    return f"{STATE}/{run}/before"


def snapshot(
    host: Host, run: str, paths: Iterable[str], trees: Iterable[str], report: Report
) -> None:
    """Copy what an overwrite may change, before it changes anything.

    Each path is kept as it is - file, link or directory, with owner and mode -
    or recorded as absent. Each tree is kept whole, with a listing of what it
    held, so rollback can also set aside what was added to it.
    """

    base = host.path(_before(run))
    if file_state.exists(base):
        raise Refused("this run has already taken its copy of the node")
    base.mkdir(parents=True, mode=0o700)
    base.chmod(0o700)
    present: list[str] = []
    absent: list[str] = []
    listing: dict[str, list[str]] = {}
    with tarfile.open(base / "files.tar", "w") as archive:
        for path in sorted(set(paths)):
            target = host.path(path)
            if file_state.is_symlink(target) or file_state.exists(target):
                archive.add(target, arcname=path.lstrip("/"), recursive=False)
                present.append(path)
            else:
                absent.append(path)
        for tree in sorted(set(trees)):
            target = host.path(tree)
            if file_state.is_symlink(target) or not file_state.is_dir(target):
                if not file_state.exists(target):
                    absent.append(tree)
                continue
            archive.add(target, arcname=tree.lstrip("/"), recursive=True)
            listing[tree] = _tree(host, tree)
    (base / "manifest.json").write_text(
        json.dumps({"present": present, "absent": sorted(set(absent)), "trees": listing}),
        encoding="utf-8",
    )
    report.step("copy", paths=len(present), absent=len(absent), trees=sorted(listing))


def _set_aside(host: Host, run: str, path: str) -> None:
    source = host.path(path)
    if not (file_state.is_symlink(source) or file_state.exists(source)):
        return
    destination = host.path(f"{STATE}/{run}/rolled-back{path}")
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    shutil.move(str(source), destination)


def rollback_files(host: Host, run: str, report: Report) -> None:
    """Put the node's copy back: what was added is set aside, what was there returns."""

    base = host.path(_before(run))
    manifest_path = base / "manifest.json"
    if not file_state.is_file(manifest_path):
        raise Failed("this run has no copy of the node to put back")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    added: list[str] = []
    for tree, before in manifest["trees"].items():
        kept = set(before)
        for path in _tree(host, tree):
            if path not in kept and not any(path.startswith(f"{a}/") for a in added):
                added.append(path)
    added.extend(path for path in manifest["absent"] if path not in added)
    for path in added:
        _set_aside(host, run, path)
    #
    # The network too, where this run changed it: the timer that would have put
    # it back is stopped once the node answers (review 26-12-23). Put back in a
    # moment, so that this session ends first.
    #
    network_before = host.path(f"{STATE}/{run}/netplan-before")
    if file_state.is_dir(network_before):
        _restore_netplan(host, network_before)
        host.run(["systemd-run", *SOON, "netplan", "apply"])
        # Armed still where the run failed before the node answered: it would
        # put the network back once more, over whatever was done since.
        timer = f"{_unit(run, 'rollback')}.timer"
        host.run(["systemctl", "stop", timer], check=False)
        if host.run(["systemctl", "is-active", timer], check=False).stdout.strip() == "active":
            report.warnings.append(
                f"{timer} could not be stopped, and puts the network back once more when it runs"
            )
        report.step("network", rolled_back=True)
    with tarfile.open(base / "files.tar", "r") as archive:
        members = [_inside(host, member) for member in archive.getmembers()]
        # A file or link is replaced whole, not written through: its mode may
        # forbid writing, and a path may have changed kind since the copy.
        for member in members:
            if member.isdir():
                continue
            current = host.root / member.name
            if file_state.is_symlink(current) or file_state.is_file(current):
                current.unlink()
            elif file_state.is_dir(current):
                _set_aside(host, run, "/" + member.name)
        # The copy this agent wrote itself, in a root-only directory, of the
        # node's own files, each name held under the root above. "fully_trusted"
        # because owners and every mode bit must come back as they were - the
        # "data" and "tar" filters drop setgid.
        archive.extractall(  # noqa: S202 - see above
            host.root, members=members, numeric_owner=True, filter="fully_trusted"
        )
    report.step("rolled-back", restored=len(manifest["present"]), set_aside=len(added))


def _inside(host: Host, member: tarfile.TarInfo) -> tarfile.TarInfo:
    """A member of the copy, refused unless its name lands under the node's root.

    Links keep their targets: they are put back as links, never followed.
    """

    name = member.name
    if not name or os.path.isabs(name) or ".." in PurePosixPath(name).parts:
        raise Failed(f"the node's copy names an unsafe path: {name!r}")
    # The parent, resolved: the member itself may be a link pointing anywhere.
    root = os.path.realpath(host.root)
    parent = os.path.realpath((host.root / name).parent)
    if os.path.commonpath([root, parent]) != root:
        raise Failed(f"the node's copy names a path outside the node: {name!r}")
    return member


def _restart_after_rollback(host: Host, report: Report) -> None:
    """Bring the services back on the files put back; each is tried, none stops the others.

    One that did not come back is a node that was not put back as it was, and
    raises once all have been tried (review 26-12-23).
    """

    results = {}
    down = []
    masked = host.run(["systemctl", "is-enabled", "keepalived"], check=False).stdout.strip()
    for argv in (
        ["systemctl", "daemon-reload"],
        ["sysctl", "--system"],
        ["systemctl", "reload-or-restart", "ssh.service"],
        ["systemctl", "reload-or-restart", "haproxy"],
        *([] if masked == "masked" else [["systemctl", "start", "keepalived"]]),
    ):
        code = host.run(argv, check=False).returncode
        results[" ".join(argv[1:])] = code
        if code != 0 and argv[0] == "systemctl" and argv[1] != "daemon-reload":
            down.append(argv[-1])
    report.step("services-after-rollback", **results)
    if down:
        raise Failed(f"the files are back, but {' and '.join(down)} did not come up")


def _rolled_back(host: Host, run: str, report: Report, error: BaseException) -> RolledBack:
    """Put the node back after `error`; answer what to raise. A failed rollback is said so."""

    try:
        rollback_files(host, run, report)
        _restart_after_rollback(host, report)
    except (Failed, OSError, tarfile.TarError, subprocess.SubprocessError, ValueError) as exc:
        raise Failed(
            f"{error}; putting the node back ALSO failed: {exc} - go to the console"
        ) from exc
    return RolledBack(f"{error}; the node was put back as it was")


def rollback(host: Host, header: dict[str, Any], _payload: IO[bytes]) -> dict[str, Any]:
    report = Report()
    rollback_files(host, header["run"], report)
    _restart_after_rollback(host, report)
    return {"steps": report.steps, "warnings": report.warnings}


# --------------------------------------------------------------------------
# apply
# --------------------------------------------------------------------------


def _conflicts(header: dict[str, Any]) -> list[str]:
    """What stops apply before it writes: an account whose group the archive does not name.

    Numbers taken on the target stop nothing (B181): an account or group is
    its name, and the number follows the target - see ``_accounts``.
    """

    problems: list[str] = []
    named = {group["gid"] for group in header["groups"]} | {0}
    for account in header["accounts"]:
        if account["gid"] not in named:
            problems.append(
                f"account {account['name']} has primary GID {account['gid']}, "
                "which no group in the archive has"
            )
    return problems


def _package_path(run: str) -> str:
    return f"{STATE}/{run}/{PACKAGE_FILE}"


def _validate_apply(header: dict[str, Any], items: list[Item]) -> Item:
    """Everything apply checks before its first write; answers the node package."""

    for record in (*header["groups"], *header["accounts"]):
        if not NAME.fullmatch(str(record.get("name", ""))):
            raise Refused("the header names an unusable account or group")
    wanted = _package_path(header["run"])
    engine_paths = {f"{STATE}/{header['run']}/{file}": file for _, file, _, _ in ENGINES}
    keyring_path = f"{STATE}/{header['run']}/{KEYRING_FILE}"
    carried: Item | None = None
    engines: dict[str, Item] = {}
    keyring: Item | None = None
    for item in items:
        if item.path == ROOT_KEYS or item.path == NETPLAN or item.path.startswith(f"{NETPLAN}/"):
            raise Refused(f"{item.path} is written by a later session, not by apply")
        if item.path == wanted and item.kind == "file":
            carried = item
        elif item.path in engine_paths and item.kind == "file":
            engines[engine_paths[item.path]] = item
        elif item.path == keyring_path and item.kind == "file":
            keyring = item
        elif item.path == STATE or item.path.startswith(f"{STATE}/"):
            raise Refused(f"{item.path} is this restore's own directory, not a file to place")
    described = header.get("node_package")
    if carried is None or not isinstance(described, dict):
        raise Refused("the payload carries no node package")
    if not PACKAGE_VERSION.fullmatch(str(described.get("version", ""))):
        raise Refused("the node package's version is not usable")
    if hashlib.sha256(carried.data).hexdigest() != described.get("sha256"):
        raise Refused("the node package does not match the digest the manager sent")
    for name, file, _, words in ENGINES:
        engine, sent = engines.get(file), header.get(name)
        if (sent is None) != (engine is None):
            raise Refused(f"the {words} package and its description do not come together")
        if sent is not None and engine is not None:
            if not isinstance(sent, dict) or not WAF_ENGINE_VERSION.fullmatch(
                str(sent.get("version", ""))
            ):
                raise Refused(f"the {words} package's version is not usable")
            if hashlib.sha256(engine.data).hexdigest() != sent.get("sha256"):
                raise Refused(f"the {words} package does not match the digest the manager sent")
    key = header.get("keyring")
    if (key is None) != (keyring is None):
        raise Refused("the repository key package and its description do not come together")
    if key is not None and keyring is not None:
        if not isinstance(key, dict) or not KEYRING_VERSION.fullmatch(str(key.get("version", ""))):
            raise Refused("the repository key package's version is not usable")
        if hashlib.sha256(keyring.data).hexdigest() != key.get("sha256"):
            raise Refused("the repository key package does not match the digest the manager sent")
    if not CLUSTER_ID.fullmatch(str(header.get("cluster", ""))):
        raise Refused("the cluster ID is not usable")
    if not isinstance(header.get("answers"), str) or "\0" in header["answers"]:
        raise Refused("the answers for 04-node-prepare are not usable")
    if header["keepalived"] not in {"start", "mask"}:
        raise Refused("keepalived must be started or masked")
    if not HOSTNAME.fullmatch(header["hostname"]):
        raise Refused("the hostname is not usable")
    temporary = header.get("temporary_address")
    if temporary is not None:
        if not _ipv4(temporary):
            raise Refused("the temporary address is not usable")
        if not _ipv4(header.get("address")):
            raise Refused("the node's own address is not usable")
    if header.get("overwrite"):
        # B183: the node's software is its own.
        if header["keepalived"] != "start":
            raise Refused("an overwrite leaves keepalived running")
        if any(_repository_item(item) for item in items):
            raise Refused("an overwrite writes no repository file")
        if key is not None:
            raise Refused("an overwrite installs no repository key package")
    return carried


def _repository_item(item: Item) -> bool:
    """A file of the package repositories: placed before the update, not with the rest."""

    return item.path.startswith(APT_DIRECTORIES) or item.path in REPOSITORY_KEYS


def _keyring(host: Host, header: dict[str, Any], items: list[Item], report: Report) -> None:
    """Install the repository key package, when the manager sent it (B339).

    Sent to a new VM the repository is not given to: the node package depends
    on it, and there is nowhere else to get it from.
    """

    key = header.get("keyring")
    if key is None:
        return
    path = f"{STATE}/{header['run']}/{KEYRING_FILE}"
    carried = next(item for item in items if item.path == path)
    work = host.path(f"{STATE}/{header['run']}/keyring")
    work.mkdir(parents=True, exist_ok=True, mode=0o700)
    work.chmod(0o700)
    deb = work / KEYRING_FILE
    deb.write_bytes(carried.data)
    deb.chmod(0o644)
    host.run(["apt-get", "install", "-y", "--no-install-recommends", *APT_WAIT, str(deb)])
    report.step("keyring", version=key["version"])


def _engines(host: Host, header: dict[str, Any], items: list[Item], report: Report) -> None:
    """Install the WAF engine and virtual patching's, each when the manager sent it.

    The manager sends them to a new VM always and to the node itself only when
    the node lacks one it ran (B183), so installing them never replaces a
    running node's own. Before the node package, which depends on them and
    whose 04-node-prepare gives each one's service its drop-in.
    """

    for key, file, step, _ in ENGINES:
        described = header.get(key)
        if described is None:
            continue
        path = f"{STATE}/{header['run']}/{file}"
        engine = next(item for item in items if item.path == path)
        work = host.path(f"{STATE}/{header['run']}/{step}")
        work.mkdir(parents=True, exist_ok=True, mode=0o700)
        work.chmod(0o700)
        deb = work / file
        deb.write_bytes(engine.data)
        deb.chmod(0o644)
        with _services_held(host):
            host.run(["apt-get", "install", "-y", "--no-install-recommends", *APT_WAIT, str(deb)])
        report.step(step, version=described["version"])


def _node_package(
    host: Host, header: dict[str, Any], carried: Item, items: list[Item], report: Report
) -> None:
    """Install the release's node package on a new node, then run its 04-node-prepare.

    An overwrite installs nothing (B183): the running node's package is its
    own, and its own 04-node-prepare writes the files with the answers from the
    archive. `apply` refused before its first write if it has none.
    """

    work = host.path(f"{STATE}/{header['run']}/node-package")
    work.mkdir(parents=True, exist_ok=True, mode=0o700)
    work.chmod(0o700)
    if not header.get("overwrite"):
        deb = work / PACKAGE_FILE
        deb.write_bytes(carried.data)
        deb.chmod(0o644)
        with _services_held(host):
            host.run(["apt-get", "install", "-y", "--no-install-recommends", *APT_WAIT, str(deb)])
    prepare = host.path(NODE_PREPARE)
    if not file_state.is_file(prepare):
        raise Failed(f"{NODE_PREPARE} is missing after the node package")
    answers = work / "answers.env"
    answers.write_text(header["answers"], encoding="utf-8")
    answers.chmod(0o600)
    prepared = host.run(["bash", str(prepare), str(answers), header["cluster"]])
    #
    # 04-node-prepare writes one warning over several `warn` calls, each line
    # after the first indented: "WARNING:   does not always ...". Those are
    # joined onto the line before, so a warning reads as the sentence it is.
    #
    warnings: list[str] = []
    for line in prepared.stderr.splitlines():
        if not line.startswith("WARNING:"):
            continue
        text = line.removeprefix("WARNING:")
        if warnings and text.startswith("  "):
            warnings[-1] += " " + text.strip()
        else:
            warnings.append(text.strip())
    warnings = [line for line in warnings if not line.startswith(KEEPALIVED_STATE_MISSING)]
    report.warnings += [f"node preparation: {line}" for line in warnings]
    report.step(
        "node-package",
        version=header["node_package"]["version"],
        installed=not header.get("overwrite"),
        warnings=len(warnings),
    )

    #
    # 04-node-prepare renders node.conf from the answers derived from the
    # archived one, and a test holds the two to the same bytes. An archive
    # from an older template can still differ; its copy is kept beside it.
    #
    archived = next((item for item in items if item.path == NODE_CONF), None)
    written = host.path(NODE_CONF)
    if (
        archived is not None
        and file_state.is_file(written)
        and written.read_bytes().rstrip(b"\n") != archived.data.rstrip(b"\n")
    ):
        report.warnings.append(
            f"{NODE_CONF} was rendered differently from the archive's; "
            "the archive's is kept as node.conf.replaced-<time>"
        )

    if header.get("traffic_log"):
        host.run([TRAFFIC_LOG_ENABLE])
        report.step("traffic-log", enabled=True)


def _fetch_keys(host: Host, wanted: dict[str, str]) -> dict[str, str]:
    """The public halves of the fetch keys 04-node-prepare made, for a test restore (B398).

    The manager lets exactly these in for the run. Only a key under root's
    `.ssh` is read, and only its `.pub` - the type and the key, no comment.
    """

    keys: dict[str, str] = {}
    for kind, path in wanted.items():
        pure = PurePosixPath(path)
        if (
            kind not in ("config", "cert")
            or ".." in pure.parts
            or not str(pure).startswith("/root/.ssh/")
        ):
            raise Refused(f"the {kind} fetch key is not under /root/.ssh: {path!r}")
        public = host.path(f"{path}.pub")
        if not file_state.is_file(public):
            raise Failed(f"the {kind} fetch key {path}.pub was not made")
        fields = public.read_text(encoding="utf-8").split()
        if len(fields) < 2:
            raise Failed(f"{path}.pub is not a public key")
        keys[kind] = " ".join(fields[:2])
    return keys


@contextlib.contextmanager
def _services_held(host: Host) -> Iterator[None]:
    """Packages start their services on install unless told otherwise.

    Nothing may run before its configuration is in place: keepalived with the
    image's defaults is not a harmless keepalived.
    """

    policy = host.path(POLICY_RC)
    policy.write_text("#!/bin/sh\nexit 101\n", encoding="utf-8")
    policy.chmod(0o755)
    try:
        yield
    finally:
        policy.unlink(missing_ok=True)


def _packages(host: Host, header: dict[str, Any], items: list[Item], report: Report) -> None:
    if header.get("overwrite"):
        _missing_packages(host, header["packages"], report)
        return
    apt = [item for item in items if _repository_item(item)]
    for directory in APT_DIRECTORIES:
        if directory in header["equal_directories"]:
            quarantine(host, directory, [i.path for i in items], header["run"], report)
    for item in sorted(apt, key=lambda i: (i.path.count("/"), i.path)):
        place(host, item)
    report.step("apt-sources", files=len([i for i in apt if i.kind == "file"]))

    with _services_held(host):
        _update(host, _required_uris(apt), report)
        host.run(
            [
                "apt-get",
                "install",
                "-y",
                *APT_WAIT,
                "-o",
                "Dpkg::Options::=--force-confdef",
                "-o",
                "Dpkg::Options::=--force-confold",
                *header["packages"],
            ]
        )
    versions = host.run(
        ["dpkg-query", "-W", "-f", "${Package}\t${Version}\n", *header["packages"]], check=False
    ).stdout
    report.step(
        "packages",
        installed=dict(line.split("\t", 1) for line in versions.splitlines() if "\t" in line),
    )


def _missing_packages(host: Host, packages: list[str], report: Report) -> None:
    """B183: the product packages a running node lacks, from its own sources, nothing upgraded."""

    if not packages:
        report.step("packages", missing=[])
        return
    if _apt_update(host).returncode:
        report.warnings.append("apt-get update failed; installing from the lists the node has")
    policy = host.path(POLICY_RC)
    policy.write_text("#!/bin/sh\nexit 101\n", encoding="utf-8")
    policy.chmod(0o755)
    try:
        host.run(
            [
                "apt-get",
                "install",
                "-y",
                "--no-upgrade",
                *APT_WAIT,
                "-o",
                "Dpkg::Options::=--force-confdef",
                "-o",
                "Dpkg::Options::=--force-confold",
                *packages,
            ]
        )
    finally:
        policy.unlink(missing_ok=True)
    report.step("packages", missing=list(packages))


def _required_uris(apt: list[Item]) -> tuple[str, ...]:
    """The URIs of the deb822 sources this restore placed: the HAProxy repository."""

    uris: list[str] = []
    for item in apt:
        if item.kind != "file" or not item.path.endswith(".sources"):
            continue
        for line in item.data.decode("utf-8", "replace").splitlines():
            if line.startswith("URIs:"):
                uris.extend(uri.rstrip("/") for uri in line.split()[1:])
    return tuple(uris)


def _apt_update(
    host: Host,
    *,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> subprocess.CompletedProcess[str]:
    """One `apt-get update`, asked again while the lists lock is all that stops it.

    Up to `APT_LOCK_SECONDS`, as long as an install waits for the dpkg lock;
    any other failure is the caller's at once, and so is the lock after that.
    """

    started = clock()
    while True:
        completed = host.run(["apt-get", "-o", "Acquire::Retries=3", "update"], check=False)
        if (
            completed.returncode == 0
            or APT_LOCKED not in f"{completed.stdout}\n{completed.stderr}"
            or clock() - started >= APT_LOCK_SECONDS
        ):
            return completed
        sleep(APT_LOCK_PAUSE)


def _update(
    host: Host,
    required: tuple[str, ...],
    report: Report,
    *,
    tries: int = APT_UPDATE_TRIES,
    pause: float = APT_UPDATE_PAUSE,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """`apt-get update`, tried again, and let through when only other indexes failed.

    The HAProxy repository's index must arrive: without it APT installs the
    distribution's own, older HAProxy and says nothing. APT reports a source
    that did not answer as a warning and exits 0 (a 503 from Launchpad,
    26-10-21), so its output is read whatever the exit. An index of the
    distribution's that still fails after the tries is a warning - the install
    that follows fails by itself if a package it needs really cannot be had.
    """

    for attempt in range(1, tries + 1):
        completed = _apt_update(host, sleep=sleep)
        output = f"{completed.stdout}\n{completed.stderr}"
        failed = sorted(set(FETCH_FAILED.findall(output)))
        unread = [url for url in failed if required and url.startswith(required)]
        if completed.returncode == 0 and not unread:
            return
        if attempt < tries:
            sleep(pause)
    detail = (completed.stderr or completed.stdout).strip().splitlines()[-5:]
    if completed.returncode == 0:
        raise Failed(
            f"apt-get update could not read the HAProxy repository after {tries} tries: "
            f"{', '.join(unread[:3])}"
        )
    if not failed or unread or not required:
        raise Failed(f"apt-get update exited {completed.returncode}: {' / '.join(detail)}")
    report.warnings.append(
        f"apt-get update could not fetch {len(failed)} index {'file' if len(failed) == 1 else 'files'} "
        f"outside the HAProxy repository after {tries} tries; installing from what it has: "
        f"{', '.join(failed[:3])}"
    )


@dataclass(slots=True)
class Owners:
    """The archive's UIDs and GIDs to the target's, by name (B181)."""

    uids: dict[int, int] = field(default_factory=dict)
    gids: dict[int, int] = field(default_factory=dict)

    def translate(self, items: list[Item], report: Report) -> None:
        unknown: set[str] = set()
        for item in items:
            if item.uid in self.uids:
                item.uid = self.uids[item.uid]
            elif item.uid != 0:
                unknown.add(f"UID {item.uid}")
            if item.gid in self.gids:
                item.gid = self.gids[item.gid]
            elif item.gid != 0:
                unknown.add(f"GID {item.gid}")
        if unknown:
            report.warnings.append(
                "files owned by numbers no archived account or group has, kept as numbers: "
                + ", ".join(sorted(unknown))
            )


def _free_id_argument(flag: str, wanted: int, taken: set[int]) -> list[str]:
    """The archive's number where it is free; otherwise a free one of the same kind.

    A system account or group (below 1000) gets another system number, an
    operator's another ordinary one - the target's own ranges decide which.
    """

    if wanted not in taken:
        return [flag, str(wanted)]
    return ["-r"] if wanted < 1000 else []


def _accounts(host: Host, header: dict[str, Any], report: Report) -> Owners:
    """Groups and accounts by name, numbered as the target allows; answers the translation.

    B181: an account or group is its name. One the target already has keeps
    the target's number; a new one gets the archive's number where it is free
    and another where the target's image already uses it - Debian's
    systemd-timesync holds 997, which an Ubuntu node's service account had.
    Files are then owned by name, through the translation this answers.
    """

    owners = Owners()
    renumbered: list[str] = []
    created_groups = []
    for group in header["groups"]:
        name, gid = group["name"], group["gid"]
        existing = groups(host)
        if name not in existing:
            host.run(["groupadd", *_free_id_argument("-g", gid, set(existing.values())), name])
            created_groups.append(name)
            existing = groups(host)
        owners.gids[gid] = existing[name]
        if existing[name] != gid:
            renumbered.append(f"group {name} {gid} -> {existing[name]}")
    created: list[str] = []
    for account in header["accounts"]:
        name, uid = account["name"], account["uid"]
        users = local_accounts(host)
        if name not in users:
            argv = [
                "useradd",
                *_free_id_argument("-u", uid, {value[0] for value in users.values()}),
                "-g", str(owners.gids.get(account["gid"], account["gid"])),
                "-d", account["home"],
                "-s", account["shell"],
                "-c", account["gecos"],
            ]  # fmt: skip
            argv += ["-M"] if account["service"] else ["-m"]
            host.run([*argv, name])
            created.append(name)
            users = local_accounts(host)
        owners.uids[uid] = users[name][0]
        if users[name][0] != uid:
            renumbered.append(f"account {name} {uid} -> {users[name][0]}")
        if account["service"]:
            # As 04-node-prepare: the account owns nothing in its home (B131).
            home = host.path(account["home"])
            home.mkdir(parents=True, exist_ok=True)
            host.chown(home, 0, 0)
            home.chmod(0o755)
            host.run(["passwd", "--lock", name], check=False)
    present = groups(host)
    missing: list[str] = []
    for account in header["accounts"]:
        extra = [g for g in account["groups"] if g != account["name"]]
        for group in extra:
            if group in present:
                host.run(["usermod", "-a", "-G", group, account["name"]])
            else:
                missing.append(f"{account['name']}:{group}")
    if missing:
        report.warnings.append(
            "groups not on the target, membership skipped: " + ", ".join(missing)
        )
    report.step("accounts", created=created, groups_created=created_groups, renumbered=renumbered)

    usable = usable_password(host)
    restored = []
    for account in header["accounts"]:
        hashed = account.get("password_hash") or ""
        if hashed and hashed[0] not in "!*" and not usable.get(account["name"], False):
            host.run(["chpasswd", "-e"], stdin=f"{account['name']}:{hashed}\n")
            restored.append(account["name"])
    report.step("passwords", restored=restored)
    return owners


def _layout(host: Host, run: str, report: Report) -> None:
    for directory in (f"{HAPROXY}/releases", f"{HAPROXY}/certs"):
        target = host.path(directory)
        target.mkdir(parents=True, exist_ok=True)
        host.chown(target, 0, 0)
        target.chmod(0o750)
    current = host.path(f"{HAPROXY}/current")
    if not file_state.is_symlink(current):
        empty = host.path(f"{HAPROXY}/releases/{EMPTY_RELEASE}")
        for child in ("", "conf.d", "maps"):
            (empty / child).mkdir(parents=True, exist_ok=True)
            (empty / child).chmod(0o755)
        (empty / "haproxy.cfg").write_text(BOOTSTRAP_CONFIG, encoding="utf-8")
        (empty / "haproxy.cfg").chmod(0o644)
        current.symlink_to(f"{HAPROXY}/releases/{EMPTY_RELEASE}")
    for name in ("haproxy.cfg", "conf.d", "maps"):
        path = host.path(f"{HAPROXY}/{name}")
        if file_state.is_symlink(path):
            continue
        if file_state.exists(path):
            destination = host.path(f"{STATE}/{run}/quarantine{HAPROXY}/{name}")
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            shutil.move(str(path), destination)
        path.symlink_to(f"current/{name}")
    report.step("haproxy-layout")


def _services(host: Host, header: dict[str, Any], report: Report) -> None:
    host.run(["sysctl", "--system"])
    host.run(["systemctl", "daemon-reload"])
    marker = host.path(TEST_RESTORE_MARKER)
    if header["keepalived"] == "mask":
        host.run(["systemctl", "disable", "--now", "keepalived"], check=False)
        host.run(["systemctl", "mask", "keepalived"])
        #
        # A test copy left no cluster either: an archive of a node that had
        # been removed carries the marker of that, which would have the
        # deploy start a masked keepalived.
        #
        host.path(LEFT_MARKER).unlink(missing_ok=True)
        marker.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        marker.write_text(TEST_RESTORE_TEXT, encoding="utf-8")
        marker.chmod(0o644)
    else:
        marker.unlink(missing_ok=True)
        host.run(["systemctl", "enable", "keepalived"])
    host.run(["systemctl", "enable", "haproxy"])
    report.step("services", keepalived=header["keepalived"], haproxy="enabled")

    host.run(["hostnamectl", "set-hostname", header["hostname"]])
    report.step("hostname", hostname=header["hostname"])

    temporary = header.get("temporary_address")
    if temporary:
        address = header["address"]
        #
        # What 04-node-prepare does on a new node (B310), done here because
        # the restore's own listen file hides it from that step: sshd on
        # every address would be on the node's own one, and the VIP's port
        # 22 left free. An archive whose ListenAddress was in an operator's
        # own drop-in - which a restore does not carry - left a new VM's
        # sshd on every address, the temporary listen file then the only
        # one, and the network change unconfirmed (26-11-03).
        #
        if _listens_everywhere(host):
            _ensure_parents(host, SSHD_LISTEN)
            host.path(SSHD_LISTEN).write_text(
                "# Installed by a node restore, as install/04-node-prepare does.\n"
                "# sshd on this node's own address, so the virtual address's ports stay free.\n"
                f"ListenAddress {address}\n",
                encoding="utf-8",
            )
            host.path(SSHD_LISTEN).chmod(0o644)
            host.chown(host.path(SSHD_LISTEN), 0, 0)
            report.step("sshd-listen", address=address)
        _write_listen(host, temporary, address)
    host.run(["sshd", "-t"])
    _sshd_restart(host)
    _sshd_listening(host)
    #
    # Asked of sshd, not assumed from the files: an sshd_config written
    # without the distribution's `Include` of sshd_config.d reads neither
    # drop-in, and the network change could never be confirmed. Stopped here,
    # before the network is touched.
    #
    if temporary and header["address"] not in _sshd_addresses(host):
        raise Failed(
            f"sshd does not take ListenAddress {header['address']} from "
            "/etc/ssh/sshd_config.d: its sshd_config does not include that directory"
        )
    if temporary:
        report.step("sshd", reloaded=True, temporary_address=temporary)
    else:
        report.step("sshd", reloaded=True)


def _ipv4(value: object) -> bool:
    try:
        ipaddress.IPv4Address(value if isinstance(value, str) else "")
    except ValueError:
        return False
    return True


def _write_listen(host: Host, *addresses: str) -> None:
    lines = "".join(f"ListenAddress {address}\n" for address in dict.fromkeys(addresses))
    host.path(SSHD_TEMPORARY).parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    host.path(SSHD_TEMPORARY).write_text(
        f"# Written by a node restore. Removed when the restore finishes.\n{lines}",
        encoding="utf-8",
    )
    host.path(SSHD_TEMPORARY).chmod(0o644)


def _sshd_addresses(host: Host) -> list[str]:
    """The addresses `sshd -T` says it listens on, without the port."""

    return [
        line.split()[1].rsplit(":", 1)[0]
        for line in host.run(["sshd", "-T"]).stdout.splitlines()
        if line.startswith("listenaddress ")
    ]


# How `sshd -T` names listening on every address. Read, never bound.
EVERY_ADDRESS = frozenset({"0.0.0.0", "[::]"})  # noqa: S104


def _listens_everywhere(host: Host) -> bool:
    return not EVERY_ADDRESS.isdisjoint(_sshd_addresses(host))


def _listen_final(host: Host, run: str, address: str | None, report: Report) -> None:
    """The restore's listen file goes - unless sshd would then not answer on the node's address.

    Read with the file set aside: what the restored configuration alone has
    sshd listen on. Where that leaves the node's own address out - the
    target's own drop-in names another - the manager could not reach the node
    it just restored, so the file stays with that address alone, and says so.
    """

    aside = host.path(f"{STATE}/{run}/sshd-listen.conf")
    aside.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    host.path(SSHD_TEMPORARY).replace(aside)
    try:
        heard = _sshd_addresses(host)
    except BaseException:
        aside.replace(host.path(SSHD_TEMPORARY))
        raise
    everywhere = not EVERY_ADDRESS.isdisjoint(heard)
    if address is not None and not everywhere and address not in heard:
        _write_listen(host, address)
        report.warnings.append(
            f"sshd's own configuration names {', '.join(heard)}, not {address}: "
            f"{SSHD_TEMPORARY} stays and keeps sshd on {address}. Put the node's address in its "
            "sshd configuration, then remove that file."
        )
        kept = "kept"
    else:
        kept = "removed"
    aside.unlink()
    host.run(["sshd", "-t"])
    _sshd_restart(host)
    _sshd_listening(host)
    report.step("sshd", temporary_address=kept)


def _sshd_restart(host: Host) -> None:
    """As install/04-node-prepare restarts it: on Ubuntu the socket holds the listen addresses."""

    host.run(["systemctl", "daemon-reload"])
    socket = host.run(["systemctl", "is-active", "ssh.socket"], check=False).stdout.strip()
    host.run(["systemctl", "restart", "ssh.socket" if socket == "active" else "ssh.service"])


def _sshd_listening(host: Host, *, sleep: Callable[[float], None] = time.sleep) -> None:
    """sshd answers on every address its configuration names, or the step fails."""

    wanted = {
        line.split()[1]
        for line in host.run(["sshd", "-T"]).stdout.splitlines()
        if line.startswith("listenaddress ") and not line.split()[1].startswith(("0.0.0.0:", "["))
    }
    waited = 0.0
    while True:
        listening = {
            fields[3]
            for fields in map(str.split, host.run(["ss", "-Hltn"]).stdout.splitlines())
            if len(fields) > 3
        }
        missing = sorted(wanted - listening)
        if not missing:
            return
        if waited >= SSHD_LISTEN_WAIT:
            raise Failed(f"sshd does not listen on {', '.join(missing)}")
        sleep(0.5)
        waited += 0.5


def prune_runs(host: Host, current: str, now: float, report: Report) -> None:
    """Remove the directories of runs older than RUN_KEPT_DAYS, never the current one.

    A run is dated by its ID (`r<yymmdd>-`), which nothing on the node rewrites;
    one without a date in its name is dated by its directory.
    """

    root = host.path(STATE)
    if not file_state.is_dir(root):
        return
    cutoff = now - RUN_KEPT_DAYS * 86400
    removed = []
    for directory in sorted(root.iterdir()):
        if (
            directory.name == current
            or file_state.is_symlink(directory)
            or not file_state.is_dir(directory)
        ):
            continue
        if not RUN_ID.fullmatch(directory.name):
            continue
        dated = DATED_RUN.match(directory.name)
        try:
            started = (
                time.mktime(time.strptime(dated.group(1), "%y%m%d"))
                if dated
                else directory.stat().st_mtime
            )
        except (ValueError, OSError):
            continue
        if started < cutoff:
            shutil.rmtree(directory)
            removed.append(directory.name)
    if removed:
        report.step("old-runs", removed=removed, kept_days=RUN_KEPT_DAYS)


def apply(host: Host, header: dict[str, Any], payload: IO[bytes]) -> dict[str, Any]:
    items = read_payload(payload)
    carried = _validate_apply(header, items)
    items = [item for item in items if item is not carried]
    problems = _conflicts(header)
    if header.get("overwrite") and not file_state.is_file(host.path(NODE_PREPARE)):
        problems.append(f"the node has no {NODE_PREPARE}; install its node package first")
    if problems:
        raise Refused("; ".join(problems))
    report = Report()
    prune_runs(host, header["run"], time.time(), report)
    if not header.get("overwrite"):
        return _apply(host, header, items, carried, report)

    snapshot(
        host,
        header["run"],
        [*(item.path for item in items), *SNAPSHOT_FILES],
        [*SNAPSHOT_TREES, *header["equal_directories"]],
        report,
    )
    # The VIP moves to the neighbour before anything here changes (B172).
    host.run(["systemctl", "stop", "keepalived"])
    report.step("keepalived", stopped=True)
    try:
        return _apply(host, header, items, carried, report)
    except OVERWRITE_FAILURES as exc:
        raise _rolled_back(host, header["run"], report, exc) from exc


def _apply(
    host: Host, header: dict[str, Any], items: list[Item], carried: Item, report: Report
) -> dict[str, Any]:
    # Accounts before packages. A package that creates a system account or
    # group takes the next free ID, and on a fresh target that can be the one
    # the archive's own account holds - the node got its IDs in another order.
    # Created first, the archive's IDs are taken, and the packages go around them.
    owners = _accounts(host, header, report)
    owners.translate(items, report)
    _packages(host, header, items, report)

    keep = [*(item.path for item in items), *header.get("keep", [])]
    for directory in header["equal_directories"]:
        if directory in APT_DIRECTORIES:
            continue
        spared = [ROOT_KEYS] if directory == "/root/.ssh" else []
        quarantine(host, directory, [*keep, *spared], header["run"], report)
    written = 0
    for item in sorted(items, key=lambda i: (i.kind != "directory", i.path.count("/"), i.path)):
        if _repository_item(item):
            continue
        place(host, item)
        written += 1
    report.step("files", written=written)

    if not header.get("overwrite"):
        # A running node's releases and `current` are its own (B183).
        _layout(host, header["run"], report)
    _services(host, header, report)
    _keyring(host, header, items, report)
    _engines(host, header, items, report)
    _node_package(host, header, carried, items, report)
    answer: dict[str, Any] = {"steps": report.steps, "warnings": report.warnings}
    if header.get("report_keys"):
        answer["fetch_keys"] = _fetch_keys(host, header["report_keys"])
    return answer


# --------------------------------------------------------------------------
# network
# --------------------------------------------------------------------------


#
# A transient timer fires within a minute of its time unless told otherwise
# (`AccuracySec`, measured 26-12-23), and `finish` then stopped the way back
# before the network had been changed at all.
#
EXACTLY = "--timer-property=AccuracySec=100ms"
SOON = ("--on-active=3", EXACTLY)


def _unit(run: str, what: str) -> str:
    return f"haprion-restore-{what}-{run}"


def network(host: Host, header: dict[str, Any], payload: IO[bytes]) -> dict[str, Any]:
    items = read_payload(payload)
    if not items or any(not item.path.startswith(f"{NETPLAN}/") for item in items):
        raise Refused("the network session carries Netplan files and nothing else")
    seconds = int(header["rollback_seconds"])
    if not 60 <= seconds <= 900:
        raise Refused("the rollback delay must be between 60 and 900 seconds")
    run = header["run"]
    report = Report()

    before = host.path(f"{STATE}/{run}/netplan-before")
    if file_state.exists(before):
        raise Refused("this run has already changed the network once")
    #
    # Under its name only once it is whole: a rollback empties the directory
    # and puts back what is here, and half a copy would be half a network.
    #
    partial = before.with_name(f"{before.name}.partial")
    if file_state.exists(partial):
        shutil.rmtree(partial)
    shutil.copytree(host.path(NETPLAN), partial, symlinks=True)
    partial.rename(before)
    quarantine(host, NETPLAN, [item.path for item in items], run, report)
    for item in items:
        place(host, item)
    generated = host.run(["netplan", "generate"], check=False)
    if generated.returncode != 0:
        _restore_netplan(host, before)
        raise Failed("netplan generate rejected the archive's network: " + generated.stderr.strip())
    report.step("netplan", files=len(items))

    script = host.path(f"{STATE}/{run}/rollback.sh")
    script.write_text(
        "#!/bin/sh\n"
        "# Written by a node restore: put the network back as it was.\n"
        f"find {NETPLAN} -mindepth 1 -maxdepth 1 -exec rm -rf {{}} +\n"
        f"cp -a {STATE}/{run}/netplan-before/. {NETPLAN}/\n"
        "netplan apply\n",
        encoding="utf-8",
    )
    script.chmod(0o700)
    rollback = _unit(run, "rollback")
    host.run(
        [
            "systemd-run",
            f"--unit={rollback}",
            f"--on-active={seconds}",
            EXACTLY,
            "/bin/sh",
            str(script),
        ]
    )
    apply_unit = _unit(run, "apply")
    host.run(["systemd-run", f"--unit={apply_unit}", *SOON, "netplan", "apply"])
    report.step("scheduled", apply_in=3, rollback_in=seconds, rollback_unit=rollback)
    return {"steps": report.steps, "warnings": report.warnings, "rollback_unit": rollback}


def _restore_netplan(host: Host, before: Path) -> None:
    target = host.path(NETPLAN)
    for child in target.iterdir():
        if file_state.is_dir(child) and not file_state.is_symlink(child):
            shutil.rmtree(child)
        else:
            child.unlink()
    for child in before.iterdir():
        destination = target / child.name
        if file_state.is_dir(child) and not file_state.is_symlink(child):
            shutil.copytree(child, destination, symlinks=True)
        else:
            shutil.copy2(child, destination, follow_symlinks=False)


# --------------------------------------------------------------------------
# finish
# --------------------------------------------------------------------------


# How long `finish` waits for the network change to have run: it is due after 3 s.
APPLY_WAIT = 60.0


def _network_applied(host: Host, run: str, *, sleep: Callable[[float], None] = time.sleep) -> None:
    """The scheduled change has run and netplan took it, or the way back stays armed.

    An overwrite answers on the same address before the change as after it, so
    being here says nothing. Once it has run its timer is gone, and its service
    too unless it failed.
    """

    unit = _unit(run, "apply")
    waited = 0.0
    while True:
        timer, service = (
            host.run(["systemctl", "is-active", f"{unit}.{kind}"], check=False).stdout.strip()
            for kind in ("timer", "service")
        )
        if service == "failed":
            raise Failed("netplan apply failed on the archive's network")
        if timer != "active" and service not in {"active", "activating"}:
            return
        if waited >= APPLY_WAIT:
            raise Failed(f"the network change had not finished after {APPLY_WAIT:.0f} s")
        sleep(0.5)
        waited += 0.5


def finish(host: Host, header: dict[str, Any], payload: IO[bytes]) -> dict[str, Any]:
    items = read_payload(payload)
    if [item.path for item in items] != [ROOT_KEYS]:
        raise Refused("the finish session carries root's authorized_keys and nothing else")
    certificates = header.get("certificates", [])
    if any(not CERTIFICATE_ID.fullmatch(str(value)) for value in certificates):
        raise Refused("a certificate ID is not usable")
    #
    # The CA files the cluster's pools verify against (B276), by the same IDs:
    # without them a pool's `ca-file` is missing and the configuration does not
    # validate (lab 26-10-26).
    #
    authorities = header.get("authorities", [])
    if not isinstance(authorities, list) or any(
        not CERTIFICATE_ID.fullmatch(str(value)) for value in authorities
    ):
        raise Refused("a CA ID is not usable")
    #
    # The lists an object's *Denied* names (B500): the published configuration
    # loads each from /etc/haproxy/blocklists and does not validate without it.
    #
    lists = header.get("blocklists", [])
    if not isinstance(lists, list) or any(
        not isinstance(value, str) or not BLOCKLIST_NAME.fullmatch(value) for value in lists
    ):
        raise Refused("a blocklist name is not usable")
    if not isinstance(header.get("vpatch", False), bool):
        raise Refused("whether to fetch the virtual patches is not usable")
    if header["keepalived"] not in {"start", "mask"}:
        raise Refused("keepalived must be started or masked")
    if header.get("address") is not None and not _ipv4(header["address"]):
        raise Refused("the node's own address is not usable")
    run = header["run"]
    report = Report()
    try:
        return _finish(host, header, certificates, authorities, lists, items[0], report)
    except OVERWRITE_FAILURES as exc:
        if not header.get("overwrite"):
            raise
        raise _rolled_back(host, run, report, exc) from exc


def _finish(
    host: Host,
    header: dict[str, Any],
    certificates: list[str],
    authorities: list[str],
    lists: list[str],
    root_keys: Item,
    report: Report,
) -> dict[str, Any]:
    run = header["run"]
    # An overwrite whose network was already the archive's had no network session.
    if header.get("network", True):
        _network_applied(host, run)
        timer = f"{_unit(run, 'rollback')}.timer"
        active = host.run(["systemctl", "is-active", timer], check=False).stdout.strip()
        if active != "active":
            raise Refused(
                f"the network rollback timer is {active or 'gone'}; it may already have run"
            )
        host.run(["systemctl", "stop", timer])
        report.step("rollback-cancelled", timer=timer)

    # The network is final now: sshd keeps only what its own configuration names.
    if file_state.exists(host.path(SSHD_TEMPORARY)):
        _listen_final(host, run, header.get("address"), report)

    _start(host, header, certificates, authorities, lists, report)

    # Last. The one-time key this session is using is in the file being replaced.
    place(host, root_keys)
    report.step("root-keys", replaced=True)
    return {"steps": report.steps, "warnings": report.warnings}


def _start(
    host: Host,
    header: dict[str, Any],
    certificates: list[str],
    authorities: list[str],
    lists: list[str],
    report: Report,
    *,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    # Certificates before configuration: the published configuration names
    # them by path and does not validate without them. Both scripts reload,
    # so HAProxy runs on the bootstrap release first (see BOOTSTRAP_CONFIG).
    # The CA files first of all, as the certificate deploy sends them.
    host.run(["systemctl", "start", "haproxy"])
    if authorities:
        host.run(["/usr/sbin/haprion-cert-pull", "--authority", *authorities])
        report.step("authorities", pulled=list(authorities))
    if certificates:
        host.run(["/usr/sbin/haprion-cert-pull", *certificates])
    report.step("certificates", pulled=list(certificates))
    if lists:
        host.run(["/usr/sbin/haprion-cert-pull", "--blocklist", *lists])
        report.step("blocklists", pulled=list(lists))
    #
    # The virtual patches (B628): pull-deploy refuses a release that uses them
    # on a node without them. A node put back over itself keeps its own
    # packages, and one from before them can neither fetch nor use the file.
    #
    if header.get("vpatch") and file_state.is_file(host.path(VPATCH_ENGINE)):
        host.run(["/usr/sbin/haprion-cert-pull", "--vpatch", "rules"])
        report.step("virtual-patches", pulled=True)
    host.run(["/usr/sbin/haprion-pull-deploy"])
    if file_state.exists(host.path(LEFT_MARKER)):
        try:
            name = host.path("/etc/hostname").read_text(encoding="utf-8").strip() or "this node"
        except OSError:
            name = "this node"
        raise Failed(
            f"haprion-pull-deploy found no {name} in the cluster's published release, took the"
            " node for one removed from the cluster and stopped HAProxy and keepalived"
            f" ({LEFT_MARKER}). Publish the cluster with the node in it, then restore again."
        )
    report.step("config", pulled=True)

    if header["keepalived"] == "start":
        host.run(["systemctl", "start", "keepalived"])
    states = {
        unit: host.run(["systemctl", "is-active", unit], check=False).stdout.strip()
        for unit in ("haproxy", "keepalived", "ssh")
    }
    report.step("services", **states)
    expected_keepalived = "active" if header["keepalived"] == "start" else "inactive"
    if states["haproxy"] != "active" or states["keepalived"] != expected_keepalived:
        raise Failed(f"services are not as expected: {states}")
    if header["keepalived"] == "start":
        waited = 0.0
        while (
            not file_state.is_file(host.path(KEEPALIVED_STATE)) and waited < KEEPALIVED_STATE_WAIT
        ):
            sleep(0.5)
            waited += 0.5
        if not file_state.is_file(host.path(KEEPALIVED_STATE)):
            report.warnings.append(
                f"{KEEPALIVED_STATE_MISSING} keepalived is running but has not reported a"
                " state; force one by restarting keepalived on this node once."
            )


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------

OPERATIONS: dict[str, Callable[[Host, dict[str, Any], IO[bytes]], dict[str, Any]]] = {
    "inspect": inspect,
    "apply": apply,
    "network": network,
    "finish": finish,
    "rollback": rollback,
}


#: How long a rollback waits for an agent that is still working on the same run.
ROLLBACK_LOCK_WAIT = 120.0


@contextlib.contextmanager
def run_lock(host: Host, run: str, wait: float) -> Iterator[None]:
    """One agent at a time works on a run.

    A manager whose session broke leaves its agent running on the node, and its
    rollback is a second agent. Without this it would put the files back while
    the first still writes them. `wait` is how long to wait for the first to end;
    when it does not, nothing has been touched and the caller is told so.
    """

    path = host.path(f"/run/haprion-restore-{run}.lock")
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        deadline = time.monotonic() + wait
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise Refused(
                        "the run is still being worked on by an earlier session; nothing was changed"
                    ) from None
                time.sleep(0.2)
        yield
    finally:
        os.close(descriptor)


def serve(host: Host, stdin: IO[bytes]) -> dict[str, Any]:
    line = stdin.readline(MAX_HEADER + 1)
    if len(line) > MAX_HEADER or not line.endswith(b"\n"):
        return {"ok": False, "error": "the request header is missing or too large"}
    try:
        header = json.loads(line)
    except json.JSONDecodeError:
        return {"ok": False, "error": "the request header is not JSON"}
    operation = header.get("op") if isinstance(header, dict) else None
    if operation not in OPERATIONS:
        return {"ok": False, "error": "the operation is not one this agent performs"}
    if operation != "inspect" and not RUN_ID.fullmatch(str(header.get("run", ""))):
        return {"ok": False, "op": operation, "error": "the run ID is not usable"}
    try:
        if operation == "inspect":
            result = OPERATIONS[operation](host, header, stdin)
        else:
            wait = ROLLBACK_LOCK_WAIT if operation == "rollback" else 0.0
            with run_lock(host, header["run"], wait):
                result = OPERATIONS[operation](host, header, stdin)
    except Refused as exc:
        return {"ok": False, "op": operation, "refused": True, "error": str(exc)}
    except RolledBack as exc:
        return {
            "ok": False,
            "op": operation,
            "refused": False,
            "rolled_back": True,
            "error": str(exc),
        }
    except (Failed, OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as exc:
        return {"ok": False, "op": operation, "refused": False, "error": str(exc)}
    return {"ok": True, "op": operation, **result}


def main() -> int:
    if os.geteuid() != 0:
        print(json.dumps({"ok": False, "error": "the restore agent must run as root"}))
        return 1
    os.umask(0o022)
    result = serve(Host(), sys.stdin.buffer)
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
