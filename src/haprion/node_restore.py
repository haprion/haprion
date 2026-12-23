"""Restore one node's state archive as the node - onto an empty VM or over the node itself.

The management half. Which of the two a run is, is decided at the preview from
the host key the target offers (B184): the archived one means the node itself.

Three steps, each its own command and later its own job (B175):

``prepare``  creates a run: a directory under ``RUN_ROOT`` holding a one-time
             key pair, and the line the operator pastes into the target's
             console.  Nothing is sent anywhere.
``preview``  checks the target's host key against the fingerprint the operator
             read on its console, asks the target about itself, builds the plan
             and records a digest of everything the plan was built from.
``run``      asks again, refuses unless the digest is unchanged, then runs the
             agent's ``apply``, ``network`` and ``finish`` sessions.

A run has an hour from ``prepare`` to ``run`` (B182). After that it has expired:
``preview`` and ``run`` refuse it and remove its directory, and every call
through the helper sweeps away the directories of runs past the hour that
nothing holds. The line pasted on the target carries an ``expiry-time`` of its
own, so the target stops accepting the one-time key whatever happens here.

The archive is chosen by name from this host's own listing, never by path.  The
target is reached only with the one-time key, with ``StrictHostKeyChecking``
against a ``known_hosts`` that holds exactly the keys this run has verified.
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import io
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tarfile
import time
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, TextIO

from haprion import (
    atomic_file,
    backup_retention,
    carried_package,
    change_journal,
    cluster_lock,
    file_state,
    haprion_repository,
    haproxy_repository,
    keyring_package,
    node_package,
    node_ssh,
    restore_agent,
    restore_answers,
    restore_fetch,
    restore_plan,
    restore_runs,
    state_backup,
    vpatch_engine_package,
    waf_engine_package,
)
from haprion.backups import node_backups
from haprion.certificates import CertificateError, blocklist_names, read_vpatch_rules
from haprion.cluster_status import StatusError, parse_status
from haprion.config import Cluster, Node, PathPolicy, same_host
from haprion.envelope import new_request_id
from haprion.restore_plan import PlannedFile, RestorePlan, Target, TestProfile
from haprion.restore_source import RestoreSource, content, read
from haprion.status_collect import ask_node, collect

RUN_ROOT = restore_runs.RUN_ROOT
#
# A run's directory lives by `restore_runs`, which the backup's retention reads
# too; the names stay here for the steps below and for the web page.
#
START_WINDOW = restore_runs.START_WINDOW
RESULT_KEPT = restore_runs.RESULT_KEPT
KEPT_FILES = restore_runs.KEPT_FILES
prepared_at = restore_runs.prepared_at
expired = restore_runs.expired
_Held = restore_runs.Held
_retire = restore_runs.retire

FetchAccess = restore_fetch.FetchAccess
fetch_access_for = restore_fetch.for_policy
lazy_fetch_access = restore_fetch.lazy


def _releaser(fetch_access: FetchAccess | None) -> Callable[[Path], None]:
    """What takes a run's temporary fetch keys out before its directory goes."""

    def release(directory: Path) -> None:
        try:
            if fetch_access is None:
                raise restore_fetch.FetchAccessError("this caller cannot take them out")
            cluster = read_json(directory / restore_runs.MARKER)["cluster"]
            fetch_access.revoke(directory.name, str(cluster))
            (directory / restore_runs.MARKER).unlink(missing_ok=True)
        except (
            restore_fetch.FetchAccessError,
            change_journal.RecoveryError,
            OSError,
            ValueError,
            KeyError,
            RestoreError,
        ) as exc:
            sys.stderr.write(
                f"WARNING: the temporary fetch keys of run {directory.name} are still out: {exc}\n"
            )
            raise restore_runs.ReleaseFailed(str(exc)) from exc

    return release


def sweep(root: Path, now: float, *, fetch_access: FetchAccess | None = None) -> list[str]:
    """`restore_runs.sweep`, taking a run's temporary fetch keys out first when it has any."""

    return restore_runs.sweep(root, now, _releaser(fetch_access) if fetch_access else None)


SSH_KEYGEN = "/usr/bin/ssh-keygen"
SSH_KEYSCAN = "/usr/bin/ssh-keyscan"
IP = "/usr/sbin/ip"
ENVIRONMENT = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": "/root", "LANG": "C.UTF-8"}
FINGERPRINT = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
VERSION = re.compile(r"^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}$")
ROLLBACK_SECONDS = 180
#
# One SSH session, bounded below the worker's client (`node_restore_ask`, 840 s)
# so a session that hangs ends in the helper's own words rather than the
# client giving up first. A step is expected to take about a minute.
#
SESSION_TIMEOUT = 600.0
#
# How long the target itself accepts the one-time key: the hour to start, and
# room after it for a run started at the last minute. `finish` removes the line
# from a node it restored; this is what removes it from one it did not.
#
KEY_LIFETIME = 2 * START_WINDOW


class RestoreError(RuntimeError):
    """The restore cannot start or continue; nothing further was sent."""


@dataclass(frozen=True, slots=True)
class Standing:
    """The node's place in its pair, read before an overwrite (B172)."""

    vip_owner: bool | None
    neighbour: str
    neighbour_healthy: bool
    detail: str = ""


@dataclass(frozen=True, slots=True)
class OverwriteChecks:
    """What an overwrite asks about the cluster, beyond the node itself.

    ``backup`` takes the cluster's state backup and answers None, or why it
    could not. ``standing`` reads the pair for the named node. Built from the
    runtime policy by the helper; tests pass their own.
    """

    backup: Callable[[], str | None]
    standing: Callable[[str], Standing]


@dataclass(frozen=True, slots=True)
class Request:
    run: str
    cluster: str
    node: str
    archive: str
    target: str
    mode: restore_plan.Mode
    profile: TestProfile | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "run": self.run,
            "cluster": self.cluster,
            "node": self.node,
            "archive": self.archive,
            "target": self.target,
            "mode": self.mode,
            "profile": None
            if self.profile is None
            else {
                "hostname": self.profile.hostname,
                "address": str(self.profile.address),
                "vip": str(self.profile.vip),
            },
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Request:
        #
        # Written by `prepare` alone, root-only - but a file that lost a key is
        # still an answer the helper has to give in words, not a traceback
        # (review 2026-09-25, finding 4).
        #
        try:
            return cls._from_dict(raw)
        except (KeyError, TypeError, ValueError) as exc:
            raise RestoreError(f"request.json in the run directory is incomplete: {exc}") from exc

    @classmethod
    def _from_dict(cls, raw: dict[str, Any]) -> Request:
        profile = raw.get("profile")
        return cls(
            run=raw["run"],
            cluster=raw["cluster"],
            node=raw["node"],
            archive=raw["archive"],
            target=raw["target"],
            mode=raw["mode"],
            profile=None
            if profile is None
            else TestProfile(
                hostname=profile["hostname"],
                address=ipaddress.IPv4Interface(profile["address"]),
                vip=ipaddress.IPv4Interface(profile["vip"]),
            ),
        )


# --------------------------------------------------------------------------
# The run directory
# --------------------------------------------------------------------------


def _private_directory(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.stat()
    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise RestoreError(f"{path} must be owned by this user and closed to everyone else")


def run_directory(root: Path, run: str) -> Path:
    if not restore_agent.RUN_ID.fullmatch(run):
        raise RestoreError("the run ID is not usable")
    directory = root / run
    if not file_state.is_dir(directory):
        raise RestoreError(f"there is no restore run {run}")
    _private_directory(directory)
    return directory


def _unexpired(root: Path, run: str, now: float) -> Path:
    """The run's directory, or a refusal that removes it when its hour is past."""

    directory = run_directory(root, run)
    if expired(directory, now):
        _retire(directory, now)
        raise RestoreError(
            f"run {run} was prepared more than an hour ago and has expired; prepare a new one"
        )
    return directory


def _write_json(path: Path, document: dict[str, Any]) -> None:
    text = json.dumps(document, indent=2, sort_keys=True) + "\n"
    atomic_file.write(path, text.encode("utf-8"), mode=0o600)


def read_json(path: Path) -> dict[str, Any]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RestoreError(f"{path.name} in the run directory cannot be read") from exc
    if not isinstance(document, dict):
        raise RestoreError(f"{path.name} in the run directory is not an object")
    return document


# --------------------------------------------------------------------------
# Choosing the archive and the node
# --------------------------------------------------------------------------


def node_of(cluster: Cluster, name: str) -> Node:
    matches = [node for node in cluster.nodes if node.name == name]
    if len(matches) != 1:
        raise RestoreError(f"{name} is not a node of this cluster")
    return matches[0]


def archive_path(backup_root: Path, node: Node, version: str) -> Path:
    """The archive, named by version and found in this host's own listing."""

    if not VERSION.fullmatch(version):
        raise RestoreError("the archive is named by its version, YYYY-MM-DD_HH-MM-SS")
    listed = node_backups(backup_root, node, limit=None)
    if not listed.available:
        raise RestoreError(f"the backups of {node.name} cannot be read: {listed.error}")
    if version not in {backup["version"] for backup in listed.backups}:
        raise RestoreError(f"{node.name} has no retained archive {version}")
    return backup_root / node.name / f"{version}.tar.gz"


def _digest_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


# --------------------------------------------------------------------------
# Talking to the target
# --------------------------------------------------------------------------


def source_address(target: str) -> str:
    """The address this host would reach `target` from - what `from=` must name."""

    completed = subprocess.run(  # noqa: S603 - fixed binary, validated address
        [IP, "-j", "route", "get", str(ipaddress.IPv4Address(target))],
        capture_output=True,
        text=True,
        check=False,
        env=ENVIRONMENT,
    )
    try:
        return str(ipaddress.IPv4Address(json.loads(completed.stdout)[0]["prefsrc"]))
    except (ValueError, KeyError, IndexError, json.JSONDecodeError) as exc:
        raise RestoreError(f"this host has no route to {target}") from exc


def answers(address: str, *, port: int = 22, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((address, port), timeout=timeout):
            return True
    except OSError:
        return False


def scan_host_key(address: str) -> str:
    """The target's ed25519 host key line, as `ssh-keyscan` sees it."""

    completed = subprocess.run(  # noqa: S603 - fixed binary, validated address
        [SSH_KEYSCAN, "-T", "5", "-t", "ed25519", str(ipaddress.IPv4Address(address))],
        capture_output=True,
        text=True,
        check=False,
        env=ENVIRONMENT,
    )
    lines = [line for line in completed.stdout.splitlines() if line and not line.startswith("#")]
    if len(lines) != 1:
        raise RestoreError(f"{address} did not offer exactly one ed25519 host key")
    return lines[0].split(None, 1)[1]


def fingerprint(key: str) -> str:
    completed = subprocess.run(  # noqa: S603 - fixed binary, key on stdin
        [SSH_KEYGEN, "-lf", "-"],
        input=f"host {key}\n",
        capture_output=True,
        text=True,
        check=False,
        env=ENVIRONMENT,
    )
    fields = completed.stdout.split()
    if completed.returncode != 0 or len(fields) < 2:
        raise RestoreError("the host key could not be fingerprinted")
    return fields[1]


def agent_command() -> str:
    """The remote command: the agent's source, compressed, run by the target's python3."""

    source = Path(restore_agent.__file__).read_bytes()
    packed = base64.b64encode(zlib.compress(source, 9)).decode()
    return (
        "python3 -c 'import base64,zlib;"
        f'exec(compile(zlib.decompress(base64.b64decode("{packed}")),"restore-agent","exec"))\''
    )


@dataclass(frozen=True, slots=True)
class Session:
    key: Path
    known_hosts: Path

    def call(
        self,
        address: str,
        header: dict[str, Any],
        payload: bytes = b"",
        *,
        progress: TextIO | None = None,
        timeout: float = SESSION_TIMEOUT,
    ) -> dict[str, Any]:
        argv = node_ssh.ssh_argv(
            self.key,
            "root",
            str(ipaddress.IPv4Address(address)),
            agent_command(),
            options=(
                "-o", f"UserKnownHostsFile={self.known_hosts}",
                "-o", "GlobalKnownHostsFile=/dev/null",
            ),
        )  # fmt: skip
        stream = progress or sys.stderr
        request = json.dumps(header, separators=(",", ":")).encode() + b"\n" + payload
        #
        # Read as any node's answer is (code review 2026-10-22, 4-5): within a
        # budget, and a document that is not one is no answer rather than an
        # exception from the parser.
        #
        output = bytearray()
        ended = node_ssh.stream(
            argv, output.extend, timeout=timeout, request=request, env=ENVIRONMENT
        )
        if ended.timed_out:
            raise RestoreError(f"the {header['op']} session did not finish in time")
        if ended.too_large:
            raise RestoreError(f"the {header['op']} session answered with too much")
        for line in ended.stderr.splitlines():
            stream.write(f"  {line}\n")
        try:
            result = node_ssh.parse_json(output.decode("utf-8").strip().splitlines()[-1])
        except (IndexError, ValueError) as exc:
            raise RestoreError(
                f"the {header['op']} session gave no answer (ssh exited {ended.returncode})"
            ) from exc
        if not isinstance(result, dict):
            raise RestoreError(f"the {header['op']} session answered something else")
        return result


# --------------------------------------------------------------------------
# The payload
# --------------------------------------------------------------------------


def payload(source: RestoreSource, files: tuple[PlannedFile, ...]) -> bytes:
    buffer = io.BytesIO()
    with (
        tarfile.open(source.archive, mode="r:gz") as archive,
        tarfile.open(fileobj=buffer, mode="w:", format=tarfile.PAX_FORMAT) as output,
    ):
        for file in files:
            info = tarfile.TarInfo(file.path.lstrip("/"))
            info.mode, info.uid, info.gid = file.mode, file.uid, file.gid
            if file.kind == "directory":
                info.type = tarfile.DIRTYPE
                output.addfile(info)
            elif file.kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = file.link or ""
                output.addfile(info)
            else:
                if file.data is not None:
                    data = file.data
                else:
                    stream = None if file.entry is None else archive.extractfile(file.entry.member)
                    if stream is None:
                        raise RestoreError(f"the archive cannot read {file.path}")
                    data = stream.read()
                info.size = len(data)
                output.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


# --------------------------------------------------------------------------
# prepare
# --------------------------------------------------------------------------


def new_run_id() -> str:
    return f"r{time.strftime('%y%m%d')}-{secrets.token_hex(4)}"


def prepare(
    root: Path,
    request: Request,
    *,
    source_of: Callable[[str], str] = source_address,
    keygen: str = SSH_KEYGEN,
    now: Callable[[], float] = time.time,
) -> dict[str, Any]:
    # Before anything is made: no route to the target leaves no directory and no key.
    manager = source_of(request.target)
    _private_directory(root)
    at = int(now())
    directory = root / request.run
    directory.mkdir(mode=0o700)
    key = directory / "key"
    completed = subprocess.run(  # noqa: S603 - fixed binary, paths built here
        [
            keygen,
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            f"haprion-restore-{request.run}",
            "-f",
            str(key),
        ],
        check=False,
        capture_output=True,
        text=True,
        env=ENVIRONMENT,
    )
    if completed.returncode != 0:
        #
        # The directory goes with it: a run without its key can never be used,
        # and leaving it would make the same run ID "already exist".
        #
        shutil.rmtree(directory, ignore_errors=True)
        detail = completed.stderr.strip().splitlines()[-1:] or [f"exit {completed.returncode}"]
        raise RestoreError(f"the one-time key could not be made: {detail[0]}")
    public = (directory / "key.pub").read_text(encoding="utf-8").strip()
    until = time.strftime("%Y%m%d%H%M", time.gmtime(at + KEY_LIFETIME))
    line = f'from="{manager}",restrict,expiry-time="{until}Z" {public}'
    _write_json(directory / "request.json", request.as_dict())
    _write_json(directory / "prepared.json", {"at": at})
    paste = (
        f"echo '{line}' | sudo sh -c 'install -d -m 700 /root/.ssh && "
        "cat >> /root/.ssh/authorized_keys' && sudo tail -n 1 /root/.ssh/authorized_keys && "
        "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"
    )
    return {"run": request.run, "paste": paste, "from": manager}


# --------------------------------------------------------------------------
# preview
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Checked:
    source: RestoreSource
    plan: RestorePlan
    inspected: dict[str, Any]
    digest: str
    problems: tuple[str, ...]
    #
    # The running release's node package and the answers derived for it (B180).
    # None and "" when either cannot be had; `problems` then says why.
    #
    package: node_package.ReleasePackage | None = None
    answers: str = ""
    #
    # The WAF engine package the run installs: the node ran the engine, and
    # the target lacks it. None when nothing is to be installed.
    #
    waf_engine: waf_engine_package.ReleasePackage | None = None
    #
    # The repository key package the run installs: a new VM the repository
    # is not given to (B339). None when nothing is to be installed.
    #
    keyring: keyring_package.ReleasePackage | None = None
    #
    # Virtual patching's engine (B628), which the node package depends on: a
    # new VM the repository is not given to, or a node that ran it and lacks it.
    #
    vpatch_engine: vpatch_engine_package.ReleasePackage | None = None


@dataclass(frozen=True, slots=True)
class SentFiles:
    """What a cluster's nodes are sent beside the certificates: the blocklists by name, and
    whether there are virtual patches (B628)."""

    blocklists: tuple[str, ...]
    vpatch: bool


def sent_files(policy: PathPolicy, cluster_id: str) -> SentFiles:
    """Read where publishing reads them, for every caller of `run`.

    `run` takes them without a default: the interface's restore left the
    blocklists out while the command's sent them, and the node refused the
    configuration that loads them (26-12-22).
    """

    directory = policy.certificate_directory(cluster_id)
    try:
        return SentFiles(
            blocklists=blocklist_names(directory),
            vpatch=directory is not None and bool(read_vpatch_rules(directory)),
        )
    except CertificateError as exc:
        raise RestoreError(str(exc)) from exc


def _inspect_header(source: RestoreSource, mode: str, run: str) -> dict[str, Any]:
    header: dict[str, Any] = {
        "op": "inspect",
        "names": sorted({a.name for a in source.accounts} | {g.name for g in source.groups}),
        "ids": sorted({a.uid for a in source.accounts} | {g.gid for g in source.groups}),
    }
    if mode == "overwrite":
        # B183: what the node holds, so the preview can say what changes.
        header["hash"] = sorted(entry.path for entry in source.owned() if entry.kind == "file")
        header["list"] = [restore_plan.NETPLAN_DIR, *restore_plan.PRODUCT_DIRECTORIES]
        header["packages"] = [
            *restore_plan.PRODUCT_PACKAGES,
            waf_engine_package.PACKAGE,
            vpatch_engine_package.PACKAGE,
        ]
        # Root's keys hold this run's one-time key by now; the agent leaves that
        # line out of the file's digest, so a node nobody touched compares equal.
        header["run"] = run
    return header


#
# How far the target's clock may be from the manager's. apt refuses a release
# file dated in its future, and TLS a certificate not yet valid; minutes are
# what an unsynchronised VM drifts in a day, days what a snapshot put back is.
#
CLOCK_TOLERANCE_SECONDS = 300


def clock_skew(target: object, asked: float, answered: float) -> str | None:
    """Why the target's clock stops the restore, or None when it is close enough."""

    if not isinstance(target, int | float) or isinstance(target, bool):
        return None
    if asked - CLOCK_TOLERANCE_SECONDS <= target <= answered + CLOCK_TOLERANCE_SECONDS:
        return None
    off = target - asked if target < asked else target - answered
    seconds = abs(int(off))
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes = rest // 60
    span = (
        f"{days} d {hours} h" if days else f"{hours} h {minutes} min" if hours else f"{minutes} min"
    )
    side = "behind" if off < 0 else "ahead of"
    return (
        f"the target's clock is {span} {side} this manager's; set its time first - "
        "apt and TLS judge every date against it"
    )


def _problems(
    request: Request,
    node: Node,
    source: RestoreSource,
    plan: RestorePlan,
    inspected: dict[str, Any],
    answering: Callable[[str], bool],
) -> list[str]:
    problems: list[str] = []
    # B168: an archive carries one node's identity and is offered for that node only.
    if source.hostname != node.name:
        problems.append(f"the archive is of {source.hostname}, not of {node.name}")
    # B178: the target may run another release or distribution than the archive
    # was taken on, as long as it is one a restore supports.
    theirs = inspected["os_release"]
    if not haproxy_repository.supported(theirs):
        problems.append(
            f"the target runs {theirs.get('ID')} {theirs.get('VERSION_ID')}; "
            "restore onto Ubuntu 26.04 or Debian 13"
        )
    #
    # The network is written as Netplan. A target whose network something else
    # configures would end up with two configurations of one interface.
    #
    network = inspected.get("network")
    if not isinstance(network, dict):
        problems.append("the target did not say how its network is configured")
    elif network.get("ifupdown"):
        problems.append(
            f"ifupdown configures {', '.join(network['ifupdown'])} on the target; a restore writes "
            "the network as Netplan - restore onto Ubuntu 26.04 or Debian 13 configured by Netplan"
        )
    elif not network.get("netplan"):
        problems.append(
            "the target has no Netplan configuration; a restore writes the network as Netplan - "
            "restore onto Ubuntu 26.04 or Debian 13 configured by Netplan"
        )
    final = str(plan.address.ip)
    if request.mode == "overwrite":
        # B172: the node itself, at its own address - the reverse of a new VM.
        if request.target != final:
            problems.append(
                f"an overwrite connects to {node.name} at its own address {final}, "
                f"not {request.target}"
            )
        return problems
    if final != request.target and answering(final):
        problems.append(f"{final} already answers; two machines would hold one address")
    if (
        request.mode == "new_vm"
        and not same_host(node.mgmt_host, final)
        and answering(node.mgmt_host)
    ):
        problems.append(f"{node.name} still answers at {node.mgmt_host}")
    #
    # "Nothing is installed on the VM beforehand" is a requirement, not a
    # description. A VM this product has already restored onto is the one
    # exception: a run that rolled its network back left its packages behind,
    # and the next attempt must not be refused for them.
    #
    preinstalled = inspected.get("installed", [])
    if preinstalled and not inspected.get("previous_restore"):
        problems.append(
            f"{' and '.join(preinstalled)} already installed on the target, and its host key "
            f"is not {node.name}'s archived one; restore onto an empty VM, or onto the node "
            "itself to repair it"
        )
    return problems


#
# What `apply` will be sent, counted before the run starts: the node refuses a
# payload past `MAX_PAYLOAD` after the run has begun and been used up, and the
# same archive would fail every time. Each tar member costs a header block and
# its padding on top of the file.
#
TAR_OVERHEAD = 1536


def _oversize(
    plan: RestorePlan,
    *packages: node_package.ReleasePackage | carried_package.ReleasePackage | None,
) -> list[str]:
    sizes: list[tuple[int, str]] = []
    for file in plan.files:
        if file.kind != "file":
            continue
        size = len(file.data) if file.data is not None else (file.entry.size if file.entry else 0)
        sizes.append((size, file.path))
    total = sum(size for size, _ in sizes) + TAR_OVERHEAD * (len(plan.files) + 3)
    for carried in packages:
        if carried is not None:
            total += carried.path.stat().st_size
    if total <= restore_agent.MAX_PAYLOAD:
        return []
    biggest = ", ".join(
        f"{path} ({size / (1 << 20):.1f} MiB)" for size, path in sorted(sizes, reverse=True)[:3]
    )
    return [
        f"the restore would carry {total / (1 << 20):.1f} MiB, more than a restore carries "
        f"({restore_agent.MAX_PAYLOAD // (1 << 20)} MiB); the largest files are {biggest}. "
        "Take the large paths out of the node's EXTRA_BACKUP_PATHS and back it up again"
    ]


def renumbered(source: RestoreSource, inspected: dict[str, Any]) -> list[str]:
    """Accounts and groups whose number on the VM will differ from the archive's (B181).

    Not a problem: an account or group is its name. One the VM already has
    keeps the VM's number; a new one whose number the VM already uses for
    something else gets a free one. Listed so the preview says so.
    """

    existing_accounts = inspected.get("accounts", {})
    existing_groups = inspected.get("groups", {})
    notes: list[str] = []
    for group in source.groups:
        here = existing_groups.get(group.name)
        if here is not None and here != group.gid:
            notes.append(f"group {group.name} keeps the VM's GID {here} (archive {group.gid})")
        elif here is None and group.gid in existing_groups.values():
            notes.append(f"group {group.name} gets a free GID")
    for account in source.accounts:
        ids = existing_accounts.get(account.name)
        if ids is not None and ids[0] != account.uid:
            notes.append(
                f"account {account.name} keeps the VM's UID {ids[0]} (archive {account.uid})"
            )
        elif ids is None and any(taken[0] == account.uid for taken in existing_accounts.values()):
            notes.append(f"account {account.name} gets a free UID")
    return notes


def check(
    request: Request,
    cluster: Cluster,
    backup_root: Path,
    *,
    session: Session,
    publish_root: Path,
    answering: Callable[[str], bool] = answers,
    progress: TextIO | None = None,
    package_of: Callable[[], node_package.ReleasePackage | None] = node_package.release_package,
) -> Checked:
    node = node_of(cluster, request.node)
    archive = archive_path(backup_root, node, request.archive)
    source = read(archive)
    asked = time.time()
    inspected = session.call(
        request.target, _inspect_header(source, request.mode, request.run), progress=progress
    )
    answered = time.time()
    if not inspected.get("ok"):
        raise RestoreError(f"the target could not be inspected: {inspected.get('error')}")
    interface = inspected["interface"]
    target = Target(
        os_release=inspected["os_release"],
        interface=interface["name"],
        mac=interface["mac"],
        hashes=inspected.get("hashes", {}),
        listing={k: tuple(v) for k, v in inspected.get("listing", {}).items()},
        installed=tuple(inspected.get("product_installed", ())),
    )
    try:
        plan = restore_plan.build(source, request.mode, target, request.profile)
    except restore_plan.PlanError as exc:
        raise RestoreError(str(exc)) from exc
    problems = _problems(request, node, source, plan, inspected, answering)
    skew = clock_skew(inspected.get("clock"), asked, answered)
    if skew is not None:
        problems.append(skew)
    #
    # B178/B180: the node scripts and what else the product writes come from
    # this manager's own release, prepared with answers read out of the
    # archive's node.conf. Either missing stops the restore at the preview.
    #
    package: node_package.ReleasePackage | None = None
    try:
        package = package_of()
    except node_package.PackageError as exc:
        problems.append(f"this manager's node package cannot be used: {exc}")
    else:
        if package is None:
            problems.append(
                "this manager's CLI release carries no node package; install it with --node-package"
            )
    #
    # A node installed from the project's repository gets the repository on
    # the new VM, and with it the engine and the key the node package depends
    # on - as new as the repository's (B339). The plan says whether it does.
    #
    from_repository = any(item.path == haprion_repository.SOURCE_PATH for item in plan.files)
    #
    # The WAF engine, when the node ran it: the cluster's release may carry
    # WAF rules, which the node's pull-deploy refuses without the engine. A
    # node without the repository gets this manager's release's - onto a new
    # VM always, onto the node itself only when the node lacks it (B183).
    #
    engine: waf_engine_package.ReleasePackage | None = None
    if (
        source.waf_engine_version
        and not from_repository
        and not (
            request.mode == "overwrite"
            and waf_engine_package.PACKAGE in inspected.get("product_installed", ())
        )
    ):
        try:
            engine = waf_engine_package.release_package()
        except waf_engine_package.PackageError as exc:
            problems.append(f"this manager's WAF engine package cannot be used: {exc}")
        else:
            if engine is None:
                problems.append(
                    "the node ran the WAF engine, and this manager's CLI release carries no WAF "
                    "engine package; install the release with --waf-engine-package"
                )
    #
    # Virtual patching's engine (B628), which the node package depends on: a new
    # VM without the repository has nowhere else to get it. The node itself
    # gets it only when it ran it and lacks it, as the WAF engine.
    #
    patching: vpatch_engine_package.ReleasePackage | None = None
    if not from_repository and (
        request.mode != "overwrite"
        or (
            source.vpatch_engine_version
            and vpatch_engine_package.PACKAGE not in inspected.get("product_installed", ())
        )
    ):
        try:
            patching = vpatch_engine_package.release_package()
        except vpatch_engine_package.PackageError as exc:
            problems.append(f"this manager's virtual patching engine package cannot be used: {exc}")
        else:
            if patching is None:
                problems.append(
                    "the node package depends on the virtual patching engine package, and this "
                    "manager's CLI release carries none; install the release with "
                    "--vpatch-engine-package"
                )
    #
    # The repository key, which the node package depends on: a new VM without
    # the repository has nowhere else to get it, and apt refuses the node
    # package without it (B339). An overwrite keeps the node's own packages.
    #
    keyring: keyring_package.ReleasePackage | None = None
    if request.mode != "overwrite" and not from_repository:
        try:
            keyring = keyring_package.release_package()
        except keyring_package.PackageError as exc:
            problems.append(f"this manager's repository key package cannot be used: {exc}")
        else:
            if keyring is None:
                problems.append(
                    "the node package depends on the repository key package, and this "
                    "manager's CLI release carries none; install the release with "
                    "--keyring-package"
                )
    problems.extend(_oversize(plan, package, engine, patching, keyring))
    derived = ""
    try:
        derived = restore_answers.derive(source, request.cluster, publish_root)
    except restore_answers.AnswersError as exc:
        problems.append(str(exc))
    if derived and request.mode == "test":
        # The way in a test VM is let in by is known now, not after it is built.
        try:
            _key_paths(derived)
        except RestoreError as exc:
            problems.append(str(exc))
    bound = {
        "request": request.as_dict(),
        "archive_sha256": _digest_file(archive),
        "target": {
            "os_release": inspected["os_release"],
            "interface": interface,
            "host_keys": inspected["host_keys"],
        },
        "plan": plan.summary(),
        "node_package": None if package is None else package.sha256,
        "waf_engine": None if engine is None else engine.sha256,
        "vpatch_engine": None if patching is None else patching.sha256,
        "keyring": None if keyring is None else keyring.sha256,
        "answers": derived,
    }
    digest = hashlib.sha256(json.dumps(bound, sort_keys=True).encode()).hexdigest()
    return Checked(
        source,
        plan,
        inspected,
        digest,
        tuple(problems),
        package,
        derived,
        engine,
        keyring,
        patching,
    )


def preview(
    root: Path,
    run: str,
    fingerprint_seen: str,
    cluster: Cluster,
    backup_root: Path,
    *,
    scan: Callable[[str], str] = scan_host_key,
    fingerprint_of: Callable[[str], str] = fingerprint,
    publish_root: Path,
    answering: Callable[[str], bool] = answers,
    progress: TextIO | None = None,
    session_for: Callable[[Path, Path], Session] = Session,
    package_of: Callable[[], node_package.ReleasePackage | None] = node_package.release_package,
    now: Callable[[], float] = time.time,
    checks: OverwriteChecks | None = None,
) -> dict[str, Any]:
    with _Held(run_directory(root, run), wait=True):
        return _preview(
            _unexpired(root, run, now()),
            fingerprint_seen,
            cluster,
            backup_root,
            scan=scan,
            fingerprint_of=fingerprint_of,
            publish_root=publish_root,
            answering=answering,
            progress=progress,
            session_for=session_for,
            package_of=package_of,
            checks=checks,
        )


def _preview(
    directory: Path,
    fingerprint_seen: str,
    cluster: Cluster,
    backup_root: Path,
    *,
    scan: Callable[[str], str],
    fingerprint_of: Callable[[str], str],
    publish_root: Path,
    answering: Callable[[str], bool],
    progress: TextIO | None,
    session_for: Callable[[Path, Path], Session],
    package_of: Callable[[], node_package.ReleasePackage | None],
    checks: OverwriteChecks | None,
) -> dict[str, Any]:
    request = Request.from_dict(read_json(directory / "request.json"))
    if fingerprint_seen and not FINGERPRINT.fullmatch(fingerprint_seen):
        raise RestoreError("the fingerprint is written as SHA256:<43 characters>")
    key = scan(request.target)
    if fingerprint_seen and fingerprint_of(key) != fingerprint_seen:
        raise RestoreError(
            f"{request.target} offers a host key whose fingerprint is not the one read on its "
            "console; nothing was sent to it"
        )
    if request.mode != "test":
        #
        # B184: a restore as the node is one operation whatever it lands on. A
        # target offering the archived host key is the node itself, and the
        # archive goes back over it (B172, B183); any other is a VM in its
        # place. Decided here, from the key just verified, and kept in the
        # run's request so the run is held to the same case.
        #
        source = read(archive_path(backup_root, node_of(cluster, request.node), request.archive))
        archived = source.entry(ARCHIVED_HOST_KEY)
        itself = archived is not None and _key(content(source, archived)) == _key(key.encode())
        if not fingerprint_seen and not itself:
            #
            # Without a fingerprint only the node itself is trusted: its archived
            # host key is the proof. A VM in its place is known only by the key
            # read on its console.
            #
            raise RestoreError(
                f"{request.target} does not offer {request.node}'s archived host key; for a new "
                "VM, give the fingerprint read on its console - nothing was sent to it"
            )
        mode: restore_plan.Mode = "overwrite" if itself else "new_vm"
        if mode != request.mode:
            request = dataclasses.replace(request, mode=mode)
            _write_json(directory / "request.json", request.as_dict())
    elif not fingerprint_seen:
        raise RestoreError("a test restore is a new VM; give the fingerprint read on its console")
    if request.mode == "overwrite" and checks is None:
        raise RestoreError("an overwrite needs the cluster's backup and status; none were given")
    known_hosts = directory / "known_hosts"
    known_hosts.write_text(f"{request.target} {key}\n", encoding="utf-8")
    known_hosts.chmod(0o600)
    # What the preview shows: the key's own fingerprint when none was given (the node itself).
    fingerprint_seen = fingerprint_seen or fingerprint_of(key)
    _write_json(directory / "target-key.json", {"key": key, "fingerprint": fingerprint_seen})
    session = session_for(directory / "key", known_hosts)
    checked = check(
        request,
        cluster,
        backup_root,
        session=session,
        publish_root=publish_root,
        answering=answering,
        progress=progress,
        package_of=package_of,
    )
    summary = {
        "run": request.run,
        "digest": checked.digest,
        "problems": list(checked.problems),
        "plan": checked.plan.summary(),
        "target": {
            "hostname": checked.inspected["hostname"],
            "os_release": {
                key: checked.inspected["os_release"].get(key) for key in ("ID", "VERSION_ID")
            },
            "interface": checked.inspected["interface"],
            "fingerprint": fingerprint_seen,
        },
        "archive": {
            "node": request.node,
            "version": request.archive,
            "os_release": {key: checked.source.os_release.get(key) for key in ("ID", "VERSION_ID")},
            "extra_paths": list(checked.source.extra_paths),
        },
    }
    summary["renumbered"] = renumbered(checked.source, checked.inspected)
    if request.mode == "overwrite" and checks is not None:
        summary["overwrite"] = _overwrite_standing(
            request, checks, progress, kept=_earlier_backup(directory)
        )
    if checked.package is not None:
        summary["node_package"] = {
            "version": checked.package.version,
            "commit": checked.package.commit,
        }
    if checked.waf_engine is not None:
        summary["waf_engine"] = {"version": checked.waf_engine.version}
    if checked.vpatch_engine is not None:
        summary["vpatch_engine"] = {"version": checked.vpatch_engine.version}
    _write_json(directory / "preview.json", summary)
    return summary


ARCHIVED_HOST_KEY = "/etc/ssh/ssh_host_ed25519_key.pub"


def overwrite_checks(cluster_id: str, cluster: Cluster, policy: PathPolicy) -> OverwriteChecks:
    """The backup and the pair's reading an overwrite makes, as the backup job and deploy make them."""

    def backup() -> str | None:
        try:
            report = state_backup.run(
                cluster_id,
                cluster,
                policy.backup_identity,
                policy.backup_root,
                retention=backup_retention.read(cluster_id),
            )
        except (state_backup.BackupRunError, backup_retention.RetentionError) as exc:
            return str(exc)
        failed = [
            f"{node.name}: {node.error or node.outcome}"
            for node in report.nodes
            if node.outcome != "done"
        ]
        return None if not failed else "; ".join(failed)

    def standing(name: str) -> Standing:
        others = [node.name for node in cluster.nodes if node.name != name]
        identity = policy.status_identity
        if identity is None:
            return Standing(
                None, ", ".join(others), False, "no status_identity in the runtime policy"
            )
        report = collect(
            cluster.nodes, lambda node: ask_node(node, identity), target=None, vip=cluster.vip
        )
        try:
            parsed = parse_status(report.as_envelope(cluster_id, request_id=new_request_id()))
            own = parsed.node(name).owns_vip
        except StatusError as exc:
            return Standing(None, ", ".join(others), False, str(exc))
        raw = {entry["name"]: entry for entry in report.result.get("nodes", [])}

        def reading(other: str) -> tuple[bool, str]:
            entry = raw.get(other) or {}
            status = entry.get("status") or {}
            haproxy = bool((status.get("haproxy") or {}).get("active"))
            keepalived = bool((status.get("keepalived") or {}).get("active"))
            if bool(entry.get("status_ok")) and haproxy and keepalived:
                return True, ""
            return False, (
                f"{other}: reachable {bool(entry.get('reachable'))}, HAProxy active {haproxy}, "
                f"keepalived active {keepalived}"
            )

        #
        # Any one other node that serves can take the VIP: the pair is the
        # node and the rest, however many the rest are. The names shown are
        # the ones that can; when none can, all of them, with why.
        #
        readings = {other: reading(other) for other in others}
        healthy = [other for other, (good, _) in readings.items() if good]
        if healthy:
            return Standing(own, ", ".join(healthy), True, "")
        detail = "; ".join(why for _, why in readings.values())
        return Standing(own, ", ".join(others), False, detail)

    return OverwriteChecks(backup=backup, standing=standing)


def _key(line: bytes) -> str:
    """A public key's type and body, without the comment."""

    return " ".join(line.decode("utf-8", "replace").split()[:2])


def _earlier_backup(directory: Path) -> bool:
    """Whether an earlier preview of this run took its state backup, and it was done."""

    if not file_state.exists(directory / "preview.json"):
        return False
    try:
        before = read_json(directory / "preview.json").get("overwrite", {})
        return bool(before.get("backup") == "done")
    except (RestoreError, AttributeError):
        return False


def _overwrite_standing(
    request: Request, checks: OverwriteChecks, progress: TextIO | None, *, kept: bool = False
) -> dict[str, Any]:
    """The backup and the pair, as the preview shows them. Not bound by the digest:
    both change on their own, and the run reads the pair again.

    One backup a run (review 2026-11-05, R04): each one backs up every node of the
    cluster and prunes the oldest archives, so a preview run again and again
    emptied the archives the operator might pick. A backup that failed is tried again."""

    stream = progress or sys.stderr
    if kept:
        stream.write(f"state backup of {request.cluster}: taken by the earlier preview\n")
        backup_error = None
    else:
        stream.write(f"state backup of {request.cluster}\n")
        backup_error = checks.backup()
    standing = checks.standing(request.node)
    return {
        "backup": "done" if backup_error is None else "failed",
        "backup_error": backup_error,
        "vip_owner": standing.vip_owner,
        "neighbour": standing.neighbour,
        "neighbour_healthy": standing.neighbour_healthy,
        "detail": standing.detail,
    }


def _overwrite_refusals(
    request: Request,
    previewed: dict[str, Any],
    checks: OverwriteChecks,
    *,
    backup_failed_ok: bool,
    break_traffic: bool,
) -> list[str]:
    """What stops an overwrite at the run unless the operator ticked it (B172)."""

    refusals: list[str] = []
    backup = previewed.get("overwrite", {})
    if backup.get("backup") != "done" and not backup_failed_ok:
        refusals.append(
            "no state backup could be taken before the overwrite; "
            "tick that you continue without one"
        )
    standing = checks.standing(request.node)
    if standing.vip_owner is not False and not standing.neighbour_healthy and not break_traffic:
        refusals.append(
            f"{request.node} may hold the VIP and {standing.neighbour} is not healthy "
            f"({standing.detail or 'no detail'}); this WILL break live traffic unless ticked"
        )
    return refusals


# --------------------------------------------------------------------------
# run
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Clock:
    now: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep


def _wait_for(
    address: str, deadline: float, answering: Callable[[str], bool], pause: float, clock: Clock
) -> bool:
    while clock.now() < deadline:
        if answering(address):
            return True
        clock.sleep(pause)
    return False


def _archived_host_key(source: RestoreSource) -> str | None:
    """The archived node's ed25519 host key as a known_hosts value, or None."""

    public = source.entry("/etc/ssh/ssh_host_ed25519_key.pub")
    if public is None:
        return None
    return " ".join(content(source, public).decode().split()[:2])


def run(
    root: Path,
    run_id: str,
    confirm: str,
    cluster: Cluster,
    backup_root: Path,
    *,
    answering: Callable[[str], bool] = answers,
    progress: TextIO | None = None,
    pause: float = 3.0,
    rollback_seconds: int = ROLLBACK_SECONDS,
    clock: Clock = Clock(),  # noqa: B008 - immutable
    session_for: Callable[[Path, Path], Session] = Session,
    publish_root: Path,
    package_of: Callable[[], node_package.ReleasePackage | None] = node_package.release_package,
    now: Callable[[], float] = time.time,
    checks: OverwriteChecks | None = None,
    backup_failed_ok: bool = False,
    break_traffic: bool = False,
    lock_root: Path = cluster_lock.DEFAULT_LOCK_ROOT,
    fetch_access: FetchAccess | None = None,
    cluster_files: SentFiles,
) -> dict[str, Any]:
    """Carry out the previewed plan, holding the run's directory throughout.

    `cluster_files` is what the cluster's nodes are sent beside the certificates
    (`sent_files`), which the restored node pulls before the configuration that
    loads it.

    The hour is checked once, here at the start: a run that has begun is
    carried to its end however long its sessions take.

    The cluster's lock too, the one a deploy takes. The run's own directory
    lock only stops the same run twice; a deploy, or a second restore under
    another run ID, would otherwise read and change the same pair while this
    one rebuilds a node in it. Taken after the run's own lock and never
    waited for, like a deploy's: a busy cluster is a refusal before anything
    is written, not a queue.
    """

    with _Held(run_directory(root, run_id), wait=True):
        try:
            with cluster_lock.hold(cluster.cluster_id, operation="node_restore", root=lock_root):
                carried: dict[str, Any] | None = None
                try:
                    carried = _run(
                        _unexpired(root, run_id, now()),
                        run_id,
                        confirm,
                        cluster,
                        backup_root,
                        answering=answering,
                        progress=progress,
                        pause=pause,
                        rollback_seconds=rollback_seconds,
                        clock=clock,
                        session_for=session_for,
                        publish_root=publish_root,
                        package_of=package_of,
                        checks=checks,
                        backup_failed_ok=backup_failed_ok,
                        break_traffic=break_traffic,
                        fetch_access=fetch_access,
                        cluster_files=cluster_files,
                    )
                    return carried
                finally:
                    _take_out(root / run_id, fetch_access, carried, progress)
        except cluster_lock.LockBusy as exc:
            raise RestoreError(str(exc)) from exc


def _take_out(
    directory: Path,
    fetch_access: FetchAccess | None,
    result: dict[str, Any] | None,
    progress: TextIO | None,
) -> None:
    """The temporary fetch keys out, however the run ended; said in the result if they stay."""

    if not file_state.exists(directory / restore_runs.MARKER):
        return
    try:
        _releaser(fetch_access)(directory)
    except restore_runs.ReleaseFailed as exc:
        note = (
            f"the temporary fetch keys are still out ({exc}); they end by themselves within "
            "two hours, and the next restore command takes them out"
        )
        if result is not None:
            # In a session's own warnings: the field every reader of a result
            # already shows, and the frozen schema already allows.
            sessions = result.setdefault("sessions", {})
            finished = sessions.setdefault("finish", {})
            finished["warnings"] = [*finished.get("warnings", []), note]
            if file_state.exists(directory / "result.json"):
                _write_json(directory / "result.json", result)
        (progress or sys.stderr).write(f"WARNING: {note}\n")


_CONFIG_KEY = re.compile(r'^NODE_CONFIG_PULL_KEY="([^"\n]+)"$', re.MULTILINE)
_CERT_KEY = re.compile(r'^NODE_CERT_PULL_KEY="([^"\n]+)"$', re.MULTILINE)


def _key_paths(answers: str) -> dict[str, str]:
    """Where the VM's fetch keys will be, from the answers its node preparation reads."""

    found: dict[str, str] = {}
    for kind, pattern in (("config", _CONFIG_KEY), ("cert", _CERT_KEY)):
        match = pattern.search(answers)
        if match:
            found[kind] = match.group(1)
    if "config" not in found:
        raise RestoreError("the answers name no configuration fetch key to let in")
    for kind, path in found.items():
        pure = PurePosixPath(path)
        if ".." in pure.parts or not str(pure).startswith("/root/.ssh/"):
            raise RestoreError(
                f"a test restore needs the {kind} fetch key under /root/.ssh; "
                f"the archived node.conf puts it at {path}"
            )
    return found


def _run(
    directory: Path,
    run_id: str,
    confirm: str,
    cluster: Cluster,
    backup_root: Path,
    *,
    answering: Callable[[str], bool],
    progress: TextIO | None,
    pause: float,
    rollback_seconds: int,
    clock: Clock,
    session_for: Callable[[Path, Path], Session],
    publish_root: Path,
    package_of: Callable[[], node_package.ReleasePackage | None],
    checks: OverwriteChecks | None,
    backup_failed_ok: bool,
    break_traffic: bool,
    fetch_access: FetchAccess | None,
    cluster_files: SentFiles,
) -> dict[str, Any]:
    stream = progress or sys.stderr
    request = Request.from_dict(read_json(directory / "request.json"))
    previewed = read_json(directory / "preview.json")
    if file_state.exists(directory / "result.json"):
        raise RestoreError("this run has already been carried out; prepare a new one")
    session = session_for(directory / "key", directory / "known_hosts")
    checked = check(
        request,
        cluster,
        backup_root,
        session=session,
        publish_root=publish_root,
        answering=answering,
        progress=stream,
        package_of=package_of,
    )
    if checked.digest != previewed.get("digest"):
        raise RestoreError(
            "the archive, the target or the plan changed after the preview; preview again"
        )
    if checked.problems:
        raise RestoreError("; ".join(checked.problems))
    plan = checked.plan
    package = checked.package
    if package is None:
        raise RestoreError("this manager's CLI release carries no node package")
    if confirm != plan.hostname:
        raise RestoreError(f"confirm with the restored node's name, {plan.hostname}")
    overwrite = plan.mode == "overwrite"
    testing = plan.mode == "test"
    key_paths: dict[str, str] = {}
    if testing:
        # A run ID the engine accepts but the fetch lines cannot name falls here, not after the VM.
        try:
            restore_fetch.name_of(run_id)
        except restore_fetch.FetchAccessError as exc:
            raise RestoreError(f"a test restore cannot let its VM fetch: {exc}") from exc
        # Before anything is written: a test that cannot let its VM fetch cannot prove the way.
        if fetch_access is None:
            raise RestoreError("a test restore needs the manager's fetch access; none was given")
        key_paths = _key_paths(checked.answers)
    if overwrite:
        if checks is None:
            raise RestoreError(
                "an overwrite needs the cluster's backup and status; none were given"
            )
        refusals = _overwrite_refusals(
            request,
            previewed,
            checks,
            backup_failed_ok=backup_failed_ok,
            break_traffic=break_traffic,
        )
        if refusals:
            raise RestoreError("; ".join(refusals))

    result: dict[str, Any] = {
        "run": run_id,
        "outcome": "failed",
        "rolled_back": False,
        "sessions": {},
    }

    def finish_with(outcome: str, **extra: Any) -> dict[str, Any]:
        result.update(outcome=outcome, **extra)
        _write_json(directory / "result.json", result)
        return result

    apply_header = {
        "op": "apply",
        "run": run_id,
        "hostname": plan.hostname,
        "keepalived": plan.keepalived,
        # sshd keeps answering where the network session will find the target.
        "temporary_address": (None if request.target == str(plan.address.ip) else request.target),
        # And where the finish session will (26-11-03).
        "address": str(plan.address.ip),
        "packages": list(plan.packages),
        "equal_directories": list(plan.equal_directories),
        "overwrite": overwrite,
        "keep": list(plan.from_package),
        "cluster": request.cluster,
        "node_package": {"version": package.version, "sha256": package.sha256},
        "waf_engine": (
            None
            if checked.waf_engine is None
            else {"version": checked.waf_engine.version, "sha256": checked.waf_engine.sha256}
        ),
        "vpatch_engine": (
            None
            if checked.vpatch_engine is None
            else {
                "version": checked.vpatch_engine.version,
                "sha256": checked.vpatch_engine.sha256,
            }
        ),
        "keyring": (
            None
            if checked.keyring is None
            else {"version": checked.keyring.version, "sha256": checked.keyring.sha256}
        ),
        "answers": checked.answers,
        "traffic_log": plan.traffic_log,
        # A test VM reports the public halves of the fetch keys it makes (B398).
        "report_keys": key_paths,
        "groups": [{"name": g.name, "gid": g.gid} for g in plan.groups],
        "accounts": [
            {
                "name": a.name,
                "uid": a.uid,
                "gid": a.gid,
                "gecos": a.gecos,
                "home": a.home,
                "shell": a.shell,
                "groups": list(a.groups),
                "service": a.service,
                # A test run goes to a machine the preview only fingerprinted: no
                # hash leaves the manager for it, and the accounts are created locked.
                "password_hash": None if plan.mode == "test" else a.password_hash,
            }
            for a in plan.accounts
        ],
    }
    #
    # From here the target is written to. Whatever stops the run now is a
    # failure in the session it reached, recorded in result.json - never the
    # refusal the steps above give, which says nothing was written.
    #
    _write_json(directory / "started.json", {"at": time.time()})
    stage = "apply"
    sent = False
    try:
        stream.write(f"apply on {request.target}\n")
        carried = PlannedFile(
            path=f"{restore_agent.STATE}/{run_id}/{restore_agent.PACKAGE_FILE}",
            kind="file",
            mode=0o600,
            uid=0,
            gid=0,
            data=package.path.read_bytes(),
        )
        others = tuple(
            PlannedFile(
                path=f"{restore_agent.STATE}/{run_id}/{file}",
                kind="file",
                mode=0o600,
                uid=0,
                gid=0,
                data=sent_package.path.read_bytes(),
            )
            for file, sent_package in (
                (restore_agent.WAF_ENGINE_FILE, checked.waf_engine),
                (restore_agent.VPATCH_ENGINE_FILE, checked.vpatch_engine),
                (restore_agent.KEYRING_FILE, checked.keyring),
            )
            if sent_package is not None
        )
        body = payload(checked.source, (*plan.files, carried, *others))
        sent = True
        applied = session.call(
            request.target,
            apply_header,
            body,
            progress=stream,
        )
        result["sessions"]["apply"] = {
            k: v for k, v in applied.items() if k not in {"ok", "fetch_keys"}
        }
        if not applied.get("ok"):
            return finish_with(
                "failed",
                error=applied.get("error"),
                stage="apply",
                rolled_back=bool(applied.get("rolled_back")),
            )

        final = str(plan.address.ip)
        if testing:
            assert fetch_access is not None  # noqa: S101 - refused above
            _write_json(directory / restore_runs.MARKER, {"cluster": request.cluster})
            try:
                fetch_access.grant(
                    run_id,
                    request.cluster,
                    final,
                    restore_fetch.valid_keys(applied.get("fetch_keys")),
                )
            except restore_fetch.FetchAccessError as exc:
                raise RestoreError(f"the VM could not be let in to fetch: {exc}") from exc
            stream.write(f"the VM's fetch keys let in from {final} for this run\n")
        archived = None if plan.mode == "test" else _archived_host_key(checked.source)
        if plan.mode != "test" and archived is None:
            return finish_with("failed", error="the archive has no ed25519 host key", stage="apply")
        if plan.mode == "new_vm":
            # `apply` wrote the archive's host keys and reloaded sshd, so the VM on
            # its temporary address now answers with the node's key, not the one
            # verified at the preview. The network session is the first to meet it.
            with (directory / "known_hosts").open("a", encoding="utf-8") as stream_hosts:
                stream_hosts.write(f"{request.target} {archived}\n")
        if overwrite and not plan.network:
            # B183: the node's network is already the archive's; it is not applied again.
            stream.write("network unchanged; not applied\n")
            stage = "finish"
            return _finish(
                session,
                directory,
                checked,
                cluster,
                final,
                result,
                finish_with,
                stream,
                network=False,
                cluster_files=cluster_files,
            )

        stage = "network"
        stream.write(
            f"network on {request.target}: {plan.address} after 3 s, rollback in {rollback_seconds} s\n"
        )
        changed = session.call(
            request.target,
            {"op": "network", "run": run_id, "rollback_seconds": rollback_seconds},
            payload(checked.source, plan.network),
            progress=stream,
        )
        result["sessions"]["network"] = {k: v for k, v in changed.items() if k != "ok"}
        if not changed.get("ok"):
            if overwrite:
                # `apply` stopped keepalived and wrote the archive's files: put back below.
                raise RestoreError(str(changed.get("error")))
            return finish_with("failed", error=changed.get("error"), stage="network")

        key = read_json(directory / "target-key.json")["key"] if archived is None else archived
        with (directory / "known_hosts").open("a", encoding="utf-8") as stream_hosts:
            stream_hosts.write(f"{final} {key}\n")

        started = clock.now()
        clock.sleep(min(pause * 2, 6.0))
        reached = _wait_for(final, started + rollback_seconds - 30, answering, pause, clock)
        if not reached:
            stream.write(f"{final} did not answer on port 22; waiting for the rollback timer\n")
            clock.sleep(max(0.0, started + rollback_seconds + 20 - clock.now()))
            back = _wait_for(request.target, clock.now() + 60, answering, pause, clock)
            if back and overwrite:
                # The network is the node's again; its files are put back from its copy.
                undone = session.call(
                    request.target, {"op": "rollback", "run": run_id}, progress=stream
                )
                result["sessions"]["rollback"] = {k: v for k, v in undone.items() if k != "ok"}
                back = bool(undone.get("ok"))
            return finish_with(
                "failed",
                rolled_back=back,
                stage="network",
                error=f"{final} never answered on port 22 (ssh); the "
                + ("node" if overwrite else "network")
                + " was "
                + ("rolled back" if back else "NOT confirmed rolled back - go to the console"),
            )

        stage = "finish"
        return _finish(
            session,
            directory,
            checked,
            cluster,
            final,
            result,
            finish_with,
            stream,
            network=True,
            cluster_files=cluster_files,
        )
    except (RestoreError, OSError) as exc:
        result["sessions"].setdefault(stage, {})
        if not overwrite or not sent:
            # Nothing was sent to the node when it did not get as far as apply.
            return finish_with("failed", error=str(exc), stage=stage)
        #
        # A session that broke from this side - out of time, or the connection
        # lost - leaves the node as the agent got to: `apply` stops keepalived
        # before it writes, and only `finish` starts it. The agent puts the
        # node back by itself only on an error it caught, so it is asked to,
        # as the network step asks after its timer. A short wait first lets an
        # agent still at work come to its own end; the rollback then waits for
        # that agent's lock on the run (restore_agent.run_lock) and puts nothing
        # back while it still writes.
        #
        clock.sleep(min(pause * 2, 6.0))
        try:
            undone = session.call(
                request.target, {"op": "rollback", "run": run_id}, progress=stream
            )
        except (RestoreError, OSError) as again:
            undone = {"ok": False, "error": str(again)}
        result["sessions"]["rollback"] = {k: v for k, v in undone.items() if k != "ok"}
        if undone.get("ok"):
            return finish_with(
                "failed",
                error=f"{exc}; the node was put back from its copy",
                stage=stage,
                rolled_back=True,
            )
        return finish_with(
            "failed",
            error=f"{exc}; putting the node back failed ({undone.get('error')}). keepalived may be "
            f"stopped on {request.node}: start it, or put its copy back from "
            f"{restore_agent.STATE}/{run_id}/before/",
            stage=stage,
        )


def _finish(
    session: Session,
    directory: Path,
    checked: Checked,
    cluster: Cluster,
    final: str,
    result: dict[str, Any],
    finish_with: Callable[..., dict[str, Any]],
    stream: TextIO,
    *,
    network: bool,
    cluster_files: SentFiles,
) -> dict[str, Any]:
    plan = checked.plan
    stream.write(f"finish on {final}\n")
    finished = session.call(
        final,
        {
            "op": "finish",
            "run": directory.name,
            "certificates": list(cluster.certificate_ids),
            "authorities": list(cluster.authority_ids),
            "blocklists": list(cluster_files.blocklists),
            "vpatch": cluster_files.vpatch,
            "keepalived": plan.keepalived,
            "overwrite": plan.mode == "overwrite",
            "network": network,
            "address": final,
        },
        payload(checked.source, (plan.root_keys,)) if plan.root_keys else b"",
        progress=stream,
    )
    result["sessions"]["finish"] = {k: v for k, v in finished.items() if k != "ok"}
    if not finished.get("ok"):
        if plan.mode == "overwrite" and finished.get("refused"):
            # Refused before it began, so the agent put nothing back itself.
            raise RestoreError(str(finished.get("error")))
        return finish_with(
            "failed",
            error=finished.get("error"),
            stage="finish",
            rolled_back=bool(finished.get("rolled_back")),
        )
    return finish_with("done", address=final, hostname=plan.hostname)


def discard(root: Path, run_id: str, *, fetch_access: FetchAccess | None = None) -> bool:
    """Remove a run's directory unless a step is working in it; False when there was none.

    Nothing is sent to the target. The line pasted there stays until its
    `expiry-time`, and without the private half removed here nothing can use it.
    A test run's temporary fetch keys on this host are taken out first; if they
    cannot be, the directory stays.
    """

    if not restore_agent.RUN_ID.fullmatch(run_id):
        raise RestoreError("the run ID is not usable")
    directory = root / run_id
    if not file_state.is_dir(directory):
        return False
    _private_directory(directory)
    try:
        with _Held(directory, wait=False):
            if file_state.exists(directory / restore_runs.MARKER):
                try:
                    _releaser(fetch_access)(directory)
                except restore_runs.ReleaseFailed as exc:
                    raise RestoreError(
                        f"the temporary fetch keys of run {run_id} could not be taken out ({exc}); "
                        "the run stays"
                    ) from exc
            shutil.rmtree(directory)
    except BlockingIOError as exc:
        raise RestoreError(f"run {run_id} is being worked on; wait for it to finish") from exc
    return True


def status(root: Path, run_id: str) -> dict[str, Any]:
    """How a run stands, read from its directory; nothing is changed.

    ``running``      a step holds the run's lock: it is working now
    ``finished``     the run wrote its outcome; `outcome`, `error` and `result`
                     are what `run` answered, or would have
    ``stopped``      it began writing to the target and left no outcome - the
                     helper was stopped mid-run; the target must be looked at
    ``not_started``  it never began writing: waiting, refused, or past its hour
    """

    if not restore_agent.RUN_ID.fullmatch(run_id):
        raise RestoreError("the run ID is not usable")
    directory = root / run_id
    if not file_state.is_dir(directory):
        raise RestoreError(
            f"there is no restore run {run_id}; a run's outcome is kept for "
            f"{RESULT_KEPT // 86400} days, and a discarded run is gone at once"
        )
    _private_directory(directory)
    try:
        held = _Held(directory, wait=False)
    except BlockingIOError:
        return {"run": run_id, "state": "running"}
    with held:
        if file_state.exists(directory / "result.json"):
            carried = read_json(directory / "result.json")
            error = carried.get("error")
            return {
                "run": run_id,
                "state": "finished",
                "outcome": "done" if carried.get("outcome") == "done" else "failed",
                "error": None if error is None else str(error),
                "result": {k: v for k, v in carried.items() if k not in {"outcome", "error"}},
            }
        if file_state.exists(directory / "started.json"):
            return {"run": run_id, "state": "stopped"}
        return {"run": run_id, "state": "not_started"}
