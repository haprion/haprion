"""UI-independent, manager-initiated mirroring of node traffic logs."""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import stat
import sys
import time
import urllib.parse
from collections.abc import Callable, Collection, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import psycopg

from haprion import atomic_file, exit_codes, file_state, labels, node_ssh
from haprion.config import file_separator_free, valid_cluster_id
from haprion.crs import COLLECTED
from haprion.proxy_model import NAME as OBJECT_NAME
from haprion.proxy_model import (
    PATCH_NAME,
    VPATCH_TAG,
    WAF_DECIDING_RULES,
    WAF_KEYED_FIELDS,
    WAF_KEYLESS_FIELDS,
    waf_field,
)

MAX_CONFIG_BYTES = 1024 * 1024
MAX_HEADER_BYTES = 4096
MAX_SEND = 8 * 1024 * 1024
MAX_RECORD_BYTES = 16 * 1024
DATABASE_BATCH_ROWS = 1000
MAX_TIMESTAMP = 253402300799  # 9999-12-31T23:59:59Z, the last second datetime holds
#
# What the manager keeps when it has no database to ask. The number is B125's:
# it was the product's history window back when the mirror was the store and the
# page read these files directly. With the records in PostgreSQL the database
# decides how far back anything can be read, so this is the fallback for a
# mirror-only installation and for a run that cannot reach the database - never
# a second window kept in step by hand.
#
RETENTION_DAYS = 14
#
# How many nodes one run fetches from at a time: a bound on the SSH sessions
# open at once, not on how many nodes there may be.
#
MAX_PARALLEL_NODES = 8
MIRROR_MARGIN_DAYS = 1
#
# What the staging parts may hold of their filesystem, and the free space they
# must leave: the node's own budget (haprion-traffic-log-prune), kept here on
# the manager's copy of every node's days (B356). A node bounds what it holds;
# the manager holds the days of every node, longer than a node may.
#
SPACE_SHARE = 0.25
FREE_SHARE = 0.10
SSH_TIMEOUT_SECONDS = 30
# A node names its day file from its own UTC clock.  During the first minutes
# after the manager has crossed midnight, the node may therefore still append
# to what the manager calls yesterday.  The one-minute timer gets several
# independent reads before this expires; only after the grace may EOF make the
# closed day immutable locally.
CLOSED_DAY_GRACE = timedelta(minutes=5)
#
# How long one run keeps fetching a node before it stops and imports what it
# has (26-10-12). One MAX_SEND response per run and day held a node to 8 MiB a
# minute - some 440 requests a second for good - and a ten-minute burst on a
# test cluster then took an hour to reach the page. The timer fires a minute
# after a run starts and never while one is running; half of that is for
# fetching, the rest for the import that follows.
#
FETCH_BUDGET_SECONDS = 30.0
DATABASE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")
NODE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
USER = re.compile(r"^[a-z_][a-z0-9_-]{0,30}$")
HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$")


class CollectorError(ValueError):
    pass


class SSHError(CollectorError):
    pass


class ClockSkew(CollectorError):
    """The node does not hold the day it was asked for (its exit 66).

    Two clocks a minute apart disagree about which day it is just after
    midnight UTC, and the node keeps its fourteen days by its own clock. Told
    apart from an SSH failure, which it was reported as (review 2026-11-05, T04).
    """


class ProtocolError(CollectorError):
    pass


@dataclass(frozen=True, slots=True)
class NodeTarget:
    cluster: str
    node: str
    host: str


@dataclass(frozen=True, slots=True)
class CollectorConfig:
    user: str
    key: Path
    known_hosts: Path
    mirror: Path
    staging: Path
    nodes: tuple[NodeTarget, ...]
    database: str
    database_socket: str


@dataclass(frozen=True, slots=True)
class Response:
    size: int
    offset: int
    sent: int
    eof: bool
    reset: bool
    skipped_bytes: int
    payload: bytes


Fetch = Callable[[NodeTarget, date, int], Response]


def _regular(path: Path, *, maximum: int | None = None) -> os.stat_result:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise CollectorError(f"cannot stat {path.name}: {exc}") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise CollectorError(f"{path.name} is not a regular non-symlink")
    if maximum is not None and metadata.st_size > maximum:
        raise CollectorError(f"{path.name} exceeds its size limit")
    return metadata


def _directory(path: Path) -> None:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise CollectorError(f"cannot stat {path.name}: {exc}") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise CollectorError(f"{path.name} is not a directory or is a symlink")


def _absolute(value: Any, field: str) -> Path:
    if not isinstance(value, str) or not value:
        raise CollectorError(f"{field} must be a non-empty path")
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts:
        raise CollectorError(f"{field} must be absolute and contain no '..'")
    return path


def load_config(path: Path, *, require_secure: bool = True) -> CollectorConfig:
    metadata = _regular(path, maximum=MAX_CONFIG_BYTES)
    if require_secure and (metadata.st_uid != 0 or stat.S_IMODE(metadata.st_mode) & 0o027):
        raise CollectorError("collector configuration must be root-owned and mode 640 or stricter")
    try:
        value = json.loads(path.read_bytes())
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise CollectorError(f"cannot read collector configuration: {exc}") from exc
    expected = {
        "schema_version",
        "user",
        "key",
        "known_hosts",
        "mirror",
        "staging",
        "nodes",
        "database",
        "database_socket",
    }
    if not isinstance(value, dict):
        raise CollectorError("collector configuration has unexpected or missing fields")
    #
    # Schema 2 only: the database is the reader, so a configuration without
    # one is not an installation that runs (platform step 13 writes it so).
    #
    schema_version = value.get("schema_version")
    if type(schema_version) is int and schema_version == 1:
        raise CollectorError(
            "collector configuration schema_version must be 2: it predates database ingest;"
            " rerun platform step 13"
        )
    if set(value) != expected:
        raise CollectorError("collector configuration has unexpected or missing fields")
    if type(schema_version) is not int or schema_version != 2:
        raise CollectorError("collector configuration schema_version must be 2")
    database = value["database"]
    database_socket = value["database_socket"]
    if not isinstance(database, str) or DATABASE.fullmatch(database) is None:
        raise CollectorError("collector database is invalid")
    if (
        not isinstance(database_socket, str)
        or not Path(database_socket).is_absolute()
        or ".." in Path(database_socket).parts
    ):
        raise CollectorError("collector database_socket is invalid")
    user = value["user"]
    if not isinstance(user, str) or USER.fullmatch(user) is None:
        raise CollectorError("collector user is invalid")
    #
    # Empty is an installation with no cluster yet (B302): the timer runs and
    # fetches nothing, and Create cluster adds the first node here.
    #
    raw_nodes = value["nodes"]
    if not isinstance(raw_nodes, list):
        raise CollectorError("collector nodes must be a list")
    nodes: list[NodeTarget] = []
    for raw in raw_nodes:
        if not isinstance(raw, dict) or set(raw) != {"cluster", "node", "host"}:
            raise CollectorError("collector node has unexpected or missing fields")
        cluster, node, host = raw["cluster"], raw["node"], raw["host"]
        if not isinstance(cluster, str) or not valid_cluster_id(cluster):
            raise CollectorError("collector node cluster is invalid")
        if (
            not isinstance(node, str)
            or NODE.fullmatch(node) is None
            or not file_separator_free(node)
        ):
            raise CollectorError("collector node name is invalid")
        if not isinstance(host, str) or HOST.fullmatch(host) is None:
            raise CollectorError("collector node host is invalid")
        nodes.append(NodeTarget(cluster, node, host))
    identities = [(item.cluster, item.node) for item in nodes]
    if len(set(identities)) != len(identities):
        raise CollectorError("collector nodes contain a duplicate cluster/node")
    if len({item.host for item in nodes}) != len(nodes):
        raise CollectorError("collector nodes contain a duplicate host")
    return CollectorConfig(
        user=user,
        key=_absolute(value["key"], "key"),
        known_hosts=_absolute(value["known_hosts"], "known_hosts"),
        mirror=_absolute(value["mirror"], "mirror"),
        staging=_absolute(value["staging"], "staging"),
        nodes=tuple(nodes),
        database=database,
        database_socket=database_socket,
    )


def _bounded_ssh(argv: list[str]) -> tuple[int, bytes, bytes]:
    """One request to a node, read through the shared reader (code review 2026-10-22, 4-5).

    The collector's environment is its own, inherited: it runs as its own
    account, not as root.
    """

    held = bytearray()
    try:
        ended = node_ssh.stream(
            argv,
            held.extend,
            timeout=SSH_TIMEOUT_SECONDS,
            max_bytes=MAX_HEADER_BYTES + MAX_SEND,
            env=dict(os.environ),
        )
    except OSError as exc:
        raise SSHError(f"cannot run SSH request: {exc}") from exc
    if ended.timed_out:
        raise SSHError("SSH request timed out")
    if ended.too_large:
        raise SSHError("SSH stdout exceeds its size limit")
    assert ended.returncode is not None  # noqa: S101 - a call not stopped has its exit code
    return ended.returncode, bytes(held), ended.stderr.encode()


def _parse_response(raw: bytes, wanted: date, offset: int) -> Response:
    try:
        header_line, payload = raw.split(b"\n", 1)
    except ValueError as exc:
        raise ProtocolError("node response has no header") from exc
    if len(header_line) > MAX_HEADER_BYTES:
        raise ProtocolError("node response header is too large")
    try:
        header = node_ssh.parse_json(header_line)
    except ValueError as exc:
        raise ProtocolError("node response header is not JSON") from exc
    expected = {"file", "size", "offset", "sent", "eof", "reset", "skipped_bytes"}
    if not isinstance(header, dict) or set(header) != expected:
        raise ProtocolError("node response header has unexpected or missing fields")
    if header["file"] != wanted.isoformat() or header["offset"] != offset:
        raise ProtocolError("node response does not match the request")
    for field in ("size", "offset", "sent", "skipped_bytes"):
        value = header[field]
        if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 2**63 - 1:
            raise ProtocolError(f"node response {field} is invalid")
    if not isinstance(header["eof"], bool) or not isinstance(header["reset"], bool):
        raise ProtocolError("node response flags are invalid")
    if header["sent"] != len(payload) or len(payload) > MAX_SEND:
        raise ProtocolError("node response payload length is invalid")
    if payload and not payload.endswith(b"\n"):
        raise ProtocolError("node response ends in a partial record")
    advanced = offset + header["skipped_bytes"] + len(payload)
    if header["reset"]:
        if (
            payload
            or header["sent"]
            or header["skipped_bytes"]
            or not header["eof"]
            or header["size"] >= offset
        ):
            raise ProtocolError("node reset response is inconsistent")
    elif advanced > header["size"]:
        raise ProtocolError("node response advances beyond its file size")
    elif header["eof"] != (advanced == header["size"]):
        raise ProtocolError("node response eof flag is inconsistent")
    return Response(
        size=header["size"],
        offset=header["offset"],
        sent=header["sent"],
        eof=header["eof"],
        reset=header["reset"],
        skipped_bytes=header["skipped_bytes"],
        payload=payload,
    )


def _ssh_argv(config: CollectorConfig, target: NodeTarget, request: str) -> list[str]:
    return node_ssh.ssh_argv(
        config.key,
        config.user,
        target.host,
        request,
        options=("-o", f"UserKnownHostsFile={config.known_hosts}"),
    )


def ssh_fetch(config: CollectorConfig, target: NodeTarget, wanted: date, offset: int) -> Response:
    argv = _ssh_argv(config, target, f"{wanted.isoformat()} {offset}")
    try:
        code, stdout, _stderr = _bounded_ssh(argv)
    except OSError as exc:
        raise SSHError(f"cannot run SSH request: {exc}") from exc
    if code == 66:
        raise ClockSkew("the node's clock differs from the manager's: it does not hold that day")
    if code != 0:
        raise SSHError(f"SSH request failed with exit {code}")
    return _parse_response(stdout, wanted, offset)


def _part(config: CollectorConfig, target: NodeTarget, wanted: date) -> Path:
    return config.staging / f"{target.cluster}--{target.node}--{wanted.isoformat()}.jsonl"


def _safe_size(path: Path) -> int:
    try:
        return _regular(path).st_size
    except CollectorError:
        if file_state.exists(path) or file_state.is_symlink(path):
            raise
        return 0


def _replace(path: Path, content: bytes, mode: int = 0o640) -> None:
    atomic_file.write(path, content, mode=mode)


def _append(path: Path, payload: bytes) -> None:
    if not payload:
        return
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise CollectorError("staging part is not a regular file")
        view = memoryview(payload)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise CollectorError("short write to staging part")
            view = view[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _forget_checkpoint(config: CollectorConfig, part: Path) -> None:
    checkpoint = _database_checkpoint(config, part)
    if file_state.exists(checkpoint) or file_state.is_symlink(checkpoint):
        _regular(checkpoint, maximum=32)
        checkpoint.unlink()


def _staged(config: CollectorConfig, target: NodeTarget, key: str) -> bool:
    """Whether staging holds a part for the day a `gaps` key names (a link counts: it is not read)."""

    try:
        part = _part(config, target, date.fromisoformat(key))
    except ValueError:
        return False
    return file_state.lexists(part)


def _forget_skipped(
    config: CollectorConfig, target: NodeTarget, days: Collection[date] | None = None
) -> None:
    """Drop the records counted as skipped for days whose parts are to be read again.

    The import reads the part from its first byte and counts what it steps over
    once more; the earlier count was of the same records (review 2026-11-05,
    U06). `days` is every day with a staged part when none is given: a replay of
    the database reads those again (Y04). The counts are kept longer than staging
    keeps the parts, and a day without a part is not read again, so its count
    stays (B472). What was removed before it was imported stays counted.
    """

    earlier = _previous(_meta_path(config, target)).get("gaps")
    if not isinstance(earlier, dict):
        return
    keys = (
        [day.isoformat() for day in days]
        if days is not None
        else [key for key in earlier if _staged(config, target, key)]
    )
    gaps = {
        name: dict(entry) if isinstance(entry, dict) else entry for name, entry in earlier.items()
    }
    changed = False
    for key in keys:
        entry = gaps.get(key)
        if not isinstance(entry, dict) or not entry.get("skipped"):
            continue
        entry["skipped"] = 0
        changed = True
        if not entry.get("lost"):
            del gaps[key]
    if changed:
        _amend_meta(config, target, gaps=gaps or None)


def _update_day(
    config: CollectorConfig,
    target: NodeTarget,
    wanted: date,
    fetch: Fetch,
    *,
    closed: bool = False,
) -> tuple[bool, int]:
    path = _part(config, target, wanted)
    offset = _safe_size(path)
    response = fetch(target, wanted, offset)
    if response.reset or response.skipped_bytes:
        #
        # Reset: the node's file is shorter than the part, or gone. Skipped
        # bytes: a local cursor in the middle of a remote record, which can
        # only come from a damaged or replaced file. Rebuild the day rather
        # than preserving a hole - and forget how far the database had read
        # it: the rebuilt part is another file, and an old position inside it
        # would leave its first bytes out of the database (review 2026-10-30,
        # E3). The duplicate trigger passes over what is already stored.
        #
        _replace(path, b"", 0o600)
        _forget_checkpoint(config, path)
        _forget_skipped(config, target, (wanted,))
        return False, response.size
    _append(path, response.payload)
    if closed and not response.eof and not response.payload and response.size > _safe_size(path):
        #
        # A day nothing is writing to any more, and the node has nothing whole
        # left to send: what remains is the line a killed writer left half
        # written (review 2026-10-30, E2). It never gets its end, so waiting
        # for it would keep the day open - and hold back every day after it -
        # until the day left the window. The part stops at its last whole line.
        #
        return True, 0
    return response.eof, response.size - _safe_size(path)


def _catch_up(
    config: CollectorConfig,
    target: NodeTarget,
    wanted: date,
    fetch: Fetch,
    deadline: float,
    *,
    closed: bool = False,
) -> tuple[bool, int]:
    """Fetch one day until it is complete, the deadline passes or a response brings nothing.

    The first fetch is made whatever the clock says, so a run always advances.
    A first fetch that drops the day - a node file truncated or replaced -
    leaves an empty part, and the loop rebuilds it from zero in the same run.
    A fetch inside the loop that leaves the part no larger - a reset there, a
    node that sent nothing - ends it; the next run starts from where the part
    stands.
    """

    path = _part(config, target, wanted)
    complete, remaining = _update_day(config, target, wanted, fetch, closed=closed)
    while not complete and time.monotonic() < deadline:
        before = _safe_size(path)
        complete, remaining = _update_day(config, target, wanted, fetch, closed=closed)
        if _safe_size(path) <= before:
            break
    return complete, remaining


def _meta_path(config: CollectorConfig, target: NodeTarget) -> Path:
    return config.mirror / f"{target.cluster}--{target.node}.meta.json"


def _previous(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_bytes())
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def _previous_success(path: Path) -> str | None:
    success = _previous(path).get("last_success")
    return success if isinstance(success, str) else None


#
# How long a node the collector has never reached is taken to be one still
# being joined: its keys are installed during the join, and the collector ran
# in between in prod and failed its unit for a minute (26-10-27, F25).
#
JOINING_SECONDS = 300


def _joining(config: CollectorConfig, target: NodeTarget, now: datetime) -> bool:
    """Never reached over SSH, and first tried less than JOINING_SECONDS ago.

    Only an SSH failure: a node that answered with something wrong is not one
    whose keys are still on their way.
    """

    previous = _previous(_meta_path(config, target))
    if isinstance(previous.get("last_success"), str) or previous.get("outcome") != "ssh":
        return False
    first = previous.get("first_attempt")
    if not isinstance(first, str):
        return False
    try:
        started = datetime.fromisoformat(first)
    except ValueError:
        return False
    return (now - started).total_seconds() < JOINING_SECONDS


def _behind_runs(path: Path) -> int:
    runs = _previous(path).get("behind_runs")
    return runs if isinstance(runs, int) and not isinstance(runs, bool) and runs >= 0 else 0


def _write_meta(
    config: CollectorConfig,
    target: NodeTarget,
    *,
    attempted: datetime,
    outcome: str,
    success: bool,
    current_complete: bool | None = None,
    remaining_bytes: int | None = None,
    pending_days: int | None = None,
    budget_reason: str | None = None,
) -> None:
    path = _meta_path(config, target)
    previous = _previous_success(path)
    #
    # How many successful runs in a row ended with today still incomplete
    # (26-10-12). A burst is caught up in a run or two; a node that stays
    # behind run after run is what the attention list names, rather than
    # every self-healing minute of catching up.
    #
    if not success:
        behind = _behind_runs(path)
    elif current_complete is False:
        behind = _behind_runs(path) + 1
    else:
        behind = 0
    stamp = attempted.isoformat()
    earlier = _previous(path)
    first = earlier.get("first_attempt")
    document: dict[str, Any] = {
        "schema_version": 1,
        "cluster": target.cluster,
        "node": target.node,
        "first_attempt": first if isinstance(first, str) else stamp,
        "last_attempt": stamp,
        "last_success": stamp if success else previous,
        "outcome": outcome,
        "current_day": attempted.astimezone(UTC).date().isoformat(),
        "current_complete": current_complete,
        "remaining_bytes": remaining_bytes,
        "pending_days": pending_days,
        "behind_runs": behind,
        "budget_reason": budget_reason,
        #
        # What the WAF journal's last read said (`_write_waf_outcome`), carried
        # over: it is written after this file, once the run has stored what the
        # journal gave.
        #
        "waf_outcome": earlier.get("waf_outcome"),
        "waf_last_success": earlier.get("waf_last_success"),
        "import_paused": earlier.get("import_paused"),
        "gaps": earlier.get("gaps"),
    }
    _replace(path, _meta_document(document))


def _meta_document(document: dict[str, Any]) -> bytes:
    return json.dumps(document, separators=(",", ":"), sort_keys=True).encode("utf-8") + b"\n"


def _amend_meta(config: CollectorConfig, target: NodeTarget, **fields: Any) -> None:
    """Add what the run learned after the node's own metadata was written."""

    path = _meta_path(config, target)
    document = _previous(path)
    if not document:
        return
    document.update(fields)
    #
    # Best effort: what the run learned is a note beside the outcome already
    # written, and a disk that refuses it has failed the run in its own place.
    #
    try:
        _replace(path, _meta_document(document))
    except OSError as exc:
        print(f"{target.cluster}/{target.node}: metadata: {exc}", file=sys.stderr)


def _write_waf_outcome(
    config: CollectorConfig, target: NodeTarget, *, attempted: datetime, outcome: str
) -> None:
    """Say how the WAF journal's read ended, beside the traffic log's outcome.

    Its own, because the traffic log is current for a node whose journal
    cannot be read, and the WAF page's *Findings* tab is empty for it - which
    reads as "no attacks", and the next step is to turn a rule to block
    (review 2026-11-05, T03).
    """

    fields: dict[str, Any] = {"waf_outcome": outcome}
    if outcome == "ok":
        fields["waf_last_success"] = attempted.isoformat()
    elif "waf_last_success" not in _previous(_meta_path(config, target)):
        fields["waf_last_success"] = None
    _amend_meta(config, target, **fields)


def _record_gaps(
    config: CollectorConfig,
    target: NodeTarget,
    *,
    window: int,
    now: datetime,
    skipped: dict[tuple[str, str, str], int],
    lost: dict[tuple[str, str, str], int],
) -> None:
    """Keep, per day, what this node's log is missing that the run knows of.

    `skipped` records the import stepped over (unreadable, or outside the days
    the database holds) and `lost` bytes the budget removed before they were
    imported. Added to what earlier runs found and dropped with their day, so
    the log page can say there is a hole where the journal alone did (review
    2026-11-05, T06).
    """

    earlier = _previous(_meta_path(config, target)).get("gaps")
    gaps: dict[str, dict[str, int]] = {}
    if isinstance(earlier, dict):
        for day, entry in earlier.items():
            if (
                isinstance(day, str)
                and isinstance(entry, dict)
                and type(entry.get("skipped")) is int
                and type(entry.get("lost")) is int
            ):
                gaps[day] = {"skipped": entry["skipped"], "lost": entry["lost"]}
    oldest = (now.astimezone(UTC).date() - timedelta(days=window - 1)).isoformat()
    for source, field in ((skipped, "skipped"), (lost, "lost")):
        for (cluster, node, day), count in source.items():
            if (cluster, node) == (target.cluster, target.node) and count:
                gaps.setdefault(day, {"skipped": 0, "lost": 0})[field] += count
    gaps = {day: entry for day, entry in sorted(gaps.items()) if day >= oldest}
    if gaps != (earlier if isinstance(earlier, dict) else {}):
        _amend_meta(config, target, gaps=gaps or None)


#
# The mark `haprion-retention budget` leaves in staging while today's partitions
# alone are over the database's share of its volume (review 2026-11-05, T05).
# Made hourly; one older than this is from a timer that stopped, and none.
#
DATABASE_BUDGET_MARK = ".database-budget"
DATABASE_BUDGET_MARK_SECONDS = 2 * 3600
#
# Root makes it (the timer runs as root); a file the collector's user, which
# owns the directory, could have made says nothing (review 2026-11-05, U04).
#
DATABASE_BUDGET_MARK_OWNER = 0


def _database_budget_held(config: CollectorConfig, *, now: datetime) -> bool:
    """Whether the retention timer says today must not be imported into the database."""

    path = config.staging / DATABASE_BUDGET_MARK
    try:
        metadata = path.lstat()
    except OSError:
        return False
    return (
        stat.S_ISREG(metadata.st_mode)
        and metadata.st_uid == DATABASE_BUDGET_MARK_OWNER
        and 0 <= now.timestamp() - metadata.st_mtime <= DATABASE_BUDGET_MARK_SECONDS
    )


def _database_held_nodes(config: CollectorConfig, *, now: datetime) -> set[tuple[str, str]]:
    """The nodes whose part of today must not be imported while the mark stands.

    The mark says the database is full of today's rows, not whose. Holding every
    node let one node's flood stop the import of all the others, in every
    cluster (review 2026-11-05, U02). The nodes held are the ones whose staged
    part of today is more than half as much again as an equal share of what all
    the nodes staged today: the volume the database lives on is not the staging
    volume, so the parts are compared with each other and with nothing else
    (Y03), and the largest of near-equal parts is no flood (B472). Where none
    stands out, and where there is one node, all are held.
    """

    if not _database_budget_held(config, now=now):
        return set()
    everyone = {(target.cluster, target.node) for target in config.nodes}
    today = now.astimezone(UTC).date()
    held_by: dict[tuple[str, str], int] = {}
    for target in config.nodes:
        try:
            size = _safe_size(_part(config, target, today))
        except (CollectorError, OSError):
            continue
        held_by[(target.cluster, target.node)] = size
    total, count = sum(held_by.values()), max(len(everyone), 1)
    # size > 1.5 * total / count, without the rounding of a division.
    over = {key for key, size in held_by.items() if size * 2 * count > 3 * total}
    return over or everyone


def _failure_outcome(exc: CollectorError | OSError) -> str:
    if isinstance(exc, ClockSkew):
        return "clock"
    if isinstance(exc, SSHError):
        return "ssh"
    if isinstance(exc, ProtocolError):
        return "protocol"
    return "disk"


def collect_node(
    config: CollectorConfig,
    target: NodeTarget,
    *,
    now: datetime,
    fetch: Fetch,
    window: int = RETENTION_DAYS,
    budget: float = FETCH_BUDGET_SECONDS,
) -> None:
    deadline = time.monotonic() + budget
    utc_now = now.astimezone(UTC)
    today = utc_now.date()
    days = tuple(today - timedelta(days=offset) for offset in reversed(range(window)))
    keep = {item.isoformat() for item in days}
    prefix = f"{target.cluster}--{target.node}--"
    #
    # Both kinds of leftover, or staging grows for ever: the parts are the day
    # data, and the markers are the empty files that say a closed day is
    # complete. Pruning only the parts left one marker per node-day behind, and
    # nothing ever removed them.
    #
    for suffix, maximum in ((".jsonl", None), (".done", 1)):
        for path in file_state.glob(config.staging, f"{prefix}*{suffix}"):
            day = path.name[len(prefix) : -len(suffix)]
            if day not in keep:
                _regular(path, maximum=maximum)
                path.unlink()
                if suffix == ".jsonl":
                    _forget_checkpoint(config, path)

    try:
        #
        # Today first, until it is current or the budget is spent; then the
        # older days, oldest first, with what is left. Current traffic is
        # always fetched first, so a large backlog cannot starve the last
        # minute before an incident; and every run makes at least one fetch
        # for today and one for the oldest open day, so a today that keeps
        # growing faster than it is read cannot starve the backlog either.
        #
        try:
            current_complete, remaining_bytes = _catch_up(config, target, today, fetch, deadline)
        except ClockSkew:
            #
            # A node a minute behind has not begun the day the manager is in.
            # For the minutes the clocks may disagree about midnight that is
            # no fault: it holds nothing of today yet. Later it is a clock.
            #
            if utc_now - datetime.combine(today, datetime.min.time(), UTC) >= CLOSED_DAY_GRACE:
                raise
            current_complete, remaining_bytes = True, 0
        for wanted in days[:-1]:
            marker = config.staging / f"{prefix}{wanted.isoformat()}.done"
            if file_state.lexists(marker):
                _regular(marker, maximum=1)
                continue
            yesterday_still_open = (
                wanted == today - timedelta(days=1)
                and utc_now - datetime.combine(today, datetime.min.time(), UTC) < CLOSED_DAY_GRACE
            )
            try:
                complete, _ = _catch_up(
                    config, target, wanted, fetch, deadline, closed=not yesterday_still_open
                )
            except ClockSkew:
                #
                # The oldest day is on the edge of the node's window, and a
                # node whose clock is ahead has just let it go. Asked again
                # next run; the days after it are not held back.
                #
                if wanted != days[0]:
                    raise
                continue
            if complete and not yesterday_still_open:
                _replace(marker, b"", 0o600)
            #
            # Only the budget ends the walk. A day that gave nothing new for
            # another reason must not hold back the days after it; asking
            # costs one request each.
            #
            if time.monotonic() >= deadline:
                break
        pending_days = sum(
            not file_state.exists(config.staging / f"{prefix}{wanted.isoformat()}.done")
            for wanted in days[:-1]
        )
        _write_meta(
            config,
            target,
            attempted=now,
            outcome="ok",
            success=True,
            current_complete=current_complete,
            remaining_bytes=remaining_bytes,
            pending_days=pending_days,
        )
    except (CollectorError, OSError) as exc:
        _write_meta(
            config,
            target,
            attempted=now,
            outcome=_failure_outcome(exc),
            success=False,
        )
        raise


def _retire(config: CollectorConfig, *, now: datetime, window: int = RETENTION_DAYS) -> None:
    """Let what a node left behind when it left inventory die of old age.

    Nothing is deleted while it could still be worth reading. A node's meta
    file is rewritten on every run, so its modification time is when the
    manager last tried that node; once that is a whole retention window old,
    the node has left. The merged mirror (`.jsonl`) is no longer written at
    all (B404): what is left of one goes after the same window, whether its
    node is still in inventory or not.

    Staging is left to `collect_node`, which prunes by the day in the name and
    therefore drains a retired node's parts on the same window without needing
    to know that the node is gone.
    """

    keep = set()
    for target in config.nodes:
        keep.add(f"{target.cluster}--{target.node}.meta.json")
    cutoff = (now - timedelta(days=window)).timestamp()
    for path in config.mirror.iterdir():
        if path.name in keep or path.name.startswith("."):
            continue
        if not path.name.endswith((".jsonl", ".meta.json")):
            continue
        try:
            metadata = path.lstat()
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_mtime >= cutoff:
                continue
            path.unlink()
        except OSError as exc:
            print(f"retired mirror {path.name}: {exc}", file=sys.stderr)


def _retire_staging(
    config: CollectorConfig, *, now: datetime, window: int = RETENTION_DAYS
) -> None:
    """The same window, applied to parts and markers no active node claims."""

    keep = {f"{target.cluster}--{target.node}--" for target in config.nodes}
    cursors = {_waf_cursor_path(config, target).name for target in config.nodes}
    oldest = (now.date() - timedelta(days=window - 1)).isoformat()
    for path in config.staging.iterdir():
        name = path.name
        if name.endswith(".waf-cursor") and name not in cursors:
            #
            # A node no longer in inventory. Should it come back, its journal is
            # read again from the start and nothing is stored twice.
            #
            try:
                if stat.S_ISREG(path.lstat().st_mode):
                    path.unlink()
            except OSError as exc:
                print(f"retired cursor {name}: {exc}", file=sys.stderr)
            continue
        if name.startswith(".") or not name.endswith((".jsonl", ".done")):
            continue
        if any(name.startswith(prefix) for prefix in keep):
            continue
        day = name.rsplit("--", 1)[-1].rsplit(".", 1)[0]
        if len(day) != 10 or day >= oldest:
            continue
        try:
            metadata = path.lstat()
            if not stat.S_ISREG(metadata.st_mode):
                continue
            path.unlink()
        except OSError as exc:
            print(f"retired part {name}: {exc}", file=sys.stderr)


def _over_budget(held: int, capacity: int, free: int) -> bool:
    return held > capacity * SPACE_SHARE or free < capacity * FREE_SHARE


def _staging_budget(
    config: CollectorConfig,
    *,
    today: date,
    lost: dict[tuple[str, str, str], int] | None = None,
) -> dict[tuple[str, str], str]:
    """Remove the oldest finished days' parts while staging is over its budget.

    Whole days, every node's at once, never today, and each with the marker
    that says the day is complete, so it is not fetched again. Answers which
    nodes the run must not fetch from, and why, when staging is still over its
    budget - today alone, or another hand on the filesystem.

    Today's parts cannot shrink before midnight UTC, so what is left over
    budget stays over it for the day. Stopping every node for that let one
    node's flood silence all the others, in every cluster (review 2026-11-05,
    T02). The nodes held are the ones whose own parts are over their share of
    the budget (`share`); where nothing but the volume's free space is short,
    none can be told from the rest (`volume`).

    `lost` is told, per node and day, how many bytes of a part were removed
    that the database had not imported (review 2026-11-05, T06).
    """

    try:
        space = os.statvfs(config.staging)
    except OSError:
        return {}
    capacity = space.f_blocks * space.f_frsize
    free = space.f_bavail * space.f_frsize
    days: dict[str, list[tuple[Path, int]]] = {}
    held_by: dict[tuple[str, str], int] = {}
    held = 0
    for path in file_state.glob(config.staging, "*--*--*.jsonl"):
        try:
            metadata = path.lstat()
        except OSError:
            continue
        if not stat.S_ISREG(metadata.st_mode):
            continue
        held += metadata.st_size
        cluster, _, rest = path.name.partition("--")
        node = rest.partition("--")[0]
        held_by[(cluster, node)] = held_by.get((cluster, node), 0) + metadata.st_size
        day = path.name.rsplit("--", 1)[-1][: -len(".jsonl")]
        if day != today.isoformat():
            days.setdefault(day, []).append((path, metadata.st_size))
    for day in sorted(days):
        if not _over_budget(held, capacity, free):
            break
        for part, size in sorted(days[day]):
            checkpoint = _database_checkpoint(config, part)
            imported = _checkpoint_offset(checkpoint, size=size)
            ingested = imported == size
            _replace(part.with_name(part.name[: -len(".jsonl")] + ".done"), b"", 0o600)
            part.unlink()
            if file_state.exists(checkpoint) or file_state.is_symlink(checkpoint):
                _regular(checkpoint, maximum=32)
                checkpoint.unlink()
            held -= size
            free += size
            cluster, _, rest = part.name.partition("--")
            held_by[(cluster, rest.partition("--")[0])] -= size
            if not ingested and lost is not None:
                key = (cluster, rest.partition("--")[0], day)
                lost[key] = lost.get(key, 0) + size - imported
            said = "" if ingested else ", with records the database did not have yet"
            print(
                f"{part.name}: removed before its time: the mirror is over its space budget{said}",
                file=sys.stderr,
            )
    if not _over_budget(held, capacity, free):
        return {}
    everyone = {(target.cluster, target.node): "volume" for target in config.nodes}
    if held <= capacity * SPACE_SHARE or not config.nodes:
        return everyone
    over = {key: "share" for key in _over_share(config, capacity, held_by) if key in everyone}
    return over or everyone


def _over_share(
    config: CollectorConfig, capacity: int, held_by: dict[tuple[str, str], int]
) -> set[tuple[str, str]]:
    """The nodes whose own bytes are more than their share of the budget: the budget divided by the nodes."""

    share = capacity * SPACE_SHARE / max(len(config.nodes), 1)
    return {key for key, size in held_by.items() if size > share}


def _database_checkpoint(config: CollectorConfig, part: Path) -> Path:
    return config.staging / f".{part.name}.database-offset"


def _checkpoint_offset(path: Path, *, size: int) -> int:
    try:
        raw = _read_small_file(path, 32)
        offset = int(raw)
    except (OSError, ValueError):
        return 0
    return offset if 0 <= offset <= size else 0


def _read_small_file(path: Path, maximum: int) -> bytes:
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > maximum:
            raise CollectorError("database checkpoint is invalid")
        return os.read(descriptor, maximum)
    finally:
        os.close(descriptor)


def _record(line: bytes) -> dict[str, Any]:
    """A record of the structured stream, read and held to its schema."""

    if not line or len(line) > MAX_RECORD_BYTES:
        raise CollectorError("traffic record exceeds its size limit")
    try:
        value = node_ssh.parse_json(line)
    except ValueError as exc:
        raise CollectorError("traffic record is not JSON") from exc
    if not isinstance(value, dict) or value.get("schema") != 1:
        raise CollectorError("traffic record has an unsupported schema")
    return value


def _record_row(cluster: str, node: str, line: bytes) -> tuple[str, tuple[Any, ...]]:
    """`traffic` and a `traffic_log` row, or `error` and a `connection_error` row (B570)."""

    value = _record(line)
    if value.get("event") == "error":
        return "error", _error_row(cluster, node, line, value)
    return "traffic", _database_row(cluster, node, line, value)


def _database_row(
    cluster: str, node: str, line: bytes, value: dict[str, Any] | None = None
) -> tuple[Any, ...]:
    if value is None:
        value = _record(line)

    def number(name: str, *, low: int = -1, high: int = 2**63 - 1) -> int:
        item = value.get(name)
        if not isinstance(item, int) or isinstance(item, bool) or not low <= item <= high:
            raise CollectorError(f"traffic record {name} is invalid")
        return item

    def text(name: str, maximum: int, *, cut: bool = False) -> str:
        item = value.get(name)
        #
        # A NUL is legal JSON and illegal in a PostgreSQL text column; letting
        # it through makes COPY refuse the whole batch, which is the permanent
        # stop this function exists to prevent. The record is unusable here.
        # So is a lone surrogate: JSON can spell one (`\ud800`), `json.loads`
        # hands it on, and COPY cannot encode it as UTF-8.
        #
        # What the requester chose is cut to its column (`cut`), not refused: a
        # record HAProxy wrote whole is a request that happened, and refusing
        # it left out exactly the one whose method an attacker picked
        # (review 2026-11-05, T01). A name the configuration gave is not cut:
        # a longer one is no name this installation wrote.
        #
        if cut and isinstance(item, str):
            item = item[:maximum]
        if not isinstance(item, str) or len(item) > maximum or "\0" in item:
            raise CollectorError(f"traffic record {name} is invalid")
        try:
            item.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise CollectorError(f"traffic record {name} is invalid") from exc
        return item

    #
    # Bounded to what `datetime` can hold, so an absurd stamp is this
    # function's refusal and not an OSError or ValueError two lines later,
    # which nothing above catches per record.
    #
    stamp = number("at", low=0, high=MAX_TIMESTAMP)
    request = value.get("request", 0)
    if not isinstance(request, int) or isinstance(request, bool) or not 0 <= request <= 2**63 - 1:
        raise CollectorError("traffic record request is invalid")
    #
    # Tolerated rather than required, as `request` is: a record written before
    # access rules existed has no field, and that means what an empty one does
    # - no rule met the request (migration 0050, B227).
    #
    if "rule" not in value:
        value["rule"] = ""
    #
    # Behind a trusted proxy the connection's address is the proxy's, and the
    # visitor's is a field of its own: that is the client here, as it is to the
    # access rules and the limits. Empty without a trusted proxy, and absent
    # from a record written before; `client` is then the visitor already.
    #
    visitor = _address(value.get("visitor"))
    if visitor is not None:
        value["client"] = visitor
    identity = hashlib.sha256(cluster.encode() + b"\0" + node.encode() + b"\0" + line).digest()
    return (
        identity,
        cluster,
        node,
        datetime.fromtimestamp(stamp, UTC),
        request,
        text("client", 64),
        text("method", 16, cut=True),
        text("host", 253, cut=True),
        text("path", 8192, cut=True),
        text("frontend", 128),
        text("backend", 128),
        text("server", 128),
        #
        # -1 is HAProxy's "no response was sent": a client that left, or a
        # connection closed by `reject` (26-11-01). The column holds 0..999, so
        # such a request is kept as 0 - dropped it would leave the traffic log
        # without exactly the requests that never got an answer.
        #
        max(number("status", low=-1, high=999), 0),
        number("request_time"),
        number("queue_time"),
        number("connect_time"),
        number("response_time"),
        number("total_time"),
        number("bytes", low=0),
        text("rule", MAX_RULE_LENGTH),
        _waf_rules(value.get("waf_rules")),
        _waf_score(value.get("waf_score")),
        #
        # Virtual patching's own ID (B628) where the rule set's engine was not
        # asked: off on the object, or the request was refused before it. The
        # ID names the object either way, which is what it is kept for.
        #
        _waf_id(value.get("waf_id")) or _waf_id(value.get("vpatch_id")),
        _termination(value.get("termination")),
        _matching(REQUEST_ID, value.get("request_id")),
        _matching(TLS_VERSION, value.get("tls")),
        _matching(HTTP_VERSION, value.get("http")),
        _server_address(value.get("server_address"), value.get("server_port")),
    )


def _address(value: Any) -> str | None:
    """An address as HAProxy writes one, or None for anything else."""

    if not isinstance(value, str) or not value:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _server_address(address: Any, port: Any) -> str | None:
    """Where the request went, `192.0.2.10:8080` or `[2001:db8::1]:8080`; None where it went nowhere.

    Logged by HAProxy as it connected (review 26-12-12, A1), empty for a
    request that reached no server, and absent from a record written before.
    Read leniently: an address that is not one says nothing about the request,
    so it is kept as none rather than refusing the record.
    """

    if not isinstance(address, str) or not address or isinstance(port, bool):
        return None
    if not isinstance(port, int) or not 0 < port < 65536:
        return None
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return None
    return f"[{parsed}]:{port}" if parsed.version == 6 else f"{parsed}:{port}"


#
# A connection that failed before it carried a request (B570, B575): its own
# record, `event: error`, into `connection_error` (migration 0130). Read as
# the requests are - a field HAProxy wrote is required, what a client chose is
# cut to its column - and what the client offered is kept only in the form
# HAProxy writes it, or not at all.
#
OFFERED_VERSIONS = re.compile(r"(?:[0-9A-F]{4}){0,32}")
OFFERED_CIPHER = re.compile(r"[A-Za-z0-9_.,-]*")
MAX_OFFERED_CIPHERS = 8192
#
# At most this many a minute per node are kept (B570, mock v2): a scanner can
# fail thousands of handshakes a minute, and the requests the log is for must
# not be pushed out by them. The rest are counted, per node and minute, in
# `connection_error_minute`, which the page reads to say how many it left out.
#
CONNECTION_ERRORS_PER_MINUTE = 600


def _error_row(cluster: str, node: str, line: bytes, value: dict[str, Any]) -> tuple[Any, ...]:
    def number(name: str, *, low: int, high: int) -> int:
        item = value.get(name)
        if not isinstance(item, int) or isinstance(item, bool) or not low <= item <= high:
            raise CollectorError(f"connection error record {name} is invalid")
        return item

    def text(name: str, maximum: int, *, cut: bool = False) -> str:
        item = value.get(name)
        if cut and isinstance(item, str):
            item = item[:maximum]
        if not isinstance(item, str) or len(item) > maximum or "\0" in item:
            raise CollectorError(f"connection error record {name} is invalid")
        try:
            item.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise CollectorError(f"connection error record {name} is invalid") from exc
        return item

    stamp = number("at", low=0, high=MAX_TIMESTAMP)
    versions = value.get("offered_versions")
    ciphers = value.get("offered_ciphers")
    identity = hashlib.sha256(cluster.encode() + b"\0" + node.encode() + b"\0" + line).digest()
    return (
        identity,
        cluster,
        node,
        datetime.fromtimestamp(stamp, UTC),
        text("client", 64),
        number("client_port", low=0, high=65535),
        text("frontend", 128),
        text("address", 64),
        number("port", low=0, high=65535),
        #
        # The name the client asked for is the client's choice: cut, not refused.
        #
        text("name", 255, cut=True),
        text("error", 128, cut=True),
        number("error_code", low=0, high=65535),
        text("tls_error", 256, cut=True),
        number("handshake_time", low=-1, high=2**31 - 1),
        #
        # -1, no answer sent, as in the traffic log: kept as 0.
        #
        max(number("status", low=-1, high=999), 0),
        _termination(value.get("termination")),
        versions if isinstance(versions, str) and OFFERED_VERSIONS.fullmatch(versions) else "",
        ciphers[:MAX_OFFERED_CIPHERS]
        if isinstance(ciphers, str) and OFFERED_CIPHER.fullmatch(ciphers)
        else "",
    )


_ERROR_COPY = """
copy connection_error
    (event_id, cluster, node, occurred_at, client, client_port, frontend, address, port, name,
     error, error_code, tls_error, handshake_time, status, termination, offered_versions,
     offered_ciphers)
from stdin
"""


def _store_errors(
    connection: psycopg.Connection[Any], target: NodeTarget, rows: list[tuple[Any, ...]]
) -> None:
    """The node's connection errors, at most CONNECTION_ERRORS_PER_MINUTE a minute.

    The count per minute is the table's, read under a row lock, so a minute
    split between two runs is held to the same number; what is not kept is
    counted there too.

    A row stored already is left out before anything is counted (review
    26-12-12, D1): a part read again - the collector stopped between the commit
    and moving its place in the file - counted its repeats as kept, and the
    new errors after them in that minute as not kept. Asked by the table's key.
    What was not kept is not stored, so a part read again counts it twice; that
    number says how many were left out, and is the one that may be high.
    """

    with connection.cursor() as cursor:
        cursor.execute(
            "select occurred_at, event_id from connection_error"
            " where (occurred_at, event_id) in"
            " (select * from unnest(%s::timestamptz[], %s::bytea[]))",
            ([row[3] for row in rows], [row[0] for row in rows]),
        )
        stored = {(at, bytes(event)) for at, event in cursor.fetchall()}
    #
    # And each once: the same record twice in one part was counted twice, and
    # stored once (review 26-12-23, R50).
    #
    fresh = {(row[3], bytes(row[0])): row for row in rows}
    rows = [row for key, row in fresh.items() if key not in stored]
    minutes: dict[datetime, list[tuple[Any, ...]]] = {}
    for row in rows:
        minutes.setdefault(row[3].replace(second=0, microsecond=0), []).append(row)
    kept: list[tuple[Any, ...]] = []
    with connection.cursor() as cursor:
        for minute, listed in sorted(minutes.items()):
            #
            # Made first, so the lock below has a row to hold: `for update`
            # locks nothing for a minute not yet there, and two writers of one
            # would each count from zero. One collector writes a node today
            # (`flock` and a thread a node); this holds without that.
            #
            cursor.execute(
                "insert into connection_error_minute (cluster, node, minute)"
                " values (%s, %s, %s) on conflict do nothing",
                (target.cluster, target.node, minute),
            )
            cursor.execute(
                "select kept from connection_error_minute"
                " where cluster = %s and node = %s and minute = %s for update",
                (target.cluster, target.node, minute),
            )
            found = cursor.fetchone()
            room = max(CONNECTION_ERRORS_PER_MINUTE - (found[0] if found else 0), 0)
            taking = listed[:room]
            cursor.execute(
                "insert into connection_error_minute as counted (cluster, node, minute, kept, dropped)"
                " values (%s, %s, %s, %s, %s)"
                " on conflict (cluster, node, minute) do update"
                " set kept = counted.kept + excluded.kept, dropped = counted.dropped + excluded.dropped",
                (target.cluster, target.node, minute, len(taking), len(listed) - len(taking)),
            )
            kept.extend(taking)
        if kept:
            with cursor.copy(_ERROR_COPY) as copy:
                for row in kept:
                    copy.write_row(row)


#
# What the WAF engine found (migration 0051, B233). Read leniently, unlike the
# fields above: a record is the traffic a site received, and an odd value in
# what the engine said about it is no reason to lose the record. A field that
# is absent - a record from before the engine, or from an object it does not
# see - means nothing was found.
#
WAF_RULE_ID = re.compile(r"[0-9]{6}")
MAX_WAF_RULES = 1024
MAX_WAF_SCORE = 100000


def _waf_rules(item: Any) -> str:
    """Whole six-digit rule IDs only, within the column's bound.

    HAProxy cuts the list at the bound, which can leave half an ID at its end;
    that half, and anything else that is not an ID, is dropped rather than
    stored as one.
    """

    if not isinstance(item, str):
        return ""
    kept: list[str] = []
    length = 0
    for rule in item.split(","):
        if not WAF_RULE_ID.fullmatch(rule):
            continue
        length += len(rule) + (1 if kept else 0)
        if length > MAX_WAF_RULES:
            break
        kept.append(rule)
    return ",".join(kept)


def _waf_score(item: Any) -> int:
    """The anomaly score: a number when the engine answered, empty when it did not."""

    if not isinstance(item, int) or isinstance(item, bool) or item < 0:
        return 0
    return min(item, MAX_WAF_SCORE)


#
# `<object>.p<level>.<uuid>`, as the generator sets it (`<object>.<uuid>` before B557); read only for
# its form here.
#
WAF_ID = re.compile(r"[A-Za-z0-9_.-]{1,96}")
# The blocking level HAProxy writes after the object in the ID (B557), and the
# level CRS tags a rule with.
WAF_LEVEL = re.compile(r"p([1-4])")
# What stands there in virtual patching's ID instead (B628).
VPATCH_LEVEL = "v"
WAF_RULE_LEVEL = re.compile(r"paranoia-level/([1-4])")


def _waf_id(item: Any) -> str:
    """The engine's transaction ID (migration 0052), or empty where there is none."""

    if not isinstance(item, str) or WAF_ID.fullmatch(item) is None:
        return ""
    return item


#
# How the session ended, HAProxy's `%ts` (migration 0106): who ended it, then
# in which state - `--` normally (configuration.txt, "Session state at
# disconnection"). The first letter is lowercase where a side's timeout ran
# out (`cD`, `sH`); those were refused here until 26-12-10 and kept as no
# termination at all (0130 widens the column's check to match). Read as
# leniently as the WAF's fields: a record from before the field, or an odd
# value, is kept with it empty.
#
TERMINATION = re.compile(r"[A-Za-z-][A-Z-]")


def _termination(item: Any) -> str:
    if not isinstance(item, str) or TERMINATION.fullmatch(item) is None:
        return ""
    return item


#
# The request's ID and how the client spoke (migration 0123, B523), read as
# leniently: a record from a node with the older format has none of them, and
# a value out of form is kept as none. The ID's form is the generator's
# (`REQUEST_ID_FORM`); the versions are HAProxy's names, `TLSv1.3` and `2.0`.
#
REQUEST_ID = re.compile(r"[A-Za-z0-9._:=+/-]{1,128}")
TLS_VERSION = re.compile(r"[A-Za-z0-9.]{1,16}")
HTTP_VERSION = re.compile(r"[0-9][.][0-9]")


def _matching(form: re.Pattern[str], item: Any) -> str:
    if not isinstance(item, str) or form.fullmatch(item) is None:
        return ""
    return item


#
# The column's own bound (migration 0050). A longer value is no rule this
# installation wrote.
#
MAX_RULE_LENGTH = 160

_TRAFFIC_COPY = """
copy traffic_log
    (event_id, cluster, node, occurred_at, request_number, client, method, host,
     path, frontend, backend, server, status, request_time, queue_time,
     connect_time, response_time, total_time, bytes, rule, waf_rules, waf_score, waf_id,
     termination, request_id, tls, http, server_address)
from stdin
"""


def _passed_line_end(stream: Any) -> bool:
    """Read past the end of the current line; False, with nothing passed, at end of file first."""

    start = stream.tell()
    while block := stream.readline(64 * 1024):
        if block.endswith(b"\n"):
            return True
    stream.seek(start)
    return False


def _ingest_part(
    config: CollectorConfig,
    connection: psycopg.Connection[Any],
    target: NodeTarget,
    part: Path,
    window: tuple[datetime, datetime] | None = None,
    error_window: tuple[datetime, datetime] | None = None,
) -> int:
    """Import one staging part, and answer how many records it had to skip.

    A record outside `window`, the moments the partitions take, is skipped as
    an unreadable one is: offered, it would have the whole batch refused. A
    connection error is held to `error_window`, its own table's (B570).
    """

    metadata = _regular(part)
    checkpoint = _database_checkpoint(config, part)
    offset = _checkpoint_offset(checkpoint, size=metadata.st_size)
    rows: list[tuple[Any, ...]] = []
    errors: list[tuple[Any, ...]] = []
    end = offset
    skipped = 0

    def write() -> None:
        #
        # Both kinds before the checkpoint moves past them: a checkpoint ahead
        # of a record never written loses it for good.
        #
        if rows:
            with connection.cursor() as cursor, cursor.copy(_TRAFFIC_COPY) as copy:
                for row in rows:
                    copy.write_row(row)
        if errors:
            _store_errors(connection, target, errors)
        connection.commit()
        _replace(checkpoint, f"{end}\n".encode(), 0o600)
        rows.clear()
        errors.clear()

    with part.open("rb") as stream:
        stream.seek(offset)
        while line := stream.readline(MAX_RECORD_BYTES + 1):
            if not line.endswith(b"\n") and len(line) > MAX_RECORD_BYTES:
                #
                # Longer than any record, so not a record the writer is half
                # way through but one no schema here describes (review
                # 2026-10-03, F3). Read on to its end a block at a time, so
                # memory stays bounded however long it is, and count it as
                # skipped like any other unreadable line. Without its newline
                # yet it is still being written: wait for it from its start.
                #
                if not _passed_line_end(stream):
                    break
                skipped += 1
                end = stream.tell()
                continue
            if not line.endswith(b"\n"):
                #
                # The open day is still being written to. A final line without
                # its newline is the writer half way through a record, not
                # damage: stop before it and take it on the next run, when it is
                # whole. Treating it as an error stopped the import of the day
                # that is actually accumulating.
                #
                break
            try:
                kind, row = _record_row(target.cluster, target.node, line[:-1])
                if kind == "error":
                    if _within_window(row, error_window):
                        errors.append(row)
                    else:
                        skipped += 1
                elif _within_window(row, window):
                    rows.append(row)
                else:
                    skipped += 1
            except CollectorError:
                #
                # One unreadable record must not stop a hundred thousand good
                # ones, and stopping would be permanent rather than momentary:
                # the checkpoint never advances past the record that raised, so
                # every later run reaches the same line and fails again. The
                # mirror legitimately holds lines this schema does not describe -
                # the route's own probe record carries no timestamp, and an
                # rsyslog restart can cut a line in half. Count them, step over
                # them, and say how many in the run's output.
                #
                skipped += 1
            end = stream.tell()
            if len(rows) + len(errors) >= DATABASE_BATCH_ROWS:
                write()
        if rows or errors:
            write()
        elif end > offset:
            #
            # Nothing to commit, but the reader did move: a tail of records this
            # schema cannot use. The checkpoint still has to pass them, or the
            # next run reads and rejects exactly the same bytes forever.
            #
            _replace(checkpoint, f"{end}\n".encode(), 0o600)
    return skipped


def _database_days(
    connection: psycopg.Connection[Any], table: str = "traffic_log"
) -> frozenset[str]:
    """The days the database can still store, asked of the database itself.

    The mirror deliberately keeps files for longer than the database keeps rows:
    after a restore it is the only thing left to replay from. The two windows
    are therefore different on purpose, and the collector must not offer a row
    the database has no partition for - PostgreSQL refuses the whole batch with
    `no partition of relation "traffic_log" found for row`, which fails the
    import for every node, not just the day that is out of range.

    Asked rather than configured: this is a fact about what exists, not a policy
    to keep in step. `[traffic_logs].retention_days` can change on the platform
    without anything here being told, and the next run simply reads the new
    horizon.

    `waf_match` (0052) is partitioned the same way and asked the same thing.
    """

    with connection.cursor() as cursor:
        cursor.execute(
            "select right(child.relname, 8) from pg_inherits "
            "join pg_class child on child.oid = pg_inherits.inhrelid "
            "join pg_class parent on parent.oid = pg_inherits.inhparent "
            "where parent.relname = %s "
            "and child.relname ~ ('^' || %s || '_[0-9]{8}$')",
            (table, table),
        )
        days = frozenset(str(row[0]) for row in cursor.fetchall())
    if not days:
        #
        # Loud rather than quiet. No partitions at all means the schema is not
        # what this collector was built against, and skipping every part would
        # look exactly like a quiet week of traffic.
        #
        raise CollectorError(f"the database holds no {table} partitions")
    return days


def _database_window(
    connection: psycopg.Connection[Any], table: str = "traffic_log"
) -> tuple[datetime, datetime] | None:
    """The first and last moment the partitions take, from their bounds rather than their names.

    A partition named for a day holds that day in the server's time zone, and
    the collector names days in UTC: west of UTC a match at 03:00Z on the
    oldest day belongs to the partition before it, which is gone, and
    PostgreSQL refused the whole batch for it (review 2026-10-22, 3-4). The
    bounds carry their offset, so they are absolute whatever the zone.
    """

    with connection.cursor() as cursor:
        cursor.execute(
            r"""
            select min((regexp_match(bound, $$FROM \('([^']+)'\)$$))[1]::timestamptz),
                   max((regexp_match(bound, $$TO \('([^']+)'\)$$))[1]::timestamptz)
              from (select pg_get_expr(child.relpartbound, child.oid) as bound
                      from pg_inherits
                      join pg_class child on child.oid = pg_inherits.inhrelid
                      join pg_class parent on parent.oid = pg_inherits.inhparent
                     where parent.relname = %s) as partitions
            """,
            (table,),
        )
        found = cursor.fetchone()
    if found is None or found[0] is None or found[1] is None:
        return None
    return found[0], found[1]


def _within_window(row: tuple[Any, ...], window: tuple[datetime, datetime] | None) -> bool:
    """Whether a row's moment - its fourth column - is one a partition takes."""

    return window is None or window[0] <= row[3] < window[1]


def _within_margin(day: str, days: frozenset[str]) -> bool:
    """Whether a staging day is the margin the mirror keeps below the oldest partition."""

    try:
        oldest = datetime.strptime(min(days), "%Y%m%d").date()
        part_day = datetime.strptime(day, "%Y-%m-%d").date()
    except ValueError:
        return False
    return oldest - timedelta(days=MIRROR_MARGIN_DAYS) <= part_day < oldest


def _mirror_window(config: CollectorConfig, *, now: datetime) -> int:
    """How many days the manager keeps, taken from what the database keeps.

    Three windows is two too many. B125 gave the node and the manager fourteen
    days each, because the mirror was then the store and that was the product's
    history. The database took that role with its own, configurable, retention,
    and the manager's copy was never revisited: it went on holding a week of
    records nothing could read and nothing could import, growing with traffic on
    the volume that has to be sized for it.

    So the window is derived rather than configured, from the same fact the
    import already asks for - which day partitions exist. One margin day is kept
    deliberately: the mirror is the only thing left to replay from if the
    database is restored, and a boundary that lines up exactly would lose the
    oldest day to the clock.

    The node keeps its own fourteen. Those cost the node's disk rather than this
    one, and they are the headroom that makes raising the database's retention a
    setting rather than a hole in the history.
    """

    try:
        with psycopg.connect(
            f"dbname={config.database} host={config.database_socket}"
        ) as connection:
            days = _database_days(connection)
    except (psycopg.Error, CollectorError):
        #
        # Mirroring must not stop because the database is unreachable: fetching
        # is the part that cannot be caught up later, since the node drops its
        # own day files on its own schedule. Fall back to the wider window - the
        # safe direction - and let the import phase report the failure.
        #
        return RETENTION_DAYS
    today = now.astimezone(UTC).date()
    past = sum(1 for day in days if day <= f"{today:%Y%m%d}")
    return min(RETENTION_DAYS, max(1, past) + MIRROR_MARGIN_DAYS)


def _database_reason(exc: psycopg.Error) -> str:
    """Why PostgreSQL refused, for the collector's log (review 2026-10-04 F6).

    The primary message and the SQLSTATE: 26-10-03 a refused batch said only
    "database import failed", and the constraint that refused it was in
    PostgreSQL's own log. Never the DETAIL, which quotes the refused row - a
    requester's text. A connection that failed before any server message has
    only its own first line, which names the socket and nothing secret.
    """

    message = exc.diag.message_primary or (str(exc).splitlines() or [""])[0]
    state = f" ({exc.sqlstate})" if exc.sqlstate else ""
    return f"{message[:300]}{state}"


def _ingest_database(
    config: CollectorConfig,
    *,
    hold_day: date | None = None,
    hold_nodes: set[tuple[str, str]] | frozenset[tuple[str, str]] = frozenset(),
    counts: dict[tuple[str, str, str], int] | None = None,
) -> tuple[int, int, dict[NodeTarget, str]]:
    """Import every staging part, and answer what it skipped: records, parts, failed nodes.

    The part of `hold_day` of each node in `hold_nodes` is left where it is, to be
    imported when the mark goes or the day is over.
    `counts` is told how many records each node's day stepped over (T06).

    A part that cannot be imported stops its own node and no other: the nodes
    after it in the list are imported as usual, and the failed node is answered
    with the reason, for the caller to report. Only a database that cannot be
    reached or asked at all stops the whole import.
    """

    skipped = 0
    expired = 0
    failed: dict[NodeTarget, str] = {}
    try:
        with psycopg.connect(
            f"dbname={config.database} host={config.database_socket}", autocommit=False
        ) as connection:
            days = _database_days(connection)
            window = _database_window(connection)
            error_window = _database_window(connection, "connection_error")
            for target in config.nodes:
                prefix = f"{target.cluster}--{target.node}--"
                for part in sorted(file_state.glob(config.staging, f"{prefix}*.jsonl")):
                    day = part.name[len(prefix) : -len(".jsonl")]
                    if (
                        hold_day is not None
                        and day == hold_day.isoformat()
                        and (target.cluster, target.node) in hold_nodes
                    ):
                        continue
                    if day.replace("-", "") not in days:
                        #
                        # The margin day the mirror keeps on purpose (see
                        # `_mirror_window`) is not an anomaly and is not
                        # counted; saying so every minute would drown the day
                        # it is one - a part older than that, or newer than any
                        # partition, which the retention timer should have made.
                        #
                        if not _within_margin(day, days):
                            expired += 1
                        continue
                    try:
                        stepped = _ingest_part(
                            config, connection, target, part, window, error_window
                        )
                        skipped += stepped
                        if counts is not None and stepped:
                            key = (target.cluster, target.node, day)
                            counts[key] = counts.get(key, 0) + stepped
                    except psycopg.Error as exc:
                        failed[target] = f"database import failed: {_database_reason(exc)}"
                    except CollectorError as exc:
                        failed[target] = f"database import failed: {exc}"
                    except (OSError, ValueError) as exc:
                        # A UnicodeError is a ValueError: COPY could not encode a value.
                        failed[target] = f"database import failed: {type(exc).__name__}"
                    if target in failed:
                        with contextlib.suppress(psycopg.Error):
                            connection.rollback()
                        break
    except psycopg.Error as exc:
        raise CollectorError(f"database import failed: {_database_reason(exc)}") from exc
    return skipped, expired, failed


#
# The WAF engine's own log, rule by rule (Fas 21, B234-B236). Each node keeps it
# in a journal namespace that the traffic log's forced command reads after a
# journald cursor (`waf <cursor>`, or `waf -` from the oldest entry). Unlike the
# traffic log there is no staging copy: the node's journal is the buffer, and
# the cursor is a database position - written only after the rows it covers
# are committed, so a failed import fetches the same lines again and the
# duplicate trigger passes over what was already stored.
#
# Only with a database. The rows exist for the WAF page, which reads nothing
# else, and a mirror-only installation has no page to read them.
#
WAF_CURSOR = re.compile(r"[A-Za-z0-9=;_-]{1,512}")
WAF_MATCHED_PREFIX = "Matched Data: "
WAF_MATCHED_WITHIN = " found within "
WAF_MATCHED_VARS = "MATCHED_VARS:"
#
# A chain's last link may read a variable the rule (931130) or a counter
# named after the member, `rfi_parameter_%{MATCHED_VAR_NAME}`:
# `TX:rfi_parameter_ARGS:b`, `TX:hc331130_v0_ARGS:b`, all in lower case from an
# engine before 0.9.2. The member is what stands after the name's own words, a
# collection of `WAF_KEYED_FIELDS` and its key, with the collection in the case
# the rule set writes it (a key is matched without case).
#
_WAF_NAMED_AFTER = re.compile(
    r"TX:[a-z0-9]+(?:_[a-z0-9]+)*?_(?=(?i:"
    + "|".join(sorted((c.lower() for c in WAF_KEYED_FIELDS), key=len, reverse=True))
    + "):)"
)
#
# The name before the first `=` in `<field>=<value>` (a variable of the rule
# set: upper case, `_` between words, and a key after `:`).
#
WAF_NAMED_VALUE = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*(?::[^=]*)?")
MAX_WAF_FIELD = 256
MAX_WAF_DOUBLED = 2048
MAX_WAF_MATCHED = 1024
MAX_WAF_PATH = 2048
WAF_CLIENT = re.compile(r"[0-9A-Fa-f.:]{2,64}")
#
# A value the rule set found in a part of the request that carries a
# credential is not kept (review 26-12-12, S1): the rule, the field, the path
# and the count say what was matched, and the value would put a password or a
# session in the manager's database, the WAF page and the API. The node's own
# journal still has it; Coraza has no way to leave it out there.
#
WAF_MASKED = "(masked)"
WAF_SECRET_HEADERS = frozenset({"authorization", "proxy-authorization", "cookie", "set-cookie"})
#
# `pwd` and `pass` count as a whole name only: `user_pass` and `pass` do, `passage` does not.
#
WAF_SECRET_NAME = re.compile(
    r"passw(or)?d|passphrase|token|secret|api[-_]?key|(?:^|[^A-Za-z0-9])(?:pwd|pass)(?:$|[^A-Za-z0-9])",
    re.IGNORECASE,
)
#
# Where the value is the request's own text, a `name=value` in it is masked
# where the name says it holds a credential, and the rest of the match is
# kept (26-12-13, GC-01): a query string, a URI, a request line, a body, a
# `Referer` or any other header, the value of an argument that is itself a URL.
# Every collection a rule can name (`waf_field`) is on this list, so one added
# there is tried by the test.
#
WAF_RAW_FIELDS = (
    *WAF_KEYLESS_FIELDS,
    *(f"{collection}:x" for collection in WAF_KEYED_FIELDS),
    "REQUEST_HEADERS:Referer",
)
# A `%XX` is part of a name unless it spells a delimiter (& ; = ? / # space quotes), once or
# twice encoded: `pass%77ord=` names `password`, `a%26password%3D` is `a`, then `password=`.
_WAF_DELIMITER = r"(?:25)*(?:26|3[Bb]|3[Dd]|3[Ff]|2[Ff]|23|20|22|27)"
_WAF_TOKEN = rf"(?:[A-Za-z0-9_.\-\[\]+]|%(?!{_WAF_DELIMITER})[0-9A-Fa-f]{{2}})"
_WAF_NAME_TOKENS = 1024
# A name is a run of tokens (at most `_WAF_NAME_TOKENS`), then `=` or `%3D`, then at least one value
# character. Each part is found on its own so that no start is tried inside a run already read to its
# end: one attempt per start cost up to 1024 characters of work per character of the text.
_WAF_RUN = re.compile(rf"{_WAF_TOKEN}+")
_WAF_START = re.compile(r"(?<!%)(?<!%[0-9A-Fa-f])")
_WAF_TERMINATOR = re.compile(r"=|%(?:25)*3[Dd]")
_WAF_VALUE_CHAR = re.compile(r"[^&;\s%]|%(?!(?:25)*(?:26|3[Bb]|20))")
_WAF_VALUE = re.compile(r"(?:[^&;\s%]|%(?!(?:25)*(?:26|3[Bb]|20)))+")
_WAF_JSON_ASSIGNMENT = re.compile(
    r"(?P<quote>[\"'])(?P<name>[^\"'\\]{1,1024})(?P=quote)(?P<colon>\s*:\s*)"
    r"(?P<value>\"(?:[^\"\\]|\\.)*(?:\"|$)|[^,}\]\s]+)"
)
MAX_WAF_MICROSECONDS = MAX_TIMESTAMP * 1_000_000


@dataclass(frozen=True, slots=True)
class WafPage:
    cursor: str
    reset: bool
    rows: tuple[tuple[Any, ...], ...]
    skipped: int
    #
    # Whether the journal holds more after this page: the findings stored are
    # then not all there are, whatever this run managed (review 26-12-23, R46).
    #
    eof: bool = True

    @property
    def outcome(self) -> str:
        return "ok" if self.eof and not self.reset else "behind"


WafFetch = Callable[[NodeTarget, str], bytes]


def ssh_fetch_waf(config: CollectorConfig, target: NodeTarget, cursor: str) -> bytes:
    try:
        code, stdout, _stderr = _bounded_ssh(_ssh_argv(config, target, f"waf {cursor}"))
    except OSError as exc:
        raise SSHError(f"cannot run SSH request: {exc}") from exc
    if code == 64:
        #
        # 64 is the reader's answer to a request it does not know: a node
        # bundle from before the WAF journal - installed by mistake, or rolled
        # back to - or a request this collector got wrong. A failure either
        # way, and not one to tolerate: the node's matches would be missing
        # from the WAF page while every run looked fine, and an empty page is
        # what is read before an object leaves `log`. Nodes get the package
        # before the manager gets this collector, so no rollout passes here.
        #
        raise SSHError(
            "the node refused the WAF request (exit 64): its node package is older than "
            "this collector"
        )
    if code != 0:
        raise SSHError(f"SSH request failed with exit {code}")
    return stdout


def _waf_cursor_path(config: CollectorConfig, target: NodeTarget) -> Path:
    return config.staging / f".{target.cluster}--{target.node}.waf-cursor"


def _waf_cursor(config: CollectorConfig, target: NodeTarget) -> str:
    """Where the node's journal was last imported to; `-` for its start."""

    path = _waf_cursor_path(config, target)
    if not file_state.exists(path) and not file_state.is_symlink(path):
        return "-"
    raw = _read_small_file(path, 1024)
    try:
        cursor = raw.decode("ascii").strip()
    except UnicodeError:
        return "-"
    #
    # A cursor this collector did not write is no position at all. Starting
    # over costs one read of the node's journal and stores nothing twice.
    #
    return cursor if WAF_CURSOR.fullmatch(cursor) else "-"


def _storable(text: str, maximum: int) -> str:
    """Text a PostgreSQL text column takes: no NUL, and nothing UTF-8 cannot encode.

    JSON can spell a lone surrogate (`\\ud800`), which `json.loads` hands on
    and COPY then cannot encode - an error outside everything the import
    catches. Neither the engine nor the reader writes one; this does not rely
    on it.
    """

    return text.replace("\0", "").encode("utf-8", "replace").decode("utf-8")[:maximum]


#
# What a rule that judges collected pairs writes (`crs.COLLECTED`), each pair
# the member and the two sides of a comparison in it: 942133 numbers them and
# names the one it found, 942134 lists them.
#   `Matched Data: TX:942130_pair_1_x in pairs: #0 ARGS:a 1/2 #1 ARGS:b x/x`
#   `Matched Data: pairs: ARGS:a 1/1 ARGS:b x/y`
#
_WAF_JUDGED = re.compile(r"Matched Data: (?:TX:942130_pair_([0-9]{1,6})_\w* in )?pairs: ")
_WAF_PAIR = re.compile(r"(\w+)/(\w+)")


def _collected_pair(text: str) -> tuple[str, str]:
    """The field and the comparison a judging rule found, or neither where the text does not settle it.

    Read word by word, once: a member, then its pair (with the number ahead in
    942133's). A parameter's name is the requester's: one with a blank in it
    breaks the order and gives no field, and one that keeps it cannot be told
    from two members, so the value is masked where any word of the text names
    a credential. What else the request compared is no finding and not kept.
    """

    found = _WAF_JUDGED.match(text)
    if found is None:
        return "", ""
    words = text[found.end() :].split(" ")
    size = 2 if found[1] is None else 3
    if len(words) % size:
        return "", ""
    judged: set[tuple[str, str]] = set()
    for at in range(0, len(words), size):
        pair = _WAF_PAIR.fullmatch(words[at + size - 1])
        if pair is None or (size == 3 and words[at] != f"#{at // size}"):
            return "", ""
        equal = pair[1] == pair[2]
        if (found[1] is None and not equal) or (
            found[1] is not None and equal and at // size == int(found[1])
        ):
            judged.add((words[at + size - 2], pair[0]))
    if len({name for name, _ in judged}) != 1:
        return "", ""
    field, value = _waf_field_and_value(*min(judged))
    return field, WAF_MASKED if _secret_name(text) else value


def _waf_data(item: Any, rule: int = 0) -> tuple[str, str]:
    """The field and the value out of a rule's log data, as far as they can be told.

    The rule set writes the field in one of two forms. Most attack rules write
    `Matched Data: <match> found within <field>: <value>` (a few leave out the
    prefix: `Invalid Cache-Control value in request found within ...`), and
    every part after the fixed text is the requester's own: the first
    ` found within ` is taken, and the field ends at the first `: ` after it;
    a request built to say otherwise can move where the split falls, which
    changes what the page shows and nothing else. The other form is
    `<field>=<value>` (920272's `REQUEST_URI_RAW=...`, and the text the
    generator gives a rule that names no field, B601), where the field is
    what stands before the first `=`. A chain's last link names its field as
    `MATCHED_VARS:ARGS:c`, and the prefix is not part of the field. The
    field is kept only where an exception could name it (`waf_field`), so it
    is never more than a suggestion the model checks again. Data in any other
    form is the value, with no field.

    What the generator writes (a counter, and a rule it gives log text) is
    `<field>=<field>=<value>`: a name can hold an `=` (`a%3Db`, a JSON key),
    so the field is the name before an `=` only when what follows is the same
    name and `=`, and the text is read at more than one such `=` as no field
    at all (B602). A rule set's own `<field>=<value>` and `found within` give
    no such proof: a name with an `=` or a `: ` in it is read as the shorter
    name before it.
    """

    if not isinstance(item, str):
        return "", ""
    if rule in COLLECTED:
        return _collected_pair(item)
    doubled = _doubled_name(item)
    if doubled is not None:
        if doubled[0]:
            return _waf_field_and_value(*doubled)
        #
        # Read as no field, but a value is masked where any name the text may
        # be the doubled form of carries a credential (S1).
        #
        if any(_secret_field(_member_name(name)) for name in _doubled_candidates(item)):
            return "", WAF_MASKED
        return "", _kept_text(item)
    #
    # The `=` form first: its name is a variable's, which has no space in it,
    # so what a requester writes after it cannot be taken for the other form.
    #
    name, separator, value = item.partition("=")
    name = name.removeprefix(WAF_MATCHED_VARS)
    if (
        separator
        and WAF_NAMED_VALUE.fullmatch(name) is not None
        and (":" in name or "_" in name or waf_field(name))
    ):
        return _waf_field_and_value(name, value)
    within = item.find(WAF_MATCHED_WITHIN)
    if within >= 0:
        name, separator, value = item[within + len(WAF_MATCHED_WITHIN) :].partition(": ")
        if separator:
            return _waf_field_and_value(name.removeprefix(WAF_MATCHED_VARS), value)
    return "", _kept_text(item)


def _doubled_name(item: str) -> tuple[str, str] | None:
    """The name and the value of `<name>=<name>=<value>`; ("", "") for more than one reading; None if it is not that form.

    A name over `MAX_WAF_DOUBLED` is no field an exception can hold, and the
    requester's text is unbounded, so it is not looked for at length; but a
    text that may bear one is read as no field, never as a shorter name
    inside it (`_long_doubled_names`).
    """

    if _long_doubled_names(item):
        return "", ""
    found = _short_doubled_at(item)
    if not found:
        return None
    if len(found) > 1:
        return "", ""
    return item[: found[0]], item[2 * found[0] + 2 :]


def _short_doubled_at(item: str) -> list[int]:
    """Where a name of at most `MAX_WAF_DOUBLED` characters ends, for every reading of `item`."""

    return [
        at
        for at, character in enumerate(item[: MAX_WAF_DOUBLED + 1])
        if (
            character == "="
            and at
            and 2 * at + 1 < len(item)
            and item[at + 1] == item[0]
            and item.startswith(item[:at] + "=", at + 1)
        )
    ]


def _doubled_candidates(item: str) -> list[str]:
    """Every name `item` may be the doubled form of, for a text read as no field.

    A value is masked where any of them carries a credential (S1): what the
    text says it is cannot be told, so it is treated as any of them.
    """

    return [item[:at] for at in _short_doubled_at(item)] + _long_doubled_names(item)


def _long_doubled_names(item: str) -> list[str]:
    """The names over `MAX_WAF_DOUBLED` that `item` may be `<name>=<name>=<value>` with.

    Only a text of more than twice that can. The candidates are the `=` that
    begin a repeat of the text's own start; a check that is costly for a text
    built to make it so is given up after a few, and then every one tried may.
    """

    if len(item) <= 2 * MAX_WAF_DOUBLED + 2:
        return []
    start = item[:32]
    names: list[str] = []
    tried = 0
    at = item.find("=", MAX_WAF_DOUBLED + 1)
    while at != -1 and 2 * at + 1 < len(item):
        if item.startswith(start, at + 1):
            tried += 1
            if tried > 16:
                return [*names, item[:at]]
            if item.startswith(item[:at] + "=", at + 1):
                names.append(item[:at])
        at = item.find("=", at + 1)
    return names


def _member_name(name: str) -> str:
    """The member of a request a name in the log is: the prefix of a chain's variable and of `MATCHED_VARS:` is not part of it."""

    name = name.removeprefix(WAF_MATCHED_VARS)
    after = _WAF_NAMED_AFTER.match(name)
    if after is None:
        return name
    collection, separator, key = name[after.end() :].partition(":")
    return f"{collection.upper()}{separator}{key}"


def _waf_field_and_value(name: str, value: str) -> tuple[str, str]:
    """A named field a rule matched in, and its value, masked where the name says it carries a credential."""

    name = _member_name(name)
    field = name if len(name) <= MAX_WAF_FIELD and waf_field(name) else ""
    return field, WAF_MASKED if _secret_field(name) else _kept_text(value)


def _kept_text(value: str) -> str:
    """The requester's text as it is stored: a secret's value masked, then bounded (GC-01).

    Masked before it is cut, so a value the bound would have cut in two is not
    left half in view.
    """

    return _storable(mask_assignments(value.replace("\0", "")), MAX_WAF_MATCHED)


def _secret_name(name: str) -> bool:
    """Whether a name in the request's text says it holds a credential, as it is written or decoded."""

    for _ in range(3):
        if WAF_SECRET_NAME.search(name) is not None:
            return True
        decoded = urllib.parse.unquote(name)
        if decoded == name:
            return False
        name = decoded
    return WAF_SECRET_NAME.search(name) is not None


def _name_start(text: str, begin: int, end: int) -> int | None:
    """Where the name in the run `text[begin:end]` starts: the first start the rule allows.

    The earliest token boundary at most `_WAF_NAME_TOKENS` tokens before `end` whose
    look-behind holds (a name does not start straight after `%` or `%X`).
    """

    start = begin
    if end - begin > _WAF_NAME_TOKENS:
        start = end
        for _ in range(_WAF_NAME_TOKENS):
            if start <= begin:
                break
            start -= 3 if start - 3 >= begin and text[start - 3] == "%" else 1
    while start < end and _WAF_START.match(text, start) is None:
        start += 3 if text[start] == "%" else 1
    return start if start < end else None


def _assignments(text: str) -> Iterator[tuple[str, int]]:
    """Each `name=value` of `text` as (name, where its value starts), left to right.

    A value is read only when its name is wanted, and a run of name characters
    is read once, so the work is one pass over the text (review 26-12-15, F-5).
    """

    position = 0
    while (run := _WAF_RUN.search(text, position)) is not None:
        begin, end = run.span()
        position = end
        terminator = _WAF_TERMINATOR.match(text, end)
        if terminator is None or _WAF_VALUE_CHAR.match(text, terminator.end()) is None:
            continue
        start = _name_start(text, begin, end)
        if start is None:
            continue
        position = terminator.end()
        yield text[start:end], position


def mask_assignments(text: str) -> str:
    """`text` with the value of each `name=value` (and `"name": value`) whose name is secret masked.

    The separators are `&`, `;` and white space, `=` may be written `%3D`, and
    the name may be percent-encoded; the rest of the text is left as it was.
    """

    #
    # The value is a look-ahead, so a value that is itself a URL (`next=/a?token=x`)
    # is looked through as well as the name before it.
    #
    pieces: list[str] = []
    taken = 0
    for name, start in _assignments(text):
        if start >= taken and _secret_name(name):
            value = _WAF_VALUE.match(text, start)
            end = value.end() if value is not None else start
            pieces.append(text[taken:start])
            pieces.append(WAF_MASKED)
            taken = end
    text = "".join(pieces) + text[taken:]

    def document(found: re.Match[str]) -> str:
        if not _secret_name(found["name"]):
            return found[0]
        quote = found["quote"] if found["value"][:1] in "\"'" else ""
        return f"{found['quote']}{found['name']}{found['quote']}{found['colon']}{quote}{WAF_MASKED}{quote}"

    return _WAF_JSON_ASSIGNMENT.sub(document, text)


def _secret_field(name: str) -> bool:
    """Whether the rule set's field is a part of the request that carries a credential (S1).

    A header that authenticates or carries a session, any cookie, and a header
    or an argument whose name says it holds a password, a token, a secret or
    an API key. Read from the name as the rule set writes it
    (`REQUEST_HEADERS:Authorization`, `ARGS:password`), whether or not an
    exception could name it.
    """

    collection, _, key = name.partition(":")
    collection = collection.upper()
    if collection.startswith("REQUEST_COOKIES"):
        return not collection.endswith("_NAMES")
    if collection.startswith("REQUEST_HEADERS") and not collection.endswith("_NAMES"):
        return key.lower() in WAF_SECRET_HEADERS or WAF_SECRET_NAME.search(key) is not None
    if collection.startswith("ARGS") and not collection.endswith("_NAMES"):
        return WAF_SECRET_NAME.search(key) is not None
    return False


def _waf_row(cluster: str, node: str, at: int, cursor: str, message: str) -> tuple[Any, ...] | None:
    """One `waf_match` row, None for a line that is no match, or CollectorError.

    The engine logs more than matches - starting, reloading, its own errors -
    and those are not rows. A match is: what the rule set reports, the object
    taken from the transaction ID HAProxy gave the engine (`<object>.p<level>.<uuid>`),
    and the time journald received the line, which no requester writes.

    The ID also names the object's blocking level as it was for the request
    (`<object>.p<level>.<uuid>`, B557). A match of a rule tagged with a higher
    level was observed, not counted towards a refusal, and is kept as such;
    an ID without the level is from before, when nothing was observed.

    A match of a virtual patch (`<object>.v.<uuid>`, B628) is kept by the
    patch's name, with 0 for the rule: the number is a digest of the rule's
    text, another one after every change of it. The installation's own rules
    (1900xx) run in that engine too and are kept as in the other.
    """

    try:
        value = node_ssh.parse_json(message)
    except ValueError:
        return None
    match = value.get("match") if isinstance(value, dict) else None
    if not isinstance(match, dict):
        return None
    request_id = match.get("unique_id")
    if not isinstance(request_id, str) or WAF_ID.fullmatch(request_id) is None:
        raise CollectorError("WAF match unique_id is invalid")
    name, dot, rest = request_id.partition(".")
    if not dot or OBJECT_NAME.fullmatch(name) is None:
        raise CollectorError("WAF match names no object")
    marker = rest.partition(".")[0]
    patch = _patch_name(match.get("tags")) if marker == VPATCH_LEVEL else ""
    rule = 0
    if not patch:
        numbered = match.get("rule_id")
        if (
            not isinstance(numbered, int)
            or isinstance(numbered, bool)
            or not 1 <= numbered <= 999999
        ):
            raise CollectorError("WAF match rule_id is invalid")
        rule = numbered
    #
    # The score crossing its threshold, and the report of every score: the
    # traffic record already carries both, and neither is a finding to allow.
    #
    if rule // 1000 in WAF_DECIDING_RULES:
        return None
    level = WAF_LEVEL.fullmatch(marker)
    observed = level is not None and _rule_level(match.get("tags")) > int(level.group(1))
    if not 0 <= at <= MAX_WAF_MICROSECONDS:
        raise CollectorError("WAF match time is invalid")
    field, matched = _waf_data(match.get("data"), rule)
    uri = match.get("uri")
    path = _storable(uri.partition("?")[0], MAX_WAF_PATH) if isinstance(uri, str) else ""
    #
    # The address HAProxy handed the engine (`src-ip=src`), not text from the
    # request; anything that is not the form of one is not kept.
    #
    client = match.get("client")
    if not isinstance(client, str) or WAF_CLIENT.fullmatch(client) is None:
        client = ""
    seconds, microseconds = divmod(at, 1_000_000)
    return (
        hashlib.sha256(f"{cluster}\0{node}\0{cursor}".encode()).digest(),
        cluster,
        node,
        datetime.fromtimestamp(seconds, UTC).replace(microsecond=microseconds),
        request_id,
        name,
        rule,
        field,
        matched,
        path,
        client,
        patch,
        observed,
    )


def _patch_name(tags: object) -> str:
    """The virtual patch a rule belongs to, by the tag the converter holds every rule to; empty for none."""

    if not isinstance(tags, list):
        return ""
    for tag in tags:
        if isinstance(tag, str) and tag.startswith(VPATCH_TAG):
            name = tag.removeprefix(VPATCH_TAG)
            if PATCH_NAME.fullmatch(name) is not None:
                return name
    return ""


def _rule_level(tags: object) -> int:
    """The paranoia level the rule set tags a rule with, 0 where it says none."""

    if not isinstance(tags, list):
        return 0
    found = (WAF_RULE_LEVEL.fullmatch(tag) for tag in tags if isinstance(tag, str))
    return max((int(m.group(1)) for m in found if m is not None), default=0)


def _parse_waf_response(raw: bytes, target: NodeTarget) -> WafPage:
    try:
        header_line, payload = raw.split(b"\n", 1)
    except ValueError as exc:
        raise ProtocolError("node WAF response has no header") from exc
    if len(header_line) > MAX_HEADER_BYTES:
        raise ProtocolError("node WAF response header is too large")
    try:
        header = node_ssh.parse_json(header_line)
    except ValueError as exc:
        raise ProtocolError("node WAF response header is not JSON") from exc
    if not isinstance(header, dict) or set(header) != {"cursor", "eof", "reset", "sent"}:
        raise ProtocolError("node WAF response header has unexpected or missing fields")
    cursor, sent = header["cursor"], header["sent"]
    if not isinstance(cursor, str) or (cursor and WAF_CURSOR.fullmatch(cursor) is None):
        raise ProtocolError("node WAF response cursor is invalid")
    if not isinstance(header["eof"], bool) or not isinstance(header["reset"], bool):
        raise ProtocolError("node WAF response flags are invalid")
    if not isinstance(sent, int) or isinstance(sent, bool) or sent < 0:
        raise ProtocolError("node WAF response sent is invalid")
    if payload and not payload.endswith(b"\n"):
        raise ProtocolError("node WAF response ends in a partial record")
    lines = payload.splitlines()
    if sent != len(lines):
        raise ProtocolError("node WAF response record count is invalid")
    if header["reset"] and (sent or cursor):
        raise ProtocolError("node WAF reset response is inconsistent")
    rows: list[tuple[Any, ...]] = []
    skipped = 0
    for line in lines:
        try:
            record = node_ssh.parse_json(line)
        except ValueError as exc:
            raise ProtocolError("node WAF record is not JSON") from exc
        if not isinstance(record, dict) or set(record) != {"at", "cursor", "message"}:
            raise ProtocolError("node WAF record has unexpected or missing fields")
        at, position, message = record["at"], record["cursor"], record["message"]
        if (
            not isinstance(at, int)
            or isinstance(at, bool)
            or not isinstance(position, str)
            or WAF_CURSOR.fullmatch(position) is None
            or not isinstance(message, str)
        ):
            raise ProtocolError("node WAF record is invalid")
        #
        # The record's frame is the reader's, so a fault in it is the
        # protocol's; the message inside is the engine's, about a requester's
        # text, and one that cannot be stored is stepped over and counted -
        # as an unusable traffic record is - rather than stopping the node.
        #
        try:
            row = _waf_row(target.cluster, target.node, at, position, message)
        except CollectorError:
            skipped += 1
            continue
        if row is not None:
            rows.append(row)
    return WafPage(
        cursor=cursor,
        reset=header["reset"],
        rows=tuple(rows),
        skipped=skipped,
        eof=header["eof"],
    )


def fetch_waf(config: CollectorConfig, target: NodeTarget, fetch: WafFetch) -> WafPage:
    """One page of the node's WAF journal after the imported position.

    One page per run, as the traffic log takes one closed day per run: a
    backlog is caught up a minute at a time without holding more than one
    response per node in memory.
    """

    return _parse_waf_response(fetch(target, _waf_cursor(config, target)), target)


_WAF_COPY = """
copy waf_match
    (event_id, cluster, node, occurred_at, request_id, object, rule_id, field,
     matched, path, client, patch, observed)
from stdin
"""


def _ingest_waf(
    config: CollectorConfig, pages: list[tuple[NodeTarget, WafPage]]
) -> tuple[int, int, dict[NodeTarget, str]]:
    """Store each node's page, then move its cursor.

    Answers what was skipped (matches), what expired, and the nodes the database
    refused; those are the nodes whose cursor did not move.
    """

    #
    # Most minutes bring nothing: no WAF on the cluster, or no request matched.
    # That is no reason to open a database connection per run.
    #
    pages = [
        (target, page)
        for target, page in pages
        if page.reset
        or page.rows
        or page.skipped
        or page.cursor not in ("", _waf_cursor(config, target))
    ]
    if not pages:
        return 0, 0, {}
    try:
        with psycopg.connect(
            f"dbname={config.database} host={config.database_socket}", autocommit=False
        ) as connection:
            return _ingest_waf_pages(config, connection, pages)
    except psycopg.Error as exc:
        raise CollectorError(f"WAF import failed: {_database_reason(exc)}") from exc


def _ingest_waf_pages(
    config: CollectorConfig,
    connection: psycopg.Connection[Any],
    pages: list[tuple[NodeTarget, WafPage]],
) -> tuple[int, int, dict[NodeTarget, str]]:
    """One transaction per node, as the traffic log has: a refusal for one node
    is that node's, and the nodes after it are stored and move their cursors
    (review 2026-11-05, T03). So is a cursor that cannot be written; the rows
    before it are stored, and are not stored twice when they are read again."""

    skipped = 0
    expired = 0
    failed: dict[NodeTarget, str] = {}
    _database_days(connection, "waf_match")
    window = _database_window(connection, "waf_match")
    for target, page in pages:
        try:
            expired += _ingest_waf_page(config, connection, target, page, window)
            skipped += page.skipped
        except psycopg.Error as exc:
            failed[target] = f"WAF import failed: {_database_reason(exc)}"
            with contextlib.suppress(psycopg.Error):
                connection.rollback()
        except (CollectorError, OSError) as exc:
            failed[target] = f"WAF import failed: {exc}"
    return skipped, expired, failed


def _ingest_waf_page(
    config: CollectorConfig,
    connection: psycopg.Connection[Any],
    target: NodeTarget,
    page: WafPage,
    window: tuple[datetime, datetime] | None,
) -> int:
    """Store one node's page and move its cursor; answer how many matches fall outside the days held."""

    path = _waf_cursor_path(config, target)
    if page.reset:
        #
        # The node no longer knows the position: its journal was rotated
        # past it or replaced. Read it again from the start.
        #
        if file_state.exists(path) or file_state.is_symlink(path):
            _regular(path, maximum=1024)
            path.unlink()
        return 0
    #
    # Never offered to a day without a partition: PostgreSQL refuses the
    # whole batch for one such row (see `_database_days`). A match that
    # falls outside is passed by the cursor all the same - unlike a staged
    # traffic day, nothing here could hold it until its day exists.
    #
    rows = [row for row in page.rows if _within_window(row, window)]
    if rows:
        with connection.cursor() as cursor, cursor.copy(_WAF_COPY) as copy:
            for row in rows:
                copy.write_row(row)
        connection.commit()
    if page.cursor and page.cursor != _waf_cursor(config, target):
        _replace(path, f"{page.cursor}\n".encode(), 0o600)
    return len(page.rows) - len(rows)


@contextlib.contextmanager
def _run_lock(config: CollectorConfig, *, wait: bool) -> Iterator[bool]:
    """The collector's one lock; yields False when not waiting and another run holds it."""

    lock_path = config.staging / ".collector.lock"
    lock_flags = os.O_RDWR | os.O_APPEND | os.O_CREAT | getattr(os, "O_CLOEXEC", 0)
    lock_flags |= getattr(os, "O_NOFOLLOW", 0)
    lock_descriptor = os.open(lock_path, lock_flags, 0o600)
    with os.fdopen(lock_descriptor, "a+b") as lock:
        if not stat.S_ISREG(os.fstat(lock.fileno()).st_mode):
            raise CollectorError("collector lock is not a regular file")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX if wait else fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
            return
        yield True


def forget_database_positions(config: CollectorConfig) -> int:
    """Make the next run import every staged day again; answer how many positions were dropped.

    For a database restored on its own (review 2026-09-30, R3). Each day part's
    import position is a file in staging, written after the batch committed,
    and a dump from yesterday knows nothing of it: the next run would go on from
    today's position and leave the records between the dump and the restore
    missing, although every one of them is still here. Dropping the positions
    replays the staged days whole; what the database already holds is passed
    over by its own duplicate trigger, so nothing is counted twice. The fetch
    cursors - how far each node's day has been copied - are not touched.

    The WAF journal's cursors are dropped with them: they are database
    positions too (see `_ingest_waf`), and without them the next runs read each
    node's journal again from its oldest entry.

    The skipped records counted for the days are dropped too: the replay steps
    over them again and counts them again (review 2026-11-05, Y04). What the
    budget removed before it was imported stays counted.

    Waits for a run in progress rather than racing it: that run's import would
    otherwise write a position back after it was dropped.
    """

    _directory(config.staging)
    with _run_lock(config, wait=True):
        dropped = 0
        for pattern, maximum in ((".*.database-offset", 32), (".*.waf-cursor", 1024)):
            for checkpoint in file_state.glob(config.staging, pattern):
                _regular(checkpoint, maximum=maximum)
                checkpoint.unlink()
                dropped += 1
        for target in config.nodes:
            _forget_skipped(config, target)
        return dropped


@dataclass(frozen=True, slots=True)
class _NodeRun:
    problem: str | None
    waf: WafPage | None = None
    waf_problem: str | None = None
    waf_outcome: str = "ok"


def collect(
    config: CollectorConfig,
    *,
    now: datetime | None = None,
    fetch: Fetch | None = None,
    fetch_waf_page: WafFetch | None = None,
) -> int:
    _directory(config.mirror)
    _directory(config.staging)
    with _run_lock(config, wait=False) as held:
        if not held:
            return 0
        attempted = now or datetime.now(UTC)
        window = _mirror_window(config, now=attempted)
        selected = fetch or (lambda node, day, offset: ssh_fetch(config, node, day, offset))
        selected_waf = fetch_waf_page or (lambda node, cursor: ssh_fetch_waf(config, node, cursor))

        lost_by: dict[tuple[str, str, str], int] = {}
        skipped_by: dict[tuple[str, str, str], int] = {}
        paused = _staging_budget(config, today=attempted.astimezone(UTC).date(), lost=lost_by)

        def one(target: NodeTarget) -> _NodeRun:
            problem = None
            reason = paused.get((target.cluster, target.node))
            if reason is not None:
                #
                # Nothing more is fetched from a node while the copy cannot
                # shrink and its own parts are what fills it: the node keeps
                # its own, within its own budget, and the next run looks again.
                #
                problem = (
                    "the mirror is over its space budget and this node's day is most of it"
                    if reason == "share"
                    else "the mirror is over its space budget"
                ) + "; nothing was fetched"
                _write_meta(
                    config,
                    target,
                    attempted=attempted,
                    outcome="budget",
                    success=False,
                    budget_reason=reason,
                )
            else:
                try:
                    collect_node(config, target, now=attempted, fetch=selected, window=window)
                except (CollectorError, OSError) as exc:
                    problem = str(exc)
            #
            # Its own outcome, apart from the traffic log's: the page's
            # freshness is the traffic log's metadata, and a node whose WAF
            # journal cannot be read is still a node whose traffic is current.
            #
            try:
                page = fetch_waf(config, target, selected_waf)
                return _NodeRun(problem, waf=page, waf_outcome=page.outcome)
            except (CollectorError, OSError) as exc:
                return _NodeRun(problem, waf_problem=str(exc), waf_outcome=_failure_outcome(exc))

        #
        # The nodes at once (Fas 16 punkt 1). Each node's staging parts, mirror
        # and metadata carry its own name, so two nodes never touch one file;
        # the import below reads them afterwards, one after the other, as before.
        #
        runs: list[_NodeRun] = []
        if config.nodes:
            with ThreadPoolExecutor(
                max_workers=min(len(config.nodes), MAX_PARALLEL_NODES)
            ) as threads:
                runs = list(threads.map(one, config.nodes))
        failures = 0
        mirrored: list[NodeTarget] = []
        pages: list[tuple[NodeTarget, WafPage]] = []
        for target, run in zip(config.nodes, runs, strict=True):
            if run.waf is not None:
                pages.append((target, run.waf))
            joining = (target.cluster, target.node) not in paused and _joining(
                config, target, attempted
            )
            note = " (never reached since it was added; not counted yet)" if joining else ""
            if run.waf_problem is not None:
                print(
                    f"{target.cluster}/{target.node}: waf: {run.waf_problem}{note}",
                    file=sys.stderr,
                )
                failures += not joining
            if run.problem is None:
                mirrored.append(target)
                continue
            print(f"{target.cluster}/{target.node}: {run.problem}{note}", file=sys.stderr)
            failures += not joining
        held_nodes = _database_held_nodes(config, now=attempted)
        for cluster, node in sorted(held_nodes):
            print(
                f"{cluster}/{node}: database: today's partitions are over their space budget; "
                "today's log is not imported until the budget allows or midnight UTC",
                file=sys.stderr,
            )
        try:
            skipped, expired, failed = _ingest_database(
                config,
                hold_day=attempted.astimezone(UTC).date() if held_nodes else None,
                hold_nodes=held_nodes,
                counts=skipped_by,
            )
            for target, reason in failed.items():
                print(f"{target.cluster}/{target.node}: {reason}", file=sys.stderr)
                if target in mirrored:
                    _write_meta(
                        config,
                        target,
                        attempted=attempted,
                        outcome="database",
                        success=False,
                    )
                failures += 1
            if skipped:
                print(
                    f"database: skipped {labels.counted(skipped, 'unusable record')}",
                    file=sys.stderr,
                )
            if expired:
                print(
                    f"database: {labels.counted(expired, 'mirrored day')} {'is' if expired == 1 else 'are'} older than the database keeps",
                    file=sys.stderr,
                )
        except (CollectorError, OSError) as exc:
            print(f"database: {exc}", file=sys.stderr)
            for target in mirrored:
                _write_meta(
                    config,
                    target,
                    attempted=attempted,
                    outcome="database",
                    success=False,
                )
            failures += 1
        imported: dict[NodeTarget, str] = {}
        try:
            skipped, expired, imported = _ingest_waf(config, pages)
            for target, reason in imported.items():
                print(f"{target.cluster}/{target.node}: {reason}", file=sys.stderr)
                failures += 1
            if skipped:
                print(f"waf: skipped {skipped} unusable match(es)", file=sys.stderr)
            if expired:
                print(
                    f"waf: {expired} match(es) fall outside the days the database holds",
                    file=sys.stderr,
                )
        except (CollectorError, OSError) as exc:
            print(f"waf: {exc}", file=sys.stderr)
            imported = {target: str(exc) for target, _ in pages}
            failures += 1
        for target, run in zip(config.nodes, runs, strict=True):
            waf_outcome = run.waf_outcome
            if run.waf_problem is None and target in imported:
                waf_outcome = "database"
            _write_waf_outcome(config, target, attempted=attempted, outcome=waf_outcome)
            _amend_meta(config, target, import_paused=(target.cluster, target.node) in held_nodes)
            _record_gaps(
                config, target, window=window, now=attempted, skipped=skipped_by, lost=lost_by
            )
        _retire(config, now=attempted, window=window)
        _retire_staging(config, now=attempted, window=window)
        return 1 if failures else 0


def _entry() -> None:
    from haprion.cli.caller import help_asked

    modes = {"--check-config", "--config", "--replay-database"}
    text = "usage: haprion-traffic-collector (--check-config|--config|--replay-database) <path>"
    if help_asked(sys.argv[1:]):
        print(text)
        raise SystemExit(0)
    if len(sys.argv) != 3 or sys.argv[1] not in modes:
        print(text, file=sys.stderr)
        raise SystemExit(exit_codes.USAGE)
    try:
        config = load_config(Path(sys.argv[2]))
        if sys.argv[1] == "--check-config":
            print(f"parsed {labels.counted(len(config.nodes), 'node')} as {config.user}")
            code = 0
        elif sys.argv[1] == "--replay-database":
            dropped = forget_database_positions(config)
            print(
                f"dropped {labels.counted(dropped, 'import position')}; the next run imports every staged day again"
            )
            code = 0
        else:
            code = collect(config)
    except (CollectorError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(exit_codes.REFUSED) from exc
    raise SystemExit(code)
