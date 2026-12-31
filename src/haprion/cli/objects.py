"""``haprion-objects`` - the stored proxy objects, and setting them from files.

Where `haprion-inventory` says what a node is serving, this says what the
cluster's objects look like as written. The listing names them; `--show <name>`
prints one document exactly as it is stored, so it can be piped, diffed or
copied without going through a browser; `--advanced <name>` prints where each
line of its advanced config goes, as the interface's *Check* does (Fas 17);
`--version <version>` asks all of it of an earlier version instead of the newest;
`--path <name> <path>` says which route a request path takes and what the
server is given, as *Test a path* on the object's page does (B496, 7).
`apply` and `remove` set them from the terminal (`objects_apply`, Fas 23).
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TextIO

from haprion import exit_codes
from haprion.cli import objects_apply
from haprion.cli.caller import (
    CallerError,
    config_path,
    helper_refusal,
    looked_up,
    usage,
    without_answer,
)
from haprion.digits import is_digits
from haprion.envelope import Message, envelope, new_request_id
from haprion.git_command import GitError
from haprion.helper_protocol import write_document
from haprion.path_test import PathRefused
from haprion.path_test import answer as path_answer
from haprion.proxy_model import ModelError, advanced_placement
from haprion.repo_health import describe_problem, is_repo_root
from haprion.version_history import count_versions, version_commit

OPERATION = "objects"
HELPER = "/opt/haprion/current/bin/haprion-objects-helper"
SUDO = "/usr/bin/sudo"
USAGE = (
    "Usage:\n"
    "  haprion-objects -c <cluster> [--version <version>] [--show <name> | --advanced <name> | --json]\n"
    "  haprion-objects -c <cluster> [--version <version>] --path <name> <path>\n"
    "  haprion-objects apply -c <cluster> <file|dir>... [--prune] [--check] [-m <comment>]\n"
    "                        [--allow-certificate-mismatch] [--json]\n"
    "  haprion-objects remove -c <cluster> <name>... [--check] [-m <comment>] [--json]\n"
)

#
# The cluster and the request ID, and `commit` when a version is asked for.
#
type RunHelper = Callable[..., subprocess.CompletedProcess[str]]


@dataclass(frozen=True, slots=True)
class Asked:
    """What the command line asks of the listing."""

    cluster: str
    version: int | None = None
    json_mode: bool = False
    show: str | None = None
    advanced: bool = False
    path: str | None = None


def run_objects_helper(
    cluster_id: str,
    request_id: str,
    *,
    unchanged_since: str | None = None,
    commit: str | None = None,
) -> subprocess.CompletedProcess[str]:
    """Ask the root helper for the stored objects of one cluster.

    `unchanged_since` is the fingerprint of a listing the caller holds; the
    helper then answers `unchanged` instead of the listing when it still
    stands. This command never sends it - it always wants the objects.
    `commit` is the version to read them at; without it, the newest.
    """

    parameters: dict[str, str] = {}
    if unchanged_since is not None:
        parameters["unchanged_since"] = unchanged_since
    if commit is not None:
        parameters["commit"] = commit

    request = {
        "schema_version": 1,
        "operation": OPERATION,
        "cluster": cluster_id,
        "request_id": request_id,
        "parameters": parameters,
    }
    return subprocess.run(  # noqa: S603 - fixed helper path, no caller argv
        [SUDO, "-n", HELPER],
        input=json.dumps(request, separators=(",", ":")),
        capture_output=True,
        text=True,
        check=False,
    )


def _parse(argv: list[str]) -> Asked:
    if len(argv) < 2 or argv[0] not in ("-c", "--cluster"):
        usage(USAGE)
    cluster = argv[1]
    rest = argv[2:]
    version: int | None = None
    if rest and rest[0] == "--version":
        if len(rest) < 2 or not is_digits(rest[1]):
            usage(USAGE)
        version, rest = int(rest[1]), rest[2:]
    if not rest:
        return Asked(cluster, version)
    if rest == ["--json"]:
        return Asked(cluster, version, json_mode=True)
    if len(rest) == 2 and rest[0] in ("--show", "--advanced"):
        return Asked(cluster, version, show=rest[1], advanced=rest[0] == "--advanced")
    if len(rest) == 3 and rest[0] == "--path":
        return Asked(cluster, version, show=rest[1], path=rest[2])
    usage(USAGE)


def _commit_of(asked: Asked, version: int, writer: TextIO) -> str:
    """The commit a version number names, read as the person running this.

    As `haprion-list --diff` reads it; the helper then asks for itself whether
    it is one of the cluster's versions.
    """

    repo: Path = looked_up(
        config_path, asked.cluster, operation=OPERATION, json_mode=asked.json_mode, writer=writer
    )
    if not is_repo_root(repo):
        raise CallerError(describe_problem(asked.cluster, repo), exit_code=exit_codes.UNAVAILABLE)
    commit = version_commit(repo, version)
    if commit is None:
        raise CallerError(f"cluster '{asked.cluster}' has no version {version}.")
    return commit


def _result(document: Mapping[str, Any]) -> Mapping[str, Any]:
    result = document.get("result")
    if document.get("operation") != OPERATION or not isinstance(result, Mapping):
        raise ValueError(
            helper_refusal(document) or "the objects helper returned an invalid result"
        )
    return result


def _entries(document: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    objects = _result(document).get("objects")
    if not isinstance(objects, list):
        raise ValueError("the objects helper returned an invalid object list")
    for entry in objects:
        if not isinstance(entry, Mapping):
            raise ValueError("the objects helper returned an invalid object")
    return list(objects)


def _version_of(cluster_id: str, commit: str) -> int | None:
    """The version number of the commit the objects were read at, if this account can count it.

    The helper reports the commit; a person counts versions (26-11-02).
    """

    try:
        return count_versions(config_path(cluster_id), commit)
    except (SystemExit, GitError, OSError, ValueError):
        return None


def _render(document: Mapping[str, Any], writer: TextIO) -> None:
    entries = _entries(document)
    cluster_id = str(document.get("cluster"))
    writer.write(f"Cluster: {cluster_id}\n")
    commit = _result(document).get("commit")
    version = None if commit is None else _version_of(cluster_id, str(commit))
    if commit is None:
        writer.write("Version: none saved yet\n")
    elif version is not None:
        writer.write(f"Version: {version}\n")
    writer.write("\n")
    if not entries:
        writer.write("No stored objects.\n")
        return

    writer.write("NAME                     TYPE   VIP              SERVES\n")
    for entry in entries:
        hostnames = entry.get("hostnames")
        serves = ", ".join(hostnames) if isinstance(hostnames, list) and hostnames else "-"
        #
        # An unreadable object is listed with what is wrong instead of its
        # shape, because that is the only useful thing to say about it - and
        # leaving it out would hide the one file somebody has to open.
        #
        if not entry.get("readable"):
            writer.write(
                f"{str(entry.get('name', '')):<24} -      CANNOT READ: {entry.get('problem')}\n"
            )
            continue
        #
        # The address the object is served on (B222), or the name the network
        # description lacks. A release older than the field says "-".
        #
        vip = entry.get("vip")
        on = (vip.get("address") or vip.get("name")) if isinstance(vip, Mapping) else None
        writer.write(
            f"{str(entry.get('name', '')):<24} {str(entry.get('protocol', '')):<6} "
            f"{str(on or '-'):<16} {serves}\n"
        )


def _not_stored(asked: Asked, errors: TextIO) -> int:
    at = "" if asked.version is None else f" --version {asked.version}"
    where = "this cluster stores" if asked.version is None else f"version {asked.version} has"
    errors.write(
        f"ERROR: {where} no object named {asked.show}; "
        f"the ones it has are listed by haprion-objects -c {asked.cluster}{at}\n"
    )
    return exit_codes.NOT_FOUND


def _advanced(name: str, document: str, writer: TextIO, errors: TextIO) -> int:
    """Each line of the object's text, what became of it, and where it went.

    Exit 65 when a line is refused, since the object then cannot be published;
    the same refusals `load_proxy` makes, from the same placement.
    """

    try:
        placement = advanced_placement(name, document.encode())
    except ModelError as exc:
        errors.write(f"ERROR: {exc}\n")
        return exit_codes.REFUSED
    if placement is None:
        writer.write(f"{name} has no advanced config.\n")
        return 0
    writer.write("LINE  FATE     WHERE                 TEXT\n")
    for line in placement.lines:
        if not line.text:
            continue
        writer.write(f"{line.number:>4}  {line.fate:<8} {line.where or '-':<21} {line.text}\n")
        if line.reason and line.fate != "placed":
            writer.write(f"{'':>15}{line.reason}\n")
    return exit_codes.REFUSED if placement.refused else 0


def _path(name: str, document: str, target: str, writer: TextIO, errors: TextIO) -> int:
    """Which route `target` takes on the stored object, as *Test a path* says it.

    Exit 65 when the path or the object cannot take the question.
    """

    try:
        found = path_answer(name, document, target)
    except PathRefused as exc:
        errors.write(f"ERROR: {exc}\n")
        return exit_codes.REFUSED
    writer.write(found.sentence + "\n")
    for note in found.notes:
        writer.write(f"Note: {note}.\n")
    return 0


def _one_object(
    asked: Asked, name: str, document: Mapping[str, Any], writer: TextIO, errors: TextIO
) -> int:
    entry = next((e for e in _entries(document) if e.get("name") == name), None)
    if entry is None:
        return _not_stored(asked, errors)
    text = str(entry.get("document", ""))
    if asked.path is not None:
        return _path(name, text, asked.path, writer, errors)
    if asked.advanced:
        return _advanced(name, text, writer, errors)
    writer.write(text)
    return 0


def main(
    argv: list[str] | None = None,
    *,
    stream_out: TextIO | None = None,
    stream_err: TextIO | None = None,
    run_helper: RunHelper = run_objects_helper,
    run_publish: Callable[[str], subprocess.CompletedProcess[str]] | None = None,
) -> int:
    argv = sys.argv[1:] if argv is None else argv
    writer: TextIO = stream_out or sys.stdout
    errors: TextIO = stream_err or sys.stderr
    if argv and argv[0] in ("apply", "remove"):
        return objects_apply.main(
            argv[0],
            argv[1:],
            run_helper=run_helper,
            stream_out=writer,
            stream_err=errors,
            **({} if run_publish is None else {"run_publish": run_publish}),
        )
    asked = _parse(argv)
    cluster_id, json_mode = asked.cluster, asked.json_mode
    at: dict[str, str] = {}
    if asked.version is not None:
        try:
            at = {"commit": _commit_of(asked, asked.version, writer)}
        except (CallerError, GitError) as exc:
            if json_mode:
                missing = exc.exit_code == exit_codes.REFUSED and isinstance(exc, CallerError)
                return write_document(
                    writer,
                    envelope(
                        operation=OPERATION,
                        outcome="failed",
                        cluster=cluster_id,
                        result=None,
                        error=Message(
                            code="no_such_version" if missing else "objects_unavailable",
                            message=str(exc),
                        ),
                    ),
                    exc.exit_code,
                )
            errors.write(f"ERROR: {exc}\n")
            return exc.exit_code
    completed = run_helper(cluster_id, new_request_id(), **at)

    try:
        document = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return without_answer(
            completed,
            operation=OPERATION,
            cluster=cluster_id,
            json_mode=json_mode,
            writer=writer,
            errors=errors,
            fallback="the objects helper returned no result",
        )

    if json_mode:
        return write_document(writer, document, completed.returncode)
    try:
        if asked.show is not None:
            return _one_object(asked, asked.show, document, writer, errors) or completed.returncode
        _render(document, writer)
    except ValueError as exc:
        errors.write(f"ERROR: {exc}\n")
        return completed.returncode or exit_codes.UNAVAILABLE
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
