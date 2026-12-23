"""`haprion-server-state` - drain, maintenance or ready for an object's servers.

The thin half, as the calling user: it turns arguments into the request the
interface's worker sends too (`server_state_helper.build_request`), hands it to
the root helper through sudo, and prints what came back. Which nodes are asked,
with which key, and whether the servers exist is the helper's to decide.

    drain   out of load balancing; a visitor whose cookie names it still reaches
            it, and it is still checked
    maint   no new traffic at all, and no health checks
    ready   back in the pool

Requests already in flight finish in both (measured 2026-10-09); nothing is cut.

With `--check` nothing is changed: it says what each pool has left without the
servers named, on each node, as the interface says when they are ticked.

    unblock lifts the object's blocks (dynamic blocking and block rules) on source addresses, on every node

The state is kept by each node across reloads and restarts until it is set to
ready again, so a deploy does not quietly put a drained server back.
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Callable, Mapping
from typing import Any, TextIO

from haprion import exit_codes
from haprion.cli.caller import usage, without_answer
from haprion.cli.objects import run_objects_helper
from haprion.cli.server_state_helper import HELPER, SUDO, build_request, build_unblock_request
from haprion.cli.status import run_status_helper
from haprion.cluster_status import node_statuses
from haprion.envelope import new_request_id
from haprion.helper_protocol import write_document
from haprion.object_manifest import CURRENT
from haprion.proxy_model import ModelError, load_proxy
from haprion.server_state import (
    OPERATION,
    STATES,
    UNBLOCK_OPERATION,
    UNBLOCK_VERB,
    ServerStateError,
    resolve,
)
from haprion.servers_left import read_nodes, sentences

USAGE = (
    "Usage:\n"
    "  haprion-server-state -c <cluster> -o <object> <ready|drain|maint> "
    "<host:port|pool/host:port>... [--json]\n"
    "  haprion-server-state -c <cluster> -o <object> <drain|maint> "
    "<host:port|pool/host:port>... --check\n"
    "  haprion-server-state -c <cluster> -o <object> unblock <address>... [--json]\n"
    "\n"
    "Examples:\n"
    "  haprion-server-state -c alpha -o shop drain 198.51.100.10:8080\n"
    "  haprion-server-state -c alpha -o shop drain 198.51.100.10:8080 --check\n"
    "  haprion-server-state -c alpha -o shop ready 198.51.100.10:8080 198.51.100.11:8080\n"
    "  haprion-server-state -c alpha -o portal maint api/198.51.100.20:9000 --json\n"
    "  haprion-server-state -c alpha -o shop unblock 203.0.113.7 2001:db8::7\n"
)


def run_helper(request: str) -> subprocess.CompletedProcess[str]:
    """Through sudo without `-n`, as `haprion-probe`: a person has a terminal to answer it on."""

    return subprocess.run(  # noqa: S603 - fixed path, no caller-supplied arguments
        [SUDO, "--", HELPER],
        input=request,
        capture_output=True,
        text=True,
        check=False,
    )


def _parse(argv: list[str]) -> dict[str, Any]:
    options: dict[str, Any] = {
        "cluster": "",
        "object": "",
        "json": False,
        "check": False,
        "words": [],
    }
    index = 0
    while index < len(argv):
        argument = argv[index]
        if argument in ("-c", "--cluster") and index + 1 < len(argv):
            options["cluster"] = argv[index + 1]
            index += 2
        elif argument in ("-o", "--object") and index + 1 < len(argv):
            options["object"] = argv[index + 1]
            index += 2
        elif argument == "--json":
            options["json"] = True
            index += 1
        elif argument == "--check":
            options["check"] = True
            index += 1
        elif argument.startswith("-"):
            usage(USAGE)
        else:
            options["words"].append(argument)
            index += 1
    words = options["words"]
    if (
        not options["cluster"]
        or not options["object"]
        or len(words) < 2
        or words[0] not in (*STATES, UNBLOCK_VERB)
        or (options["check"] and (options["json"] or words[0] not in ("drain", "maint")))
    ):
        usage(USAGE)
    return options


def _render_unblock(envelope: dict[str, Any], writer: TextIO) -> None:
    result = envelope.get("result") or {}
    writer.write(f"Cluster: {envelope.get('cluster')}\n")
    writer.write(f"Object:  {result.get('object')}\n\n")
    for node in result.get("nodes") or []:
        writer.write(f"{node.get('node')}   {node.get('message') or ''}".rstrip() + "\n")
        for entry in node.get("addresses") or []:
            verdict = "UNBLOCKED" if entry.get("outcome") == "done" else "STILL    "
            writer.write(f"  {verdict}  {entry.get('address')}\n")
        writer.write("\n")
    writer.write(f"RESULT: {str(envelope.get('outcome')).upper()}\n")


def _render(envelope: dict[str, Any], writer: TextIO) -> None:
    if envelope.get("operation") == "dynamic_unblock":
        _render_unblock(envelope, writer)
        return
    result = envelope.get("result") or {}
    writer.write(f"Cluster: {envelope.get('cluster')}\n")
    writer.write(f"Object:  {result.get('object')}\n")
    writer.write(f"State:   {result.get('state')}\n\n")
    for node in result.get("nodes") or []:
        writer.write(f"{node.get('node')}\n")
        for entry in node.get("servers") or []:
            verdict = {"done": "OK     ", "refused": "NOT RUN"}.get(entry.get("outcome"), "FAILED ")
            detail = entry.get("message") or ""
            writer.write(f"  {verdict}  {entry.get('server')}   {detail}\n".rstrip() + "\n")
        writer.write("\n")
    writer.write(f"RESULT: {str(envelope.get('outcome')).upper()}\n")


type AskCluster = Callable[[str, str], subprocess.CompletedProcess[str]]


class _NoAnswer(Exception):
    """A reading the check needs and did not get, and the exit code it came with."""

    def __init__(self, message: str, exit_code: int) -> None:
        super().__init__(message)
        self.exit_code = exit_code


def _asked(run: AskCluster, cluster_id: str, what: str) -> Mapping[str, Any]:
    """A helper's result; a partial status is one, with the node that is missing in it."""

    completed = run(cluster_id, new_request_id())
    try:
        document = json.loads(completed.stdout)
    except ValueError:
        document = None
    result = document.get("result") if isinstance(document, dict) else None
    if isinstance(result, Mapping):
        return result
    error = document.get("error") if isinstance(document, dict) else None
    message = error.get("message") if isinstance(error, Mapping) else None
    raise _NoAnswer(
        str(message or completed.stderr.strip() or f"{what} could not be read"),
        completed.returncode or exit_codes.UNAVAILABLE,
    )


def _check(options: dict[str, Any], state: str, servers: list[str], writer: TextIO) -> int:
    """What the pools have left without `servers`; the nodes are read and nothing is set."""

    cluster_id, name = options["cluster"], options["object"]
    try:
        listing = _asked(run_objects_helper, cluster_id, "the cluster's objects")
        entry = next(
            (
                found
                for found in listing.get("objects") or []
                if isinstance(found, Mapping) and found.get("name") == name
            ),
            None,
        )
        if entry is None:
            raise ServerStateError(
                "server_not_found", f"there is no object {name} in the newest version"
            )
        proxy = load_proxy(name, str(entry.get("document")).encode())
        targets = resolve(proxy, servers)
        status = _asked(run_status_helper, cluster_id, "the nodes' status")
    except (_NoAnswer, ServerStateError) as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return exc.exit_code
    except ModelError as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return exit_codes.REFUSED
    #
    # The nodes run the object as it is written when they run the published
    # version of it and that is the version it was read at.
    #
    served = (status.get("objects") or {}).get(name) or {}
    target = (status.get("summary") or {}).get("target") or {}
    current = served.get("state") == CURRENT and target.get("hash") == listing.get("commit")
    nodes = read_nodes(
        node_statuses(status), current=current, sourced=isinstance(entry.get("source"), Mapping)
    )
    writer.write(f"Cluster: {cluster_id}\nObject:  {name}\nState:   {state}, not set\n\n")
    lines = sentences(proxy, nodes, targets)
    if lines and not current:
        writer.write("The nodes do not run this version of the object, or did not say.\n")
    writer.write(
        "".join(f"{line}\n" for line in lines)
        or "No pool is left without a healthy server by this.\n"
    )
    return 0


def main(argv: list[str] | None = None, *, writer: TextIO | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    out: TextIO = writer or sys.stdout
    options = _parse(argv)
    state, *servers = options["words"]

    if options["check"]:
        return _check(options, state, servers, out)
    if state == UNBLOCK_VERB:
        request = build_unblock_request(
            options["cluster"], new_request_id(), object_name=options["object"], addresses=servers
        )
    else:
        request = build_request(
            options["cluster"],
            new_request_id(),
            object_name=options["object"],
            servers=servers,
            state=state,
        )
    completed = run_helper(request)
    try:
        envelope = json.loads(completed.stdout)
    except ValueError:
        return without_answer(
            completed,
            operation=UNBLOCK_OPERATION if state == UNBLOCK_VERB else OPERATION,
            cluster=options["cluster"],
            json_mode=bool(options["json"]),
            writer=out,
            errors=sys.stderr,
            fallback="the helper produced no answer",
        )

    if options["json"]:
        return write_document(out, envelope, completed.returncode)
    if envelope.get("result") is None:
        error = envelope.get("error") or {}
        sys.stderr.write(f"ERROR: [{error.get('code')}] {error.get('message')}\n")
        return completed.returncode
    _render(envelope, out)
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
