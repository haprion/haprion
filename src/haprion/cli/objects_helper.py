"""The privileged, read-only half of ``haprion-objects``.

The caller names a cluster; the helper chooses the repository inside the
privilege boundary and reads the committed tree. It never opens the working
copy - a file somebody is halfway through saving must not be able to look like
a stored object.

**Read at HEAD, not at the published release**, and that is the one thing that
differs from ``haprion-inventory``. The two answer different questions.
Inventory says what a node is serving, so it reads the commit the RELEASE stamp
names. This is the base an edit is made against, and a publish checks its
snapshot against HEAD - so a draft that recorded anything else would be
comparing itself to a commit nobody is going to publish onto.

`parameters.commit` asks for the objects of one earlier version instead, as
that version had them: what a node still running it serves. Only a commit that
is one of the cluster's versions is read, and one that cannot be is a failure
with its reason, never the head's objects in its place.
"""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import BinaryIO, TextIO

from haprion import crs, exit_codes, geo
from haprion.config import (
    DEFAULT_POLICY_PATH,
    Cluster,
    ConfigError,
    Network,
    load_policy,
    load_runtime_config,
)
from haprion.envelope import Message, envelope
from haprion.git_command import GitError
from haprion.helper_protocol import (
    HelperProtocolError,
    config_error_code,
    read_helper_request,
    require_no_arguments,
    write_bad_input,
    write_document,
    write_failure,
)
from haprion.managed_network import load_document
from haprion.managed_network import location as network_location
from haprion.objects import ObjectsError, fingerprint, objects_result, unchanged_result
from haprion.repo_snapshot import PublishError, first_parent, read_tree_files, resolve_head
from haprion.version_diff import COMMIT
from haprion.version_history import version_numbers

OPERATION = "objects"
#
# `unchanged_since` (B222, 2026-10-01): the fingerprint of the listing the
# caller already holds. When it still matches, the answer says so instead of
# reading the tree and parsing every document again.
#
# `commit`: one of the cluster's versions, by its full hash, instead of the head.
#
PARAMETERS: frozenset[str] = frozenset({"unchanged_since", "commit"})
FINGERPRINT = re.compile(r"^[0-9a-f]{64}$")

type ReadTree = Callable[[Path, str], Mapping[str, bytes]]
type ResolveHead = Callable[[Path], tuple[str, str]]
type ResolveParent = Callable[[Path, str], str | None]
type Versions = Callable[[Path], Mapping[str, int]]


def _network_at(cluster: Cluster, files: Mapping[str, bytes], commit: str) -> Network:
    """The network description a version was published with, never today's."""

    document = files.get(network_location())
    if document is None:
        return cluster.registered_network()
    return load_document(
        document, ownership_vip=cluster.vip, location=f"{commit[:12]}:{network_location()}"
    )


def _committed_network(
    cluster: Cluster, files: Mapping[str, bytes], commit: str | None
) -> Network | None:
    """The same, or None where it cannot be read."""

    try:
        return _network_at(cluster, files, commit or "")
    except ConfigError:
        return None


def main(
    argv: list[str] | None = None,
    *,
    policy_path: Path = DEFAULT_POLICY_PATH,
    input_stream: BinaryIO | None = None,
    output_stream: TextIO | None = None,
    error_stream: TextIO | None = None,
    require_secure: bool = True,
    require_root: bool = True,
    tree_reader: ReadTree = read_tree_files,
    head_resolver: ResolveHead = resolve_head,
    parent_resolver: ResolveParent = first_parent,
    versions: Versions = version_numbers,
    waf_versions: Callable[[], Mapping[str, str | None]] = crs.manager_versions,
) -> int:
    argv = sys.argv[1:] if argv is None else argv
    writer: TextIO = output_stream or sys.stdout
    errors: TextIO = error_stream or sys.stderr

    try:
        require_no_arguments(argv)
        if require_root and os.geteuid() != 0:
            raise HelperProtocolError(
                "haprion-objects-helper must run as root", exit_code=exit_codes.NOT_ROOT
            )
        request = read_helper_request(
            input_stream or sys.stdin.buffer,
            expected_operation=OPERATION,
            allowed_parameter_keys=PARAMETERS,
        )
    except HelperProtocolError as exc:
        #
        # Deliberately stderr only, for the reason the inventory helper gives:
        # an envelope invented here could not be bound to the caller's request.
        #
        errors.write(f"ERROR: {exc}\n")
        return exc.exit_code

    known = request.parameters.get("unchanged_since")
    if known is not None and (not isinstance(known, str) or not FINGERPRINT.fullmatch(known)):
        message = "parameters.unchanged_since must be a listing fingerprint"
        errors.write(f"ERROR: {message}\n")
        return write_bad_input(writer, OPERATION, request, message)
    commit: str | None = None
    if "commit" in request.parameters:
        asked = request.parameters["commit"]
        if (
            "unchanged_since" in request.parameters
            or not isinstance(asked, str)
            or not COMMIT.fullmatch(asked)
        ):
            message = "parameters.commit must be a full commit hash, without unchanged_since"
            errors.write(f"ERROR: {message}\n")
            return write_bad_input(writer, OPERATION, request, message)
        commit = asked

    try:
        policy = load_policy(policy_path, require_secure=require_secure)
        cluster = load_runtime_config(policy, require_secure=require_secure).cluster(
            request.cluster
        )
    except ConfigError as exc:
        errors.write(f"ERROR: {exc}\n")
        return write_failure(
            writer,
            operation=OPERATION,
            cluster=request.cluster,
            request_id=request.request_id,
            code=config_error_code(exc.exit_code),
            message=str(exc),
            exit_code=exc.exit_code,
        )

    def fail(code: str, message: str, exit_code: int) -> int:
        return write_document(
            writer,
            envelope(
                operation=OPERATION,
                outcome="failed",
                cluster=request.cluster,
                request_id=request.request_id,
                result=None,
                error=Message(code=code, message=message),
            ),
            exit_code,
        )

    #
    # The network description the generator reads, for each object's VIP and
    # source (B222). One that cannot be read leaves those fields empty and says
    # why; it is no reason to withhold the objects themselves.
    #
    warnings: tuple[Message, ...] = ()
    network: Network | None = None

    def network_of(read: Callable[[], Network]) -> Network | None:
        nonlocal warnings
        try:
            return read()
        except ConfigError as exc:
            warnings = (Message(code="network_unreadable", message=str(exc)[:1024]),)
            return None

    repo = Path(cluster.config_path)
    registered = cluster.registered_network()
    stamp = geo.database_stamp()
    waf = waf_versions()
    try:
        if commit is None:
            _, head = head_resolver(repo)
            network = network_of(cluster.network)
        else:
            if commit not in versions(repo):
                return fail(
                    "no_such_version",
                    f"{commit[:12]} is not one of the cluster's versions",
                    exit_codes.REFUSED,
                )
            head = commit
        if known is not None and known == fingerprint(head, network, stamp, waf, registered):
            result = unchanged_result(
                head, network, geo_stamp=stamp, waf=waf, registered=registered
            )
        else:
            #
            # What the head was made on (B411), so that the poller can tell a
            # head one publish after the one it holds from one several later.
            # Unknown is an answer too: nothing here fails for want of it.
            #
            try:
                parent = parent_resolver(repo, head)
            except GitError:
                parent = None
            files = tree_reader(repo, head)
            if commit is not None:
                network = network_of(lambda: _network_at(cluster, files, head))
            result = objects_result(
                files,
                head,
                network=network,
                geo_stamp=stamp,
                waf=waf,
                parent=parent,
                registered=registered,
            )
            #
            # The working copy's network is what the next publish writes. Where it
            # is not the head's own, this is no version's listing, and says so by
            # leaving out what a caller holds versions against.
            #
            if commit is None and network != _committed_network(cluster, files, head):
                del result["basis"]
    except PublishError as exc:
        return fail("objects_unavailable", str(exc), exc.exit_code)
    except GitError as exc:
        return fail("objects_unavailable", str(exc), exc.exit_code)
    except ObjectsError as exc:
        return fail("objects_invalid", str(exc), exit_codes.REFUSED)

    return write_document(
        writer,
        envelope(
            operation=OPERATION,
            outcome="done",
            cluster=request.cluster,
            request_id=request.request_id,
            result=result,
            warnings=warnings,
        ),
        0,
    )
