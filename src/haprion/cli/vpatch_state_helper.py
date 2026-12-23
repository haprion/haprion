"""The `vpatch_state` reading: the virtual patches' settings, state and rules (B628).

Run by `haprion-readings-helper` for the poller, as root, with a null cluster:
the patches are the manager's, fetched once and sent to every cluster. The
answer is the settings root keeps, what the refresh timer last did with each
source, and what each patch in force is: its name, what it stops and its CVEs,
never the rules themselves. What stands beside `sources` is what an interface
from before there were several reads (1.4.1, after a rollback): the first
source's times and errors, with the version and the counts of the rules in
force. The names are left out while the rules are the ones the caller says it
has, by when they were taken (`known_taken_at`), so an ordinary pass is a few
hundred bytes.

A file that cannot be read fails the reading; the poller keeps what it read
before. No file is the feature never turned on.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any, BinaryIO, TextIO

from haprion import exit_codes, vpatch_store
from haprion.config import DEFAULT_POLICY_PATH
from haprion.envelope import envelope
from haprion.helper_protocol import (
    HelperProtocolError,
    read_scoped_request,
    require_no_arguments,
    write_bad_input,
    write_document,
    write_failure,
)
from haprion.vpatch_store import Patch, Settings, State

OPERATION = "vpatch_state"
PARAMETERS = frozenset({"known_taken_at"})
#
# What the texts are cut to: the columns the poller writes them to.
#
MAX_ERROR = 500
MAX_DESCRIPTION = 500
MAX_LABEL = 200


def _time(value: str | None) -> str | None:
    return None if value is None else value.replace("+00:00", "Z")


def _attempts(state: State) -> dict[str, Any]:
    """What came of asking one source."""

    return {
        "attempted_at": _time(state.attempted_at),
        "fetched_at": _time(state.fetched_at),
        "failed_at": _time(state.failed_at),
        "failure": state.failure,
        "error": state.error[:MAX_ERROR],
        "held": None
        if state.held_at is None
        else {
            "at": _time(state.held_at),
            "version": state.held_version,
            "patches": state.held_patches,
        },
    }


def result(
    settings: Settings,
    states: Mapping[str, State],
    in_force: State,
    patches: tuple[Patch, ...] | None,
) -> dict[str, Any]:
    """The reading's result; `patches` is None when the caller has them."""

    first = settings.sources[0]
    return {
        "enabled": settings.enabled,
        "every_hours": first.every_hours,
        **_attempts(states[first.source]),
        "version": in_force.version,
        "taken_at": _time(in_force.taken_at),
        "patches": in_force.patches,
        "rules": in_force.rules,
        "sources": [
            {
                "source": source.source,
                "url": source.url,
                "every_hours": source.every_hours,
                **_attempts(state),
                "version": state.version,
                "taken_at": _time(state.taken_at),
                "patches": state.patches,
                "alone": state.alone,
            }
            for source in settings.sources
            for state in (states[source.source],)
        ],
        "unmerged": None
        if in_force.failed_at is None or not in_force.sources
        else {"at": _time(in_force.failed_at), "error": in_force.error[:MAX_ERROR]},
        "listed": None
        if patches is None
        else [
            {
                "name": patch.name,
                "label": patch.label[:MAX_LABEL],
                "description": patch.description[:MAX_DESCRIPTION],
                "cves": list(patch.cves),
                "changed_at": _time(patch.changed_at),
            }
            for patch in patches
        ],
    }


def main(
    argv: list[str] | None = None,
    *,
    policy_path: Path = DEFAULT_POLICY_PATH,
    input_stream: BinaryIO | None = None,
    output_stream: TextIO | None = None,
    error_stream: TextIO | None = None,
    require_secure: bool = True,
    require_root: bool = True,
    settings_path: Path = vpatch_store.SETTINGS,
    state_directory: Path = vpatch_store.STATE,
) -> int:
    del policy_path, require_secure  # the files are the refresh timer's, not the policy's
    argv = sys.argv[1:] if argv is None else argv
    writer: TextIO = output_stream or sys.stdout
    errors: TextIO = error_stream or sys.stderr

    try:
        require_no_arguments(argv)
        if require_root and os.geteuid() != 0:
            raise HelperProtocolError(
                "the vpatch_state reading must run as root", exit_code=exit_codes.NOT_ROOT
            )
        request = read_scoped_request(
            input_stream or sys.stdin.buffer,
            expected_operation=OPERATION,
            allowed_parameter_keys=PARAMETERS,
        )
    except HelperProtocolError as exc:
        errors.write(f"ERROR: {exc}\n")
        return exc.exit_code

    known = request.parameters.get("known_taken_at", "")
    since = known if isinstance(known, str) else ""
    message = (
        "the virtual patches are the manager's: the cluster must be null"
        if request.cluster is not None
        else "known_taken_at is a time"
        if not isinstance(known, str)
        else None
    )
    if message is not None:
        errors.write(f"ERROR: {message}\n")
        return write_bad_input(writer, OPERATION, request, message)

    try:
        settings = vpatch_store.read_settings(settings_path)
        state = vpatch_store.read_state(state_directory)
        states = {
            source.source: vpatch_store.source_state(source.source, state_directory)
            for source in settings.sources
        }
        patches: tuple[Patch, ...] | None = None
        if state.taken_at is None:
            patches = ()
        elif not vpatch_store.same_moment(state.taken_at, since):
            #
            # Read while a pass writes: the rules and the state are two files,
            # and rules of another version are not named as the state's. The
            # next reading has both.
            #
            kept = vpatch_store.kept(state_directory)
            if kept is None or not vpatch_store.described(state, kept):
                raise vpatch_store.StoreError(
                    f"the virtual patches kept are not version {state.version}"
                )
            patches = kept.patches
    except vpatch_store.StoreError as exc:
        errors.write(f"ERROR: {exc}\n")
        return write_failure(
            writer,
            operation=OPERATION,
            cluster=None,
            request_id=request.request_id,
            code="state_unreadable",
            message=str(exc),
            exit_code=exit_codes.IO_ERROR,
        )
    return write_document(
        writer,
        envelope(
            operation=OPERATION,
            outcome="done",
            cluster=None,
            request_id=request.request_id,
            result=result(settings, states, state, patches),
        ),
        0,
    )


if __name__ == "__main__":
    raise SystemExit(main())
