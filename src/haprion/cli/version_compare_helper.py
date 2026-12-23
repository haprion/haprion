"""`haprion-version-compare-helper` - what going back to a version changes, for the web (B635).

The web asks over `/run/haprion/version-compare.sock`, one request per
connection: a cluster and the commits of two of its versions, the one
published now and the one somebody is about to publish again. The answer is
`haprion.version_compare`'s, the same `haprion-list --compare` prints.

Root, because the configuration repositories are readable by the
configuration group and the web is not in it. The poller cannot fetch this
ahead of time as it does a version's own diff: that never changes, while every
publish gives every older version another answer.

Only two versions of the named cluster are compared. It writes nothing.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import BinaryIO, TextIO

from haprion import exit_codes, version_compare
from haprion.config import DEFAULT_POLICY_PATH, ConfigError, load_policy, load_runtime_config
from haprion.envelope import envelope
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
from haprion.repo_health import describe_problem, is_repo_root
from haprion.version_diff import COMMIT

OPERATION = "version_compare"
PARAMETERS = frozenset({"from", "to"})


def main(
    argv: list[str] | None = None,
    *,
    policy_path: Path = DEFAULT_POLICY_PATH,
    input_stream: BinaryIO | None = None,
    output_stream: TextIO | None = None,
    error_stream: TextIO | None = None,
    require_secure: bool = True,
    require_root: bool = True,
) -> int:
    argv = sys.argv[1:] if argv is None else argv
    writer: TextIO = output_stream or sys.stdout
    errors: TextIO = error_stream or sys.stderr
    try:
        require_no_arguments(argv)
        if require_root and os.geteuid() != 0:
            raise HelperProtocolError(
                "haprion-version-compare-helper must run as root", exit_code=exit_codes.NOT_ROOT
            )
        request = read_helper_request(
            input_stream or sys.stdin.buffer,
            expected_operation=OPERATION,
            allowed_parameter_keys=PARAMETERS,
        )
    except HelperProtocolError as exc:
        errors.write(f"ERROR: {exc}\n")
        return exc.exit_code

    def fail(code: str, message: str, exit_code: int) -> int:
        errors.write(f"ERROR: {message}\n")
        return write_failure(
            writer,
            operation=OPERATION,
            cluster=request.cluster,
            request_id=request.request_id,
            code=code,
            message=message,
            exit_code=exit_code,
        )

    base, commit = request.parameters.get("from"), request.parameters.get("to")
    if (
        not isinstance(base, str)
        or not isinstance(commit, str)
        or not COMMIT.fullmatch(base)
        or not COMMIT.fullmatch(commit)
    ):
        message = "parameters.from and parameters.to must be full commit hashes"
        errors.write(f"ERROR: {message}\n")
        return write_bad_input(writer, OPERATION, request, message)

    try:
        policy = load_policy(policy_path, require_secure=require_secure)
        cluster = load_runtime_config(policy, require_secure=require_secure).cluster(
            request.cluster
        )
    except ConfigError as exc:
        return fail(config_error_code(exc.exit_code), str(exc), exc.exit_code)
    repo = Path(cluster.config_path)
    if not is_repo_root(repo):
        return fail(
            "history_unavailable", describe_problem(request.cluster, repo), exit_codes.UNAVAILABLE
        )
    try:
        found = version_compare.compare(repo, base, commit)
    except version_compare.NotAVersion as exc:
        return fail("no_such_version", str(exc), exit_codes.REFUSED)
    except GitError as exc:
        return fail("history_unavailable", str(exc), exc.exit_code)
    return write_document(
        writer,
        envelope(
            operation=OPERATION,
            outcome="done",
            cluster=request.cluster,
            request_id=request.request_id,
            result=found.as_dict(),
        ),
        0,
    )


if __name__ == "__main__":
    raise SystemExit(main())
