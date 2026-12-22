"""Write what Settings says of the virtual patches across the root boundary (B628).

The worker's `vpatch_apply` job sends whether CrowdSec's virtual patches are
fetched and how often. This writes it root-only under
/etc/haprion/virtual-patching and starts the refresh service without waiting
for it: turned on, the first version is fetched by that pass and not by the
next timer. `accept` names a version the refresh held for being much smaller,
by the time it was held: the pass that starts sends it, if it is still the one
held, and the settings are left as they are.

No proxy is changed by any of it. Which proxies the patches protect is in the
stored objects, and changed by a publish.
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import BinaryIO, TextIO

from haprion import exit_codes, vpatch_store
from haprion.cli import cert_job
from haprion.envelope import Message, envelope
from haprion.helper_protocol import HelperProtocolError, write_document
from haprion.vpatch_store import Settings, StoreError

OPERATION = "vpatch_apply"
HELPER = "/opt/haprion/current/bin/haprion-vpatch-apply-helper"
SUDO = "/usr/bin/sudo"
PARAMETERS = frozenset({"enabled", "every_hours", "accept"})
SYSTEMCTL = "/usr/bin/systemctl"
REFRESH_UNIT = "haprion-vpatch-refresh.service"

Starter = Callable[[], bool]


def build_request(
    request_id: str, *, settings: Settings | None = None, accept: str | None = None
) -> str:
    """The worker's request: the settings whole, or the time of the version to accept."""

    if (settings is None) == (accept is None):
        raise ValueError("the settings or a version to accept, not both")
    parameters: dict[str, object] = (
        {"accept": accept}
        if settings is None
        else {"enabled": settings.enabled, "every_hours": settings.every_hours}
    )
    return json.dumps(
        {
            "schema_version": 1,
            "operation": OPERATION,
            "cluster": None,
            "request_id": request_id,
            "parameters": parameters,
        },
        separators=(",", ":"),
    )


def start_refresh() -> bool:
    """Ask systemd to run a refresh pass now; whether it took the request."""

    done = subprocess.run(  # noqa: S603 - fixed binary and unit
        [SYSTEMCTL, "start", "--no-block", REFRESH_UNIT],
        capture_output=True,
        check=False,
    )
    return done.returncode == 0


def main(
    argv: list[str] | None = None,
    *,
    input_stream: BinaryIO | None = None,
    output_stream: TextIO | None = None,
    error_stream: TextIO | None = None,
    require_root: bool = True,
    settings_path: Path = vpatch_store.SETTINGS,
    state: Path = vpatch_store.STATE,
    starter: Starter = start_refresh,
) -> int:
    argv = sys.argv[1:] if argv is None else argv
    writer = output_stream or sys.stdout
    errors = error_stream or sys.stderr
    try:
        request = cert_job.read_request(
            OPERATION,
            parameters=PARAMETERS,
            input_stream=input_stream,
            argv=argv,
            require_root=require_root,
            helper_name="haprion-vpatch-apply-helper",
        )
    except HelperProtocolError as exc:
        errors.write(f"ERROR: {exc}\n")
        return exc.exit_code
    refuse = cert_job.Refuse(OPERATION, request, writer, errors)
    parameters = request.parameters
    result: dict[str, object]
    accept = ""
    settings = None
    try:
        if "accept" in parameters:
            asked = parameters["accept"]
            if not isinstance(asked, str) or not asked or len(parameters) != 1:
                raise StoreError("accept is the time a version was held, alone")
            vpatch_store.check_time(asked)
            accept = asked
            result = {"accepted": True}
        else:
            settings = vpatch_store.checked_settings(
                parameters.get("enabled"), parameters.get("every_hours")
            )
            result = {"enabled": settings.enabled, "every_hours": settings.every_hours}
    except StoreError as exc:
        return refuse("bad_input", str(exc), exit_codes.REFUSED)
    try:
        if settings is None:
            vpatch_store.request_accept(accept, state)
        else:
            vpatch_store.write_settings(settings, settings_path)
    except OSError as exc:
        return refuse("dependency_unavailable", str(exc), exit_codes.CONFIG)

    started = starter()
    return write_document(
        writer,
        envelope(
            operation=OPERATION,
            outcome="done",
            cluster=None,
            request_id=request.request_id,
            result={**result, "refresh_started": started},
            warnings=()
            if started
            else (
                Message(
                    "refresh_not_started",
                    "The refresh did not start now; the timer's next pass applies the change",
                ),
            ),
        ),
        0,
    )


if __name__ == "__main__":
    raise SystemExit(main())
