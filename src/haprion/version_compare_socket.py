"""How the web asks what publishing an earlier version again would change (B635).

Over `/run/haprion/version-compare.sock` to `haprion-version-compare-helper`,
which reads the cluster's configuration repository as root and writes nothing.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

from haprion import helper_socket

SOCKET_PATH = "/run/haprion/version-compare.sock"
#
# Over the helper unit's RuntimeMaxSec, so the helper has ended before the web
# says that it did not answer.
#
TIMEOUT_SECONDS = 25.0
WHAT = "the version comparison helper"


class CompareError(Exception):
    """The comparison could not be had, with a sentence saying why."""


def ask(cluster: str, base: str, commit: str, *, path: str = SOCKET_PATH) -> dict[str, Any]:
    """The helper's result for going from `base` to `commit`, or CompareError."""

    request_id = str(uuid.uuid4())
    try:
        raw = helper_socket.ask(
            {
                "schema_version": 1,
                "operation": "version_compare",
                "cluster": cluster,
                "request_id": request_id,
                "parameters": {"from": base, "to": commit},
            },
            path=path,
            timeout=TIMEOUT_SECONDS,
            what=WHAT,
        )
    except helper_socket.HelperUnavailable as error:
        raise CompareError(str(error)) from error
    try:
        document = json.loads(raw)
    except ValueError as error:
        raise CompareError(f"{WHAT} answered with something that is not JSON") from error
    if not isinstance(document, dict) or document.get("request_id") != request_id:
        raise CompareError(f"{WHAT} answered another question")
    if document.get("outcome") != "done":
        refusal = document.get("error")
        message = refusal.get("message") if isinstance(refusal, dict) else None
        raise CompareError(str(message or f"{WHAT} did not say why"))
    result = document.get("result")
    if (
        not isinstance(result, dict)
        or not isinstance(result.get("changes"), list)
        or not isinstance(result.get("files"), list)
    ):
        raise CompareError(f"{WHAT}'s answer was incomplete")
    return result
