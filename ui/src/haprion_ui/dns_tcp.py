"""The dns servers' answers over TCP, as the nodes report them (26-12-25).

dnsdist checks a server over UDP alone, and that decides whether it is used.
Each node asks the same question over TCP beside it (`dns_listener.tcp`), and
what is wrong there is said, not acted on.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any


def failing(status: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    """The servers dnsdist uses that did not answer the node over TCP, by name and endpoint.

    The runtime name is a place in the pool: after a deploy another server may
    have it, or the name another address, and that one has not been silent since
    the first one was.
    """

    listener = status.get("dns_listener")
    if not isinstance(listener, Mapping):
        return {}
    counters = listener.get("counters")
    servers = counters.get("servers") if isinstance(counters, Mapping) else None
    up = {
        f"{row.get('pool')}/{row.get('server')}"
        for row in (servers if isinstance(servers, list) else ())
        if isinstance(row, Mapping) and row.get("status") == "UP"
    }
    asked = listener.get("tcp")
    return {
        f"{row['server']} {row.get('host')} {row.get('address')}:{row.get('port')}": row
        for row in (asked if isinstance(asked, list) else ())
        if isinstance(row, Mapping) and row.get("ok") is False and row.get("server") in up
    }
