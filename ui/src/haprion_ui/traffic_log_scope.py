"""What the stored objects add to a read of the traffic log.

Three things the rows alone do not know: the destination, in today's
configuration, behind a generated server name (`s1`), for a row stored before
the node logged the address it connected to; which backends and hostnames one
object owns; and which object a row belongs to (B550). The traffic log page and the API's traffic route
both ask here, so a row means the same in both.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from fastapi import Request
from haprion.proxy_model import NAME, ModelError, load_proxy

from haprion_ui import objects, traffic_logs


def one_object(request: Request, cluster: str) -> str:
    """The object a log page is narrowed to (26-10-10): only with its cluster, as a name is one's only there."""

    name = request.query_params.get("object", "")[:40]
    return name if cluster and NAME.fullmatch(name) else ""


def log_scope(
    object_rows: Iterable[Any], *, cluster: str, selected_object: str
) -> tuple[dict[tuple[str, str, str], str], list[traffic_logs.Claim] | None, traffic_logs.Owners]:
    """The server addresses of every cluster read, the selected object's claim, and the owners.

    The claim is None when no object is selected. It is the owners' own table
    asked for that object in the selected cluster, so the object filter and a
    row's *Proxy* cannot disagree (B553). An object the cluster does not have
    is owned by nothing, so it matches no request rather than every one.
    """

    server_addresses: dict[tuple[str, str, str], str] = {}
    backends: dict[tuple[str, str], str] = {}
    hostnames: dict[tuple[str, str, str], str] = {}
    for object_row in object_rows:
        views = objects.cluster_object_views(object_row)
        for view in views:
            for backend in view.runtime_backends or ():
                traffic_logs.claim(backends, (object_row.cluster, backend), view.name)
            #
            # Only in the frontends the engine says the object is written into;
            # a view without them (an older engine, an address it could not
            # work out) owns no name, its backends still count.
            #
            for frontend in view.frontends or ():
                for hostname in view.hostnames:
                    traffic_logs.claim(
                        hostnames,
                        (object_row.cluster, frontend, traffic_logs.fold_host(hostname)),
                        view.name,
                    )
        parsed = []
        for view in views:
            if not view.readable:
                continue
            try:
                parsed.append(load_proxy(view.name, view.document.encode()))
            except (ModelError, UnicodeError):
                continue
        server_addresses.update(
            traffic_logs.configured_server_addresses(object_row.cluster, parsed)
        )
    owners = traffic_logs.Owners(backends, hostnames)
    owned = (
        [
            claim
            for claim in owners.claims(lambda name: name == selected_object)
            if claim.cluster == cluster
        ]
        if selected_object
        else None
    )
    return server_addresses, owned, owners
