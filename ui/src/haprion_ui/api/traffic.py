"""The traffic log. Its rows carry visitors' addresses.

Every request row names the client that made it, its address in `client` and
what it asked for in `host` and `path`, and every connection error the client
whose connection failed. A token that reads these routes reads what the
Traffic logs page shows, so it is issued as carefully as a login.
"""

from __future__ import annotations

import base64
import re
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from haprion.generate import frontend_vip
from haprion.proxy_model import NAME_BODY

from haprion_ui import objects, traffic_logs
from haprion_ui.api import contract
from haprion_ui.api.answers import Refusal, answer
from haprion_ui.api.caller import Caller, in_scope, needs
from haprion_ui.reading import OBJECTS_SOURCE, listed_clusters, read_source
from haprion_ui.traffic_log_scope import log_scope

router = APIRouter(tags=["traffic"])

DEFAULT_LIMIT = 100
MAX_LIMIT = 1000
#
# The page reads everything the log keeps unless told otherwise, and a person
# is waiting for it. A script that polls would read the whole retention each
# time for a rare match, so a read without `from` is the last hour.
#
DEFAULT_WINDOW = timedelta(hours=1)


def moment(at: datetime) -> str:
    """ISO 8601 with an offset; a time that carries none is the database's UTC."""

    return (at if at.tzinfo is not None else at.replace(tzinfo=UTC)).isoformat()


def _now() -> datetime:
    return datetime.now(UTC)


def known_cluster(request: Request, cluster: str) -> None:
    """A cluster this installation does not list is answered as one outside the token's scope."""

    if cluster not in listed_clusters(request, request.app.state.config):
        raise Refusal(404, "not_found", "No such cluster or object.")


#
# What a window may name. Beyond these Python or the database cannot hold the
# time once an hour is taken from it or an offset applied; no log reaches back
# before 1970 or past year 9999 (review 26-11-01, c-P3-7).
#
EARLIEST = datetime(1970, 1, 1, tzinfo=UTC)
LATEST = datetime(9999, 1, 1, tzinfo=UTC)


EVENT_ID = re.compile(r"[0-9a-f]{64}")


def _cursor(entry: traffic_logs.Entry, from_shown: datetime) -> str:
    """The place after a row, as an opaque string.

    Its time, request number, node and own identity (the last tie-break: two
    HAProxy processes can both count a request 7 in one second), and the start of the window it was cut
    from: a read without `from` starts an hour before now, and a next page that
    started an hour before a later now would drop the oldest rows (26-11-01).
    """

    text = (
        f"{moment(from_shown)}|{moment(entry.at)}|{entry.request}|{entry.node}|{entry.event.hex()}"
    )
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


def _place(cursor: str | None) -> tuple[datetime, tuple[datetime, int, str, bytes]] | None:
    """The window start and the place a cursor holds; a 400 for anything this log did not give."""

    if cursor is None:
        return None
    try:
        text = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)).decode()
        start, at, request, node, event = text.split("|")
        number = int(request)
        if (
            not traffic_logs.NODE_ID.fullmatch(node)
            or not 0 <= number < 2**63
            or not EVENT_ID.fullmatch(event)
        ):
            raise ValueError(node)
        started, placed = datetime.fromisoformat(start), datetime.fromisoformat(at)
        for moment_ in (started, placed):
            if not EARLIEST <= (_utc(moment_) or EARLIEST) < LATEST:
                raise ValueError(moment_)
        return started, (placed, number, node, bytes.fromhex(event))
    except ValueError:
        raise Refusal(400, "bad_input", "before is not a place this log gave.") from None


def _utc(at: datetime | None) -> datetime | None:
    return None if at is None else (at if at.tzinfo is not None else at.replace(tzinfo=UTC))


def _request(entry: traffic_logs.Entry) -> dict[str, Any]:
    name = entry.rule.partition(":")[0]
    return {
        "time": moment(entry.at),
        "inserted_at": moment(entry.inserted_at) if entry.inserted_at is not None else None,
        "node": entry.node,
        "request_number": entry.request,
        "client": entry.client,
        "method": entry.method,
        "host": entry.host,
        "path": entry.path,
        "frontend": entry.frontend,
        "backend": entry.backend,
        "server": entry.server,
        "status": entry.status,
        #
        # HAProxy's own timings in milliseconds, -1 where the request never
        # reached that phase.
        #
        "request_time": entry.request_time,
        "queue_time": entry.queue_time,
        "connect_time": entry.connect_time,
        "response_time": entry.response_time,
        "total_time": entry.total_time,
        "bytes": entry.bytes,
        "rule": entry.rule,
        "rule_name": name,
        "rule_action": traffic_logs.rule_action(entry.rule),
        "termination": entry.termination,
        "ended": entry.ended,
        "request_id": entry.request_id,
        "tls": entry.tls,
        "http": entry.http,
        "proxy": entry.proxy,
    }


def _node(item: traffic_logs.Freshness) -> dict[str, Any]:
    last_attempt, last_success = _utc(item.last_attempt), _utc(item.last_success)
    return {
        "node": item.node,
        "last_attempt": moment(last_attempt) if last_attempt else None,
        "last_success": moment(last_success) if last_success else None,
        "outcome": item.outcome,
        "catching_up": item.catching_up(),
    }


@router.get(
    "/clusters/{cluster}/traffic", name="traffic_list", responses=contract.responses("traffic_list")
)
def traffic_list(
    request: Request,
    cluster: str,
    status: Annotated[str | None, Query(pattern=r"^([0-9]{3}|[0-9]xx)$")] = None,
    q: Annotated[str | None, Query(max_length=200)] = None,
    from_: Annotated[datetime | None, Query(alias="from")] = None,
    to: datetime | None = None,
    inserted_after: datetime | None = None,
    waf: Literal["hits", "blocking", "observed", "none"] | None = None,
    object_: Annotated[str | None, Query(alias="object", pattern=rf"^{NAME_BODY}$")] = None,
    before: Annotated[str | None, Query(max_length=300)] = None,
    limit: Annotated[int, Query(ge=1, le=MAX_LIMIT)] = DEFAULT_LIMIT,
    caller: Caller = Depends(needs("read")),  # noqa: B008
) -> JSONResponse:
    """Newest first. `from`, `to` and `inserted_after` are ISO 8601 (UTC where no offset is given); the window read is in the result."""

    in_scope(caller, cluster, object_)
    known_cluster(request, cluster)
    config = request.app.state.config
    from_at, to_at, stored_after = _utc(from_), _utc(to), _utc(inserted_after)
    for name, at in (("from", from_at), ("to", to_at), ("inserted_after", stored_after)):
        if at is not None and not EARLIEST <= at < LATEST:
            raise Refusal(400, "bad_input", f"{name} is not a time the log can hold.")
    if from_at is not None and to_at is not None and from_at > to_at:
        raise Refusal(400, "bad_input", "from must be earlier than to.")
    #
    # A window wider than the retention is harmless: the table holds no more
    # than that. A missing end is now, a missing start an hour before the end.
    #
    held = _place(before)
    after = held[1] if held else None
    to_shown = to_at or _now()
    #
    # A page that follows another stays in the window the first one was cut
    # from, so the rows are each listed once however much later it is asked.
    #
    # A read by the time rows were stored has no hour to stay in: the rows it
    # is after carry the time of a node that was behind.
    #
    from_shown = (
        from_at
        or (_utc(held[0]) if held else None)
        or (EARLIEST if stored_after else to_shown - DEFAULT_WINDOW)
    )
    reading = traffic_logs.Reading((), (), 0, False)
    if config.traffic_logs.enabled:
        _, object_rows = read_source(request, config, OBJECTS_SOURCE, cluster=cluster)
        #
        # The filter reads an object the platform writes. A name that is none
        # of them would match nothing, and a script told "no 5xx" for a
        # mistyped name would believe it.
        #
        if object_ is not None and not any(
            view.name == object_
            for row in object_rows
            if row.cluster == cluster
            for view in objects.cluster_object_views(row)
        ):
            raise Refusal(404, "not_found", "No such cluster or object.")
        addresses, owned, owners = log_scope(
            object_rows, cluster=cluster, selected_object=object_ or ""
        )
        # Read before the connection is taken: a read holds one at a time (26-11-01).
        clusters = listed_clusters(request, config)
        with request.app.state.pool.connection() as connection:
            #
            # One more than asked for, so a cut is known and not guessed.
            #
            reading = traffic_logs.read_database(
                connection,
                config.traffic_logs.directory,
                clusters,
                limit=limit + 1,
                cluster=cluster,
                status=status or "",
                substring=q or "",
                from_at=from_shown,
                to_at=to_at,
                server_addresses=addresses,
                waf=waf or "",
                owned=owned,
                before=after,
                inserted_after=stored_after,
                owners=owners,
            )
        if reading.filter_error is not None:
            raise Refusal(400, "bad_input", reading.filter_error)
    return answer(
        request,
        {
            "enabled": config.traffic_logs.enabled,
            "from": moment(from_shown),
            "to": moment(to_shown),
            "requests": [_request(entry) for entry in reading.entries[:limit]],
            "truncated": len(reading.entries) > limit,
            # Where the next page begins: pass it as `before`.
            "next": _cursor(reading.entries[limit - 1], from_shown)
            if len(reading.entries) > limit
            else None,
            "limit": limit,
            "nodes": [_node(item) for item in reading.nodes],
        },
        cluster=cluster,
    )


def _error_cursor(error: traffic_logs.FailedConnection, from_shown: datetime) -> str:
    """The place after a connection error, as `_cursor` gives one after a request: no request number."""

    text = f"{moment(from_shown)}|{moment(error.at)}|{error.node}|{error.event.hex()}"
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


def _error_place(cursor: str | None) -> tuple[datetime, tuple[datetime, str, bytes]] | None:
    """The window start and the place an error cursor holds; a 400 for anything this log did not give."""

    if cursor is None:
        return None
    try:
        text = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)).decode()
        start, at, node, event = text.split("|")
        if not traffic_logs.NODE_ID.fullmatch(node) or not EVENT_ID.fullmatch(event):
            raise ValueError(node)
        started, placed = datetime.fromisoformat(start), datetime.fromisoformat(at)
        for moment_ in (started, placed):
            if not EARLIEST <= (_utc(moment_) or EARLIEST) < LATEST:
                raise ValueError(moment_)
        return started, (placed, node, bytes.fromhex(event))
    except ValueError:
        raise Refusal(400, "bad_input", "before is not a place this log gave.") from None


def _failed(error: traffic_logs.FailedConnection) -> dict[str, Any]:
    return {
        "time": moment(error.at),
        "inserted_at": moment(error.inserted_at) if error.inserted_at is not None else None,
        "node": error.node,
        "client": error.client,
        "client_port": error.client_port,
        "frontend": error.frontend,
        "vip": frontend_vip(error.frontend),
        "address": error.address,
        "port": error.port,
        "name": error.name,
        "error": error.error,
        "error_code": error.error_code,
        "tls_error": error.tls_error,
        "status": error.status,
        "happened": error.happened,
        "handshake_time": error.handshake_time,
        "termination": error.termination,
        "offered_versions": list(error.versions),
        "offered_ciphers": list(error.ciphers),
    }


@router.get(
    "/clusters/{cluster}/connection-errors",
    name="connection_error_list",
    responses=contract.responses("connection_error_list"),
)
def connection_error_list(
    request: Request,
    cluster: str,
    q: Annotated[str | None, Query(max_length=200)] = None,
    from_: Annotated[datetime | None, Query(alias="from")] = None,
    to: datetime | None = None,
    inserted_after: datetime | None = None,
    before: Annotated[str | None, Query(max_length=300)] = None,
    limit: Annotated[int, Query(ge=1, le=MAX_LIMIT)] = DEFAULT_LIMIT,
    caller: Caller = Depends(needs("read")),  # noqa: B008
) -> JSONResponse:
    """Newest first: connections that failed before a request (B570). The window is read as the traffic's."""

    in_scope(caller, cluster)
    known_cluster(request, cluster)
    config = request.app.state.config
    from_at, to_at, stored_after = _utc(from_), _utc(to), _utc(inserted_after)
    for name, at in (("from", from_at), ("to", to_at), ("inserted_after", stored_after)):
        if at is not None and not EARLIEST <= at < LATEST:
            raise Refusal(400, "bad_input", f"{name} is not a time the log can hold.")
    if from_at is not None and to_at is not None and from_at > to_at:
        raise Refusal(400, "bad_input", "from must be earlier than to.")
    held = _error_place(before)
    to_shown = to_at or _now()
    from_shown = (
        from_at
        or (_utc(held[0]) if held else None)
        or (EARLIEST if stored_after else to_shown - DEFAULT_WINDOW)
    )
    reading = traffic_logs.Reading((), (), 0, False)
    if config.traffic_logs.enabled:
        _, object_rows = read_source(request, config, OBJECTS_SOURCE, cluster=cluster)
        _, _, owners = log_scope(object_rows, cluster=cluster, selected_object="")
        clusters = listed_clusters(request, config)
        with request.app.state.pool.connection() as connection:
            reading = traffic_logs.read_connection_errors(
                connection,
                config.traffic_logs.directory,
                clusters,
                limit=limit + 1,
                cluster=cluster,
                substring=q or "",
                from_at=from_shown,
                to_at=to_at,
                before=held[1] if held else None,
                inserted_after=stored_after,
                owners=owners,
            )
        if reading.filter_error is not None:
            raise Refusal(400, "bad_input", reading.filter_error)
    return answer(
        request,
        {
            "enabled": config.traffic_logs.enabled,
            "from": moment(from_shown),
            "to": moment(to_shown),
            "errors": [_failed(error) for error in reading.errors[:limit]],
            "truncated": len(reading.errors) > limit,
            "next": _error_cursor(reading.errors[limit - 1], from_shown)
            if len(reading.errors) > limit
            else None,
            "limit": limit,
            "dropped": reading.dropped,
            "nodes": [_node(item) for item in reading.nodes],
        },
        cluster=cluster,
    )
