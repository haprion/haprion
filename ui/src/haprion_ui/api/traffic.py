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


type _Window = tuple[datetime, datetime]


def _encoded(*parts: object) -> str:
    return base64.urlsafe_b64encode("|".join(map(str, parts)).encode()).decode().rstrip("=")


#
# The longest `before` either log gives, and so the longest one is taken: a
# connection error's place is a request's without its number. Written out as
# 300, it refused the traffic log's own `next` for a node with a long name
# (review 26-12-23, A3).
#
_LAST = moment(datetime.max.replace(tzinfo=UTC))
PLACE_LENGTH = len(
    _encoded(_LAST, f"~{_LAST}", _LAST, 2**63 - 1, "n" * traffic_logs.MAX_NODE_ID, "0" * 64)
)


def _decoded(cursor: str) -> tuple[tuple[datetime, datetime | None], list[str]]:
    """The window a cursor was cut from, and the place after it, as text.

    A cursor carries the window's start and end (review 26-12-12, K1); one
    given before that carries its start alone, and its end is read as it was
    then: the `to` asked, or now. The end is marked (`~`), so the two cannot
    be taken for each other.
    """

    text = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)).decode()
    start, *rest = text.split("|")
    end = rest.pop(0) if rest and rest[0].startswith("~") else None
    started = datetime.fromisoformat(start)
    ended = None if end is None else datetime.fromisoformat(end[1:])
    for moment_ in (started, ended):
        if moment_ is not None and not EARLIEST <= (_utc(moment_) or EARLIEST) <= LATEST:
            raise ValueError(moment_)
    return (started, ended), rest


def _cursor(entry: traffic_logs.Entry, window: _Window) -> str:
    """The place after a row, as an opaque string.

    Its time, request number, node and own identity (the last tie-break: two
    HAProxy processes can both count a request 7 in one second), and the
    window it was cut from: a read without `from` starts an hour before now,
    and a next page that started an hour before a later now would drop the
    oldest rows (26-11-01); one without `to` ends now, and a next page ending at
    a later now would list rows the first page never had above it (K1).
    """

    return _encoded(
        moment(window[0]),
        f"~{moment(window[1])}",
        moment(entry.at),
        entry.request,
        entry.node,
        entry.event.hex(),
    )


def _place(
    cursor: str | None,
) -> tuple[tuple[datetime, datetime | None], tuple[datetime, int, str, bytes]] | None:
    """The window and the place a cursor holds; a 400 for anything this log did not give."""

    if cursor is None:
        return None
    try:
        window, (at, request, node, event) = _decoded(cursor)
        number = int(request)
        if (
            not traffic_logs.NODE_ID.fullmatch(node)
            or not 0 <= number < 2**63
            or not EVENT_ID.fullmatch(event)
        ):
            raise ValueError(node)
        placed = datetime.fromisoformat(at)
        if not EARLIEST <= (_utc(placed) or EARLIEST) < LATEST:
            raise ValueError(placed)
        return window, (placed, number, node, bytes.fromhex(event))
    except ValueError:
        raise Refusal(400, "bad_input", "before is not a place this log gave.") from None


def _window(
    from_: datetime | None,
    to: datetime | None,
    inserted_after: datetime | None,
    held: tuple[datetime, datetime | None] | None,
) -> _Window:
    """The window a log route reads, worked out once and refused where it ends before it starts (K1).

    A time given is used as given; a page that follows another keeps the
    window the first was cut from. Otherwise the end is now and the start an
    hour before it. A read by the time rows were stored has no hour to stay
    in - the rows it is after carry the time of a node that was behind, and a
    node whose clock is ahead writes times past now - so its window is the
    whole log unless it names one. The same two times go to the database and
    into the answer.
    """

    from_at, to_at, stored_after = _utc(from_), _utc(to), _utc(inserted_after)
    for name, at in (("from", from_at), ("to", to_at), ("inserted_after", stored_after)):
        if at is not None and not EARLIEST <= at < LATEST:
            raise Refusal(400, "bad_input", f"{name} is not a time the log can hold.")
    held_from, held_to = (_utc(held[0]), _utc(held[1])) if held else (None, None)
    end = to_at or held_to or (LATEST if stored_after else _now())
    start = from_at or held_from or (EARLIEST if stored_after else end - DEFAULT_WINDOW)
    if start > end:
        raise Refusal(400, "bad_input", "from must be earlier than to.")
    return start, end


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
    before: Annotated[str | None, Query(max_length=PLACE_LENGTH)] = None,
    limit: Annotated[int, Query(ge=1, le=MAX_LIMIT)] = DEFAULT_LIMIT,
    caller: Caller = Depends(needs("read")),  # noqa: B008
) -> JSONResponse:
    """Newest first. `from`, `to` and `inserted_after` are ISO 8601 (UTC where no offset is given); the window read is in the result."""

    in_scope(caller, cluster, object_)
    known_cluster(request, cluster)
    config = request.app.state.config
    #
    # A window wider than the retention is harmless: the table holds no more
    # than that.
    #
    held = _place(before)
    window = _window(from_, to, inserted_after, held[0] if held else None)
    stored_after = _utc(inserted_after)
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
                from_at=window[0],
                to_at=window[1],
                server_addresses=addresses,
                waf=waf or "",
                owned=owned,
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
            "from": moment(window[0]),
            "to": moment(window[1]),
            "requests": [_request(entry) for entry in reading.entries[:limit]],
            "truncated": len(reading.entries) > limit,
            # Where the next page begins: pass it as `before`.
            "next": _cursor(reading.entries[limit - 1], window)
            if len(reading.entries) > limit
            else None,
            "limit": limit,
            "nodes": [_node(item) for item in reading.nodes],
        },
        cluster=cluster,
    )


def _error_cursor(error: traffic_logs.FailedConnection, window: _Window) -> str:
    """The place after a connection error, as `_cursor` gives one after a request: no request number."""

    return _encoded(
        moment(window[0]), f"~{moment(window[1])}", moment(error.at), error.node, error.event.hex()
    )


def _error_place(
    cursor: str | None,
) -> tuple[tuple[datetime, datetime | None], tuple[datetime, str, bytes]] | None:
    """The window and the place an error cursor holds; a 400 for anything this log did not give."""

    if cursor is None:
        return None
    try:
        window, (at, node, event) = _decoded(cursor)
        if not traffic_logs.NODE_ID.fullmatch(node) or not EVENT_ID.fullmatch(event):
            raise ValueError(node)
        placed = datetime.fromisoformat(at)
        if not EARLIEST <= (_utc(placed) or EARLIEST) < LATEST:
            raise ValueError(placed)
        return window, (placed, node, bytes.fromhex(event))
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
    before: Annotated[str | None, Query(max_length=PLACE_LENGTH)] = None,
    limit: Annotated[int, Query(ge=1, le=MAX_LIMIT)] = DEFAULT_LIMIT,
    caller: Caller = Depends(needs("read")),  # noqa: B008
) -> JSONResponse:
    """Newest first: connections that failed before a request (B570). The window is read as the traffic's."""

    in_scope(caller, cluster)
    known_cluster(request, cluster)
    config = request.app.state.config
    held = _error_place(before)
    window = _window(from_, to, inserted_after, held[0] if held else None)
    stored_after = _utc(inserted_after)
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
                from_at=window[0],
                to_at=window[1],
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
            "from": moment(window[0]),
            "to": moment(window[1]),
            "errors": [_failed(error) for error in reading.errors[:limit]],
            "truncated": len(reading.errors) > limit,
            "next": _error_cursor(reading.errors[limit - 1], window)
            if len(reading.errors) > limit
            else None,
            "limit": limit,
            "dropped": reading.dropped,
            "nodes": [_node(item) for item in reading.nodes],
        },
        cluster=cluster,
    )
